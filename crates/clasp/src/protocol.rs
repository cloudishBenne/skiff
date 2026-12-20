use std::fmt;
use std::io::{self, IoSlice, Read, Write};

pub const MAGIC: [u8; 4] = *b"CLSP";
pub const VERSION: u8 = 1;
pub const TOKEN_LEN: usize = 32;
pub const HEADER_LEN: usize = 4 + 1 + 1 + TOKEN_LEN + 4;
pub const DEFAULT_MAX_BYTES: usize = 1_048_576; // 1 MiB
pub const HARD_MAX_BYTES: usize = 4_194_304; // 4 MiB
pub const MAX_OPEN_URL_BYTES: usize = 4096;
pub const DEFAULT_MAX_OPENS: u32 = 3;

pub const WIRE_ERR_OPEN_DISABLED: &str = "open_disabled";
pub const WIRE_ERR_OPEN_BUDGET_EXHAUSTED: &str = "open_budget_exhausted";
pub const WIRE_ERR_INVALID_URL: &str = "invalid_url";
pub const WIRE_ERR_OPENER_FAILED: &str = "opener_failed";

/// Request opcodes (client -> broker).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum RequestOp {
    Ping = 1,
    Set = 2,
    Get = 3,
    Open = 4,
}

impl RequestOp {
    /// Parses a wire opcode byte.
    ///
    /// # Errors
    /// Returns [`ClaspError::Protocol`] for unknown opcodes.
    pub fn from_byte(byte: u8) -> Result<Self, ClaspError> {
        match byte {
            1 => Ok(Self::Ping),
            2 => Ok(Self::Set),
            3 => Ok(Self::Get),
            4 => Ok(Self::Open),
            _ => Err(ClaspError::Protocol(format!(
                "unknown request opcode {byte}"
            ))),
        }
    }
}

/// Response status codes (broker -> client).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum ResponseStatus {
    Ok = 0,
    Unauthorized = 1,
    Denied = 2,
    PayloadTooLarge = 3,
    BackendError = 4,
    BadRequest = 5,
}

impl ResponseStatus {
    /// Parses a wire status byte.
    ///
    /// # Errors
    /// Returns [`ClaspError::Protocol`] for unknown status bytes.
    pub fn from_byte(byte: u8) -> Result<Self, ClaspError> {
        match byte {
            0 => Ok(Self::Ok),
            1 => Ok(Self::Unauthorized),
            2 => Ok(Self::Denied),
            3 => Ok(Self::PayloadTooLarge),
            4 => Ok(Self::BackendError),
            5 => Ok(Self::BadRequest),
            _ => Err(ClaspError::Protocol(format!(
                "unknown response status {byte}"
            ))),
        }
    }
}

/// Structured error type for Clasp operations. Never includes clipboard payloads or URL secrets.
#[derive(Debug)]
pub enum ClaspError {
    Io(io::Error),
    Protocol(String),
    Unauthorized,
    Denied(String),
    PayloadTooLarge { size: usize, limit: usize },
    ClipboardUnavailable(String),
    InvalidConfig(String),
    InvalidUrl(String),
    OpenerFailed(String),
}

impl ClaspError {
    /// Stable machine-readable error code for JSON and wire diagnostics.
    #[must_use]
    pub fn error_code(&self) -> &'static str {
        match self {
            Self::Io(_) => "io_error",
            Self::Protocol(_) => "protocol_error",
            Self::Unauthorized => "unauthorized",
            Self::Denied(msg) if msg.starts_with(WIRE_ERR_OPEN_DISABLED) => WIRE_ERR_OPEN_DISABLED,
            Self::Denied(msg) if msg.starts_with(WIRE_ERR_OPEN_BUDGET_EXHAUSTED) => {
                WIRE_ERR_OPEN_BUDGET_EXHAUSTED
            }
            Self::Denied(_) => "denied",
            Self::PayloadTooLarge { .. } => "payload_too_large",
            Self::ClipboardUnavailable(_) => "clipboard_unavailable",
            Self::InvalidConfig(_) => "invalid_config",
            Self::InvalidUrl(_) => WIRE_ERR_INVALID_URL,
            Self::OpenerFailed(_) => WIRE_ERR_OPENER_FAILED,
        }
    }
}

impl fmt::Display for ClaspError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(err) => write!(f, "I/O error: {err}"),
            Self::Protocol(msg) => write!(f, "protocol error: {msg}"),
            Self::Unauthorized => write!(f, "authentication failed"),
            Self::Denied(msg) => write!(f, "operation denied: {msg}"),
            Self::PayloadTooLarge { size, limit } => {
                write!(
                    f,
                    "payload too large ({size} bytes exceeds limit of {limit} bytes)"
                )
            }
            Self::ClipboardUnavailable(msg) => write!(f, "clipboard backend unavailable: {msg}"),
            Self::InvalidConfig(msg) => write!(f, "invalid configuration: {msg}"),
            Self::InvalidUrl(msg) => write!(f, "invalid URL: {msg}"),
            Self::OpenerFailed(msg) => write!(f, "URL opener failed: {msg}"),
        }
    }
}

impl std::error::Error for ClaspError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(err) => Some(err),
            _ => None,
        }
    }
}

impl From<io::Error> for ClaspError {
    fn from(value: io::Error) -> Self {
        Self::Io(value)
    }
}

/// Fixed-size authenticated header read before any payload bytes are accepted.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RequestHeader {
    pub op: RequestOp,
    pub token: [u8; TOKEN_LEN],
    pub payload_len: usize,
}

/// Complete request frame transmitted from client to broker.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RequestFrame {
    pub op: RequestOp,
    pub token: [u8; TOKEN_LEN],
    pub payload: Vec<u8>,
}

/// Response frame transmitted from broker to client.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ResponseFrame {
    pub status: ResponseStatus,
    pub payload: Vec<u8>,
}

/// Clamps a requested byte limit to the protocol hard ceiling (`1..=HARD_MAX_BYTES`).
#[must_use]
pub fn clamp_max_bytes(requested: usize) -> usize {
    requested.clamp(1, HARD_MAX_BYTES)
}

/// Generates a fresh 32-byte session token using the OS CSPRNG.
///
/// # Errors
/// Returns [`ClaspError::Io`] if the OS RNG fails.
pub fn generate_token() -> Result<[u8; TOKEN_LEN], ClaspError> {
    let mut token = [0_u8; TOKEN_LEN];
    getrandom::fill(&mut token)
        .map_err(|err| ClaspError::Io(io::Error::other(format!("OS RNG failure: {err}"))))?;
    Ok(token)
}

/// Encodes a 32-byte token as 64 lowercase hexadecimal characters.
#[must_use]
pub fn encode_token_hex(token: &[u8; TOKEN_LEN]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(TOKEN_LEN * 2);
    for &byte in token {
        out.push(char::from(HEX[usize::from(byte >> 4)]));
        out.push(char::from(HEX[usize::from(byte & 0x0f)]));
    }
    out
}

/// Decodes a 64-character hex string into a 32-byte token.
///
/// # Errors
/// Returns [`ClaspError::InvalidConfig`] if the input is not 64 valid hex characters.
pub fn decode_token_hex(hex: &str) -> Result<[u8; TOKEN_LEN], ClaspError> {
    let trimmed = hex.trim();
    if trimmed.len() != TOKEN_LEN * 2 {
        return Err(ClaspError::InvalidConfig(format!(
            "token must be {} hex characters",
            TOKEN_LEN * 2
        )));
    }
    let bytes = trimmed.as_bytes();
    let mut out = [0_u8; TOKEN_LEN];
    for (index, slot) in out.iter_mut().enumerate() {
        let hi = decode_nibble(bytes[index * 2])?;
        let lo = decode_nibble(bytes[index * 2 + 1])?;
        *slot = (hi << 4) | lo;
    }
    Ok(out)
}

fn decode_nibble(byte: u8) -> Result<u8, ClaspError> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        b'A'..=b'F' => Ok(byte - b'A' + 10),
        _ => Err(ClaspError::InvalidConfig(
            "token contains non-hex characters".to_owned(),
        )),
    }
}

/// Constant-time equality comparison for fixed-length secrets.
#[must_use]
pub fn ct_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut diff = 0_u8;
    for (&a, &b) in left.iter().zip(right.iter()) {
        diff |= a ^ b;
    }
    diff == 0
}

fn write_all_vectored<W: Write>(
    writer: &mut W,
    mut head: &[u8],
    mut tail: &[u8],
) -> io::Result<()> {
    while !head.is_empty() || !tail.is_empty() {
        let written = if head.is_empty() {
            writer.write(tail)
        } else if tail.is_empty() {
            writer.write(head)
        } else {
            let bufs = [IoSlice::new(head), IoSlice::new(tail)];
            writer.write_vectored(&bufs)
        };
        match written {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "failed to write whole vectored frame",
                ));
            }
            Ok(n) => {
                if n >= head.len() {
                    let rem = n - head.len();
                    head = &[];
                    tail = tail.get(rem..).ok_or_else(|| {
                        io::Error::other("writer reported more bytes written than provided")
                    })?;
                } else {
                    head = &head[n..];
                }
            }
            Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
            Err(err) => return Err(err),
        }
    }
    Ok(())
}

/// Writes a request frame from borrowed parts to `writer`.
///
/// # Errors
/// Returns [`ClaspError::PayloadTooLarge`] or [`ClaspError::Io`].
pub fn write_request_parts<W: Write>(
    writer: &mut W,
    op: RequestOp,
    token: &[u8; TOKEN_LEN],
    payload: &[u8],
    max_bytes: usize,
) -> Result<(), ClaspError> {
    let limit = clamp_max_bytes(max_bytes);
    if payload.len() > limit {
        return Err(ClaspError::PayloadTooLarge {
            size: payload.len(),
            limit,
        });
    }
    let len = u32::try_from(payload.len()).map_err(|_| ClaspError::PayloadTooLarge {
        size: payload.len(),
        limit,
    })?;
    let mut header = [0_u8; HEADER_LEN];
    header[0..4].copy_from_slice(&MAGIC);
    header[4] = VERSION;
    header[5] = op as u8;
    header[6..38].copy_from_slice(token);
    header[38..42].copy_from_slice(&len.to_be_bytes());
    write_all_vectored(writer, &header, payload)?;
    writer.flush()?;
    Ok(())
}

/// Writes a request frame to `writer`.
///
/// # Errors
/// Returns [`ClaspError::PayloadTooLarge`] or [`ClaspError::Io`].
pub fn write_request<W: Write>(
    writer: &mut W,
    frame: &RequestFrame,
    max_bytes: usize,
) -> Result<(), ClaspError> {
    write_request_parts(writer, frame.op, &frame.token, &frame.payload, max_bytes)
}

/// Reads and validates ONLY the fixed 42-byte request header so the broker can
/// authenticate the session token before reading or allocating any payload bytes.
///
/// # Errors
/// Returns [`ClaspError::Protocol`], [`ClaspError::PayloadTooLarge`], or [`ClaspError::Io`].
pub fn read_request_header<R: Read>(
    reader: &mut R,
    max_bytes: usize,
) -> Result<RequestHeader, ClaspError> {
    let limit = clamp_max_bytes(max_bytes);
    let mut header = [0_u8; HEADER_LEN];
    reader.read_exact(&mut header)?;
    if header[0..4] != MAGIC {
        return Err(ClaspError::Protocol("invalid frame magic".to_owned()));
    }
    if header[4] != VERSION {
        return Err(ClaspError::Protocol(format!(
            "unsupported protocol version {}",
            header[4]
        )));
    }
    let op = RequestOp::from_byte(header[5])?;
    let mut token = [0_u8; TOKEN_LEN];
    token.copy_from_slice(&header[6..38]);
    let payload_len = u32::from_be_bytes([header[38], header[39], header[40], header[41]]) as usize;
    if payload_len > limit {
        return Err(ClaspError::PayloadTooLarge {
            size: payload_len,
            limit,
        });
    }
    if matches!(op, RequestOp::Ping | RequestOp::Get) && payload_len != 0 {
        return Err(ClaspError::Protocol(
            "PING/GET requests must not carry a payload".to_owned(),
        ));
    }
    Ok(RequestHeader {
        op,
        token,
        payload_len,
    })
}

/// Reads a bounded request payload after the header has been validated and authenticated.
///
/// # Errors
/// Returns [`ClaspError::PayloadTooLarge`] or [`ClaspError::Io`].
pub fn read_request_payload<R: Read>(
    reader: &mut R,
    payload_len: usize,
    max_bytes: usize,
) -> Result<Vec<u8>, ClaspError> {
    let limit = clamp_max_bytes(max_bytes);
    if payload_len > limit {
        return Err(ClaspError::PayloadTooLarge {
            size: payload_len,
            limit,
        });
    }
    let mut payload = vec![0_u8; payload_len];
    if payload_len > 0 {
        reader.read_exact(&mut payload)?;
    }
    Ok(payload)
}

/// Convenience helper reading a full request frame.
///
/// # Errors
/// Returns [`ClaspError::Protocol`], [`ClaspError::PayloadTooLarge`], or [`ClaspError::Io`].
pub fn read_request<R: Read>(reader: &mut R, max_bytes: usize) -> Result<RequestFrame, ClaspError> {
    let header = read_request_header(reader, max_bytes)?;
    let payload = read_request_payload(reader, header.payload_len, max_bytes)?;
    Ok(RequestFrame {
        op: header.op,
        token: header.token,
        payload,
    })
}

/// Writes a response frame to `writer`.
///
/// # Errors
/// Returns [`ClaspError::PayloadTooLarge`] or [`ClaspError::Io`].
pub fn write_response<W: Write>(
    writer: &mut W,
    frame: &ResponseFrame,
    max_bytes: usize,
) -> Result<(), ClaspError> {
    let limit = clamp_max_bytes(max_bytes);
    if frame.payload.len() > limit {
        return Err(ClaspError::PayloadTooLarge {
            size: frame.payload.len(),
            limit,
        });
    }
    let len = u32::try_from(frame.payload.len()).map_err(|_| ClaspError::PayloadTooLarge {
        size: frame.payload.len(),
        limit,
    })?;
    let mut header = [0_u8; 4 + 1 + 1 + 4];
    header[0..4].copy_from_slice(&MAGIC);
    header[4] = VERSION;
    header[5] = frame.status as u8;
    header[6..10].copy_from_slice(&len.to_be_bytes());
    write_all_vectored(writer, &header, &frame.payload)?;
    writer.flush()?;
    Ok(())
}

/// Reads and validates a response frame from `reader`.
///
/// # Errors
/// Returns [`ClaspError::Protocol`], [`ClaspError::PayloadTooLarge`], or [`ClaspError::Io`].
pub fn read_response<R: Read>(
    reader: &mut R,
    max_bytes: usize,
) -> Result<ResponseFrame, ClaspError> {
    let limit = clamp_max_bytes(max_bytes);
    let mut header = [0_u8; 4 + 1 + 1 + 4];
    reader.read_exact(&mut header)?;
    if header[0..4] != MAGIC {
        return Err(ClaspError::Protocol("invalid response magic".to_owned()));
    }
    if header[4] != VERSION {
        return Err(ClaspError::Protocol(format!(
            "unsupported response version {}",
            header[4]
        )));
    }
    let status = ResponseStatus::from_byte(header[5])?;
    let len = u32::from_be_bytes([header[6], header[7], header[8], header[9]]) as usize;
    if len > limit {
        return Err(ClaspError::PayloadTooLarge { size: len, limit });
    }
    let mut payload = vec![0_u8; len];
    if len > 0 {
        reader.read_exact(&mut payload)?;
    }
    Ok(ResponseFrame { status, payload })
}

#[cfg(test)]
mod tests {
    use super::{
        ClaspError, DEFAULT_MAX_BYTES, HARD_MAX_BYTES, RequestFrame, RequestOp, ResponseFrame,
        ResponseStatus, ct_eq, decode_token_hex, encode_token_hex, generate_token, read_request,
        read_response, write_all_vectored, write_request, write_request_parts, write_response,
    };
    use std::io::{self, Cursor, IoSlice, Write};

    #[test]
    fn token_roundtrip_and_ct_eq() {
        let tok = generate_token().expect("OS RNG should succeed");
        let hex = encode_token_hex(&tok);
        assert_eq!(hex.len(), 64);
        let decoded = decode_token_hex(&hex).expect("hex decode");
        assert!(ct_eq(&tok, &decoded));
        let mut flipped = decoded;
        flipped[0] ^= 0x01;
        assert!(!ct_eq(&tok, &flipped));
    }

    #[test]
    fn request_and_response_roundtrip() {
        let tok = [0x42_u8; 32];
        let req = RequestFrame {
            op: RequestOp::Set,
            token: tok,
            payload: b"hello clipboard".to_vec(),
        };
        let mut buf = Vec::new();
        write_request(&mut buf, &req, DEFAULT_MAX_BYTES).expect("write request");
        let parsed = read_request(&mut Cursor::new(&buf), DEFAULT_MAX_BYTES).expect("read request");
        assert_eq!(parsed, req);

        let resp = ResponseFrame {
            status: ResponseStatus::Ok,
            payload: b"response bytes".to_vec(),
        };
        let mut rbuf = Vec::new();
        write_response(&mut rbuf, &resp, DEFAULT_MAX_BYTES).expect("write response");
        let rparsed =
            read_response(&mut Cursor::new(&rbuf), DEFAULT_MAX_BYTES).expect("read response");
        assert_eq!(rparsed, resp);
    }

    #[test]
    fn rejects_oversized_frame_before_allocating() {
        let mut raw = Vec::new();
        raw.extend_from_slice(b"CLSP");
        raw.push(1);
        raw.push(RequestOp::Set as u8);
        raw.extend_from_slice(&[0_u8; 32]);
        raw.extend_from_slice(&u32::MAX.to_be_bytes());
        let err = read_request(&mut Cursor::new(&raw), HARD_MAX_BYTES).unwrap_err();
        assert!(matches!(err, ClaspError::PayloadTooLarge { .. }));
    }

    #[test]
    fn rejects_payload_on_get_or_ping() {
        let mut raw = Vec::new();
        raw.extend_from_slice(b"CLSP");
        raw.push(1);
        raw.push(RequestOp::Get as u8);
        raw.extend_from_slice(&[0_u8; 32]);
        raw.extend_from_slice(&4_u32.to_be_bytes());
        raw.extend_from_slice(b"junk");
        let err = read_request(&mut Cursor::new(&raw), DEFAULT_MAX_BYTES).unwrap_err();
        assert!(matches!(err, ClaspError::Protocol(_)));
    }

    struct PartialVectoredWriter {
        out: Vec<u8>,
        max_per_call: usize,
        interrupt_every: usize,
        calls: usize,
        vectored_calls: usize,
        return_zero: bool,
    }

    impl Write for PartialVectoredWriter {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.calls += 1;
            if self.return_zero {
                return Ok(0);
            }
            if self.interrupt_every > 0 && self.calls.is_multiple_of(self.interrupt_every) {
                return Err(io::Error::from(io::ErrorKind::Interrupted));
            }
            let n = buf.len().min(self.max_per_call);
            self.out.extend_from_slice(&buf[..n]);
            Ok(n)
        }

        fn write_vectored(&mut self, bufs: &[IoSlice<'_>]) -> io::Result<usize> {
            self.calls += 1;
            self.vectored_calls += 1;
            if self.return_zero {
                return Ok(0);
            }
            if self.interrupt_every > 0 && self.calls.is_multiple_of(self.interrupt_every) {
                return Err(io::Error::from(io::ErrorKind::Interrupted));
            }
            let mut remaining = self.max_per_call;
            let mut total = 0;
            for slice in bufs {
                if remaining == 0 {
                    break;
                }
                let take = slice.len().min(remaining);
                self.out.extend_from_slice(&slice[..take]);
                total += take;
                remaining -= take;
            }
            Ok(total)
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    struct FirstSliceOnlyWriter {
        out: Vec<u8>,
    }

    impl Write for FirstSliceOnlyWriter {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.out.extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn write_all_vectored_handles_partial_writes_interrupts_and_write_zero() {
        let tok = [0x99_u8; 32];
        let payload = b"vectored payload crossing boundaries";

        // Partial writes that split inside header, across header/payload boundary, and inside payload,
        // interleaved with ErrorKind::Interrupted.
        let mut partial = PartialVectoredWriter {
            out: Vec::new(),
            max_per_call: 7,
            interrupt_every: 3,
            calls: 0,
            vectored_calls: 0,
            return_zero: false,
        };
        write_request_parts(
            &mut partial,
            RequestOp::Set,
            &tok,
            payload,
            DEFAULT_MAX_BYTES,
        )
        .expect("partial vectored write should succeed");
        assert!(partial.vectored_calls > 0);
        let parsed =
            read_request(&mut Cursor::new(&partial.out), DEFAULT_MAX_BYTES).expect("read request");
        assert_eq!(parsed.op, RequestOp::Set);
        assert_eq!(parsed.token, tok);
        assert_eq!(parsed.payload, payload);

        // Coalesces full header + payload in a single write_vectored call when writer accepts all.
        let mut single = PartialVectoredWriter {
            out: Vec::new(),
            max_per_call: 4096,
            interrupt_every: 0,
            calls: 0,
            vectored_calls: 0,
            return_zero: false,
        };
        write_request_parts(
            &mut single,
            RequestOp::Set,
            &tok,
            payload,
            DEFAULT_MAX_BYTES,
        )
        .expect("coalesced vectored write");
        assert_eq!(single.calls, 1);
        assert_eq!(single.vectored_calls, 1);
        assert_eq!(single.out, partial.out);

        // Generic Write using default write_vectored (first slice only) still writes whole frame.
        let mut generic = FirstSliceOnlyWriter { out: Vec::new() };
        let resp = ResponseFrame {
            status: ResponseStatus::Ok,
            payload: b"generic writer response".to_vec(),
        };
        write_response(&mut generic, &resp, DEFAULT_MAX_BYTES).expect("generic write response");
        let parsed_resp = read_response(&mut Cursor::new(&generic.out), DEFAULT_MAX_BYTES)
            .expect("read response");
        assert_eq!(parsed_resp, resp);

        // Ok(0) maps to ErrorKind::WriteZero.
        let mut zero = PartialVectoredWriter {
            out: Vec::new(),
            max_per_call: 16,
            interrupt_every: 0,
            calls: 0,
            vectored_calls: 0,
            return_zero: true,
        };
        let err = write_all_vectored(&mut zero, b"hdr", b"body").unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::WriteZero);
    }
}
