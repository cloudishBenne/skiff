use crate::config::WakeConfig;
use std::net::UdpSocket;
use std::thread;
use std::time::Duration;

/// Parses a MAC address (`AA:BB:CC:DD:EE:FF` or `AA-BB-CC-DD-EE-FF`) into 6 bytes.
///
/// Validates ASCII hex digits before indexing so multi-byte UTF-8 input never panics.
///
/// # Errors
/// Returns a descriptive error if the format or hex digits are invalid.
pub fn parse_mac(mac: &str) -> Result<[u8; 6], String> {
    let trimmed = mac.trim();
    let mut hex_bytes = [0_u8; 12];
    let mut count = 0_usize;

    for ch in trimmed.chars() {
        if matches!(ch, ':' | '-') {
            continue;
        }
        if !ch.is_ascii_hexdigit() {
            return Err(format!("invalid hex in MAC address {mac:?}"));
        }
        if count >= 12 {
            return Err(format!(
                "invalid MAC address {mac:?}: expected 12 hex digits"
            ));
        }
        hex_bytes[count] = ch as u8;
        count += 1;
    }

    if count != 12 {
        return Err(format!(
            "invalid MAC address {mac:?}: expected 12 hex digits"
        ));
    }

    let mut out = [0_u8; 6];
    for (i, slot) in out.iter_mut().enumerate() {
        let hi = hex_nibble(hex_bytes[i * 2]);
        let lo = hex_nibble(hex_bytes[i * 2 + 1]);
        *slot = (hi << 4) | lo;
    }
    Ok(out)
}

const fn hex_nibble(byte: u8) -> u8 {
    match byte {
        b'0'..=b'9' => byte - b'0',
        b'a'..=b'f' => byte - b'a' + 10,
        _ => byte - b'A' + 10,
    }
}

/// Builds a standard 102-byte Wake-on-LAN magic packet (`0xFF * 6 + MAC * 16`).
#[must_use]
pub fn build_magic_packet(mac: [u8; 6]) -> [u8; 102] {
    let mut packet = [0_u8; 102];
    packet[0..6].fill(0xff);
    for chunk in packet[6..].chunks_exact_mut(6) {
        chunk.copy_from_slice(&mac);
    }
    packet
}

/// Abstract `WoL` sender so the convergence state machine is unit-testable without real UDP traffic.
pub trait WolSender {
    /// Sends magic packets according to `wake` and returns total packets transmitted.
    ///
    /// # Errors
    /// Returns an error if MAC parsing fails or zero packets could be sent.
    fn send(&self, wake: &WakeConfig) -> Result<usize, String>;
}

/// Real UDP broadcast Wake-on-LAN sender.
#[derive(Clone, Copy, Debug, Default)]
pub struct UdpWolSender;

impl WolSender for UdpWolSender {
    fn send(&self, wake: &WakeConfig) -> Result<usize, String> {
        let mac = parse_mac(&wake.mac)?;
        let packet = build_magic_packet(mac);
        let broadcasts = wake.resolved_broadcasts();
        let ports = wake.resolved_ports();

        let socket = UdpSocket::bind("0.0.0.0:0")
            .map_err(|err| format!("failed to bind UDP socket for WoL: {err}"))?;
        socket
            .set_broadcast(true)
            .map_err(|err| format!("failed to enable SO_BROADCAST: {err}"))?;

        let mut sent = 0_usize;
        let mut last_err = None;
        for attempt in 0..wake.attempts {
            for bcast in &broadcasts {
                for &port in &ports {
                    match socket.send_to(&packet, (bcast.as_str(), port)) {
                        Ok(_) => sent += 1,
                        Err(err) => last_err = Some(err),
                    }
                }
            }
            if attempt + 1 < wake.attempts && wake.interval_ms > 0 {
                thread::sleep(Duration::from_millis(wake.interval_ms));
            }
        }

        if sent == 0 {
            return Err(match last_err {
                Some(err) => format!("failed to send any WoL magic packet: {err}"),
                None => "failed to send any WoL magic packet".to_owned(),
            });
        }
        Ok(sent)
    }
}

#[cfg(test)]
mod tests {
    use super::{build_magic_packet, parse_mac};

    #[test]
    fn parses_colon_dash_and_rejects_non_ascii_without_panic() {
        let a = parse_mac("02:1a:2b:3c:4d:5e").expect("colon mac");
        let b = parse_mac("02-1A-2B-3C-4D-5E").expect("dash mac");
        assert_eq!(a, [0x02, 0x1a, 0x2b, 0x3c, 0x4d, 0x5e]);
        assert_eq!(a, b);
        assert!(parse_mac("not-a-mac").is_err());
        assert!(parse_mac("a€aaaaaaaa").is_err());
    }

    #[test]
    fn magic_packet_has_rfc_layout() {
        let mac = [0x02, 0x00, 0x00, 0x00, 0x00, 0x01];
        let pkt = build_magic_packet(mac);
        assert_eq!(pkt.len(), 102);
        assert_eq!(&pkt[0..6], &[0xff; 6]);
        for i in 0..16 {
            assert_eq!(&pkt[6 + i * 6..12 + i * 6], &mac);
        }
    }
}
