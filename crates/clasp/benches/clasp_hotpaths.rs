use clasp::backend::MemoryClipboard;
use clasp::broker::{BrokerPolicy, start_background};
use clasp::client::ClaspClient;
use clasp::protocol::{
    DEFAULT_MAX_BYTES, RequestFrame, RequestOp, ResponseFrame, ResponseStatus, TOKEN_LEN, ct_eq,
    decode_token_hex, encode_token_hex, read_request, read_response, write_request, write_response,
};
use criterion::{Criterion, Throughput, criterion_group, criterion_main};
use std::fs::{self, Permissions};
use std::hint::black_box;
use std::io::Cursor;
use std::os::unix::fs::PermissionsExt;
use std::sync::Arc;

fn synthetic_token() -> [u8; TOKEN_LEN] {
    let mut token = [0_u8; TOKEN_LEN];
    for (idx, slot) in token.iter_mut().enumerate() {
        *slot = u8::try_from((idx * 17 + 5) & 0xff).expect("byte fits in u8");
    }
    token
}

fn bench_protocol_codecs(c: &mut Criterion) {
    let token = synthetic_token();
    let other_token = synthetic_token();
    let token_hex = encode_token_hex(&token);

    let mut group = c.benchmark_group("clasp/protocol");
    group.bench_function("ct_eq_32b", |b| {
        b.iter(|| ct_eq(black_box(&token), black_box(&other_token)));
    });
    group.bench_function("encode_decode_token_hex", |b| {
        b.iter(|| {
            let encoded = encode_token_hex(black_box(&token));
            decode_token_hex(black_box(&encoded)).expect("valid synthetic hex")
        });
    });
    group.bench_function("decode_token_hex", |b| {
        b.iter(|| decode_token_hex(black_box(&token_hex)).expect("valid synthetic hex"));
    });

    for (label, size) in [("64b", 64_usize), ("64kib", 64 * 1024_usize)] {
        let payload = vec![b'A'; size];
        let req = RequestFrame {
            op: RequestOp::Set,
            token,
            payload: payload.clone(),
        };
        let resp = ResponseFrame {
            status: ResponseStatus::Ok,
            payload,
        };

        let mut encoded_req = Vec::with_capacity(size + 64);
        write_request(&mut encoded_req, &req, DEFAULT_MAX_BYTES).expect("encode request");
        let mut encoded_resp = Vec::with_capacity(size + 16);
        write_response(&mut encoded_resp, &resp, DEFAULT_MAX_BYTES).expect("encode response");

        group.throughput(Throughput::Bytes(size as u64));
        group.bench_function(format!("write_request_{label}"), |b| {
            let mut buf = Vec::with_capacity(size + 64);
            b.iter(|| {
                buf.clear();
                write_request(&mut buf, black_box(&req), DEFAULT_MAX_BYTES).expect("write request");
                black_box(buf.len())
            });
        });
        group.bench_function(format!("read_request_{label}"), |b| {
            b.iter(|| {
                let mut cursor = Cursor::new(black_box(encoded_req.as_slice()));
                read_request(&mut cursor, DEFAULT_MAX_BYTES).expect("read request")
            });
        });
        group.bench_function(format!("write_response_{label}"), |b| {
            let mut buf = Vec::with_capacity(size + 16);
            b.iter(|| {
                buf.clear();
                write_response(&mut buf, black_box(&resp), DEFAULT_MAX_BYTES)
                    .expect("write response");
                black_box(buf.len())
            });
        });
        group.bench_function(format!("read_response_{label}"), |b| {
            b.iter(|| {
                let mut cursor = Cursor::new(black_box(encoded_resp.as_slice()));
                read_response(&mut cursor, DEFAULT_MAX_BYTES).expect("read response")
            });
        });
    }
    group.finish();
}

fn bench_broker_loopback(c: &mut Criterion) {
    let tmp = tempfile::tempdir().expect("create private broker tempdir");
    let sock_dir = tmp.path().join("sock");
    fs::create_dir(&sock_dir).expect("create socket dir");
    fs::set_permissions(&sock_dir, Permissions::from_mode(0o700)).expect("chmod 0700 socket dir");
    let socket_path = sock_dir.join("clasp.sock");

    let token = synthetic_token();
    let mut policy = BrokerPolicy::set_only(token);
    policy.allow_get = true;
    policy.max_gets = Some(u32::MAX);

    let backend = Arc::new(MemoryClipboard::with_bytes(b"synthetic-initial-payload"));
    let handle = start_background(socket_path.clone(), policy, backend).expect("start broker");
    let client = ClaspClient::new(socket_path, token, DEFAULT_MAX_BYTES);
    let payload = vec![b'x'; 4096];

    // Warm up one roundtrip before timing.
    client.ping().expect("broker warmup ping");

    let mut group = c.benchmark_group("clasp/broker_loopback");
    group.bench_function("ping", |b| {
        b.iter(|| {
            client.ping().expect("broker ping");
        });
    });
    group.throughput(Throughput::Bytes(payload.len() as u64));
    group.bench_function("set_4kib", |b| {
        b.iter(|| {
            client.set(black_box(&payload)).expect("broker set");
        });
    });
    group.bench_function("get_4kib", |b| {
        b.iter(|| client.get().expect("broker get"));
    });
    group.finish();

    handle.shutdown();
}

criterion_group!(benches, bench_protocol_codecs, bench_broker_loopback);
criterion_main!(benches);
