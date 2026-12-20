use criterion::{Criterion, Throughput, criterion_group, criterion_main};
use skiff::clip::{max_tilde_run, sanitize_urls};
use skiff::redact::redact_secrets;
use skiff::ssh_config::load_normalized;
use std::fs;
use std::hint::black_box;

fn build_benign_transcript() -> String {
    let block = "\
$ cargo test --workspace\n\
   Compiling skiff v1.2.0 (/home/example/workspace/skiff)\n\
   commit a1b2c3d4e5f60718293a4b5c6d7e8f9012345678\n\
   sha256 ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad\n\
   url    https://docs.example.invalid/api/v1/status?ok=true\n\
   plain  http://mirror.example.invalid/releases/latest\n\
   fence  ~~~~~~ nested tilde run example ~~~~~~\n\
   umlaut ÄÖÜäöüß ✓ → ! ✗ · ▎\n";
    block.repeat(16)
}

fn build_secret_transcript() -> String {
    // Keep PEM markers split so public-repository boundary checks never flag this fixture.
    let pem_begin = ["-----BEGIN OPENSSH ", "PRIVATE KEY-----"].concat();
    let pem_end = ["-----END OPENSSH ", "PRIVATE KEY-----"].concat();
    let gh_token = ["ghp_", "SyntheticToken0123456789AbCd"].concat();
    let bearer_val = ["syntheticBearer", "TokenValue123456789"].concat();
    let aws_secret = ["wJalrXUtnFEMI/K7MDEN", "G/bPxRfiCYEXAMPLEKEY"].concat();

    let block = format!(
        "status: ok\n\
         token={gh_token}\n\
         Authorization: Bearer {bearer_val}\n\
         export AWS_SECRET_ACCESS_KEY=\"{aws_secret}\"\n\
         {pem_begin}\n\
         c3ludGhldGljLWZpeHR1cmUtYm9keQ==\n\
         {pem_end}\n\
         commit a1b2c3d4e5f60718293a4b5c6d7e8f9012345678\n"
    );
    block.repeat(8)
}

fn bench_redact_secrets(c: &mut Criterion) {
    let benign = build_benign_transcript();
    let mixed = build_secret_transcript();

    let mut group = c.benchmark_group("skiff/redact_secrets");
    group.throughput(Throughput::Bytes(benign.len() as u64));
    group.bench_function("benign_transcript", |b| {
        b.iter(|| redact_secrets(black_box(&benign)));
    });

    group.throughput(Throughput::Bytes(mixed.len() as u64));
    group.bench_function("synthetic_secrets", |b| {
        b.iter(|| redact_secrets(black_box(&mixed)));
    });
    group.finish();
}

fn bench_ssh_config_load_normalized(c: &mut Criterion) {
    let tmp = tempfile::tempdir().expect("create synthetic ssh config tempdir");
    let home = tmp.path();
    let ssh_dir = home.join(".ssh");
    let conf_d = ssh_dir.join("conf.d");
    fs::create_dir_all(&conf_d).expect("create synthetic conf.d");

    for idx in 0..8_u8 {
        let content = format!(
            "# Synthetic host block {idx}\n\
             Host synthetic-{idx}\n\
             \tHostName=node-{idx}.example.invalid\n\
             \tUser = operator\n\
             \tPort 2222\n\
             \tIdentityFile ~/.ssh/synthetic_ed25519\n"
        );
        fs::write(conf_d.join(format!("{idx:02}-node.conf")), content)
            .expect("write synthetic include");
    }
    fs::write(conf_d.join("notes.txt"), "Host ignored\n").expect("write non-matching file");

    let main_config = ssh_dir.join("config");
    fs::write(
        &main_config,
        "ServerAliveInterval 15\n\
         Include conf.d/[0-9]*.conf\n\
         Match host synthetic-0\n\
           Port 2999\n\
         Host *\n\
           ControlMaster no\n",
    )
    .expect("write synthetic main ssh config");

    c.bench_function("skiff/ssh_config_load_normalized", |b| {
        b.iter(|| {
            load_normalized(
                black_box(&main_config),
                black_box(&ssh_dir),
                black_box(home),
            )
            .expect("normalize synthetic ssh config")
        });
    });
}

fn bench_clip_helpers(c: &mut Criterion) {
    let transcript = build_benign_transcript();

    let mut group = c.benchmark_group("skiff/clip");
    group.throughput(Throughput::Bytes(transcript.len() as u64));
    group.bench_function("max_tilde_run", |b| {
        b.iter(|| max_tilde_run(black_box(&transcript)));
    });
    group.bench_function("sanitize_urls", |b| {
        b.iter(|| sanitize_urls(black_box(&transcript)));
    });
    group.finish();
}

criterion_group!(
    benches,
    bench_redact_secrets,
    bench_ssh_config_load_normalized,
    bench_clip_helpers
);
criterion_main!(benches);
