use std::env;
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;

pub const ANDROID_TARGET: &str = "aarch64-linux-android";
const ELF_MAGIC: [u8; 4] = *b"\x7fELF";
const ELF_CLASS_64: u8 = 2;
const ELF_DATA_LSB: u8 = 1;
const ELF_MACHINE_AARCH64: u16 = 183;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeployTarget {
    Native,
    X86V2,
    Android,
}

impl DeployTarget {
    pub fn parse(value: &str) -> Result<Self, String> {
        match value {
            "native" => Ok(Self::Native),
            "x86-64-v2" => Ok(Self::X86V2),
            "android" => Ok(Self::Android),
            _ => Err(format!(
                "invalid --target {value:?} (expected native, x86-64-v2, or android)"
            )),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeployDest {
    Local,
    Ssh(String),
}

fn run_cmd(mut command: Command) -> Result<(), String> {
    let display = format!("{command:?}");
    let status = command
        .status()
        .map_err(|err| format!("failed to start {display}: {err}"))?;
    if status.success() {
        Ok(())
    } else {
        Err(format!("command failed ({status}): {display}"))
    }
}

fn capture_cmd(mut command: Command) -> Result<String, String> {
    let display = format!("{command:?}");
    let output = command
        .output()
        .map_err(|err| format!("failed to start {display}: {err}"))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!(
            "command failed ({}): {display}\n{}",
            output.status,
            stderr.trim()
        ));
    }
    String::from_utf8(output.stdout)
        .map_err(|err| format!("non-UTF-8 output from {display}: {err}"))
}

fn parse_version_key(name: &str) -> Vec<u64> {
    name.split('.')
        .map(|part| part.parse::<u64>().unwrap_or(0))
        .collect()
}

pub fn find_android_ndk_bin() -> Result<PathBuf, String> {
    let suffix = Path::new("toolchains/llvm/prebuilt/linux-x86_64/bin");

    if let Some(ndk_home) = env::var("ANDROID_NDK_HOME")
        .ok()
        .filter(|value| !value.trim().is_empty())
    {
        let bin = PathBuf::from(&ndk_home).join(suffix);
        if bin.is_dir() {
            return Ok(bin);
        }
        return Err(format!(
            "ANDROID_NDK_HOME is set to {ndk_home:?} but {} does not exist",
            bin.display()
        ));
    }

    let home = env::var("HOME").map_err(|_| "HOME environment variable is not set".to_owned())?;
    let ndk_root = PathBuf::from(home).join("Android/Sdk/ndk");
    let entries = fs::read_dir(&ndk_root).map_err(|err| {
        format!(
            "cannot locate Android NDK (set ANDROID_NDK_HOME or install under {}): {err}",
            ndk_root.display()
        )
    })?;

    let mut candidates: Vec<(Vec<u64>, String, PathBuf)> = Vec::new();
    for entry in entries.flatten() {
        let bin = entry.path().join(suffix);
        if bin.is_dir() {
            let name = entry.file_name().to_string_lossy().into_owned();
            candidates.push((parse_version_key(&name), name, bin));
        }
    }

    candidates.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    candidates.pop().map(|(_, _, bin)| bin).ok_or_else(|| {
        format!(
            "no valid Android NDK toolchain found under {}",
            ndk_root.display()
        )
    })
}

fn apply_android_ndk_env(cmd: &mut Command, ndk_bin: &Path) -> Result<(), String> {
    let api = env::var("ANDROID_API_LEVEL").unwrap_or_else(|_| "24".to_owned());
    let clang = ndk_bin.join(format!("aarch64-linux-android{api}-clang"));
    let clangxx = ndk_bin.join(format!("aarch64-linux-android{api}-clang++"));
    let ar = ndk_bin.join("llvm-ar");
    let ranlib = ndk_bin.join("llvm-ranlib");

    if !clang.is_file() {
        return Err(format!(
            "Android NDK clang not found at {}",
            clang.display()
        ));
    }

    cmd.env("CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER", &clang)
        .env("CC_aarch64_linux_android", &clang)
        .env("CXX_aarch64_linux_android", &clangxx)
        .env("AR_aarch64_linux_android", &ar)
        .env("RANLIB_aarch64_linux_android", &ranlib);
    Ok(())
}

pub fn verify_elf_aarch64_bytes(header: &[u8]) -> Result<(), String> {
    if header.len() < 20 {
        return Err(format!(
            "binary too small for ELF header ({} bytes)",
            header.len()
        ));
    }
    if header[0..4] != ELF_MAGIC {
        return Err("file is not an ELF binary".to_owned());
    }
    if header[4] != ELF_CLASS_64 {
        return Err(format!("expected ELF64 (class 2), got class {}", header[4]));
    }
    if header[5] != ELF_DATA_LSB {
        return Err(format!(
            "expected little-endian ELF (data 1), got {}",
            header[5]
        ));
    }
    let machine = u16::from_le_bytes([header[18], header[19]]);
    if machine != ELF_MACHINE_AARCH64 {
        return Err(format!(
            "expected EM_AARCH64 ({ELF_MACHINE_AARCH64}), got e_machine={machine}"
        ));
    }
    Ok(())
}

pub fn verify_elf_aarch64_file(path: &Path) -> Result<(), String> {
    let mut file =
        File::open(path).map_err(|err| format!("failed to open {}: {err}", path.display()))?;
    let mut header = [0_u8; 20];
    file.read_exact(&mut header)
        .map_err(|err| format!("failed to read ELF header of {}: {err}", path.display()))?;
    verify_elf_aarch64_bytes(&header)
        .map_err(|err| format!("{} failed AArch64 ELF check: {err}", path.display()))
}

pub fn android_clippy(root: &Path, packages: &[&str]) -> Result<(), String> {
    let ndk_bin = find_android_ndk_bin()?;
    let mut cmd = Command::new("cargo");
    cmd.current_dir(root)
        .args(["clippy", "--target", ANDROID_TARGET]);
    for pkg in packages {
        cmd.args(["-p", pkg]);
    }
    cmd.args(["--all-targets", "--", "-D", "warnings"]);
    apply_android_ndk_env(&mut cmd, &ndk_bin)?;
    run_cmd(cmd)
}

pub fn android_build(root: &Path, packages: &[&str]) -> Result<PathBuf, String> {
    let ndk_bin = find_android_ndk_bin()?;
    let mut cmd = Command::new("cargo");
    cmd.current_dir(root)
        .args(["build", "--release", "--target", ANDROID_TARGET]);
    for pkg in packages {
        cmd.args(["-p", pkg]);
    }
    apply_android_ndk_env(&mut cmd, &ndk_bin)?;
    run_cmd(cmd)?;

    let out_dir = root.join("target").join(ANDROID_TARGET).join("release");
    for pkg in packages {
        let bin = out_dir.join(pkg);
        verify_elf_aarch64_file(&bin)?;
        println!("verified ELF64 AArch64: {}", bin.display());
    }
    Ok(out_dir)
}

fn build_native(root: &Path, packages: &[&str]) -> Result<PathBuf, String> {
    let mut cmd = Command::new("cargo");
    cmd.current_dir(root).args(["build", "--release"]);
    for pkg in packages {
        cmd.args(["-p", pkg]);
    }
    run_cmd(cmd)?;
    Ok(root.join("target/release"))
}

fn build_x86_v2(root: &Path, packages: &[&str]) -> Result<PathBuf, String> {
    let target_dir = root.join("target/x86-64-v2");
    let mut rustflags = String::from("-C target-cpu=x86-64-v2");
    if let Ok(home) = env::var("HOME") {
        let mold_bin = PathBuf::from(home).join(".local/lib/mold/bin");
        if mold_bin.join("ld.mold").is_file() || mold_bin.join("mold").is_file() {
            rustflags.push_str(" -C link-arg=-B");
            rustflags.push_str(&mold_bin.to_string_lossy());
            rustflags.push_str(" -C link-arg=-fuse-ld=mold");
        }
    }

    let mut cmd = Command::new("cargo");
    cmd.current_dir(root)
        .env("RUSTFLAGS", rustflags)
        .args(["build", "--release", "--target-dir"])
        .arg(&target_dir);
    for pkg in packages {
        cmd.args(["-p", pkg]);
    }
    run_cmd(cmd)?;
    Ok(target_dir.join("release"))
}

pub fn validate_ssh_host(host: &str) -> Result<(), String> {
    if host.is_empty() {
        return Err("SSH host must not be empty".to_owned());
    }
    if host.starts_with('-') {
        return Err(format!("SSH host {host:?} must not start with '-'"));
    }
    if host.chars().any(|ch| ch.is_whitespace() || ch.is_control()) {
        return Err(format!(
            "SSH host {host:?} contains invalid whitespace or control chars"
        ));
    }
    Ok(())
}

fn sha256_file(path: &Path) -> Result<String, String> {
    let mut cmd = Command::new("sha256sum");
    cmd.arg(path);
    let stdout = capture_cmd(cmd)?;
    stdout
        .split_whitespace()
        .next()
        .map(str::to_owned)
        .ok_or_else(|| format!("unexpected sha256sum output for {}", path.display()))
}

fn deploy_local(bin_dir: &Path, bins: &[&str]) -> Result<(), String> {
    let home = env::var("HOME").map_err(|_| "HOME environment variable is not set".to_owned())?;
    let dest_dir = PathBuf::from(home).join(".local/bin");
    fs::create_dir_all(&dest_dir)
        .map_err(|err| format!("failed to create {}: {err}", dest_dir.display()))?;

    for bin in bins {
        let src = bin_dir.join(bin);
        let lsha = sha256_file(&src)?;
        let tmp = dest_dir.join(format!("{bin}.new"));
        let dst = dest_dir.join(bin);

        fs::copy(&src, &tmp).map_err(|err| {
            format!(
                "failed to copy {} to {}: {err}",
                src.display(),
                tmp.display()
            )
        })?;
        #[cfg(unix)]
        fs::set_permissions(&tmp, fs::Permissions::from_mode(0o755))
            .map_err(|err| format!("failed to chmod {}: {err}", tmp.display()))?;
        fs::rename(&tmp, &dst)
            .map_err(|err| format!("failed to atomically replace {}: {err}", dst.display()))?;

        let dsha = sha256_file(&dst)?;
        if lsha != dsha {
            return Err(format!("SHA256 mismatch for local {bin}: {lsha} != {dsha}"));
        }
        println!("deployed {bin} -> {} (SHA256 {lsha})", dst.display());
    }
    Ok(())
}

fn deploy_ssh(host: &str, bin_dir: &Path, bins: &[&str]) -> Result<(), String> {
    validate_ssh_host(host)?;

    for bin in bins {
        let src = bin_dir.join(bin);
        let lsha = sha256_file(&src)?;
        let file =
            File::open(&src).map_err(|err| format!("failed to open {}: {err}", src.display()))?;

        let remote_install = format!(
            "mkdir -p \"$HOME/.local/bin\" && cat > \"$HOME/.local/bin/{bin}.new\" && chmod 755 \"$HOME/.local/bin/{bin}.new\" && mv -f \"$HOME/.local/bin/{bin}.new\" \"$HOME/.local/bin/{bin}\""
        );
        let mut push = Command::new("ssh");
        push.args(["-o", "BatchMode=yes", "--", host, &remote_install])
            .stdin(Stdio::from(file));
        run_cmd(push)?;

        let remote_sha_cmd = format!("sha256sum \"$HOME/.local/bin/{bin}\"");
        let mut verify = Command::new("ssh");
        verify.args(["-n", "-o", "BatchMode=yes", "--", host, &remote_sha_cmd]);
        let stdout = capture_cmd(verify)?;
        let rsha = stdout
            .split_whitespace()
            .next()
            .ok_or_else(|| format!("unexpected remote sha256sum output for {bin} on {host}"))?;
        if lsha != rsha {
            return Err(format!(
                "SHA256 mismatch for {bin} on {host}: local={lsha} remote={rsha}"
            ));
        }
        println!("deployed {bin} -> {host}:~/.local/bin/{bin} (SHA256 {lsha})");
    }
    Ok(())
}

pub fn deploy(
    root: &Path,
    packages: &[&str],
    dest: &DeployDest,
    target: DeployTarget,
) -> Result<(), String> {
    let bin_dir = match target {
        DeployTarget::Native => build_native(root, packages)?,
        DeployTarget::X86V2 => build_x86_v2(root, packages)?,
        DeployTarget::Android => android_build(root, packages)?,
    };

    match dest {
        DeployDest::Local => {
            if target == DeployTarget::Android {
                return Err(
                    "cannot deploy Android aarch64 binaries with --local on Linux host".to_owned(),
                );
            }
            deploy_local(&bin_dir, packages)
        }
        DeployDest::Ssh(host) => deploy_ssh(host, &bin_dir, packages),
    }
}

pub const RELEASE_SIZE_BUDGETS: &[(&str, u64)] = &[
    ("skiff", 16 * 1024 * 1024), // 16 MiB (baseline ~12.98 MiB)
    ("clasp", 4 * 1024 * 1024),  // 4 MiB (baseline ~2.99 MiB)
];

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct BenchOptions {
    pub quick: bool,
    pub no_run: bool,
    pub save_baseline: Option<String>,
    pub baseline: Option<String>,
}

pub fn validate_baseline_name(name: &str) -> Result<(), String> {
    if name.is_empty() {
        return Err("baseline name must not be empty".to_owned());
    }
    if name.starts_with('-') {
        return Err(format!("baseline name {name:?} must not start with '-'"));
    }
    if name
        .chars()
        .any(|ch| ch.is_whitespace() || ch.is_control() || matches!(ch, '/' | '\\'))
    {
        return Err(format!(
            "baseline name {name:?} contains invalid whitespace, control, or path characters"
        ));
    }
    Ok(())
}

pub fn check_binary_size(name: &str, actual_bytes: u64, max_bytes: u64) -> Result<String, String> {
    if actual_bytes > max_bytes {
        Err(format!(
            "{name} = {actual_bytes} bytes exceeds budget of {max_bytes} bytes (+{} bytes)",
            actual_bytes - max_bytes
        ))
    } else {
        Ok(format!(
            "size-check: {name} = {actual_bytes} bytes (budget: {max_bytes} bytes, headroom: {} bytes)",
            max_bytes - actual_bytes
        ))
    }
}

pub fn size_check(root: &Path, budgets: &[(&str, u64)]) -> Result<(), String> {
    let packages: Vec<&str> = budgets.iter().map(|&(name, _)| name).collect();
    let bin_dir = build_native(root, &packages)?;

    let mut failures = Vec::new();
    for &(name, max_bytes) in budgets {
        let bin_path = bin_dir.join(name);
        let actual_bytes = fs::metadata(&bin_path)
            .map_err(|err| format!("failed to stat {}: {err}", bin_path.display()))?
            .len();
        match check_binary_size(name, actual_bytes, max_bytes) {
            Ok(line) => println!("{line}"),
            Err(violation) => {
                eprintln!("size-check: FAIL {violation}");
                failures.push(violation);
            }
        }
    }

    if failures.is_empty() {
        Ok(())
    } else {
        Err(format!(
            "release binary size budget exceeded:\n  {}",
            failures.join("\n  ")
        ))
    }
}

pub const BENCH_TARGETS: &[&str] = &["skiff_hotpaths", "clasp_hotpaths"];

pub fn bench(root: &Path, options: &BenchOptions) -> Result<(), String> {
    let mut cmd = Command::new("cargo");
    cmd.current_dir(root).args(["bench", "--workspace"]);
    for target in BENCH_TARGETS {
        cmd.args(["--bench", target]);
    }
    if options.no_run {
        cmd.arg("--no-run");
        return run_cmd(cmd);
    }

    let mut criterion_args: Vec<&str> = Vec::new();
    if options.quick {
        criterion_args.extend([
            "--warm-up-time",
            "0.2",
            "--measurement-time",
            "0.5",
            "--sample-size",
            "10",
        ]);
    }
    if let Some(name) = options.save_baseline.as_deref() {
        criterion_args.extend(["--save-baseline", name]);
    }
    if let Some(name) = options.baseline.as_deref() {
        criterion_args.extend(["--baseline", name]);
    }

    if !criterion_args.is_empty() {
        cmd.arg("--");
        cmd.args(criterion_args);
    }
    run_cmd(cmd)
}

pub fn deps_check(root: &Path, strict: bool) -> Result<(), String> {
    let mut cmd = Command::new("cargo");
    cmd.current_dir(root)
        .args(["tree", "--duplicates", "--workspace"]);
    let stdout = capture_cmd(cmd)?;
    if stdout.trim().is_empty() {
        println!("deps-check: zero duplicate dependencies in workspace");
        return Ok(());
    }
    print!("{stdout}");
    if strict {
        return Err("duplicate workspace dependencies found (--strict)".to_owned());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{
        DeployTarget, check_binary_size, parse_version_key, validate_baseline_name,
        validate_ssh_host, verify_elf_aarch64_bytes,
    };

    #[test]
    fn binary_size_budget_passes_within_ceiling_and_fails_above() {
        let ok = check_binary_size("clasp", 3_000_000, 4_194_304);
        assert!(ok.is_ok());
        assert!(ok.unwrap().contains("3000000 bytes"));

        let exact = check_binary_size("clasp", 4_194_304, 4_194_304);
        assert!(exact.is_ok());

        let over = check_binary_size("skiff", 16_777_217, 16_777_216);
        assert!(over.is_err());
        assert!(over.unwrap_err().contains("exceeds budget"));
    }

    #[test]
    fn baseline_name_validation_rejects_flags_and_paths() {
        assert!(validate_baseline_name("before").is_ok());
        assert!(validate_baseline_name("v1.2-hotpath").is_ok());
        assert!(validate_baseline_name("").is_err());
        assert!(validate_baseline_name("--bad").is_err());
        assert!(validate_baseline_name("../escape").is_err());
        assert!(validate_baseline_name("has space").is_err());
    }

    #[test]
    fn elf_aarch64_header_validation_is_fail_closed() {
        let mut valid = [0_u8; 20];
        valid[0..4].copy_from_slice(b"\x7fELF");
        valid[4] = 2;
        valid[5] = 1;
        valid[18..20].copy_from_slice(&183_u16.to_le_bytes());
        assert!(verify_elf_aarch64_bytes(&valid).is_ok());

        let mut x86_64 = valid;
        x86_64[18..20].copy_from_slice(&62_u16.to_le_bytes());
        assert!(verify_elf_aarch64_bytes(&x86_64).is_err());

        assert!(verify_elf_aarch64_bytes(b"not an elf").is_err());
    }

    #[test]
    fn ndk_version_keys_sort_numerically() {
        assert!(parse_version_key("29.0.14206865") > parse_version_key("26.3.11579264"));
        assert!(parse_version_key("29.0.1") > parse_version_key("9.0.99"));
    }

    #[test]
    fn ssh_host_validation_blocks_option_injection() {
        assert!(validate_ssh_host("workstation").is_ok());
        assert!(validate_ssh_host("user@host.example").is_ok());
        assert!(validate_ssh_host("").is_err());
        assert!(validate_ssh_host("-oProxyCommand=id").is_err());
        assert!(validate_ssh_host("host name").is_err());
    }

    #[test]
    fn deploy_target_parser_accepts_known_targets_only() {
        assert_eq!(
            DeployTarget::parse("native").ok(),
            Some(DeployTarget::Native)
        );
        assert_eq!(
            DeployTarget::parse("x86-64-v2").ok(),
            Some(DeployTarget::X86V2)
        );
        assert_eq!(
            DeployTarget::parse("android").ok(),
            Some(DeployTarget::Android)
        );
        assert!(DeployTarget::parse("mips").is_err());
    }
}
