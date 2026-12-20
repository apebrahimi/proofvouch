use std::fs;
use std::io::{Cursor, Read};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;

use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::config::VerifyConfig;

pub const PINNED_Z3_VERSION: &str = "5.5.0";

#[derive(Debug, Clone, Copy)]
pub struct WheelSpec {
    pub target: &'static str,
    pub filename: &'static str,
    pub wheel_sha256: &'static str,
    pub binary_sha256: &'static str,
    pub is_windows: bool,
}

pub const PINNED_WHEELS: &[WheelSpec] = &[
    WheelSpec {
        target: "darwin-arm64",
        filename: "z3_solver-5.5.0.0-py3-none-macosx_13_0_arm64.whl",
        wheel_sha256: "e891d3a0e31f5899d3beed8345b4565787cb59d9e2bb205ec86a776674096e89",
        binary_sha256: "f14c495a26147f522d49e0ee82f875163b36599d39ebbaa8e6559f669f0e56b0",
        is_windows: false,
    },
    WheelSpec {
        target: "darwin-amd64",
        filename: "z3_solver-5.5.0.0-py3-none-macosx_13_0_x86_64.whl",
        wheel_sha256: "a48f023c77cbd15a9b1a91289e72a4cf186670478a06434e1bc77c98c76b2374",
        binary_sha256: "925b53d178c6bcc9f6c91ab4a47d6295a991cba710b92328a9ce5aaab35e04cc",
        is_windows: false,
    },
    WheelSpec {
        target: "linux-amd64",
        filename: "z3_solver-5.5.0.0-py3-none-manylinux_2_27_x86_64.whl",
        wheel_sha256: "fd14a8733748c4e5a6f8aa458ab592753436c97ee0900a17bcfd6f618bc7d060",
        binary_sha256: "da6ff4e0768c4deb4fff02b9feb77d7f0a300fcef85dccb96dff896330e874fa",
        is_windows: false,
    },
    WheelSpec {
        target: "linux-arm64",
        filename: "z3_solver-5.5.0.0-py3-none-manylinux_2_38_aarch64.whl",
        wheel_sha256: "c5b8e9128dc835a341ab603541e8439af2c8643ee90900f77dc37e8edd6442f4",
        binary_sha256: "61a9fdcb995c7d0a8f63d9afed24bf60415362458c24a6ba19b9d4678aadb59a",
        is_windows: false,
    },
    WheelSpec {
        target: "windows-amd64",
        filename: "z3_solver-5.5.0.0-py3-none-win_amd64.whl",
        wheel_sha256: "da263914d924fae7893d4c85a6fcecfe5fd114a6db44919d38ed7b7ff7efef5c",
        binary_sha256: "565ceabcee90547659368f9a929c6e66a1d42eb194f400eecf6c75daf3ced261",
        is_windows: true,
    },
];

const WINDOWS_RUNTIME_DLL_SUFFIX: &str = ".dll";

static TIER3_BOOTSTRAP_LOCK: Mutex<()> = Mutex::new(());
static BOOTSTRAP_TMP_SEQ: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone, Serialize)]
pub struct ResolvedSolver {
    pub binary_path: PathBuf,
    pub version: String,
    pub tier: &'static str,
}

#[derive(Debug, Clone)]
pub struct BootstrapError {
    pub code: &'static str,
    pub message: String,
}

impl std::fmt::Display for BootstrapError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}

pub fn current_wheel_spec() -> Result<&'static WheelSpec, BootstrapError> {
    let target = match (std::env::consts::OS, std::env::consts::ARCH) {
        ("macos", "aarch64") => "darwin-arm64",
        ("macos", "x86_64") => "darwin-amd64",
        ("linux", "x86_64") => "linux-amd64",
        ("linux", "aarch64") => "linux-arm64",
        ("windows", "x86_64" | "aarch64") => "windows-amd64",
        (os, arch) => {
            return Err(BootstrapError {
                code: "SOLVER_UNSUPPORTED_PLATFORM",
                message: format!(
                    "No pinned Z3 wheel available for {os}/{arch}; install z3 >= 4.12 on PATH or set PROOFVOUCH_Z3_BIN"
                ),
            });
        }
    };
    PINNED_WHEELS
        .iter()
        .find(|w| w.target == target)
        .ok_or_else(|| BootstrapError {
            code: "SOLVER_UNSUPPORTED_PLATFORM",
            message: format!("Missing wheel spec for {target}"),
        })
}

pub fn parse_z3_version(raw: &str) -> Option<(u32, u32, u32, String)> {
    // e.g. "Z3 version 5.5.0 - 64 bit"
    for line in raw.lines() {
        if let Some(idx) = line.find("Z3 version ") {
            let rest = &line[idx + "Z3 version ".len()..];
            let ver_token = rest.split_whitespace().next()?;
            let mut parts = ver_token.split('.');
            let major: u32 = parts.next()?.parse().ok()?;
            let minor: u32 = parts.next()?.parse().ok()?;
            let patch: u32 = parts
                .next()
                .unwrap_or("0")
                .chars()
                .take_while(|c| c.is_ascii_digit())
                .collect::<String>()
                .parse()
                .unwrap_or(0);
            return Some((major, minor, patch, ver_token.to_string()));
        }
    }
    None
}

fn run_z3_version_with_retry<F>(mut runner: F) -> std::io::Result<std::process::Output>
where
    F: FnMut() -> std::io::Result<std::process::Output>,
{
    let mut attempts = 0usize;
    loop {
        match runner() {
            Ok(out) => return Ok(out),
            Err(e) if e.kind() == std::io::ErrorKind::ExecutableFileBusy && attempts < 10 => {
                attempts += 1;
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
            Err(e) => return Err(e),
        }
    }
}

pub fn validate_z3_binary(path: &Path) -> Result<String, BootstrapError> {
    let out = run_z3_version_with_retry(|| Command::new(path).arg("--version").output()).map_err(
        |e| BootstrapError {
            code: "SOLVER_BINARY_INVALID",
            message: format!("Failed executing {}: {e}", path.display()),
        },
    )?;
    if !out.status.success() {
        return Err(BootstrapError {
            code: "SOLVER_BINARY_INVALID",
            message: format!("{} --version exited with {}", path.display(), out.status),
        });
    }
    let stdout = String::from_utf8_lossy(&out.stdout);
    let (maj, min, _pat, ver_str) = parse_z3_version(&stdout).ok_or_else(|| BootstrapError {
        code: "SOLVER_VERSION_PARSE_ERROR",
        message: format!(
            "Unrecognized --version output from {}: {}",
            path.display(),
            stdout.trim()
        ),
    })?;
    if (maj, min) < (4, 12) {
        return Err(BootstrapError {
            code: "SOLVER_VERSION_TOO_OLD",
            message: format!(
                "Z3 >= 4.12 is required, but {} reported {ver_str}",
                path.display()
            ),
        });
    }
    Ok(ver_str)
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

fn find_candidates_in_dirs<I>(dirs: I, bin_name: &str, prefer_exe: bool) -> Vec<PathBuf>
where
    I: IntoIterator<Item = PathBuf>,
{
    let mut out = Vec::new();
    for dir in dirs {
        if prefer_exe {
            let exe = dir.join(format!("{bin_name}.exe"));
            if exe.is_file() {
                out.push(exe);
            }
        }
        let candidate = dir.join(bin_name);
        if candidate.is_file() {
            out.push(candidate);
        }
    }
    out
}

fn find_candidates_on_path(bin_name: &str) -> Vec<PathBuf> {
    let Some(path_var) = std::env::var_os("PATH") else {
        return Vec::new();
    };
    find_candidates_in_dirs(std::env::split_paths(&path_var), bin_name, cfg!(windows))
}

pub fn resolve_or_bootstrap_z3(cfg: &VerifyConfig) -> Result<ResolvedSolver, BootstrapError> {
    // Tier 1: Explicit --z3-bin or $PROOFVOUCH_Z3_BIN
    if let Some(explicit) = &cfg.z3_bin {
        if !explicit.is_file() {
            return Err(BootstrapError {
                code: "SOLVER_EXPLICIT_MISSING",
                message: format!(
                    "Configured Z3 binary does not exist: {}",
                    explicit.display()
                ),
            });
        }
        let ver = validate_z3_binary(explicit)?;
        return Ok(ResolvedSolver {
            binary_path: explicit.clone(),
            version: ver,
            tier: "tier1_explicit",
        });
    }

    // Tier 2: System PATH (unless explicitly disabled for isolated cache testing)
    let skip_path = std::env::var("PROOFVOUCH_DISABLE_PATH_Z3")
        .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        .unwrap_or(false);
    if !skip_path {
        for sys_bin in find_candidates_on_path("z3") {
            if let Ok(ver) = validate_z3_binary(&sys_bin) {
                return Ok(ResolvedSolver {
                    binary_path: sys_bin,
                    version: ver,
                    tier: "tier2_system_path",
                });
            }
        }
    }

    // Tier 3: Cached SHA-256-verified Z3 5.5.0 wheel extraction
    let spec = current_wheel_spec()?;
    resolve_or_bootstrap_tier3_with(cfg, spec, true, || install_pinned_wheel_unlocked(cfg, spec))
}

fn load_verified_cached_tier3(
    cached_bin: &Path,
    expected_binary_sha256: &str,
    run_version_probe: bool,
) -> Result<Option<ResolvedSolver>, BootstrapError> {
    let bytes = match read_with_transient_lock_retry_with(cfg!(windows), || fs::read(cached_bin)) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) if !cached_bin.is_file() => return Ok(None),
        Err(e) => {
            return Err(BootstrapError {
                code: "SOLVER_CACHE_IO_ERROR",
                message: format!("Failed reading cached Z3 at {}: {e}", cached_bin.display()),
            });
        }
    };
    let actual_sha = sha256_hex(&bytes);
    if actual_sha != expected_binary_sha256 {
        let _ = fs::remove_file(cached_bin);
        return Err(BootstrapError {
            code: "SOLVER_SHA256_MISMATCH",
            message: format!(
                "Cached Z3 binary SHA-256 mismatch at {}: expected {expected_binary_sha256}, got {actual_sha}",
                cached_bin.display()
            ),
        });
    }
    let ver = if run_version_probe {
        validate_z3_binary(cached_bin)?
    } else {
        PINNED_Z3_VERSION.to_string()
    };
    Ok(Some(ResolvedSolver {
        binary_path: cached_bin.to_path_buf(),
        version: ver,
        tier: "tier3_cached_wheel",
    }))
}

fn resolve_or_bootstrap_tier3_with<F>(
    cfg: &VerifyConfig,
    spec: &WheelSpec,
    run_version_probe: bool,
    installer: F,
) -> Result<ResolvedSolver, BootstrapError>
where
    F: FnOnce() -> Result<ResolvedSolver, BootstrapError>,
{
    let bin_name = if spec.is_windows { "z3.exe" } else { "z3" };
    let z3_cache_dir = cfg
        .effective_cache_dir()
        .join("z3")
        .join(PINNED_Z3_VERSION)
        .join("bin");
    let cached_bin = z3_cache_dir.join(bin_name);

    if let Some(resolved) =
        load_verified_cached_tier3(&cached_bin, spec.binary_sha256, run_version_probe)?
    {
        return Ok(resolved);
    }

    if cfg.offline {
        return Err(BootstrapError {
            code: "SOLVER_OFFLINE_MISSING",
            message: "Z3 solver not found on PATH or local cache while --offline mode is active"
                .to_string(),
        });
    }

    let _guard = TIER3_BOOTSTRAP_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());

    if let Some(resolved) =
        load_verified_cached_tier3(&cached_bin, spec.binary_sha256, run_version_probe)?
    {
        return Ok(resolved);
    }

    installer()
}

pub fn install_pinned_wheel(
    cfg: &VerifyConfig,
    spec: &'static WheelSpec,
) -> Result<ResolvedSolver, BootstrapError> {
    install_pinned_wheel_serialized_with(cfg, spec, true, || fetch_wheel_bytes(spec))
}

fn install_pinned_wheel_serialized_with<F>(
    cfg: &VerifyConfig,
    spec: &WheelSpec,
    run_version_probe: bool,
    fetcher: F,
) -> Result<ResolvedSolver, BootstrapError>
where
    F: FnOnce() -> Result<Vec<u8>, BootstrapError>,
{
    let _guard = TIER3_BOOTSTRAP_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let wheel_bytes = fetcher()?;
    extract_and_verify_wheel(
        &wheel_bytes,
        spec.wheel_sha256,
        spec.binary_sha256,
        spec.is_windows,
        &cfg.effective_cache_dir(),
        run_version_probe,
    )
}

fn install_pinned_wheel_unlocked(
    cfg: &VerifyConfig,
    spec: &'static WheelSpec,
) -> Result<ResolvedSolver, BootstrapError> {
    let wheel_bytes = fetch_wheel_bytes(spec)?;
    extract_and_verify_wheel(
        &wheel_bytes,
        spec.wheel_sha256,
        spec.binary_sha256,
        spec.is_windows,
        &cfg.effective_cache_dir(),
        true,
    )
}

fn fetch_wheel_bytes(spec: &WheelSpec) -> Result<Vec<u8>, BootstrapError> {
    if let Ok(mirror_base) = std::env::var("PROOFVOUCH_Z3_MIRROR_URL") {
        let trimmed = mirror_base.trim_end_matches('/');
        if let Some(local_dir) = trimmed.strip_prefix("file://") {
            let p = Path::new(local_dir).join(spec.filename);
            return fs::read(&p).map_err(|e| BootstrapError {
                code: "SOLVER_DOWNLOAD_FAILED",
                message: format!("Failed reading local wheel mirror {}: {e}", p.display()),
            });
        }
        let url = format!("{trimmed}/{}", spec.filename);
        return http_get_bytes(&url);
    }

    let gh_url = format!(
        "https://github.com/Z3Prover/z3/releases/download/z3-{}/{}",
        PINNED_Z3_VERSION, spec.filename
    );
    if let Ok(bytes) = http_get_bytes(&gh_url) {
        return Ok(bytes);
    }

    // Fallback mirror: official PyPI CDN via PyPI JSON metadata
    let pypi_meta_url = "https://pypi.org/pypi/z3-solver/5.5.0.0/json";
    let meta_bytes = http_get_bytes(pypi_meta_url)?;
    let meta_json: serde_json::Value =
        serde_json::from_slice(&meta_bytes).map_err(|e| BootstrapError {
            code: "SOLVER_DOWNLOAD_FAILED",
            message: format!("Invalid PyPI JSON metadata: {e}"),
        })?;
    let cdn_url = meta_json
        .get("urls")
        .and_then(|u| u.as_array())
        .and_then(|arr| {
            arr.iter().find_map(|item| {
                if item.get("filename").and_then(|f| f.as_str()) == Some(spec.filename) {
                    item.get("url").and_then(|u| u.as_str()).map(String::from)
                } else {
                    None
                }
            })
        })
        .ok_or_else(|| BootstrapError {
            code: "SOLVER_DOWNLOAD_FAILED",
            message: format!("Wheel {} not listed on PyPI mirror", spec.filename),
        })?;

    http_get_bytes(&cdn_url)
}

fn http_get_bytes(url: &str) -> Result<Vec<u8>, BootstrapError> {
    let client = reqwest::blocking::Client::builder()
        .timeout(std::time::Duration::from_secs(60))
        .user_agent(format!("proofvouch/{}", crate::version::VERSION))
        .build()
        .map_err(|e| BootstrapError {
            code: "SOLVER_DOWNLOAD_FAILED",
            message: format!("TLS client init failed: {e}"),
        })?;
    let resp = client.get(url).send().map_err(|e| BootstrapError {
        code: "SOLVER_DOWNLOAD_FAILED",
        message: format!("GET {url} failed: {e}"),
    })?;
    if !resp.status().is_success() {
        return Err(BootstrapError {
            code: "SOLVER_DOWNLOAD_FAILED",
            message: format!("GET {url} returned HTTP {}", resp.status()),
        });
    }
    resp.bytes()
        .map(|b| b.to_vec())
        .map_err(|e| BootstrapError {
            code: "SOLVER_DOWNLOAD_FAILED",
            message: format!("Reading body from {url} failed: {e}"),
        })
}

/// Verifies both outer wheel SHA-256 and inner extracted `z3(.exe)` binary SHA-256
/// before performing atomic rename into `cache_root/z3/5.5.0/bin/`.
pub fn extract_and_verify_wheel(
    wheel_bytes: &[u8],
    expected_wheel_sha256: &str,
    expected_binary_sha256: &str,
    is_windows: bool,
    cache_root: &Path,
    run_version_probe: bool,
) -> Result<ResolvedSolver, BootstrapError> {
    let actual_wheel_sha = sha256_hex(wheel_bytes);
    if actual_wheel_sha != expected_wheel_sha256 {
        return Err(BootstrapError {
            code: "SOLVER_SHA256_MISMATCH",
            message: format!(
                "Wheel archive SHA-256 mismatch: expected {expected_wheel_sha256}, got {actual_wheel_sha}"
            ),
        });
    }

    let mut archive =
        zip::ZipArchive::new(Cursor::new(wheel_bytes)).map_err(|e| BootstrapError {
            code: "SOLVER_WHEEL_CORRUPT",
            message: format!("Invalid wheel zip archive: {e}"),
        })?;

    let target_entry_suffix = if is_windows { "bin/z3.exe" } else { "bin/z3" };
    let mut extracted_bin: Option<Vec<u8>> = None;
    let mut extracted_dlls: Vec<(String, Vec<u8>)> = Vec::new();

    for idx in 0..archive.len() {
        let mut entry = archive.by_index(idx).map_err(|e| BootstrapError {
            code: "SOLVER_WHEEL_CORRUPT",
            message: format!("Failed reading zip entry {idx}: {e}"),
        })?;
        let name = entry
            .name()
            .map_err(|e| BootstrapError {
                code: "SOLVER_WHEEL_CORRUPT",
                message: format!("Invalid UTF-8 zip entry name at {idx}: {e}"),
            })?
            .replace('\\', "/");
        if name.ends_with(target_entry_suffix) {
            let mut buf = Vec::new();
            entry.read_to_end(&mut buf).map_err(|e| BootstrapError {
                code: "SOLVER_WHEEL_CORRUPT",
                message: format!("Failed decompressing {name}: {e}"),
            })?;
            extracted_bin = Some(buf);
        } else if is_windows {
            if let Some(base) = Path::new(&name).file_name().and_then(|s| s.to_str()) {
                let lower = base.to_ascii_lowercase();
                if lower.ends_with(WINDOWS_RUNTIME_DLL_SUFFIX)
                    && !lower.contains("..")
                    && !lower.contains('/')
                {
                    let mut buf = Vec::new();
                    entry.read_to_end(&mut buf).map_err(|e| BootstrapError {
                        code: "SOLVER_WHEEL_CORRUPT",
                        message: format!("Failed decompressing DLL {name}: {e}"),
                    })?;
                    if let Some((_, existing_buf)) =
                        extracted_dlls.iter_mut().find(|(n, _)| n == &lower)
                    {
                        if name.contains("/bin/") {
                            *existing_buf = buf;
                        }
                    } else {
                        extracted_dlls.push((lower, buf));
                    }
                }
            }
        }
    }

    let bin_bytes = extracted_bin.ok_or_else(|| BootstrapError {
        code: "SOLVER_WHEEL_CORRUPT",
        message: format!("Wheel archive did not contain {target_entry_suffix}"),
    })?;

    let actual_bin_sha = sha256_hex(&bin_bytes);
    if actual_bin_sha != expected_binary_sha256 {
        return Err(BootstrapError {
            code: "SOLVER_BINARY_SHA256_MISMATCH",
            message: format!(
                "Extracted Z3 binary SHA-256 mismatch: expected {expected_binary_sha256}, got {actual_bin_sha}"
            ),
        });
    }

    let dest_dir = cache_root.join("z3").join(PINNED_Z3_VERSION).join("bin");
    fs::create_dir_all(&dest_dir).map_err(|e| BootstrapError {
        code: "SOLVER_CACHE_IO_ERROR",
        message: format!("Failed creating {}: {e}", dest_dir.display()),
    })?;

    for (dll_name, dll_bytes) in extracted_dlls {
        let dll_tmp = next_tmp_path(&dest_dir, &dll_name);
        let dll_final = dest_dir.join(&dll_name);
        fs::write(&dll_tmp, &dll_bytes).map_err(|e| {
            let _ = fs::remove_file(&dll_tmp);
            BootstrapError {
                code: "SOLVER_CACHE_IO_ERROR",
                message: format!("Failed writing {}: {e}", dll_tmp.display()),
            }
        })?;
        let dll_sha = sha256_hex(&dll_bytes);
        rename_or_reuse_verified(&dll_tmp, &dll_final, &dll_sha)?;
    }

    let bin_filename = if is_windows { "z3.exe" } else { "z3" };
    let tmp_path = next_tmp_path(&dest_dir, bin_filename);
    let final_path = dest_dir.join(bin_filename);
    fs::write(&tmp_path, &bin_bytes).map_err(|e| {
        let _ = fs::remove_file(&tmp_path);
        BootstrapError {
            code: "SOLVER_CACHE_IO_ERROR",
            message: format!("Failed writing {}: {e}", tmp_path.display()),
        }
    })?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o755)).map_err(|e| {
            let _ = fs::remove_file(&tmp_path);
            BootstrapError {
                code: "SOLVER_CACHE_IO_ERROR",
                message: format!(
                    "Failed setting executable permissions on {}: {e}",
                    tmp_path.display()
                ),
            }
        })?;
    }

    rename_or_reuse_verified(&tmp_path, &final_path, expected_binary_sha256)?;

    let ver = if run_version_probe {
        validate_z3_binary(&final_path)?
    } else {
        PINNED_Z3_VERSION.to_string()
    };

    Ok(ResolvedSolver {
        binary_path: final_path,
        version: ver,
        tier: "tier3_bootstrapped_wheel",
    })
}

fn next_tmp_path(dest_dir: &Path, filename: &str) -> PathBuf {
    let pid = std::process::id();
    let seq = BOOTSTRAP_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    dest_dir.join(format!("{filename}.tmp-{pid}-{seq}"))
}

fn is_lock_or_permission_error(err: &std::io::Error, is_windows_platform: bool) -> bool {
    err.kind() == std::io::ErrorKind::PermissionDenied
        || (is_windows_platform && matches!(err.raw_os_error(), Some(5 | 32 | 33)))
}

fn read_with_transient_lock_retry_with<R>(
    is_windows_platform: bool,
    mut read_fn: R,
) -> std::io::Result<Vec<u8>>
where
    R: FnMut() -> std::io::Result<Vec<u8>>,
{
    let mut attempts = 0usize;
    loop {
        match read_fn() {
            Ok(bytes) => return Ok(bytes),
            Err(e) if is_lock_or_permission_error(&e, is_windows_platform) && attempts < 8 => {
                attempts += 1;
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
            Err(e) => return Err(e),
        }
    }
}

fn rename_or_reuse_verified(
    tmp_path: &Path,
    final_path: &Path,
    expected_sha256: &str,
) -> Result<(), BootstrapError> {
    rename_or_reuse_verified_inner(
        tmp_path,
        final_path,
        expected_sha256,
        cfg!(windows),
        |from, to| fs::rename(from, to),
        |target| fs::read(target),
    )
}

fn rename_or_reuse_verified_inner<F, R>(
    tmp_path: &Path,
    final_path: &Path,
    expected_sha256: &str,
    is_windows_platform: bool,
    rename_fn: F,
    mut read_fn: R,
) -> Result<(), BootstrapError>
where
    F: FnOnce(&Path, &Path) -> std::io::Result<()>,
    R: FnMut(&Path) -> std::io::Result<Vec<u8>>,
{
    match rename_fn(tmp_path, final_path) {
        Ok(()) => Ok(()),
        Err(e) => {
            let _ = fs::remove_file(tmp_path);
            if is_lock_or_permission_error(&e, is_windows_platform) {
                if let Ok(existing_bytes) =
                    read_with_transient_lock_retry_with(is_windows_platform, || read_fn(final_path))
                {
                    if sha256_hex(&existing_bytes) == expected_sha256 {
                        return Ok(());
                    }
                }
            }
            Err(BootstrapError {
                code: "SOLVER_CACHE_IO_ERROR",
                message: format!("Failed atomic rename to {}: {e}", final_path.display()),
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn all_pinned_sha256_digests_are_64_hex_chars() {
        assert_eq!(PINNED_WHEELS.len(), 5);
        for spec in PINNED_WHEELS {
            assert_eq!(spec.wheel_sha256.len(), 64, "wheel sha for {}", spec.target);
            assert_eq!(spec.binary_sha256.len(), 64, "bin sha for {}", spec.target);
            assert!(spec.wheel_sha256.chars().all(|c| c.is_ascii_hexdigit()));
            assert!(spec.binary_sha256.chars().all(|c| c.is_ascii_hexdigit()));
        }
    }

    #[test]
    fn parses_z3_version_strings() {
        let v = parse_z3_version("Z3 version 5.5.0 - 64 bit\n").unwrap();
        assert_eq!((v.0, v.1, v.2), (5, 5, 0));
    }

    #[test]
    fn rejects_corrupted_wheel_and_binary_before_atomic_rename() {
        let tmp_dir = std::env::temp_dir().join(format!("pv-boot-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp_dir);
        fs::create_dir_all(&tmp_dir).unwrap();

        let fake_bin = b"#!/bin/sh\necho 'Z3 version 5.5.0 - 64 bit'\n";
        let bin_sha = sha256_hex(fake_bin);

        let mut zip_buf = Cursor::new(Vec::new());
        {
            let mut zw = zip::ZipWriter::new(&mut zip_buf);
            let opts = zip::write::SimpleFileOptions::default();
            zw.start_file("z3/bin/z3.exe", opts).unwrap();
            zw.write_all(fake_bin).unwrap();
            zw.start_file("z3/lib/vcruntime140.dll", opts).unwrap();
            zw.write_all(b"DLLDATA").unwrap();
            zw.finish().unwrap();
        }
        let wheel_bytes = zip_buf.into_inner();
        let wheel_sha = sha256_hex(&wheel_bytes);

        // 1. Bad outer wheel SHA-256 -> fails before writing final binary
        let bad_outer = extract_and_verify_wheel(
            &wheel_bytes,
            "0000000000000000000000000000000000000000000000000000000000000000",
            &bin_sha,
            true,
            &tmp_dir,
            false,
        );
        assert_eq!(bad_outer.unwrap_err().code, "SOLVER_SHA256_MISMATCH");
        assert!(!tmp_dir.join("z3/5.5.0/bin/z3.exe").exists());

        // 2. Valid outer wheel SHA-256, bad inner binary SHA-256 -> rejected before atomic rename
        let bad_inner = extract_and_verify_wheel(
            &wheel_bytes,
            &wheel_sha,
            "1111111111111111111111111111111111111111111111111111111111111111",
            true,
            &tmp_dir,
            false,
        );
        assert_eq!(bad_inner.unwrap_err().code, "SOLVER_BINARY_SHA256_MISMATCH");
        assert!(!tmp_dir.join("z3/5.5.0/bin/z3.exe").exists());

        // 3. Valid both -> extracts z3.exe + vcruntime140.dll atomically
        let ok =
            extract_and_verify_wheel(&wheel_bytes, &wheel_sha, &bin_sha, true, &tmp_dir, false)
                .unwrap();
        assert!(ok.binary_path.exists());
        assert!(tmp_dir.join("z3/5.5.0/bin/vcruntime140.dll").exists());

        let _ = fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn concurrent_8_threads_extract_and_verify_wheel_same_cache_root() {
        use std::sync::{Arc, Barrier};

        let tmp_dir =
            std::env::temp_dir().join(format!("pv-boot-8t-extract-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp_dir);
        fs::create_dir_all(&tmp_dir).unwrap();

        let fake_bin = b"#!/bin/sh\necho 'Z3 version 5.5.0 - 64 bit'\n";
        let bin_sha = sha256_hex(fake_bin);
        let dll1_bytes = b"VCRUNTIME140_DLL_PAYLOAD";
        let dll2_bytes = b"LIBZ3_DLL_PAYLOAD";

        let mut zip_buf = Cursor::new(Vec::new());
        {
            let mut zw = zip::ZipWriter::new(&mut zip_buf);
            let opts = zip::write::SimpleFileOptions::default();
            zw.start_file("z3/bin/z3.exe", opts).unwrap();
            zw.write_all(fake_bin).unwrap();
            zw.start_file("z3/lib/vcruntime140.dll", opts).unwrap();
            zw.write_all(dll1_bytes).unwrap();
            zw.start_file("z3/lib/libz3.dll", opts).unwrap();
            zw.write_all(dll2_bytes).unwrap();
            zw.finish().unwrap();
        }
        let wheel_bytes = Arc::new(zip_buf.into_inner());
        let wheel_sha = Arc::new(sha256_hex(&wheel_bytes));
        let bin_sha = Arc::new(bin_sha);
        let cache_root = Arc::new(tmp_dir.clone());
        let barrier = Arc::new(Barrier::new(8));

        let mut handles = Vec::with_capacity(8);
        for _ in 0..8 {
            let wb = Arc::clone(&wheel_bytes);
            let ws = Arc::clone(&wheel_sha);
            let bs = Arc::clone(&bin_sha);
            let cr = Arc::clone(&cache_root);
            let bar = Arc::clone(&barrier);
            handles.push(std::thread::spawn(move || {
                bar.wait();
                extract_and_verify_wheel(&wb, &ws, &bs, true, &cr, false)
            }));
        }

        for h in handles {
            let resolved = h.join().expect("thread panicked").unwrap();
            assert_eq!(resolved.version, PINNED_Z3_VERSION);
            assert_eq!(resolved.tier, "tier3_bootstrapped_wheel");
            assert!(resolved.binary_path.is_file());
        }

        let bin_dir = tmp_dir.join("z3").join(PINNED_Z3_VERSION).join("bin");
        assert_eq!(
            sha256_hex(&fs::read(bin_dir.join("z3.exe")).unwrap()),
            *bin_sha
        );
        assert_eq!(
            sha256_hex(&fs::read(bin_dir.join("vcruntime140.dll")).unwrap()),
            sha256_hex(dll1_bytes)
        );
        assert_eq!(
            sha256_hex(&fs::read(bin_dir.join("libz3.dll")).unwrap()),
            sha256_hex(dll2_bytes)
        );

        // Also stress-test Unix executable probe concurrency (8 threads running `z3 --version` + rename)
        #[cfg(unix)]
        {
            let mut unix_zip = Cursor::new(Vec::new());
            {
                let mut zw = zip::ZipWriter::new(&mut unix_zip);
                let opts = zip::write::SimpleFileOptions::default();
                zw.start_file("z3/bin/z3", opts).unwrap();
                zw.write_all(fake_bin).unwrap();
                zw.finish().unwrap();
            }
            let unix_wb = Arc::new(unix_zip.into_inner());
            let unix_ws = Arc::new(sha256_hex(&unix_wb));
            let unix_bar = Arc::new(Barrier::new(8));
            let mut unix_handles = Vec::with_capacity(8);
            for _ in 0..8 {
                let wb = Arc::clone(&unix_wb);
                let ws = Arc::clone(&unix_ws);
                let bs = Arc::clone(&bin_sha);
                let cr = Arc::clone(&cache_root);
                let bar = Arc::clone(&unix_bar);
                unix_handles.push(std::thread::spawn(move || {
                    bar.wait();
                    extract_and_verify_wheel(&wb, &ws, &bs, false, &cr, true)
                }));
            }
            for h in unix_handles {
                let resolved = h.join().expect("unix thread panicked").unwrap();
                assert_eq!(resolved.version, "5.5.0");
            }
        }

        // Verify zero leftover `.tmp-*` files remain in bin_dir
        for entry in fs::read_dir(&bin_dir).unwrap() {
            let name = entry.unwrap().file_name().to_string_lossy().to_string();
            assert!(!name.contains(".tmp-"), "Leftover temp file: {name}");
        }

        let _ = fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn concurrent_tier3_mutex_bootstraps_once_and_reuses_cached_binary() {
        use std::sync::atomic::AtomicUsize;
        use std::sync::{Arc, Barrier};

        let tmp_dir = std::env::temp_dir().join(format!("pv-boot-8t-mutex-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp_dir);
        fs::create_dir_all(&tmp_dir).unwrap();

        let fake_bin = b"#!/bin/sh\necho 'Z3 version 5.5.0 - 64 bit'\n";
        let bin_sha_str = sha256_hex(fake_bin);
        let mut zip_buf = Cursor::new(Vec::new());
        {
            let mut zw = zip::ZipWriter::new(&mut zip_buf);
            let opts = zip::write::SimpleFileOptions::default();
            let entry_name = if cfg!(windows) {
                "z3/bin/z3.exe"
            } else {
                "z3/bin/z3"
            };
            zw.start_file(entry_name, opts).unwrap();
            zw.write_all(fake_bin).unwrap();
            zw.finish().unwrap();
        }
        let wheel_bytes = Arc::new(zip_buf.into_inner());
        let ws_ref: &'static str = Box::leak(sha256_hex(&wheel_bytes).into_boxed_str());
        let bs_ref: &'static str = Box::leak(bin_sha_str.into_boxed_str());

        let install_calls = Arc::new(AtomicUsize::new(0));
        let barrier = Arc::new(Barrier::new(8));
        let mut handles = Vec::with_capacity(8);

        for _ in 0..8 {
            let wb = Arc::clone(&wheel_bytes);
            let dir = tmp_dir.clone();
            let calls = Arc::clone(&install_calls);
            let bar = Arc::clone(&barrier);
            handles.push(std::thread::spawn(move || {
                let spec = WheelSpec {
                    target: "test-target",
                    filename: "test.whl",
                    wheel_sha256: ws_ref,
                    binary_sha256: bs_ref,
                    is_windows: cfg!(windows),
                };
                let cfg = VerifyConfig {
                    cache_dir: Some(dir.clone()),
                    ..VerifyConfig::default()
                };
                let probe = cfg!(unix);
                bar.wait();
                resolve_or_bootstrap_tier3_with(&cfg, &spec, probe, || {
                    calls.fetch_add(1, Ordering::SeqCst);
                    std::thread::sleep(std::time::Duration::from_millis(15));
                    extract_and_verify_wheel(&wb, ws_ref, bs_ref, spec.is_windows, &dir, probe)
                })
            }));
        }

        let mut bootstrapped_count = 0usize;
        let mut cached_count = 0usize;
        for h in handles {
            let res = h.join().expect("thread panicked").unwrap();
            match res.tier {
                "tier3_bootstrapped_wheel" => bootstrapped_count += 1,
                "tier3_cached_wheel" => cached_count += 1,
                other => panic!("unexpected tier: {other}"),
            }
        }
        assert_eq!(install_calls.load(Ordering::SeqCst), 1);
        assert_eq!(bootstrapped_count, 1);
        assert_eq!(cached_count, 7);

        // Also verify direct `install_pinned_wheel` path shares `TIER3_BOOTSTRAP_LOCK`
        // (max concurrent active installers across 4 racing threads must be strictly 1).
        let active = Arc::new(AtomicUsize::new(0));
        let max_active = Arc::new(AtomicUsize::new(0));
        let bar2 = Arc::new(Barrier::new(4));
        let mut install_handles = Vec::with_capacity(4);
        for _ in 0..4 {
            let wb = Arc::clone(&wheel_bytes);
            let dir = tmp_dir.clone();
            let act = Arc::clone(&active);
            let max_act = Arc::clone(&max_active);
            let bar = Arc::clone(&bar2);
            install_handles.push(std::thread::spawn(move || {
                let spec = WheelSpec {
                    target: "test-target",
                    filename: "test.whl",
                    wheel_sha256: ws_ref,
                    binary_sha256: bs_ref,
                    is_windows: cfg!(windows),
                };
                let cfg = VerifyConfig {
                    cache_dir: Some(dir),
                    ..VerifyConfig::default()
                };
                let probe = cfg!(unix);
                bar.wait();
                install_pinned_wheel_serialized_with(&cfg, &spec, probe, || {
                    let cur = act.fetch_add(1, Ordering::SeqCst) + 1;
                    max_act.fetch_max(cur, Ordering::SeqCst);
                    std::thread::sleep(std::time::Duration::from_millis(10));
                    act.fetch_sub(1, Ordering::SeqCst);
                    Ok((*wb).clone())
                })
            }));
        }
        for h in install_handles {
            h.join().expect("install thread panicked").unwrap();
        }
        assert_eq!(max_active.load(Ordering::SeqCst), 1);

        let _ = fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn permission_denied_on_rename_reuses_verified_final_path_only() {
        let tmp_dir = std::env::temp_dir().join(format!("pv-boot-perm-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp_dir);
        fs::create_dir_all(&tmp_dir).unwrap();

        let valid_bytes = b"VERIFIED_Z3_EXE_PAYLOAD";
        let valid_sha = sha256_hex(valid_bytes);
        let final_path = tmp_dir.join("z3.exe");
        let tmp_path = tmp_dir.join("z3.exe.tmp-1-1");

        // 1. Pre-existing final_path with matching SHA-256 + PermissionDenied -> Ok(()), tmp removed
        fs::write(&final_path, valid_bytes).unwrap();
        fs::write(&tmp_path, valid_bytes).unwrap();
        rename_or_reuse_verified_inner(
            &tmp_path,
            &final_path,
            &valid_sha,
            false,
            |_, _| {
                Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "Access is denied",
                ))
            },
            |p| fs::read(p),
        )
        .unwrap();
        assert!(!tmp_path.exists());

        // 2. Windows ERROR_SHARING_VIOLATION (32) and ERROR_LOCK_VIOLATION (33) succeed on Windows,
        //    whereas Unix raw errno 32 (EPIPE) fails closed on Unix!
        for win_code in [32, 33] {
            fs::write(&tmp_path, valid_bytes).unwrap();
            rename_or_reuse_verified_inner(
                &tmp_path,
                &final_path,
                &valid_sha,
                true,
                |_, _| Err(std::io::Error::from_raw_os_error(win_code)),
                |p| fs::read(p),
            )
            .unwrap();
            assert!(!tmp_path.exists());
        }
        fs::write(&tmp_path, valid_bytes).unwrap();
        let unix_epipe = rename_or_reuse_verified_inner(
            &tmp_path,
            &final_path,
            &valid_sha,
            false,
            |_, _| Err(std::io::Error::from_raw_os_error(32)),
            |p| fs::read(p),
        )
        .unwrap_err();
        assert_eq!(unix_epipe.code, "SOLVER_CACHE_IO_ERROR");
        assert!(!tmp_path.exists());

        // 3. Transient Windows NTFS STATUS_DELETE_PENDING / sharing lock on read_fn recovers cleanly
        fs::write(&tmp_path, valid_bytes).unwrap();
        let mut transient_reads = 0usize;
        rename_or_reuse_verified_inner(
            &tmp_path,
            &final_path,
            &valid_sha,
            true,
            |_, _| Err(std::io::Error::from_raw_os_error(5)),
            |p| {
                transient_reads += 1;
                if transient_reads <= 2 {
                    Err(std::io::Error::from_raw_os_error(32))
                } else {
                    fs::read(p)
                }
            },
        )
        .unwrap();
        assert_eq!(transient_reads, 3);
        assert!(!tmp_path.exists());

        // 4. Pre-existing final_path with mismatched SHA-256 + PermissionDenied -> immediate Err (no retry)
        fs::write(&final_path, b"TAMPERED_PAYLOAD").unwrap();
        fs::write(&tmp_path, valid_bytes).unwrap();
        let mut bad_sha_reads = 0usize;
        let err = rename_or_reuse_verified_inner(
            &tmp_path,
            &final_path,
            &valid_sha,
            true,
            |_, _| {
                Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "Access is denied",
                ))
            },
            |p| {
                bad_sha_reads += 1;
                fs::read(p)
            },
        )
        .unwrap_err();
        assert_eq!(err.code, "SOLVER_CACHE_IO_ERROR");
        assert_eq!(bad_sha_reads, 1);
        assert!(!tmp_path.exists());

        // 5. Missing final_path + PermissionDenied -> immediate Err (no retry on NotFound)
        let _ = fs::remove_file(&final_path);
        fs::write(&tmp_path, valid_bytes).unwrap();
        let mut missing_reads = 0usize;
        let err2 = rename_or_reuse_verified_inner(
            &tmp_path,
            &final_path,
            &valid_sha,
            true,
            |_, _| {
                Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "Access is denied",
                ))
            },
            |p| {
                missing_reads += 1;
                fs::read(p)
            },
        )
        .unwrap_err();
        assert_eq!(err2.code, "SOLVER_CACHE_IO_ERROR");
        assert_eq!(missing_reads, 1);
        assert!(!tmp_path.exists());

        let _ = fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn etxtbsy_retry_and_multi_entry_path_candidate_ordering_work() {
        // 1. Transient ExecutableFileBusy (ETXTBSY) recovers within retry budget
        let mut attempts = 0usize;
        let res = run_z3_version_with_retry(|| {
            attempts += 1;
            if attempts <= 2 {
                Err(std::io::Error::from(std::io::ErrorKind::ExecutableFileBusy))
            } else {
                Err(std::io::Error::from(std::io::ErrorKind::NotFound))
            }
        });
        assert_eq!(res.unwrap_err().kind(), std::io::ErrorKind::NotFound);
        assert_eq!(attempts, 3);

        // 2. Persistent ExecutableFileBusy fails closed after retry cap
        let mut stuck = 0usize;
        let stuck_res = run_z3_version_with_retry(|| {
            stuck += 1;
            Err(std::io::Error::from(std::io::ErrorKind::ExecutableFileBusy))
        });
        assert_eq!(
            stuck_res.unwrap_err().kind(),
            std::io::ErrorKind::ExecutableFileBusy
        );
        assert_eq!(stuck, 11);

        // 3. Multi-entry PATH discovery preserves all entries and prefers .exe on Windows
        let tmp_dir = std::env::temp_dir().join(format!("pv-boot-path-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp_dir);
        let d1 = tmp_dir.join("d1");
        let d2 = tmp_dir.join("d2");
        fs::create_dir_all(&d1).unwrap();
        fs::create_dir_all(&d2).unwrap();
        fs::write(d1.join("z3"), b"shim").unwrap();
        fs::write(d1.join("z3.exe"), b"pe").unwrap();
        fs::write(d2.join("z3"), b"real").unwrap();

        let win_cands = find_candidates_in_dirs(vec![d1.clone(), d2.clone()], "z3", true);
        assert_eq!(
            win_cands,
            vec![d1.join("z3.exe"), d1.join("z3"), d2.join("z3")]
        );
        let unix_cands = find_candidates_in_dirs(vec![d1.clone(), d2.clone()], "z3", false);
        assert_eq!(unix_cands, vec![d1.join("z3"), d2.join("z3")]);

        let _ = fs::remove_dir_all(&tmp_dir);
    }
}
