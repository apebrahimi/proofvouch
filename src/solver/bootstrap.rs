use std::fs;
use std::io::{Cursor, Read};
use std::path::{Path, PathBuf};
use std::process::Command;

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

pub fn validate_z3_binary(path: &Path) -> Result<String, BootstrapError> {
    let out = Command::new(path)
        .arg("--version")
        .output()
        .map_err(|e| BootstrapError {
            code: "SOLVER_BINARY_INVALID",
            message: format!("Failed executing {}: {e}", path.display()),
        })?;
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

fn find_on_path(bin_name: &str) -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let candidate = dir.join(bin_name);
        if candidate.is_file() {
            return Some(candidate);
        }
        #[cfg(windows)]
        {
            let exe = dir.join(format!("{bin_name}.exe"));
            if exe.is_file() {
                return Some(exe);
            }
        }
    }
    None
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
        if let Some(sys_bin) = find_on_path("z3") {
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
    let bin_name = if spec.is_windows { "z3.exe" } else { "z3" };
    let z3_cache_dir = cfg
        .effective_cache_dir()
        .join("z3")
        .join(PINNED_Z3_VERSION)
        .join("bin");
    let cached_bin = z3_cache_dir.join(bin_name);

    if cached_bin.is_file() {
        let bytes = fs::read(&cached_bin).map_err(|e| BootstrapError {
            code: "SOLVER_CACHE_IO_ERROR",
            message: format!("Failed reading cached Z3 at {}: {e}", cached_bin.display()),
        })?;
        let actual_sha = sha256_hex(&bytes);
        if actual_sha != spec.binary_sha256 {
            let _ = fs::remove_file(&cached_bin);
            return Err(BootstrapError {
                code: "SOLVER_SHA256_MISMATCH",
                message: format!(
                    "Cached Z3 binary SHA-256 mismatch at {}: expected {}, got {actual_sha}",
                    cached_bin.display(),
                    spec.binary_sha256
                ),
            });
        }
        let ver = validate_z3_binary(&cached_bin)?;
        return Ok(ResolvedSolver {
            binary_path: cached_bin,
            version: ver,
            tier: "tier3_cached_wheel",
        });
    }

    if cfg.offline {
        return Err(BootstrapError {
            code: "SOLVER_OFFLINE_MISSING",
            message: "Z3 solver not found on PATH or local cache while --offline mode is active"
                .to_string(),
        });
    }

    install_pinned_wheel(cfg, spec)
}

pub fn install_pinned_wheel(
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
                    extracted_dlls.push((lower, buf));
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

    let pid = std::process::id();
    for (dll_name, dll_bytes) in extracted_dlls {
        let dll_tmp = dest_dir.join(format!("{dll_name}.tmp-{pid}"));
        let dll_final = dest_dir.join(&dll_name);
        fs::write(&dll_tmp, &dll_bytes).map_err(|e| BootstrapError {
            code: "SOLVER_CACHE_IO_ERROR",
            message: format!("Failed writing {}: {e}", dll_tmp.display()),
        })?;
        fs::rename(&dll_tmp, &dll_final).map_err(|e| BootstrapError {
            code: "SOLVER_CACHE_IO_ERROR",
            message: format!("Failed atomic rename to {}: {e}", dll_final.display()),
        })?;
    }

    let bin_filename = if is_windows { "z3.exe" } else { "z3" };
    let tmp_path = dest_dir.join(format!("{bin_filename}.tmp-{pid}"));
    let final_path = dest_dir.join(bin_filename);
    fs::write(&tmp_path, &bin_bytes).map_err(|e| BootstrapError {
        code: "SOLVER_CACHE_IO_ERROR",
        message: format!("Failed writing {}: {e}", tmp_path.display()),
    })?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o755));
    }

    fs::rename(&tmp_path, &final_path).map_err(|e| BootstrapError {
        code: "SOLVER_CACHE_IO_ERROR",
        message: format!("Failed atomic rename to {}: {e}", final_path.display()),
    })?;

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
}
