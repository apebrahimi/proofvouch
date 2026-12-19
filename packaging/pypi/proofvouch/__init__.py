"""Thin launcher for the native proofvouch binary with SHA-256 verification."""

from __future__ import annotations

import hashlib
import importlib.util
import os
import platform
import shutil
import stat
import subprocess
import sys
import sysconfig
import urllib.request
from pathlib import Path

__version__ = "0.1.0"
REPO = "apebrahimi/proofvouch"


def _asset_name() -> tuple[str, str]:
    sys_name = platform.system().lower()
    machine = platform.machine().lower()
    os_map = {"darwin": "darwin", "linux": "linux", "windows": "windows"}
    arch_map = {"x86_64": "amd64", "amd64": "amd64", "arm64": "arm64", "aarch64": "arm64"}
    os_id = os_map.get(sys_name)
    arch_id = arch_map.get(machine)
    if os_id == "windows" and arch_id == "arm64":
        arch_id = "amd64"
    if not os_id or not arch_id:
        raise RuntimeError(f"Unsupported platform: {sys_name}/{machine}")
    ext = ".exe" if os_id == "windows" else ""
    return f"proofvouch-{os_id}-{arch_id}{ext}", ext


def _fetch(url: str) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": f"proofvouch-pypi/{__version__}"})
    with urllib.request.urlopen(req, timeout=30) as resp:
        return resp.read()


def _discover_bundled_z3() -> tuple[str | None, str | None]:
    if os.environ.get("PROOFVOUCH_Z3_BIN") or os.environ.get("PROOFVOUCH_Z3_PATH") or shutil.which("z3"):
        return None, None
    exe_name = "z3.exe" if os.name == "nt" else "z3"
    scripts_dir = sysconfig.get_path("scripts")
    if scripts_dir:
        cand = Path(scripts_dir) / exe_name
        if cand.is_file():
            return str(cand), None
    try:
        spec = importlib.util.find_spec("z3")
        if spec and spec.origin:
            pkg_dir = Path(spec.origin).resolve().parent
            cand = pkg_dir / "bin" / exe_name
            if cand.is_file():
                lib_dir = pkg_dir / "lib"
                return str(cand), (str(lib_dir) if lib_dir.is_dir() else None)
    except Exception:
        pass
    return None, None


def _ensure_binary() -> Path:
    override = os.environ.get("PROOFVOUCH_BINARY")
    if override and Path(override).is_file():
        return Path(override)

    name, ext = _asset_name()
    cache_dir = Path.home() / ".cache" / "proofvouch" / "bin" / __version__
    bin_path = cache_dir / f"proofvouch{ext}"
    if bin_path.is_file():
        return bin_path

    cache_dir.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(cache_dir, 0o700)
    except OSError:
        pass

    base = f"https://github.com/{REPO}/releases/download/v{__version__}"
    checksums = _fetch(f"{base}/checksums.txt").decode("utf-8")
    expected_sha = None
    for line in checksums.splitlines():
        parts = line.strip().split()
        if len(parts) >= 2 and parts[-1] == name:
            expected_sha = parts[0].lower()
            break
    if not expected_sha:
        raise RuntimeError(f"Checksum entry missing for {name}")

    payload = _fetch(f"{base}/{name}")
    actual_sha = hashlib.sha256(payload).hexdigest()
    if actual_sha != expected_sha:
        raise RuntimeError(f"SHA-256 mismatch for {name}: expected {expected_sha}, got {actual_sha}")

    tmp = bin_path.with_suffix(f".tmp-{os.getpid()}")
    tmp.write_bytes(payload)
    tmp.chmod(stat.S_IRWXU | stat.S_IRGRP | stat.S_IXGRP | stat.S_IROTH | stat.S_IXOTH)
    tmp.replace(bin_path)
    return bin_path


def main() -> int:
    try:
        binary = _ensure_binary()
    except Exception as exc:
        print(f"proofvouch bootstrap failed: {exc}", file=sys.stderr)
        return 2
    env = dict(os.environ)
    bundled_z3, z3_lib_dir = _discover_bundled_z3()
    if bundled_z3:
        env["PROOFVOUCH_Z3_BIN"] = bundled_z3
        if z3_lib_dir and os.name == "nt":
            env["PATH"] = f"{z3_lib_dir}{os.pathsep}{env.get('PATH', '')}"
    res = subprocess.run([str(binary), *sys.argv[1:]], env=env, check=False)
    return res.returncode


if __name__ == "__main__":
    raise SystemExit(main())
