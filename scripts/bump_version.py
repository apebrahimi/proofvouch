#!/usr/bin/env python3
"""Lockstep version synchronization, packaging preflight, and public-repo
hygiene checker for proofvouch.

Usage:
  python3 scripts/bump_version.py --check [--expect X.Y.Z]
  python3 scripts/bump_version.py <new_version>
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import List

REPO_ROOT = Path(__file__).resolve().parent.parent

SEMVER_RE = re.compile(r"^\d+\.\d+\.\d+$")

TEXT_EXTENSIONS = {
    ".rs",
    ".toml",
    ".json",
    ".yml",
    ".yaml",
    ".md",
    ".txt",
    ".cff",
    ".py",
    ".mjs",
    ".js",
    ".sql",
    ".ts",
    ".svg",
}


def read_cargo_version() -> str:
    txt = (REPO_ROOT / "Cargo.toml").read_text("utf-8")
    m = re.search(r'^version\s*=\s*"([^"]+)"', txt, re.M)
    if not m:
        raise RuntimeError("Could not parse version from Cargo.toml")
    return m.group(1)


def bump_all(new_ver: str) -> None:
    if not SEMVER_RE.match(new_ver):
        raise ValueError(f"Invalid semantic version: {new_ver}")
    old_ver = read_cargo_version()

    # 1. Cargo.toml (package version line)
    cargo_p = REPO_ROOT / "Cargo.toml"
    cargo_p.write_text(
        re.sub(
            r'^(version\s*=\s*)"[^"]+"',
            rf'\g<1>"{new_ver}"',
            cargo_p.read_text("utf-8"),
            count=1,
            flags=re.M,
        ),
        encoding="utf-8",
    )

    # 2. CITATION.cff
    cit_p = REPO_ROOT / "CITATION.cff"
    cit_p.write_text(
        re.sub(
            r'^(version:\s*)"?[^"\n]+"?',
            rf'\g<1>"{new_ver}"',
            cit_p.read_text("utf-8"),
            count=1,
            flags=re.M,
        ),
        encoding="utf-8",
    )

    # 3. action.yml
    act_p = REPO_ROOT / "action.yml"
    act_p.write_text(
        act_p.read_text("utf-8").replace(f'default: "v{old_ver}"', f'default: "v{new_ver}"'),
        encoding="utf-8",
    )

    # 4. JSON manifests with top-level version (+ nested packages/plugins)
    json_files = [
        REPO_ROOT / "server.json",
        REPO_ROOT / "packaging" / "npm" / "package.json",
        REPO_ROOT / ".claude-plugin" / "plugin.json",
        REPO_ROOT / ".claude-plugin" / "marketplace.json",
        REPO_ROOT / ".cursor-plugin" / "plugin.json",
        REPO_ROOT / ".antigravity-plugin" / "plugin.json",
        REPO_ROOT / "gemini-extension.json",
    ]
    for jp in json_files:
        data = json.loads(jp.read_text("utf-8"))
        if "version" in data:
            data["version"] = new_ver
        for pkg in data.get("packages", []):
            if "version" in pkg:
                pkg["version"] = new_ver
        for plug in data.get("plugins", []):
            if "version" in plug:
                plug["version"] = new_ver
        jp.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")

    # 5. PyPI pyproject.toml & __init__.py
    pyproj_p = REPO_ROOT / "packaging" / "pypi" / "pyproject.toml"
    pyproj_p.write_text(
        re.sub(
            r'^(version\s*=\s*)"[^"]+"',
            rf'\g<1>"{new_ver}"',
            pyproj_p.read_text("utf-8"),
            count=1,
            flags=re.M,
        ),
        encoding="utf-8",
    )
    pyinit_p = REPO_ROOT / "packaging" / "pypi" / "proofvouch" / "__init__.py"
    pyinit_p.write_text(
        re.sub(
            r'(__version__\s*=\s*)"[^"]+"',
            rf'\g<1>"{new_ver}"',
            pyinit_p.read_text("utf-8"),
            count=1,
        ),
        encoding="utf-8",
    )

    # 6. README.md & llms-full.txt version pins
    for doc_rel in ["README.md", "llms-full.txt"]:
        dp = REPO_ROOT / doc_rel
        if dp.is_file():
            txt = dp.read_text("utf-8")
            txt = txt.replace(f"v{old_ver}", f"v{new_ver}")
            dp.write_text(txt, encoding="utf-8")


def check_all(expected_opt: str | None) -> List[str]:
    errors: List[str] = []
    ver = expected_opt or read_cargo_version()
    if not SEMVER_RE.match(ver):
        errors.append(f"Invalid version '{ver}'")

    # 1. Cargo.toml
    if read_cargo_version() != ver:
        errors.append(f"Cargo.toml version != {ver}")

    # 2. CITATION.cff
    cit_txt = (REPO_ROOT / "CITATION.cff").read_text("utf-8")
    m = re.search(r'^version:\s*"?([^"\n]+)"?', cit_txt, re.M)
    if not m or m.group(1).strip() != ver:
        errors.append(f"CITATION.cff version mismatch (expected {ver})")

    # 3. action.yml (version + <= 125 char description)
    act_txt = (REPO_ROOT / "action.yml").read_text("utf-8")
    dm = re.search(r'^description:\s*"([^"]+)"', act_txt, re.M)
    if not dm:
        errors.append("action.yml missing quoted description")
    elif len(dm.group(1)) > 125:
        errors.append(f"action.yml description > 125 chars ({len(dm.group(1))})")
    if f'default: "v{ver}"' not in act_txt:
        errors.append(f'action.yml missing default: "v{ver}"')

    # 4. server.json (version + packages + <= 100 char description)
    srv = json.loads((REPO_ROOT / "server.json").read_text("utf-8"))
    if len(srv.get("description", "")) > 100:
        errors.append(f"server.json description > 100 chars ({len(srv.get('description', ''))})")
    if srv.get("version") != ver:
        errors.append(f"server.json root version != {ver}")
    for pkg in srv.get("packages", []):
        if pkg.get("version") != ver:
            errors.append(f"server.json package {pkg.get('registryType')} version != {ver}")

    # 5. Other JSON manifests
    for rel in [
        "packaging/npm/package.json",
        ".claude-plugin/plugin.json",
        ".claude-plugin/marketplace.json",
        ".cursor-plugin/plugin.json",
        ".antigravity-plugin/plugin.json",
        "gemini-extension.json",
    ]:
        data = json.loads((REPO_ROOT / rel).read_text("utf-8"))
        if data.get("version") != ver:
            errors.append(f"{rel} version != {ver}")
        for plug in data.get("plugins", []):
            if plug.get("version") != ver:
                errors.append(f"{rel} plugins[].version != {ver}")

    # 6. PyPI PEP 639 + version
    pyproj_txt = (REPO_ROOT / "packaging" / "pypi" / "pyproject.toml").read_text("utf-8")
    pm = re.search(r'^version\s*=\s*"([^"]+)"', pyproj_txt, re.M)
    if not pm or pm.group(1) != ver:
        errors.append(f"packaging/pypi/pyproject.toml version != {ver}")
    if "License ::" in pyproj_txt:
        errors.append("packaging/pypi/pyproject.toml has legacy 'License ::' classifier (PEP 639 violation)")
    if not re.search(r'^license\s*=\s*"Apache-2\.0"', pyproj_txt, re.M):
        errors.append('packaging/pypi/pyproject.toml missing PEP 639 license = "Apache-2.0"')

    pyinit_txt = (REPO_ROOT / "packaging" / "pypi" / "proofvouch" / "__init__.py").read_text("utf-8")
    im = re.search(r'__version__\s*=\s*"([^"]+)"', pyinit_txt)
    if not im or im.group(1) != ver:
        errors.append(f"packaging/pypi/proofvouch/__init__.py __version__ != {ver}")

    # 7. README.md & CHANGELOG.md
    readme_txt = (REPO_ROOT / "README.md").read_text("utf-8")
    if f"v{ver}" not in readme_txt:
        errors.append(f"README.md does not reference v{ver}")
    chg_txt = (REPO_ROOT / "CHANGELOG.md").read_text("utf-8")
    if f"[{ver}]" not in chg_txt:
        errors.append(f"CHANGELOG.md missing [{ver}] section")

    # 8. Formatting & path hygiene checks across tracked text files
    em_dash = "\u2014"
    host_home_prefix = "/" + "Users" + "/"
    trailer_token = "-".join(["co", "authored", "by"]) + ":"
    for p in REPO_ROOT.rglob("*"):
        if not p.is_file():
            continue
        rel_parts = p.relative_to(REPO_ROOT).parts
        if rel_parts[0] in {"target", ".git"}:
            continue
        if p.suffix.lower() not in TEXT_EXTENSIONS and p.name not in {"Dockerfile", "Makefile", "LICENSE"}:
            continue
        txt = p.read_text("utf-8", errors="replace")
        rel_s = str(p.relative_to(REPO_ROOT))
        if host_home_prefix in txt:
            errors.append(f"{rel_s}: contains local host home path prefix")
        if trailer_token in txt.lower():
            errors.append(f"{rel_s}: contains trailer token")
        if rel_s != "scripts/bump_version.py" and (
            p.suffix.lower() in {".md", ".txt", ".cff", ".yml", ".yaml", ".json"}
        ):
            if em_dash in txt:
                errors.append(f"{rel_s}: contains U+2014 character")
            if p.suffix.lower() == ".md":
                for line_no, line in enumerate(txt.splitlines(), 1):
                    if line.startswith("#") and any(ord(ch) > 0x2600 for ch in line):
                        errors.append(f"{rel_s}:{line_no}: markdown heading contains non-ASCII symbol")

    return errors


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("new_version", nargs="?", help="New X.Y.Z version to apply")
    ap.add_argument("--check", action="store_true", help="Verify lockstep versions and repo hygiene")
    ap.add_argument("--expect", help="Expected version X.Y.Z when running --check")
    args = ap.parse_args()

    if args.new_version and not args.check:
        bump_all(args.new_version)
        print(f"Updated all manifests to v{args.new_version}")

    errs = check_all(args.expect or args.new_version)
    if errs:
        for e in errs:
            print(f"CHECK FAIL: {e}", file=sys.stderr)
        return 1
    ver = args.expect or args.new_version or read_cargo_version()
    print(f"All 14 version manifests, packaging budgets, PEP 639, and hygiene checks passed (v{ver}).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
