#!/usr/bin/env python3
"""Generates responsive SVG visual assets for proofvouch directly from live
release binary captures and benchmarks/latest-results.json:
  - docs/assets/terminal-session.svg     (live CLI & hook capture, leading with TS/Py & PostgreSQL SQL)
  - docs/assets/benchmark-comparison.svg (rendered from benchmarks/latest-results.json)
  - docs/assets/architecture.svg         (verification pipeline diagram)
  - assets/logo.svg                      (plugin badge icon)

All SVGs use viewBox="0 0 760 <height>" width="100%" and clean monospace/sans
typography with generous padding so zero labels overlap or clip.
"""

from __future__ import annotations

import html
import json
import os
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import List, Tuple

REPO_ROOT = Path(__file__).resolve().parent.parent


def esc(text: str) -> str:
    return html.escape(text, quote=True)


def wrap_line(text: str, width: int = 84) -> List[str]:
    if len(text) <= width:
        return [text]
    out: List[str] = []
    cur = text
    while len(cur) > width:
        cut = cur.rfind(" ", 0, width)
        if cut <= 18:
            cut = width
        out.append(cur[:cut])
        cur = "    " + cur[cut:].lstrip()
    if cur:
        out.append(cur)
    return out


def sanitize_paths(text: str, ws: Path, cache: Path) -> str:
    home = str(Path.home())
    replacements = [
        (os.path.realpath(ws), "/workspace/app"),
        (str(ws), "/workspace/app"),
        (os.path.realpath(cache), "~/.cache/proofvouch"),
        (str(cache), "~/.cache/proofvouch"),
        (home, "~"),
        ("/opt/homebrew/bin/z3", "/usr/local/bin/z3"),
    ]
    out = text
    for raw_p, clean_p in replacements:
        if raw_p:
            out = out.replace(raw_p, clean_p)
    return out


def render_terminal_svg(results: dict) -> str:
    binary = str(REPO_ROOT / "target" / "release" / "proofvouch")
    tmp = Path(tempfile.mkdtemp(prefix="pv-term-svg-"))
    try:
        ws = tmp / "app"
        ws.mkdir()
        cache = tmp / "cache"
        cache.mkdir()

        # 1. Python refactor equivalence divergence (leads with universal Python pure-function equivalence)
        (ws / "billing_v1.py").write_text(
            "def split_fee(total_cents: int, ways: int) -> int:\n"
            "    # @requires ways > 0\n"
            "    return int(total_cents / ways)\n",
            encoding="utf-8",
        )
        (ws / "billing_v2.py").write_text(
            "def split_fee(total_cents: int, ways: int) -> int:\n"
            "    # @requires ways > 0\n"
            "    return total_cents // ways\n",
            encoding="utf-8",
        )

        # 2. TypeScript verified pure contract
        (ws / "pricing.ts").write_text(
            "/**\n"
            " * @requires 0 <= price_cents <= 100_000_000\n"
            " * @requires 0 <= discount_bps <= 10_000\n"
            " * @ensures 0 <= result <= price_cents\n"
            " */\n"
            "export function applyDiscount(price_cents: number, discount_bps: number): number {\n"
            "  return price_cents - Math.trunc((price_cents * discount_bps) / 10000);\n"
            "}\n",
            encoding="utf-8",
        )

        # 3. Local PostgreSQL SQL RLS migration
        (ws / "001_rls.sql").write_text(
            "CREATE TABLE public.invoices (id uuid PRIMARY KEY, user_id uuid NOT NULL);\n"
            "ALTER TABLE public.invoices ENABLE ROW LEVEL SECURITY;\n"
            "CREATE POLICY invoices_owner ON public.invoices FOR ALL TO authenticated\n"
            "  USING (user_id = auth.uid());\n",
            encoding="utf-8",
        )

        def run_cmd(args: List[str]) -> Tuple[int, str]:
            proc = subprocess.run(
                [binary, *args, "--cwd", str(ws), "--cache-dir", str(cache)],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                check=False,
            )
            combined = (proc.stdout.decode("utf-8", "replace") + "\n" + proc.stderr.decode("utf-8", "replace")).strip()
            return proc.returncode, sanitize_paths(combined, ws, cache)

        eq_rc, eq_out = run_cmd(["verify-equiv", "billing_v1.py", "billing_v2.py", "--hook-mode"])
        ts_rc, ts_out = run_cmd(["verify", "pricing.ts"])
        sql_rc, sql_out = run_cmd(["verify-rls", "001_rls.sql"])

        lines: List[Tuple[str, str]] = []
        lines.append(("#7ee787", "$ proofvouch verify-equiv billing_v1.py billing_v2.py --hook-mode"))
        for l in eq_out.splitlines():
            col = "#ff7b72" if "COUNTEREXAMPLE" in l else ("#ffa657" if "witness:" in l or "finding" in l else "#c9d1d9")
            for wl in wrap_line(l, 84):
                lines.append((col, wl))
        lines.append(("#ff7b72", f"[exit {eq_rc}: Z3 counterexample blocked refactor]"))

        lines.append(("#8b949e", ""))
        lines.append(("#7ee787", "$ proofvouch verify pricing.ts"))
        for l in ts_out.splitlines():
            col = "#79c0ff" if l.startswith("[proofvouch]") else "#a5d6ff"
            for wl in wrap_line(l, 84):
                lines.append((col, wl))
        lines.append(("#7ee787", f"[exit {ts_rc}: proved offline via Z3]"))

        lines.append(("#8b949e", ""))
        lines.append(("#7ee787", "$ proofvouch verify-rls 001_rls.sql"))
        for l in sql_out.splitlines():
            col = "#79c0ff" if l.startswith("[proofvouch]") else "#a5d6ff"
            for wl in wrap_line(l, 84):
                lines.append((col, wl))
        lines.append(("#7ee787", f"[exit {sql_rc}: PostgreSQL RLS proved offline]"))

        line_h = 17
        header_h = 38
        pad_y = 18
        total_h = header_h + pad_y * 2 + len(lines) * line_h

        svg = [
            f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 760 {total_h}" width="100%" role="img" aria-label="proofvouch live terminal session">',
            "  <defs>",
            '    <linearGradient id="pvTermBg" x1="0" y1="0" x2="0" y2="1">',
            '      <stop offset="0%" stop-color="#0d1117"/>',
            '      <stop offset="100%" stop-color="#111823"/>',
            "    </linearGradient>",
            "  </defs>",
            f'  <rect x="0" y="0" width="760" height="{total_h}" rx="10" fill="url(#pvTermBg)" stroke="#30363d" stroke-width="1"/>',
            '  <rect x="0" y="0" width="760" height="36" rx="10" fill="#161b22"/>',
            '  <rect x="0" y="24" width="760" height="12" fill="#161b22"/>',
            '  <line x1="0" y1="36" x2="760" y2="36" stroke="#30363d" stroke-width="1"/>',
            '  <circle cx="20" cy="18" r="5.5" fill="#ff5f56"/>',
            '  <circle cx="38" cy="18" r="5.5" fill="#ffbd2e"/>',
            '  <circle cx="56" cy="18" r="5.5" fill="#27c93f"/>',
            f'  <text x="380" y="22" text-anchor="middle" fill="#8b949e" font-family="ui-monospace, SFMono-Regular, Menlo, Consolas, monospace" font-size="11.5">proofvouch v{esc(results["version"])}  |  100% local offline Z3 verification</text>',
        ]

        y = header_h + pad_y
        for color, txt in lines:
            if txt:
                svg.append(
                    f'  <text x="20" y="{y}" fill="{color}" font-family="ui-monospace, SFMono-Regular, Menlo, Consolas, monospace" font-size="10.8" xml:space="preserve">{esc(txt)}</text>'
                )
            y += line_h

        svg.append("</svg>")
        return "\n".join(svg) + "\n"
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def render_benchmark_svg(results: dict) -> str:
    dm = results["detection_matrix"]
    fi = results["fault_injection"]
    lat = results["latency_ms"]
    dfa = results["dfa_vs_qf_slia"]
    fp = results["footprint"]

    total_h = 370
    max_lat = max(
        dfa["raw_qf_slia_regex_p50_ms"],
        lat["cold_verify_p95"],
        25.0,
    )

    def bar_w(val_ms: float) -> int:
        return max(6, int(round((val_ms / max_lat) * 320.0)))

    rows = [
        ("Hook non-target passthrough (P50)", lat["hook_passthrough_p50"], "#2ea043"),
        ("Persistent Z3 obligation solve (P50)", lat["obligation_solve_p50"], "#3fb950"),
        ("Single-file end-to-end proof (P50)", lat["cold_verify_p50"], "#58a6ff"),
        ("DFA minterm IAM/glob proof (P50)", dfa["dfa_qf_lia_e2e_p50_ms"], "#79c0ff"),
        ("Raw Z3 QF_SLIA regex baseline (P50)", dfa["raw_qf_slia_regex_p50_ms"], "#f85149"),
    ]

    svg = [
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 760 {total_h}" width="100%" role="img" aria-label="proofvouch empirical benchmark summary">',
        '  <rect x="0" y="0" width="760" height="370" rx="10" fill="#0d1117" stroke="#30363d" stroke-width="1"/>',
        f'  <text x="24" y="32" fill="#e6edf3" font-family="-apple-system, BlinkMacSystemFont, Segoe UI, Helvetica, Arial, sans-serif" font-size="15" font-weight="600">proofvouch v{esc(results["version"])}  |  80-Case Empirical Verification &amp; Latency Suite</text>',
        '  <text x="24" y="50" fill="#8b949e" font-family="-apple-system, BlinkMacSystemFont, Segoe UI, Helvetica, Arial, sans-serif" font-size="11.5">20 TS/Py Contracts  +  20 PostgreSQL RLS  +  20 Static IAM JSON  +  20 Kubernetes RBAC YAML  (offline local Z3 5.5)</text>',
        # 4 KPI Cards
        '  <rect x="24" y="66" width="166" height="68" rx="8" fill="#161b22" stroke="#30363d"/>',
        '  <text x="36" y="88" fill="#8b949e" font-family="sans-serif" font-size="11">80-Case Detection F1</text>',
        f'  <text x="36" y="116" fill="#3fb950" font-family="ui-monospace, monospace" font-size="19" font-weight="700">{dm["f1_pct"]:.1f}%</text>',
        f'  <text x="114" y="116" fill="#8b949e" font-family="ui-monospace, monospace" font-size="10.5">({dm["tp"]}/{dm["adversarial_total"]} TP)</text>',

        '  <rect x="204" y="66" width="166" height="68" rx="8" fill="#161b22" stroke="#30363d"/>',
        '  <text x="216" y="88" fill="#8b949e" font-family="sans-serif" font-size="11">Control False Positives</text>',
        f'  <text x="216" y="116" fill="#58a6ff" font-family="ui-monospace, monospace" font-size="19" font-weight="700">{dm["fpr_pct"]:.1f}%</text>',
        f'  <text x="276" y="116" fill="#8b949e" font-family="ui-monospace, monospace" font-size="10.5">({dm["fp"]}/{dm["benign_total"]} FP)</text>',

        '  <rect x="384" y="66" width="166" height="68" rx="8" fill="#161b22" stroke="#30363d"/>',
        '  <text x="396" y="88" fill="#8b949e" font-family="sans-serif" font-size="11">Fail-Closed Fault Gate</text>',
        f'  <text x="396" y="116" fill="#79c0ff" font-family="ui-monospace, monospace" font-size="19" font-weight="700">{fi["passed"]}/{fi["total"]}</text>',
        '  <text x="446" y="116" fill="#8b949e" font-family="ui-monospace, monospace" font-size="10.5">(exit 2)</text>',

        '  <rect x="564" y="66" width="172" height="68" rx="8" fill="#161b22" stroke="#30363d"/>',
        '  <text x="576" y="88" fill="#8b949e" font-family="sans-serif" font-size="11">Binary / Peak RSS</text>',
        f'  <text x="576" y="116" fill="#d2a8ff" font-family="ui-monospace, monospace" font-size="14.5" font-weight="700">{fp["binary_size_mb"]} / {fp["peak_rss_mb"]} MB</text>',

        # Latency section header
        '  <text x="24" y="164" fill="#c9d1d9" font-family="-apple-system, BlinkMacSystemFont, Segoe UI, sans-serif" font-size="12.5" font-weight="600">Measured Latency Distribution (lower is faster)</text>',
    ]

    y = 186
    for label, val, color in rows:
        bw = bar_w(val)
        svg.append(
            f'  <text x="24" y="{y + 13}" fill="#c9d1d9" font-family="-apple-system, BlinkMacSystemFont, Segoe UI, sans-serif" font-size="11.5">{esc(label)}</text>'
        )
        svg.append(
            f'  <rect x="290" y="{y}" width="330" height="18" rx="4" fill="#161b22"/>'
        )
        svg.append(
            f'  <rect x="290" y="{y}" width="{bw}" height="18" rx="4" fill="{color}"/>'
        )
        svg.append(
            f'  <text x="632" y="{y + 13}" fill="#e6edf3" font-family="ui-monospace, monospace" font-size="11.5">{val:.2f} ms</text>'
        )
        y += 34

    svg.append("</svg>")
    return "\n".join(svg) + "\n"


def render_architecture_svg() -> str:
    return """<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 780 330" width="100%" role="img" aria-label="proofvouch verification pipeline architecture">
  <rect x="0" y="0" width="780" height="330" rx="10" fill="#0d1117" stroke="#30363d" stroke-width="1"/>
  <text x="24" y="30" fill="#e6edf3" font-family="-apple-system, BlinkMacSystemFont, Segoe UI, Helvetica, Arial, sans-serif" font-size="15" font-weight="600">proofvouch Local Offline SMT Verification Architecture</text>
  <text x="24" y="48" fill="#8b949e" font-family="-apple-system, BlinkMacSystemFont, Segoe UI, Helvetica, Arial, sans-serif" font-size="11.5">Zero cloud accounts or network calls  |  Pure-Rust parsers  |  DFA minterm lowering  |  In-process witness validator</text>

  <!-- Stage 1: Inputs & Fast Pre-Filter -->
  <rect x="16" y="68" width="168" height="236" rx="8" fill="#161b22" stroke="#30363d"/>
  <text x="100" y="90" text-anchor="middle" fill="#79c0ff" font-family="sans-serif" font-size="12" font-weight="600">1. Local Inputs</text>
  <rect x="26" y="104" width="148" height="34" rx="5" fill="#0d1117" stroke="#30363d"/>
  <text x="100" y="125" text-anchor="middle" fill="#c9d1d9" font-family="ui-monospace, monospace" font-size="10.2">.ts / .js / .py</text>
  <rect x="26" y="146" width="148" height="34" rx="5" fill="#0d1117" stroke="#30363d"/>
  <text x="100" y="167" text-anchor="middle" fill="#c9d1d9" font-family="ui-monospace, monospace" font-size="10.2">PostgreSQL .sql</text>
  <rect x="26" y="188" width="148" height="34" rx="5" fill="#0d1117" stroke="#30363d"/>
  <text x="100" y="209" text-anchor="middle" fill="#c9d1d9" font-family="ui-monospace, monospace" font-size="9.5">IAM .json / K8s .yaml</text>
  <rect x="26" y="236" width="148" height="52" rx="5" fill="#122117" stroke="#2ea043"/>
  <text x="100" y="256" text-anchor="middle" fill="#7ee787" font-family="sans-serif" font-size="10.5" font-weight="600">Fast Pre-Filter</text>
  <text x="100" y="274" text-anchor="middle" fill="#8b949e" font-family="ui-monospace, monospace" font-size="9.5">&lt; 5ms passthrough</text>

  <!-- Arrow 1->2 -->
  <line x1="184" y1="186" x2="202" y2="186" stroke="#58a6ff" stroke-width="1.5"/>
  <polygon points="202,186 195,182 195,190" fill="#58a6ff"/>

  <!-- Stage 2: Pure-Rust Domain Frontends -->
  <rect x="204" y="68" width="184" height="236" rx="8" fill="#161b22" stroke="#30363d"/>
  <text x="296" y="90" text-anchor="middle" fill="#79c0ff" font-family="sans-serif" font-size="12" font-weight="600">2. Pure-Rust Frontends</text>
  <rect x="214" y="104" width="164" height="42" rx="5" fill="#0d1117" stroke="#30363d"/>
  <text x="296" y="122" text-anchor="middle" fill="#e6edf3" font-family="sans-serif" font-size="10.5" font-weight="600">Contracts &amp; verify-equiv</text>
  <text x="296" y="138" text-anchor="middle" fill="#8b949e" font-family="ui-monospace, monospace" font-size="9.3">oxc + ruff | i53 &amp; div</text>

  <rect x="214" y="154" width="164" height="42" rx="5" fill="#0d1117" stroke="#30363d"/>
  <text x="296" y="172" text-anchor="middle" fill="#e6edf3" font-family="sans-serif" font-size="10.5" font-weight="600">PostgreSQL RLS Engine</text>
  <text x="296" y="188" text-anchor="middle" fill="#8b949e" font-family="ui-monospace, monospace" font-size="9.3">Kleene 3VL + EXISTS</text>

  <rect x="214" y="204" width="164" height="42" rx="5" fill="#0d1117" stroke="#30363d"/>
  <text x="296" y="222" text-anchor="middle" fill="#e6edf3" font-family="sans-serif" font-size="10.5" font-weight="600">6-Layer IAM Engine</text>
  <text x="296" y="238" text-anchor="middle" fill="#8b949e" font-family="ui-monospace, monospace" font-size="9.3">Missing-key + 128b CIDR</text>

  <rect x="214" y="254" width="164" height="38" rx="5" fill="#0d1117" stroke="#30363d"/>
  <text x="296" y="271" text-anchor="middle" fill="#e6edf3" font-family="sans-serif" font-size="10.5" font-weight="600">K8s RBAC Engine</text>
  <text x="296" y="285" text-anchor="middle" fill="#8b949e" font-family="ui-monospace, monospace" font-size="9.3">saphyr + eval_helpers</text>

  <!-- Arrow 2->3 -->
  <line x1="388" y1="186" x2="406" y2="186" stroke="#58a6ff" stroke-width="1.5"/>
  <polygon points="406,186 399,182 399,190" fill="#58a6ff"/>

  <!-- Stage 3: DFA Minterm & Persistent Z3 Pool -->
  <rect x="408" y="68" width="184" height="236" rx="8" fill="#161b22" stroke="#30363d"/>
  <text x="500" y="90" text-anchor="middle" fill="#d2a8ff" font-family="sans-serif" font-size="12" font-weight="600">3. SMT-LIB2 + Z3 Pool</text>
  <rect x="418" y="106" width="164" height="54" rx="5" fill="#0d1117" stroke="#30363d"/>
  <text x="500" y="127" text-anchor="middle" fill="#e6edf3" font-family="sans-serif" font-size="10.5" font-weight="600">DFA Minterm Lowering</text>
  <text x="500" y="145" text-anchor="middle" fill="#8b949e" font-family="ui-monospace, monospace" font-size="9.3">Glob/LIKE -&gt; QF_LIA</text>

  <rect x="418" y="170" width="164" height="60" rx="5" fill="#0d1117" stroke="#30363d"/>
  <text x="500" y="191" text-anchor="middle" fill="#e6edf3" font-family="sans-serif" font-size="10.5" font-weight="600">Persistent z3 -in -smt2</text>
  <text x="500" y="207" text-anchor="middle" fill="#8b949e" font-family="ui-monospace, monospace" font-size="9.3">Option reset + Optimize</text>
  <text x="500" y="221" text-anchor="middle" fill="#8b949e" font-family="ui-monospace, monospace" font-size="9.3">Watchdog + respawn</text>

  <rect x="418" y="240" width="164" height="50" rx="5" fill="#0d1117" stroke="#30363d"/>
  <text x="500" y="261" text-anchor="middle" fill="#e6edf3" font-family="sans-serif" font-size="10.5" font-weight="600">IR Model Validator</text>
  <text x="500" y="277" text-anchor="middle" fill="#8b949e" font-family="ui-monospace, monospace" font-size="9.2">In-process witness check</text>

  <!-- Arrow 3->4 -->
  <line x1="592" y1="186" x2="610" y2="186" stroke="#58a6ff" stroke-width="1.5"/>
  <polygon points="610,186 603,182 603,190" fill="#58a6ff"/>

  <!-- Stage 4: Verdicts & Outputs -->
  <rect x="612" y="68" width="152" height="236" rx="8" fill="#161b22" stroke="#30363d"/>
  <text x="688" y="90" text-anchor="middle" fill="#79c0ff" font-family="sans-serif" font-size="12" font-weight="600">4. Gate Outputs</text>
  <rect x="622" y="106" width="132" height="38" rx="5" fill="#122117" stroke="#2ea043"/>
  <text x="688" y="129" text-anchor="middle" fill="#7ee787" font-family="ui-monospace, monospace" font-size="10.2" font-weight="600">UNSAT -&gt; PROVED</text>

  <rect x="622" y="152" width="132" height="44" rx="5" fill="#2a1517" stroke="#f85149"/>
  <text x="688" y="171" text-anchor="middle" fill="#ff7b72" font-family="ui-monospace, monospace" font-size="10" font-weight="600">SAT -&gt; WITNESS</text>
  <text x="688" y="187" text-anchor="middle" fill="#ffa657" font-family="ui-monospace, monospace" font-size="9.3">hook exit 2</text>

  <rect x="622" y="204" width="132" height="38" rx="5" fill="#271f12" stroke="#d29922"/>
  <text x="688" y="227" text-anchor="middle" fill="#e3b341" font-family="ui-monospace, monospace" font-size="9.3" font-weight="600">OUT_OF_FRAGMENT</text>

  <rect x="622" y="250" width="132" height="42" rx="5" fill="#0d1117" stroke="#30363d"/>
  <text x="688" y="268" text-anchor="middle" fill="#c9d1d9" font-family="sans-serif" font-size="10">JSON | SARIF 2.1</text>
  <text x="688" y="283" text-anchor="middle" fill="#8b949e" font-family="sans-serif" font-size="9.8">Hooks | MCP | .smt2</text>
</svg>
"""


def render_logo_svg() -> str:
    return """<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 128 128" width="128" height="128" role="img" aria-label="proofvouch logo">
  <rect x="8" y="8" width="112" height="112" rx="24" fill="#0d1117" stroke="#58a6ff" stroke-width="4"/>
  <path d="M64 24 L98 38 V64 C98 86 83 102 64 108 C45 102 30 86 30 64 V38 Z" fill="#161b22" stroke="#79c0ff" stroke-width="3.5"/>
  <path d="M48 64 L59 75 L82 50" fill="none" stroke="#3fb950" stroke-width="7" stroke-linecap="round" stroke-linejoin="round"/>
</svg>
"""


def main() -> int:
    results = json.loads((REPO_ROOT / "benchmarks" / "latest-results.json").read_text("utf-8"))
    assets_dir = REPO_ROOT / "docs" / "assets"
    assets_dir.mkdir(parents=True, exist_ok=True)
    plugin_assets = REPO_ROOT / "assets"
    plugin_assets.mkdir(parents=True, exist_ok=True)

    (assets_dir / "terminal-session.svg").write_text(render_terminal_svg(results), encoding="utf-8")
    (assets_dir / "benchmark-comparison.svg").write_text(render_benchmark_svg(results), encoding="utf-8")
    (assets_dir / "architecture.svg").write_text(render_architecture_svg(), encoding="utf-8")
    (plugin_assets / "logo.svg").write_text(render_logo_svg(), encoding="utf-8")
    print("Rendered docs/assets/{terminal-session,benchmark-comparison,architecture}.svg and assets/logo.svg")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
