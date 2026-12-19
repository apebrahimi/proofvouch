use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

use serde_json::json;

use proofvouch::config::{PolicyMode, TsIntModel, VerifyConfig};
use proofvouch::domains::contracts::{detect_code_lang, grammar::ContractLang, verify_equiv_strs};
use proofvouch::domains::iam::{verify_iam_diff_strs, verify_iam_path};
use proofvouch::domains::rbac::{verify_rbac_diff_strs, verify_rbac_path};
use proofvouch::domains::rls::{verify_sql_diff_strs, verify_sql_path};
use proofvouch::domains::verify_workspace_or_path;
use proofvouch::hook::{evaluate_hook_stdin, HookFormat};
use proofvouch::mcp::run_stdio_server;
use proofvouch::output::sarif::render_sarif;
use proofvouch::output::text::render_text;
use proofvouch::output::VerificationEnvelope;
use proofvouch::solver::bootstrap::{
    current_wheel_spec, install_pinned_wheel, resolve_or_bootstrap_z3,
};
use proofvouch::solver::SolverPool;
use proofvouch::version::VERSION;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OutputFormat {
    Text,
    Json,
    Sarif,
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let code = run_cli(&args);
    std::process::exit(code);
}

fn run_cli(args: &[String]) -> i32 {
    if args.is_empty() || args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
        print_usage();
        return 0;
    }
    if args[0] == "-V" || args[0] == "--version" || args[0] == "version" {
        println!("proofvouch {VERSION}");
        return 0;
    }

    // Extract global options from `args[1..]` while preserving positional arguments
    let subcmd = args[0].as_str();
    let mut cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    for i in 1..args.len() {
        if args[i] == "--cwd" && i + 1 < args.len() {
            cwd = PathBuf::from(&args[i + 1]);
        }
    }

    let mut cfg = match VerifyConfig::load_from_workspace(&cwd) {
        Ok(c) => c,
        Err(err) => {
            eprintln!("[proofvouch] ERROR: {err}");
            return 2;
        }
    };

    let mut out_fmt = OutputFormat::Text;
    let mut diff_only = false;
    let mut install_solver = false;
    let mut hook_format = HookFormat::Claude;
    let mut target_fn: Option<String> = None;
    let mut baseline_path: Option<PathBuf> = None;
    let mut positionals: Vec<String> = Vec::new();

    let mut i = 1usize;
    while i < args.len() {
        match args[i].as_str() {
            "--json" => out_fmt = OutputFormat::Json,
            "--sarif" => out_fmt = OutputFormat::Sarif,
            "--diff" => diff_only = true,
            "--offline" => cfg.offline = true,
            "--install-solver" => install_solver = true,
            "--cross-check" => cfg.cross_check = true,
            "--hook-mode" => cfg.hook_mode = true,
            "--model-time-as-int" => cfg.model_time_as_int = true,
            "--complete-snapshot" => cfg.complete_snapshot = true,
            "--policy" if i + 1 < args.len() => {
                i += 1;
                let Some(pm) = PolicyMode::parse(&args[i]) else {
                    eprintln!("[proofvouch] ERROR: invalid --policy '{}' (expected strict|balanced|audit)", args[i]);
                    return 2;
                };
                cfg.mode = pm;
            }
            "--ts-int-model" if i + 1 < args.len() => {
                i += 1;
                let Some(tm) = TsIntModel::parse(&args[i]) else {
                    eprintln!(
                        "[proofvouch] ERROR: invalid --ts-int-model '{}' (expected i53|unbounded)",
                        args[i]
                    );
                    return 2;
                };
                cfg.ts_int_model = tm;
            }
            "--timeout-ms" if i + 1 < args.len() => {
                i += 1;
                let Ok(ms) = args[i].parse::<u64>() else {
                    eprintln!("[proofvouch] ERROR: invalid --timeout-ms '{}'", args[i]);
                    return 2;
                };
                cfg.timeout_ms = ms;
            }
            "--rlimit" if i + 1 < args.len() => {
                i += 1;
                let Ok(rl) = args[i].parse::<u64>() else {
                    eprintln!("[proofvouch] ERROR: invalid --rlimit '{}'", args[i]);
                    return 2;
                };
                cfg.rlimit = rl;
            }
            "--z3-bin" if i + 1 < args.len() => {
                i += 1;
                cfg.z3_bin = Some(PathBuf::from(&args[i]));
            }
            "--cvc5-bin" if i + 1 < args.len() => {
                i += 1;
                cfg.cvc5_bin = Some(PathBuf::from(&args[i]));
            }
            "--cache-dir" if i + 1 < args.len() => {
                i += 1;
                cfg.cache_dir = Some(PathBuf::from(&args[i]));
            }
            "--cwd" if i + 1 < args.len() => {
                i += 1;
                cfg.cwd = PathBuf::from(&args[i]);
            }
            "--emit-smt2" if i + 1 < args.len() => {
                i += 1;
                cfg.emit_smt2_dir = Some(PathBuf::from(&args[i]));
            }
            "--format" if i + 1 < args.len() => {
                i += 1;
                let raw_f = args[i].as_str();
                match raw_f {
                    "json" => out_fmt = OutputFormat::Json,
                    "sarif" => out_fmt = OutputFormat::Sarif,
                    "text" => out_fmt = OutputFormat::Text,
                    _ => hook_format = HookFormat::parse(raw_f),
                }
            }
            "--function" | "--fn" if i + 1 < args.len() => {
                i += 1;
                target_fn = Some(args[i].clone());
            }
            "--baseline" if i + 1 < args.len() => {
                i += 1;
                baseline_path = Some(PathBuf::from(&args[i]));
            }
            "-h" | "--help" => {
                print_usage();
                return 0;
            }
            other if other.starts_with('-') => {
                eprintln!("[proofvouch] ERROR: unrecognized flag '{other}'");
                return 2;
            }
            pos => positionals.push(pos.to_string()),
        }
        i += 1;
    }

    match subcmd {
        "mcp" => run_stdio_server(cfg),
        "hook" => {
            let mut stdin_buf = String::new();
            if let Err(e) = std::io::stdin().read_to_string(&mut stdin_buf) {
                eprintln!("BLOCKED [proofvouch ERROR]: failed reading hook stdin: {e}");
                return 2;
            }
            let (rc, out_opt, err_opt) = evaluate_hook_stdin(&stdin_buf, hook_format, &cfg);
            if let Some(o) = out_opt {
                println!("{o}");
            }
            if let Some(e) = err_opt {
                eprintln!("{e}");
            }
            rc
        }
        "doctor" => {
            if install_solver {
                return run_solver_install(&cfg, out_fmt);
            }
            run_doctor(&cfg, out_fmt)
        }
        "solver" => {
            let action = positionals.first().map(String::as_str).unwrap_or("status");
            match action {
                "status" => run_doctor(&cfg, out_fmt),
                "install" => run_solver_install(&cfg, out_fmt),
                other => {
                    eprintln!("[proofvouch] ERROR: unknown solver subcommand '{other}' (expected status|install)");
                    2
                }
            }
        }
        "emit-smt2" => {
            if positionals.len() < 2 && cfg.emit_smt2_dir.is_none() {
                eprintln!("Usage: proofvouch emit-smt2 <path> <out_dir>");
                return 2;
            }
            let target = resolve_rel(&cfg.cwd, &positionals[0]);
            if positionals.len() >= 2 {
                cfg.emit_smt2_dir = Some(resolve_rel(&cfg.cwd, &positionals[1]));
            }
            let env = verify_workspace_or_path(&target, diff_only, &cfg);
            emit_and_exit(&env, out_fmt, &cfg)
        }
        "verify" | "scan" | "check" => {
            let target = positionals
                .first()
                .map(|p| resolve_rel(&cfg.cwd, p))
                .unwrap_or_else(|| cfg.cwd.clone());
            let env = verify_workspace_or_path(&target, diff_only, &cfg);
            emit_and_exit(&env, out_fmt, &cfg)
        }
        "verify-equiv" => {
            if positionals.len() < 2 {
                eprintln!("Usage: proofvouch verify-equiv <baseline_file> <refactored_file> [--function <name>]");
                return 2;
            }
            let old_p = resolve_rel(&cfg.cwd, &positionals[0]);
            let new_p = resolve_rel(&cfg.cwd, &positionals[1]);
            let env = run_verify_equiv_files(&old_p, &new_p, target_fn.as_deref(), &cfg);
            emit_and_exit(&env, out_fmt, &cfg)
        }
        "verify-rls" => {
            let Some(p_arg) = positionals.first() else {
                eprintln!("Usage: proofvouch verify-rls <sql_file_or_dir> [--baseline <old_sql>]");
                return 2;
            };
            let target = resolve_rel(&cfg.cwd, p_arg);
            let env = match SolverPool::new(&cfg, 1) {
                Ok(pool) => {
                    if let Some(base_p) = baseline_path {
                        let bp = resolve_rel(&cfg.cwd, &base_p.display().to_string());
                        match (fs::read_to_string(&bp), fs::read_to_string(&target)) {
                            (Ok(osql), Ok(nsql)) => verify_sql_diff_strs(
                                &target.display().to_string(),
                                &osql,
                                &nsql,
                                &pool,
                                &cfg,
                            ),
                            (Err(e), _) | (_, Err(e)) => VerificationEnvelope::error(
                                "IO_READ_ERROR",
                                &target.display().to_string(),
                                &format!("Failed reading SQL input: {e}"),
                                "Ensure both SQL files exist and are valid UTF-8.",
                            ),
                        }
                    } else {
                        verify_sql_path(&target, &pool, &cfg)
                    }
                }
                Err(e) => VerificationEnvelope::error(
                    e.code,
                    &target.display().to_string(),
                    &e.message,
                    "Install `z3` or run `proofvouch solver install`.",
                ),
            };
            emit_and_exit(&env, out_fmt, &cfg)
        }
        "verify-iam" => {
            let Some(p_arg) = positionals.first() else {
                eprintln!("Usage: proofvouch verify-iam <policy.json> [--baseline <old.json>]");
                return 2;
            };
            let target = resolve_rel(&cfg.cwd, p_arg);
            let env = match SolverPool::new(&cfg, 1) {
                Ok(pool) => {
                    if let Some(base_p) = baseline_path {
                        let bp = resolve_rel(&cfg.cwd, &base_p.display().to_string());
                        match (fs::read_to_string(&bp), fs::read_to_string(&target)) {
                            (Ok(oj), Ok(nj)) => verify_iam_diff_strs(
                                &target.display().to_string(),
                                &oj,
                                &nj,
                                &pool,
                                &cfg,
                            ),
                            (Err(e), _) | (_, Err(e)) => VerificationEnvelope::error(
                                "IO_READ_ERROR",
                                &target.display().to_string(),
                                &format!("Failed reading IAM JSON: {e}"),
                                "Ensure both JSON files exist.",
                            ),
                        }
                    } else {
                        verify_iam_path(&target, &pool, &cfg)
                    }
                }
                Err(e) => VerificationEnvelope::error(
                    e.code,
                    &target.display().to_string(),
                    &e.message,
                    "Install `z3` or run `proofvouch solver install`.",
                ),
            };
            emit_and_exit(&env, out_fmt, &cfg)
        }
        "verify-rbac" => {
            let Some(p_arg) = positionals.first() else {
                eprintln!("Usage: proofvouch verify-rbac <rbac.yaml> [--baseline <old.yaml>]");
                return 2;
            };
            let target = resolve_rel(&cfg.cwd, p_arg);
            let env = match SolverPool::new(&cfg, 1) {
                Ok(pool) => {
                    if let Some(base_p) = baseline_path {
                        let bp = resolve_rel(&cfg.cwd, &base_p.display().to_string());
                        match (fs::read_to_string(&bp), fs::read_to_string(&target)) {
                            (Ok(oy), Ok(ny)) => verify_rbac_diff_strs(
                                &target.display().to_string(),
                                &oy,
                                &ny,
                                &pool,
                                &cfg,
                            ),
                            (Err(e), _) | (_, Err(e)) => VerificationEnvelope::error(
                                "IO_READ_ERROR",
                                &target.display().to_string(),
                                &format!("Failed reading RBAC YAML: {e}"),
                                "Ensure both YAML files exist.",
                            ),
                        }
                    } else {
                        verify_rbac_path(&target, &pool, &cfg)
                    }
                }
                Err(e) => VerificationEnvelope::error(
                    e.code,
                    &target.display().to_string(),
                    &e.message,
                    "Install `z3` or run `proofvouch solver install`.",
                ),
            };
            emit_and_exit(&env, out_fmt, &cfg)
        }
        other => {
            eprintln!("[proofvouch] ERROR: unknown command '{other}'. Run `proofvouch --help`.");
            2
        }
    }
}

fn resolve_rel(cwd: &Path, raw: &str) -> PathBuf {
    let p = Path::new(raw);
    if p.is_absolute() {
        p.to_path_buf()
    } else {
        cwd.join(p)
    }
}

fn run_verify_equiv_files(
    old_p: &Path,
    new_p: &Path,
    target_fn: Option<&str>,
    cfg: &VerifyConfig,
) -> VerificationEnvelope {
    let label = new_p.display().to_string();
    let (lang, is_tsx) = detect_code_lang(&label)
        .or_else(|| detect_code_lang(&old_p.display().to_string()))
        .unwrap_or((ContractLang::TypeScript, false));

    let old_src = match fs::read_to_string(old_p) {
        Ok(s) => s,
        Err(e) => {
            return VerificationEnvelope::error(
                "IO_READ_ERROR",
                &old_p.display().to_string(),
                &format!("Failed reading baseline file: {e}"),
                "Ensure baseline file exists and is readable UTF-8.",
            )
        }
    };
    let new_src = match fs::read_to_string(new_p) {
        Ok(s) => s,
        Err(e) => {
            return VerificationEnvelope::error(
                "IO_READ_ERROR",
                &label,
                &format!("Failed reading refactored file: {e}"),
                "Ensure refactored file exists and is readable UTF-8.",
            )
        }
    };

    let pool = match SolverPool::new(cfg, 1) {
        Ok(p) => p,
        Err(e) => {
            return VerificationEnvelope::error(
                e.code,
                &label,
                &e.message,
                "Install `z3` or run `proofvouch solver install`.",
            )
        }
    };

    verify_equiv_strs(
        &label, &old_src, &new_src, lang, is_tsx, target_fn, &pool, cfg,
    )
}

fn run_solver_install(cfg: &VerifyConfig, out_fmt: OutputFormat) -> i32 {
    if cfg.offline {
        eprintln!("[proofvouch] ERROR: cannot install Z3 wheel while --offline is active");
        return 2;
    }
    let spec = match current_wheel_spec() {
        Ok(s) => s,
        Err(e) => {
            eprintln!("[proofvouch] ERROR: {e}");
            return 2;
        }
    };
    match install_pinned_wheel(cfg, spec) {
        Ok(res) => {
            if out_fmt == OutputFormat::Json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "status": "installed",
                        "binary_path": res.binary_path,
                        "version": res.version,
                        "tier": res.tier
                    }))
                    .unwrap_or_default()
                );
            } else {
                println!(
                    "[proofvouch] Bootstrapped SHA-256 verified Z3 {} at {}",
                    res.version,
                    res.binary_path.display()
                );
            }
            0
        }
        Err(e) => {
            eprintln!("[proofvouch] ERROR: {e}");
            2
        }
    }
}

fn run_doctor(cfg: &VerifyConfig, out_fmt: OutputFormat) -> i32 {
    let solver_res = resolve_or_bootstrap_z3(cfg);
    match solver_res {
        Ok(res) => {
            if out_fmt == OutputFormat::Json {
                let doc = json!({
                    "tool": "proofvouch",
                    "version": VERSION,
                    "status": "ok",
                    "offline_execution": true,
                    "cloud_accounts_required": false,
                    "z3": {
                        "binary_path": res.binary_path,
                        "version": res.version,
                        "resolution_tier": res.tier
                    },
                    "policy": {
                        "mode": cfg.mode.as_str(),
                        "timeout_ms": cfg.timeout_ms,
                        "optimize_timeout_ms": cfg.optimize_timeout_ms,
                        "rlimit": cfg.rlimit,
                        "ts_int_model": cfg.ts_int_model.as_str(),
                        "offline": cfg.offline
                    },
                    "cache_dir": cfg.effective_cache_dir()
                });
                println!("{}", serde_json::to_string_pretty(&doc).unwrap_or_default());
            } else {
                println!("[proofvouch] doctor: OK (v{VERSION}, 100% local offline execution)");
                println!(
                    "  z3 solver   : {} (v{}, {})",
                    res.binary_path.display(),
                    res.version,
                    res.tier
                );
                println!(
                    "  policy      : mode={}, timeout={}ms, optimize_timeout={}ms, rlimit={}, ts_int_model={}",
                    cfg.mode.as_str(),
                    cfg.timeout_ms,
                    cfg.optimize_timeout_ms,
                    cfg.rlimit,
                    cfg.ts_int_model.as_str()
                );
                println!("  workspace   : {}", cfg.cwd.display());
                println!("  cache dir   : {}", cfg.effective_cache_dir().display());
            }
            0
        }
        Err(err) => {
            if out_fmt == OutputFormat::Json {
                let doc = json!({
                    "tool": "proofvouch",
                    "version": VERSION,
                    "status": "error",
                    "code": err.code,
                    "message": err.message
                });
                println!("{}", serde_json::to_string_pretty(&doc).unwrap_or_default());
            } else {
                eprintln!("[proofvouch] doctor ERROR ({}): {}", err.code, err.message);
            }
            2
        }
    }
}

fn emit_and_exit(env: &VerificationEnvelope, fmt: OutputFormat, cfg: &VerifyConfig) -> i32 {
    let code = env.status.exit_code(cfg.mode, cfg.hook_mode);
    match fmt {
        OutputFormat::Json => {
            println!(
                "{}",
                serde_json::to_string_pretty(env).unwrap_or_else(|_| "{}".to_string())
            );
        }
        OutputFormat::Sarif => {
            println!("{}", render_sarif(env));
        }
        OutputFormat::Text => {
            let rendered = render_text(env);
            if code != 0 && cfg.hook_mode {
                eprintln!("{rendered}");
            } else {
                println!("{rendered}");
            }
        }
    }
    code
}

fn print_usage() {
    println!(
        "\
proofvouch {VERSION}
Local offline Z3 SMT mathematical verification gate for TypeScript/Python contracts,
PostgreSQL/Supabase RLS, AWS IAM JSON, and Kubernetes RBAC YAML.
Requires zero cloud accounts, zero database server, and zero network credentials.

USAGE:
    proofvouch <COMMAND> [OPTIONS]

COMMANDS:
    verify [path]                       Verify file or directory (.ts/.js/.py, .sql, .json, .yaml)
    verify-equiv <old_file> <new_file>  Prove refactor equivalence between TypeScript/Python functions
    verify-rls <sql_path>               Prove PostgreSQL/Supabase RLS tenant & NULL isolation
    verify-iam <policy.json>            Prove 6-layer AWS IAM policy safety offline
    verify-rbac <manifest.yaml>         Prove Kubernetes RBAC privilege-escalation safety offline
    hook                                Evaluate Claude Code / Cursor / Antigravity hook stdin JSON
    doctor                              Check local Z3 solver binary, policy, and cache state
    solver <status|install>             Inspect or bootstrap SHA-256-verified Z3 5.5.0 binary
    mcp                                 Run newline-delimited JSON-RPC 2.0 MCP server over stdio

OPTIONS:
    --diff                              Verify uncommitted git HEAD changes (equivalence & non-widening)
    --baseline <path>                   Compare against explicit baseline file for diff proofs
    --function <name>                   Target a specific function name in verify-equiv
    --policy <strict|balanced|audit>    Enforcement mode (default: balanced)
    --json                              Output structured JSON verification envelope
    --sarif                             Output SARIF 2.1.0 report with exact regions and witnesses
    --hook-mode                         Exit with code 2 on violations or fail-closed errors
    --format <claude|cursor|antigravity> Hook wire format for `proofvouch hook`
    --offline                           Disable Z3 wheel auto-download (fail-closed if Z3 missing)
    --cross-check                       Cross-check Z3 UNSAT proofs against local cvc5 solver
    --emit-smt2 <dir>                   Write standalone SHA-256-named .smt2 proof scripts to <dir>
    --ts-int-model <i53|unbounded>      TypeScript integer model (default: i53 safe-integer bounds)
    --model-time-as-int                 Model SQL timestamps/now() as symbolic integers in RLS
    --complete-snapshot                 Expand ClusterRole aggregationRule selectors across input YAML
    --timeout-ms <ms>                   Per-obligation Z3 check-sat timeout (default: 2000)
    --rlimit <N>                        Deterministic Z3 resource limit (default: 1500000)
    --z3-bin <path>                     Explicit Z3 binary path (or $PROOFVOUCH_Z3_BIN)
    -V, --version                       Print version
    -h, --help                          Print help"
    );
}
