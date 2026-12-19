use std::fs;
use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};

use serde_json::{json, Value};

use crate::config::{PolicyMode, VerifyConfig};
use crate::domains::contracts::{detect_code_lang, grammar::ContractLang, verify_equiv_strs};
use crate::domains::iam::{verify_iam_diff_strs, verify_iam_str};
use crate::domains::rbac::{verify_rbac_diff_strs, verify_rbac_str};
use crate::domains::rls::{verify_sql_diff_strs, verify_sql_str};
use crate::domains::{verify_inline_auto, verify_workspace_or_path};
use crate::solver::bootstrap::resolve_or_bootstrap_z3;
use crate::solver::SolverPool;
use crate::version::VERSION;

/// Runs a newline-delimited JSON-RPC 2.0 MCP server over stdio.
/// All protocol frames are written exclusively to stdout.
pub fn run_stdio_server(base_cfg: VerifyConfig) -> i32 {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut out = io::BufWriter::new(stdout.lock());

    for line_res in stdin.lock().lines() {
        let Ok(line) = line_res else {
            break;
        };
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }

        let req: Value = match serde_json::from_str(trimmed) {
            Ok(v) => v,
            Err(err) => {
                let resp = json!({
                    "jsonrpc": "2.0",
                    "id": Value::Null,
                    "error": { "code": -32700, "message": format!("Parse error: {err}") }
                });
                let _ = write_frame(&mut out, &resp);
                continue;
            }
        };

        let id = req.get("id").cloned();
        let method = req.get("method").and_then(Value::as_str).unwrap_or("");
        let params = req.get("params").cloned().unwrap_or(Value::Null);

        if id.is_none() {
            continue;
        }
        let id = id.unwrap_or(Value::Null);

        let resp = match method {
            "initialize" => {
                let requested = params
                    .get("protocolVersion")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                let protocol_version = match requested {
                    "2025-11-25" | "2025-06-18" | "2025-03-26" | "2024-11-05" => requested,
                    _ => "2025-06-18",
                };
                json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {
                        "protocolVersion": protocol_version,
                        "capabilities": {
                            "tools": { "listChanged": false },
                            "resources": { "subscribe": false, "listChanged": false },
                            "prompts": { "listChanged": false }
                        },
                        "serverInfo": {
                            "name": "proofvouch",
                            "title": "proofvouch Z3 SMT Verification Gate",
                            "version": VERSION
                        },
                        "instructions": "100% local, offline Z3 SMT mathematical verification server requiring zero cloud accounts or network credentials. Proves TypeScript/JavaScript and Python pure-function contracts and refactor equivalence (`verify_equiv`, `verify_file`), PostgreSQL/Supabase Row-Level Security (`verify_rls`), static AWS IAM JSON policies (`verify_iam`), Kubernetes RBAC YAML manifests (`verify_rbac`), git working-tree regressions (`verify_diff`), and exports SMT-LIB2 proof scripts (`emit_smt2`)."
                    }
                })
            }
            "ping" => json!({ "jsonrpc": "2.0", "id": id, "result": {} }),
            "tools/list" => json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": { "tools": tool_definitions() }
            }),
            "tools/call" => handle_tool_call(id, &params, &base_cfg),
            "resources/list" => json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": { "resources": resource_definitions() }
            }),
            "resources/templates/list" => json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": { "resourceTemplates": [] }
            }),
            "resources/read" => handle_resource_read(id, &params, &base_cfg),
            "prompts/list" => json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": { "prompts": prompt_definitions() }
            }),
            "prompts/get" => handle_prompt_get(id, &params),
            _ => json!({
                "jsonrpc": "2.0",
                "id": id,
                "error": { "code": -32601, "message": format!("Method not found: {method}") }
            }),
        };

        if write_frame(&mut out, &resp).is_err() {
            break;
        }
    }
    0
}

fn write_frame<W: Write>(w: &mut W, val: &Value) -> io::Result<()> {
    serde_json::to_writer(&mut *w, val)?;
    w.write_all(b"\n")?;
    w.flush()
}

fn envelope_output_schema() -> Value {
    json!({
        "type": "object",
        "properties": {
            "tool": { "type": "string", "description": "Tool identifier ('proofvouch')." },
            "version": { "type": "string", "description": "Semantic version of proofvouch." },
            "status": {
                "type": "string",
                "enum": ["proved", "passthrough", "warn", "counterexample", "out_of_fragment", "error"],
                "description": "Mathematical verdict: 'proved' (UNSAT across all obligations), 'counterexample' (SAT concrete bug witness), 'out_of_fragment' (unsupported construct, never silently proved), 'warn', 'passthrough', or 'error'."
            },
            "summary": { "type": "string" },
            "obligations_total": { "type": "integer" },
            "obligations_proved": { "type": "integer" },
            "findings": {
                "type": "array",
                "items": {
                    "type": "object",
                    "properties": {
                        "id": { "type": "string" },
                        "domain": { "type": "string" },
                        "severity": { "type": "string", "enum": ["info", "warn", "high", "critical"] },
                        "title": { "type": "string" },
                        "span": { "type": "object" },
                        "witness": { "type": "object" },
                        "smt2_sha256": { "type": "string" },
                        "remediation": { "type": "string" }
                    },
                    "required": ["id", "domain", "severity", "title", "span", "remediation"]
                }
            },
            "obligations": {
                "type": "array",
                "items": { "type": "object" }
            }
        },
        "required": ["tool", "version", "status", "summary", "obligations_total", "obligations_proved"]
    })
}

fn read_only_annotations(title: &str) -> Value {
    json!({
        "title": title,
        "readOnlyHint": true,
        "destructiveHint": false,
        "idempotentHint": true,
        "openWorldHint": false
    })
}

fn tool_definitions() -> Value {
    let out_schema = envelope_output_schema();
    json!([
        {
            "name": "verify_file",
            "title": "Verify Source or Policy File With Z3",
            "description": "Automatically route a file path, directory, or inline snippet (.ts/.js/.py pure-function contracts, .sql PostgreSQL/Supabase RLS, .json AWS IAM, .yaml Kubernetes RBAC) through Z3 SMT verification locally and offline. Synthesizes minimal counterexample witnesses on violations.",
            "annotations": read_only_annotations("Verify Source or Policy File With Z3"),
            "inputSchema": {
                "type": "object",
                "additionalProperties": false,
                "properties": {
                    "path": { "type": "string", "description": "Path to file or directory to verify (or virtual filename such as 'pricing.ts' when `content` is supplied)." },
                    "content": { "type": "string", "description": "Optional inline file content to verify without reading disk." },
                    "policy": { "type": "string", "enum": ["strict", "balanced", "audit"], "default": "balanced" },
                    "offline": { "type": "boolean", "description": "Disable Z3 wheel auto-download and require cached or system z3." }
                },
                "required": ["path"]
            },
            "outputSchema": out_schema
        },
        {
            "name": "verify_diff",
            "title": "Verify Git Working-Tree Diff Equivalence & Non-Widening",
            "description": "Verify uncommitted git changes relative to HEAD: proves refactor equivalence on modified TypeScript/Python functions and proves zero privilege widening on modified PostgreSQL RLS, IAM JSON, and Kubernetes RBAC YAML files.",
            "annotations": read_only_annotations("Verify Git Working-Tree Diff Equivalence & Non-Widening"),
            "inputSchema": {
                "type": "object",
                "additionalProperties": false,
                "properties": {
                    "path": { "type": "string", "description": "Workspace directory or specific modified file path. Defaults to current working directory." },
                    "cwd": { "type": "string", "description": "Alias for `path` (workspace root directory)." },
                    "policy": { "type": "string", "enum": ["strict", "balanced", "audit"], "default": "balanced" }
                }
            },
            "outputSchema": out_schema
        },
        {
            "name": "verify_equiv",
            "title": "Prove Refactor Equivalence Between Pure Functions",
            "description": "Prove via Z3 whether two TypeScript/JavaScript or Python pure functions return identical outputs and exception behavior across all valid inputs (`UNSAT(old(x) != new(x))`), or synthesize a minimal diverging input.",
            "annotations": read_only_annotations("Prove Refactor Equivalence Between Pure Functions"),
            "inputSchema": {
                "type": "object",
                "additionalProperties": false,
                "properties": {
                    "language": { "type": "string", "enum": ["typescript", "ts", "js", "python", "py"], "description": "Source language ('typescript'/'ts'/'js' or 'python'/'py')." },
                    "baseline_code": { "type": "string", "description": "Original function source code (alias: `old_code`)." },
                    "refactored_code": { "type": "string", "description": "Refactored function source code (alias: `new_code`)." },
                    "old_code": { "type": "string", "description": "Alias for `baseline_code`." },
                    "new_code": { "type": "string", "description": "Alias for `refactored_code`." },
                    "function_name": { "type": "string", "description": "Optional target function name when multiple functions appear in the snippet." }
                },
                "required": ["language"]
            },
            "outputSchema": out_schema
        },
        {
            "name": "verify_rls",
            "title": "Verify PostgreSQL / Supabase Row-Level Security SQL",
            "description": "Replay local PostgreSQL/Supabase SQL schema and RLS policy statements offline and prove tenant isolation, anon isolation, Kleene 3-valued NULL bypass resistance, UPDATE WITH CHECK ownership preservation, and optional migration non-widening.",
            "annotations": read_only_annotations("Verify PostgreSQL / Supabase Row-Level Security SQL"),
            "inputSchema": {
                "type": "object",
                "additionalProperties": false,
                "properties": {
                    "sql": { "type": "string", "description": "Inline SQL DDL + CREATE POLICY migration text (omit if `path` is used)." },
                    "path": { "type": "string", "description": "Path to .sql file or migrations directory (omit if `sql` is used)." },
                    "baseline_sql": { "type": "string", "description": "Optional prior SQL schema/policies to check for privilege widening." },
                    "model_time_as_int": { "type": "boolean", "default": false }
                }
            },
            "outputSchema": out_schema
        },
        {
            "name": "verify_iam",
            "title": "Verify Static AWS IAM Policy JSON Offline",
            "description": "Verify an AWS IAM JSON policy or 6-layer evaluation bundle locally without an AWS account. Models negated missing-key semantics (`StringNotEquals`), `ForAllValues` empty-context bypasses, 128-bit IPv4/IPv6 CIDRs, 6-segment `ArnLike`, and optional diff privilege widening.",
            "annotations": read_only_annotations("Verify Static AWS IAM Policy JSON Offline"),
            "inputSchema": {
                "type": "object",
                "additionalProperties": false,
                "properties": {
                    "policy_json": { "type": "string", "description": "Inline IAM policy or bundle JSON (omit if `path` is used)." },
                    "json": { "type": "string", "description": "Alias for `policy_json`." },
                    "path": { "type": "string", "description": "Path to .json IAM policy or bundle file (omit if `policy_json` is used)." },
                    "baseline_json": { "type": "string", "description": "Optional baseline IAM policy JSON for privilege-widening proof." }
                }
            },
            "outputSchema": out_schema
        },
        {
            "name": "verify_rbac",
            "title": "Verify Static Kubernetes RBAC YAML Offline",
            "description": "Verify Kubernetes Role, ClusterRole, RoleBinding, and ClusterRoleBinding YAML locally with exact upstream `evaluation_helpers.go` parity (`pods/*`, `*/subresource`, `resourceNames` on `create`/`deletecollection`) across 10 privilege-escalation vectors.",
            "annotations": read_only_annotations("Verify Static Kubernetes RBAC YAML Offline"),
            "inputSchema": {
                "type": "object",
                "additionalProperties": false,
                "properties": {
                    "manifest_yaml": { "type": "string", "description": "Inline Kubernetes RBAC YAML manifest (omit if `path` is used)." },
                    "yaml": { "type": "string", "description": "Alias for `manifest_yaml`." },
                    "path": { "type": "string", "description": "Path to .yaml/.yml Kubernetes RBAC manifest (omit if `manifest_yaml` is used)." },
                    "baseline_yaml": { "type": "string", "description": "Optional baseline YAML manifest for privilege-widening proof." },
                    "complete_snapshot": { "type": "boolean", "default": false }
                }
            },
            "outputSchema": out_schema
        },
        {
            "name": "emit_smt2",
            "title": "Export Standalone SMT-LIB2 v2.6 Proof Obligations",
            "description": "Compile a target file or inline snippet into standalone SMT-LIB2 v2.6 proof scripts with SHA-256 digests so obligations can be independently audited in Z3 or cvc5.",
            "annotations": read_only_annotations("Export Standalone SMT-LIB2 v2.6 Proof Obligations"),
            "inputSchema": {
                "type": "object",
                "additionalProperties": false,
                "properties": {
                    "path": { "type": "string", "description": "File path (or virtual filename such as 'policy.sql' when `content` is supplied)." },
                    "content": { "type": "string", "description": "Optional inline source/policy content." },
                    "out_dir": { "type": "string", "description": "Optional output directory on disk where .smt2 files should be saved." }
                },
                "required": ["path"]
            }
        }
    ])
}

fn handle_tool_call(id: Value, params: &Value, base_cfg: &VerifyConfig) -> Value {
    let tool_name = params.get("name").and_then(Value::as_str).unwrap_or("");
    let args = params
        .get("arguments")
        .cloned()
        .unwrap_or_else(|| json!({}));

    let mut cfg = base_cfg.clone();
    if let Some(pstr) = args.get("policy").and_then(Value::as_str) {
        if let Some(pm) = PolicyMode::parse(pstr) {
            cfg.mode = pm;
        }
    }
    if let Some(mt) = args.get("model_time_as_int").and_then(Value::as_bool) {
        cfg.model_time_as_int = mt;
    }
    if let Some(cs) = args.get("complete_snapshot").and_then(Value::as_bool) {
        cfg.complete_snapshot = cs;
    }
    if let Some(off) = args.get("offline").and_then(Value::as_bool) {
        cfg.offline = off;
    }

    match tool_name {
        "verify_file" => {
            let Some(path_str) = args.get("path").and_then(Value::as_str) else {
                return mcp_tool_error(id, "Missing required argument 'path'");
            };
            let env = if let Some(inline) = args.get("content").and_then(Value::as_str) {
                verify_inline_auto(path_str, inline, None, &cfg)
            } else {
                verify_workspace_or_path(Path::new(path_str), false, &cfg)
            };
            mcp_envelope_response(id, &env)
        }
        "verify_diff" => {
            let target = args
                .get("path")
                .or_else(|| args.get("cwd"))
                .and_then(Value::as_str)
                .map(PathBuf::from)
                .unwrap_or_else(|| cfg.cwd.clone());
            let env = verify_workspace_or_path(&target, true, &cfg);
            mcp_envelope_response(id, &env)
        }
        "verify_equiv" => {
            let lang_str = args
                .get("language")
                .and_then(Value::as_str)
                .unwrap_or("typescript");
            let Some(old_code) = args
                .get("baseline_code")
                .or_else(|| args.get("old_code"))
                .and_then(Value::as_str)
            else {
                return mcp_tool_error(
                    id,
                    "Missing required argument 'baseline_code' (or 'old_code')",
                );
            };
            let Some(new_code) = args
                .get("refactored_code")
                .or_else(|| args.get("new_code"))
                .and_then(Value::as_str)
            else {
                return mcp_tool_error(
                    id,
                    "Missing required argument 'refactored_code' (or 'new_code')",
                );
            };
            let fn_name = args.get("function_name").and_then(Value::as_str);
            let (lang, label) =
                if lang_str.eq_ignore_ascii_case("python") || lang_str.eq_ignore_ascii_case("py") {
                    (ContractLang::Python, "snippet.py")
                } else {
                    (ContractLang::TypeScript, "snippet.ts")
                };
            let pool = match SolverPool::new(&cfg, 1) {
                Ok(p) => p,
                Err(e) => return mcp_tool_error(id, &e.to_string()),
            };
            let env =
                verify_equiv_strs(label, old_code, new_code, lang, false, fn_name, &pool, &cfg);
            mcp_envelope_response(id, &env)
        }
        "verify_rls" => {
            let pool = match SolverPool::new(&cfg, 1) {
                Ok(p) => p,
                Err(e) => return mcp_tool_error(id, &e.to_string()),
            };
            let env = if let Some(sql) = args.get("sql").and_then(Value::as_str) {
                if let Some(base_sql) = args.get("baseline_sql").and_then(Value::as_str) {
                    verify_sql_diff_strs("inline.sql", base_sql, sql, &pool, &cfg)
                } else {
                    verify_sql_str("inline.sql", sql, &pool, &cfg)
                }
            } else if let Some(pstr) = args.get("path").and_then(Value::as_str) {
                crate::domains::rls::verify_sql_path(Path::new(pstr), &pool, &cfg)
            } else {
                return mcp_tool_error(id, "Provide either 'sql' or 'path' to verify_rls");
            };
            mcp_envelope_response(id, &env)
        }
        "verify_iam" => {
            let pool = match SolverPool::new(&cfg, 1) {
                Ok(p) => p,
                Err(e) => return mcp_tool_error(id, &e.to_string()),
            };
            let env = if let Some(pjson) = args
                .get("policy_json")
                .or_else(|| args.get("json"))
                .and_then(Value::as_str)
            {
                if let Some(bjson) = args.get("baseline_json").and_then(Value::as_str) {
                    verify_iam_diff_strs("inline-iam.json", bjson, pjson, &pool, &cfg)
                } else {
                    verify_iam_str("inline-iam.json", pjson, &pool, &cfg)
                }
            } else if let Some(pstr) = args.get("path").and_then(Value::as_str) {
                crate::domains::iam::verify_iam_path(Path::new(pstr), &pool, &cfg)
            } else {
                return mcp_tool_error(id, "Provide either 'policy_json' or 'path' to verify_iam");
            };
            mcp_envelope_response(id, &env)
        }
        "verify_rbac" => {
            let pool = match SolverPool::new(&cfg, 1) {
                Ok(p) => p,
                Err(e) => return mcp_tool_error(id, &e.to_string()),
            };
            let env = if let Some(myaml) = args
                .get("manifest_yaml")
                .or_else(|| args.get("yaml"))
                .and_then(Value::as_str)
            {
                if let Some(byaml) = args.get("baseline_yaml").and_then(Value::as_str) {
                    verify_rbac_diff_strs("inline-rbac.yaml", byaml, myaml, &pool, &cfg)
                } else {
                    verify_rbac_str("inline-rbac.yaml", myaml, &pool, &cfg)
                }
            } else if let Some(pstr) = args.get("path").and_then(Value::as_str) {
                crate::domains::rbac::verify_rbac_path(Path::new(pstr), &pool, &cfg)
            } else {
                return mcp_tool_error(
                    id,
                    "Provide either 'manifest_yaml' or 'path' to verify_rbac",
                );
            };
            mcp_envelope_response(id, &env)
        }
        "emit_smt2" => {
            let Some(path_str) = args.get("path").and_then(Value::as_str) else {
                return mcp_tool_error(id, "Missing required argument 'path'");
            };
            let caller_out_dir = args
                .get("out_dir")
                .and_then(Value::as_str)
                .map(PathBuf::from);
            let out_dir = caller_out_dir.clone().unwrap_or_else(|| {
                std::env::temp_dir().join(format!(
                    "proofvouch-mcp-smt2-{}-{}",
                    std::process::id(),
                    detect_code_lang(path_str).is_some() as u8
                ))
            });
            if caller_out_dir.is_none() {
                let _ = fs::remove_dir_all(&out_dir);
            }
            let _ = fs::create_dir_all(&out_dir);
            cfg.emit_smt2_dir = Some(out_dir.clone());

            let env = if let Some(inline) = args.get("content").and_then(Value::as_str) {
                verify_inline_auto(path_str, inline, None, &cfg)
            } else {
                verify_workspace_or_path(Path::new(path_str), false, &cfg)
            };

            let mut scripts = Vec::new();
            if let Ok(entries) = fs::read_dir(&out_dir) {
                for e in entries.flatten() {
                    if let Ok(txt) = fs::read_to_string(e.path()) {
                        scripts.push(json!({
                            "filename": e.file_name().to_string_lossy(),
                            "smt2": txt
                        }));
                    }
                }
            }
            if caller_out_dir.is_none() {
                let _ = fs::remove_dir_all(&out_dir);
            }

            let payload = json!({
                "status": env.status,
                "summary": env.summary,
                "scripts": scripts
            });
            let pretty = serde_json::to_string_pretty(&payload).unwrap_or_default();
            json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {
                    "content": [{ "type": "text", "text": pretty }],
                    "structuredContent": payload,
                    "isError": false
                }
            })
        }
        other => json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": { "code": -32602, "message": format!("Unknown tool: {other}") }
        }),
    }
}

fn mcp_envelope_response(id: Value, env: &crate::output::VerificationEnvelope) -> Value {
    let val = serde_json::to_value(env).unwrap_or_else(|_| json!({}));
    let text = serde_json::to_string_pretty(&val).unwrap_or_default();
    let is_err = env.status == crate::output::ProofStatus::Error;
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": {
            "content": [{ "type": "text", "text": text }],
            "structuredContent": val,
            "isError": is_err
        }
    })
}

fn mcp_tool_error(id: Value, msg: &str) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": {
            "content": [{ "type": "text", "text": msg }],
            "isError": true
        }
    })
}

fn resource_definitions() -> Value {
    json!([
        {
            "uri": "proofvouch://solver/status",
            "name": "Local Z3 Solver Status",
            "description": "Resolved local Z3 binary path, version, resolution tier, and cache directory.",
            "mimeType": "application/json"
        },
        {
            "uri": "proofvouch://config/effective",
            "name": "Effective Verification Policy",
            "description": "Active .proofvouch.toml settings (mode, timeouts, rlimit, ts_int_model).",
            "mimeType": "application/json"
        }
    ])
}

fn handle_resource_read(id: Value, params: &Value, cfg: &VerifyConfig) -> Value {
    let uri = params.get("uri").and_then(Value::as_str).unwrap_or("");
    let body = match uri {
        "proofvouch://solver/status" => match resolve_or_bootstrap_z3(cfg) {
            Ok(res) => json!({
                "ok": true,
                "binary_path": res.binary_path,
                "version": res.version,
                "tier": res.tier
            }),
            Err(e) => json!({
                "ok": false,
                "code": e.code,
                "message": e.message
            }),
        },
        "proofvouch://config/effective" => json!({
            "mode": cfg.mode.as_str(),
            "timeout_ms": cfg.timeout_ms,
            "optimize_timeout_ms": cfg.optimize_timeout_ms,
            "rlimit": cfg.rlimit,
            "offline": cfg.offline,
            "ts_int_model": cfg.ts_int_model.as_str(),
            "model_time_as_int": cfg.model_time_as_int,
            "complete_snapshot": cfg.complete_snapshot
        }),
        _ => {
            return json!({
                "jsonrpc": "2.0",
                "id": id,
                "error": { "code": -32602, "message": format!("Unknown resource URI: {uri}") }
            });
        }
    };
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": {
            "contents": [{
                "uri": uri,
                "mimeType": "application/json",
                "text": serde_json::to_string_pretty(&body).unwrap_or_default()
            }]
        }
    })
}

fn prompt_definitions() -> Value {
    json!([
        {
            "name": "remediate_counterexample",
            "description": "Guided remediation workflow when proofvouch synthesizes a Z3 counterexample on TypeScript/Python code, PostgreSQL RLS, IAM JSON, or Kubernetes RBAC.",
            "arguments": [
                {
                    "name": "finding_id",
                    "description": "Rule ID returned by proofvouch (e.g. CODE_POSTCONDITION_VIOLATION, RLS_NULL_BYPASS, IAM_NEGATED_CONDITION_MISSING_KEY_BYPASS, K8S_PRIVESC_POD_EXEC_ATTACH).",
                    "required": true
                },
                {
                    "name": "witness_json",
                    "description": "JSON witness counterexample synthesized by Z3.",
                    "required": false
                }
            ]
        }
    ])
}

fn handle_prompt_get(id: Value, params: &Value) -> Value {
    let name = params.get("name").and_then(Value::as_str).unwrap_or("");
    if name != "remediate_counterexample" {
        return json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": { "code": -32602, "message": format!("Unknown prompt: {name}") }
        });
    }
    let args = params
        .get("arguments")
        .cloned()
        .unwrap_or_else(|| json!({}));
    let fid = args
        .get("finding_id")
        .and_then(Value::as_str)
        .unwrap_or("UNKNOWN_FINDING");
    let witness = args
        .get("witness_json")
        .and_then(Value::as_str)
        .unwrap_or("{}");
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": {
            "description": format!("Remediation guidance for {fid}"),
            "messages": [
                {
                    "role": "user",
                    "content": {
                        "type": "text",
                        "text": format!(
                            "proofvouch blocked a change with Z3 finding `{fid}` and concrete witness `{witness}`. Fix the underlying code or policy so the mathematical obligation proves UNSAT, then re-run `verify_file` or `verify_diff` to confirm `status: \"proved\"`. Never weaken security invariants or delete contract annotations to silence a counterexample."
                        )
                    }
                }
            ]
        }
    })
}
