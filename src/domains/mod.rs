pub mod contracts;
pub mod iam;
pub mod rbac;
pub mod rls;

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::config::VerifyConfig;
use crate::domains::contracts::{
    detect_code_lang, verify_contracts_str, verify_equiv_strs_with_mode,
};
use crate::domains::iam::{verify_iam_diff_strs, verify_iam_str};
use crate::domains::rbac::{verify_rbac_diff_strs, verify_rbac_str};
use crate::domains::rls::{verify_sql_diff_strs, verify_sql_path, verify_sql_str};
use crate::output::{Finding, ObligationReport, ProofStatus, VerificationEnvelope};
use crate::solver::SolverPool;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RouteTarget {
    Contracts(crate::domains::contracts::grammar::ContractLang, bool),
    RlsSql,
    IamJson,
    RbacYaml,
    Unsupported,
}

/// Fast-path extension + lightweight lexical pre-filter (`< 1ms`, zero Z3 spawn).
pub fn classify_target(filename: &str, content: &str) -> RouteTarget {
    if let Some((lang, is_tsx)) = detect_code_lang(filename) {
        // Fast lexical check: has contract annotations OR arithmetic/branching function keywords
        let has_fn = match lang {
            crate::domains::contracts::grammar::ContractLang::TypeScript => {
                content.contains("function ") || content.contains("=>")
            }
            crate::domains::contracts::grammar::ContractLang::Python => content.contains("def "),
        };
        if !has_fn
            && !content.contains("@requires")
            && !content.contains("@ensures")
            && !content.contains("@invariant")
        {
            return RouteTarget::Unsupported;
        }
        return RouteTarget::Contracts(lang, is_tsx);
    }

    let low = filename.to_ascii_lowercase();
    if low.ends_with(".sql") {
        let up = content.to_ascii_uppercase();
        if up.contains("POLICY")
            || up.contains("ROW LEVEL SECURITY")
            || up.contains("CREATE TABLE")
            || up.contains("ALTER TABLE")
            || up.contains("CREATE VIEW")
            || up.contains("CREATE OR REPLACE VIEW")
            || up.contains("CREATE MATERIALIZED VIEW")
            || up.contains("CREATE FUNCTION")
            || up.contains("CREATE OR REPLACE FUNCTION")
            || up.contains("GRANT ")
            || up.contains("REVOKE ")
            || up.contains("DO ")
            || up.contains("DO\n")
            || up.contains("DO\r")
            || up.contains("DO\t")
            || up.contains("DO$")
        {
            return RouteTarget::RlsSql;
        }
        return RouteTarget::Unsupported;
    }

    if low.ends_with(".json") {
        if content.contains("\"Statement\"")
            || content.contains("\"identity_policies\"")
            || content.contains("\"resource_policy\"")
            || content.contains("\"permissions_boundary\"")
            || content.contains("\"session_policy\"")
            || content.contains("\"scp_policies\"")
            || content.contains("\"rcp_policies\"")
            || content.contains("\"vpce_policy\"")
            || content.contains("\"planned_values\"")
            || content.contains("\"resource_changes\"")
            || content.contains("\"AWSTemplateFormatVersion\"")
            || content.contains("\"AWS::IAM::")
            || content.contains("\"AWS::S3::BucketPolicy\"")
            || content.contains("\"AWS::SQS::QueuePolicy\"")
            || content.contains("\"AWS::SNS::TopicPolicy\"")
            || content.contains("\"AWS::KMS::Key\"")
            || content.contains("\"AWS::Organizations::Policy\"")
        {
            return RouteTarget::IamJson;
        }
        return RouteTarget::Unsupported;
    }

    if low.ends_with(".yaml") || low.ends_with(".yml") {
        if content.contains("rbac.authorization.k8s.io")
            || content.contains("kind: Role")
            || content.contains("kind: ClusterRole")
            || content.contains("kind: RoleBinding")
            || content.contains("kind: ClusterRoleBinding")
        {
            return RouteTarget::RbacYaml;
        }
        return RouteTarget::Unsupported;
    }

    RouteTarget::Unsupported
}

pub fn has_supported_extension(path: &Path) -> bool {
    let Some(ext) = path.extension().and_then(|s| s.to_str()) else {
        return false;
    };
    matches!(
        ext.to_ascii_lowercase().as_str(),
        "ts" | "tsx"
            | "js"
            | "jsx"
            | "mts"
            | "mjs"
            | "cts"
            | "cjs"
            | "py"
            | "sql"
            | "json"
            | "yaml"
            | "yml"
    )
}

/// Verifies an inline content buffer without spawning Z3 if `classify_target` sees no targets.
pub fn verify_inline_auto(
    file_label: &str,
    content: &str,
    baseline_opt: Option<&str>,
    cfg: &VerifyConfig,
) -> VerificationEnvelope {
    let mut route = classify_target(file_label, content);
    if route == RouteTarget::Unsupported {
        if let Some(base) = baseline_opt {
            route = classify_target(file_label, base);
        }
    }
    if route == RouteTarget::Unsupported {
        return VerificationEnvelope::passthrough(
            "No verifiable contract or policy targets in file.",
        );
    }

    let pool = match SolverPool::new(cfg, 1) {
        Ok(p) => p,
        Err(err) => {
            return VerificationEnvelope::error(
                err.code,
                file_label,
                &err.message,
                "Install `z3` (`brew install z3` / `apt-get install z3`) or run `proofvouch solver install`.",
            );
        }
    };

    verify_routed_with_pool(route, file_label, content, baseline_opt, &pool, cfg)
}

pub fn verify_routed_with_pool(
    route: RouteTarget,
    file_label: &str,
    content: &str,
    baseline_opt: Option<&str>,
    pool: &SolverPool,
    cfg: &VerifyConfig,
) -> VerificationEnvelope {
    match (route, baseline_opt) {
        (RouteTarget::Contracts(lang, is_tsx), Some(old_src)) => {
            let mut c_env = verify_contracts_str(file_label, content, lang, is_tsx, pool, cfg);
            let eq_env = verify_equiv_strs_with_mode(
                file_label, old_src, content, lang, is_tsx, None, false, pool, cfg,
            );
            if c_env.status == ProofStatus::Passthrough && eq_env.status == ProofStatus::Passthrough
            {
                return VerificationEnvelope::passthrough(
                    "No verifiable contract or pure equivalence obligations found in source file.",
                );
            }
            c_env.findings.extend(eq_env.findings);
            c_env.obligations.extend(eq_env.obligations);
            VerificationEnvelope::from_parts(c_env.findings, c_env.obligations)
        }
        (RouteTarget::Contracts(lang, is_tsx), None) => {
            verify_contracts_str(file_label, content, lang, is_tsx, pool, cfg)
        }
        (RouteTarget::RlsSql, Some(old_sql)) => {
            verify_sql_diff_strs(file_label, old_sql, content, pool, cfg)
        }
        (RouteTarget::RlsSql, None) => verify_sql_str(file_label, content, pool, cfg),
        (RouteTarget::IamJson, Some(old_json)) => {
            verify_iam_diff_strs(file_label, old_json, content, pool, cfg)
        }
        (RouteTarget::IamJson, None) => verify_iam_str(file_label, content, pool, cfg),
        (RouteTarget::RbacYaml, Some(old_yaml)) => {
            verify_rbac_diff_strs(file_label, old_yaml, content, pool, cfg)
        }
        (RouteTarget::RbacYaml, None) => verify_rbac_str(file_label, content, pool, cfg),
        (RouteTarget::Unsupported, _) => {
            VerificationEnvelope::passthrough("No verifiable contract or policy targets in file.")
        }
    }
}

pub fn verify_workspace_or_path(
    target_path: &Path,
    diff_only: bool,
    cfg: &VerifyConfig,
) -> VerificationEnvelope {
    if !target_path.exists() {
        return VerificationEnvelope::error(
            "IO_PATH_NOT_FOUND",
            &target_path.display().to_string(),
            &format!("Target path does not exist: {}", target_path.display()),
            "Pass an existing file or directory path.",
        );
    }

    // Single file path
    if target_path.is_file() {
        if !has_supported_extension(target_path) {
            return VerificationEnvelope::passthrough("Unsupported file extension; skipped.");
        }
        let Ok(content) = fs::read_to_string(target_path) else {
            return VerificationEnvelope::error(
                "IO_READ_ERROR",
                &target_path.display().to_string(),
                "Failed reading target file as UTF-8",
                "Ensure file is readable UTF-8 text.",
            );
        };
        let baseline = if diff_only {
            git_head_content_for_file(target_path)
        } else {
            None
        };
        return verify_inline_auto(
            &target_path.display().to_string(),
            &content,
            baseline.as_deref(),
            cfg,
        );
    }

    // Directory of ordered SQL migrations (when every verifiable file inside is `.sql` and not `--diff`)
    let candidate_files = if diff_only {
        match collect_git_changed_files(target_path) {
            Ok(files) => files,
            Err(err) => {
                return VerificationEnvelope::error(
                    "GIT_DIFF_ERROR",
                    &target_path.display().to_string(),
                    &err,
                    "Run `--diff` inside a git repository with at least one commit (`HEAD`).",
                );
            }
        }
    } else {
        let mut files = Vec::new();
        walk_verifiable_files(target_path, true, &mut files);
        files.sort();
        files
    };

    if candidate_files.is_empty() {
        return VerificationEnvelope::passthrough("No verifiable modified or target files found.");
    }

    // Pre-read and classify all candidates BEFORE spawning Z3 (preserves < 5ms zero-spawn passthrough!)
    let mut work_items: Vec<(PathBuf, RouteTarget, String, Option<String>)> = Vec::new();
    let mut sql_migration_dirs: std::collections::BTreeSet<PathBuf> =
        std::collections::BTreeSet::new();

    for fpath in candidate_files {
        if !has_supported_extension(&fpath) || !fpath.is_file() {
            continue;
        }
        let Ok(content) = fs::read_to_string(&fpath) else {
            continue;
        };
        let label = fpath.display().to_string();
        let baseline = if diff_only {
            git_head_content_for_file(&fpath)
        } else {
            None
        };
        let mut route = classify_target(&label, &content);
        if route == RouteTarget::Unsupported {
            if let Some(base) = baseline.as_deref() {
                route = classify_target(&label, base);
            }
        }
        if route == RouteTarget::Unsupported {
            continue;
        }
        // Group non-diff `.sql` files inside the same migration directory so `CREATE TABLE` in 001.sql
        // feeds `CREATE POLICY` in 002.sql!
        if route == RouteTarget::RlsSql && !diff_only {
            if let Some(parent) = fpath.parent() {
                sql_migration_dirs.insert(parent.to_path_buf());
                continue;
            }
        }
        work_items.push((fpath, route, content, baseline));
    }

    if work_items.is_empty() && sql_migration_dirs.is_empty() {
        return VerificationEnvelope::passthrough(
            "No verifiable contract or policy targets found.",
        );
    }

    let pool = match SolverPool::new(cfg, 1) {
        Ok(p) => p,
        Err(err) => {
            return VerificationEnvelope::error(
                err.code,
                &target_path.display().to_string(),
                &err.message,
                "Install `z3` or run `proofvouch solver install`.",
            );
        }
    };

    let mut all_findings: Vec<Finding> = Vec::new();
    let mut all_obligations: Vec<ObligationReport> = Vec::new();

    for sql_dir in sql_migration_dirs {
        let env = verify_sql_path(&sql_dir, &pool, cfg);
        if env.status != ProofStatus::Passthrough {
            all_findings.extend(env.findings);
            all_obligations.extend(env.obligations);
        }
    }

    for (fpath, route, content, baseline) in work_items {
        let label = fpath.display().to_string();
        let env = verify_routed_with_pool(route, &label, &content, baseline.as_deref(), &pool, cfg);
        if env.status != ProofStatus::Passthrough {
            all_findings.extend(env.findings);
            all_obligations.extend(env.obligations);
        }
    }

    if all_findings.is_empty() && all_obligations.is_empty() {
        return VerificationEnvelope::passthrough(
            "No verifiable contract or policy obligations generated.",
        );
    }

    VerificationEnvelope::from_parts(all_findings, all_obligations)
}

fn walk_verifiable_files(dir: &Path, is_root: bool, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for e in entries.flatten() {
        let p = e.path();
        let name = e.file_name();
        let name_str = name.to_string_lossy();
        if p.is_dir() {
            if matches!(
                name_str.as_ref(),
                ".git"
                    | "node_modules"
                    | "target"
                    | ".venv"
                    | "venv"
                    | "dist"
                    | "build"
                    | "__pycache__"
                    | ".next"
                    | "packaging"
            ) {
                continue;
            }
            if !is_root && name_str == "fixtures" {
                continue;
            }
            walk_verifiable_files(&p, false, out);
        } else if has_supported_extension(&p) {
            out.push(p);
        }
    }
}

fn collect_git_changed_files(dir: &Path) -> Result<Vec<PathBuf>, String> {
    let top_out = Command::new("git")
        .args(["rev-parse", "--show-toplevel"])
        .current_dir(dir)
        .output()
        .map_err(|e| format!("Failed invoking git: {e}"))?;
    if !top_out.status.success() {
        return Err("Directory is not inside a git repository".to_string());
    }
    let repo_root = PathBuf::from(String::from_utf8_lossy(&top_out.stdout).trim());

    let diff_out = Command::new("git")
        .args(["diff", "--name-only", "HEAD"])
        .current_dir(dir)
        .output()
        .map_err(|e| format!("git diff HEAD failed: {e}"))?;
    if !diff_out.status.success() {
        return Err(format!(
            "git diff HEAD failed: {}",
            String::from_utf8_lossy(&diff_out.stderr).trim()
        ));
    }

    let untracked_out = Command::new("git")
        .args(["ls-files", "--others", "--exclude-standard"])
        .current_dir(&repo_root)
        .output()
        .map_err(|e| format!("git ls-files failed: {e}"))?;

    let mut paths = std::collections::BTreeSet::new();
    for line in String::from_utf8_lossy(&diff_out.stdout).lines() {
        let trimmed = line.trim();
        if !trimmed.is_empty() {
            paths.insert(repo_root.join(trimmed));
        }
    }
    if untracked_out.status.success() {
        for line in String::from_utf8_lossy(&untracked_out.stdout).lines() {
            let trimmed = line.trim();
            if !trimmed.is_empty() {
                paths.insert(repo_root.join(trimmed));
            }
        }
    }

    let canon_dir = dir.canonicalize().unwrap_or_else(|_| dir.to_path_buf());
    Ok(paths
        .into_iter()
        .filter(|p| {
            p.canonicalize()
                .map(|cp| cp.starts_with(&canon_dir))
                .unwrap_or(true)
        })
        .collect())
}

pub fn git_head_content_for_file(file_path: &Path) -> Option<String> {
    let parent = file_path.parent().unwrap_or_else(|| Path::new("."));
    let top_out = Command::new("git")
        .args(["rev-parse", "--show-toplevel"])
        .current_dir(parent)
        .output()
        .ok()?;
    if !top_out.status.success() {
        return None;
    }
    let repo_root = PathBuf::from(String::from_utf8_lossy(&top_out.stdout).trim())
        .canonicalize()
        .ok()?;
    let canon_file = file_path.canonicalize().ok()?;
    let rel = canon_file.strip_prefix(&repo_root).ok()?;
    let rel_slash = rel.to_string_lossy().replace('\\', "/");

    let show_out = Command::new("git")
        .args(["show", &format!("HEAD:{rel_slash}")])
        .current_dir(&repo_root)
        .output()
        .ok()?;
    if show_out.status.success() {
        String::from_utf8(show_out.stdout).ok()
    } else {
        None
    }
}
