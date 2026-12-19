use std::fs;
use std::path::Path;

use serde_json::{json, Value};

use crate::config::VerifyConfig;
use crate::domains::{
    classify_target, git_head_content_for_file, has_supported_extension, verify_inline_auto,
    RouteTarget,
};
use crate::output::text::render_hook_reason;
use crate::output::{sanitize_untrusted, ProofStatus, VerificationEnvelope};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HookFormat {
    Claude,
    Cursor,
    Antigravity,
}

impl HookFormat {
    pub fn parse(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "cursor" => Self::Cursor,
            "antigravity" | "agy" | "agent-plugins" => Self::Antigravity,
            _ => Self::Claude,
        }
    }
}

/// Evaluates an agent hook payload (`PreToolUse` / `PostToolUse` / Cursor `afterFileEdit`)
/// and returns `(exit_code, stdout_opt, stderr_opt)`.
pub fn evaluate_hook_stdin(
    stdin_raw: &str,
    format: HookFormat,
    cfg: &VerifyConfig,
) -> (i32, Option<String>, Option<String>) {
    let trimmed = stdin_raw.trim();
    if trimmed.is_empty() {
        return emit_hook_block(
            format,
            "BLOCKED [proofvouch ERROR]: empty hook JSON payload on stdin (fail-closed).",
        );
    }

    let payload: Value = match serde_json::from_str(trimmed) {
        Ok(v) => v,
        Err(err) => {
            let clean = sanitize_untrusted(&err.to_string(), 160);
            return emit_hook_block(
                format,
                &format!("BLOCKED [proofvouch ERROR]: malformed hook JSON payload ({clean})."),
            );
        }
    };

    let Some(obj) = payload.as_object() else {
        return emit_hook_block(
            format,
            "BLOCKED [proofvouch ERROR]: hook stdin payload must be a JSON object.",
        );
    };

    // Extract tool_name & tool_input (Claude Code / Antigravity) or top-level file_path (Cursor afterFileEdit)
    let tool_name = obj
        .get("tool_name")
        .or_else(|| obj.get("toolName"))
        .and_then(Value::as_str)
        .unwrap_or("");
    let tool_input = obj
        .get("tool_input")
        .or_else(|| obj.get("toolInput"))
        .unwrap_or(&payload);

    // Fast-path passthrough (< 1ms, zero Z3 spawn) for read-only / non-file-edit tools!
    let lower_tool = tool_name.to_ascii_lowercase();
    if !lower_tool.is_empty()
        && !matches!(
            lower_tool.as_str(),
            "write"
                | "edit"
                | "multiedit"
                | "write_file"
                | "edit_file"
                | "replace_file_content"
                | "multi_replace_file_content"
                | "create_file"
        )
    {
        return emit_hook_allow(format);
    }

    let file_path_str = tool_input
        .get("file_path")
        .or_else(|| tool_input.get("path"))
        .or_else(|| tool_input.get("Path"))
        .or_else(|| tool_input.get("TargetFile"))
        .or_else(|| obj.get("file_path"))
        .and_then(Value::as_str)
        .unwrap_or("");

    if file_path_str.is_empty() {
        return emit_hook_allow(format);
    }

    let file_path = Path::new(file_path_str);
    if !has_supported_extension(file_path) {
        return emit_hook_allow(format);
    }

    // Reconstruct `(baseline_opt, proposed_content)`:
    // - `Write` / `write_file`: `content` or `Content` holds proposed text; existing disk file (if any) is baseline!
    // - `Edit` / `MultiEdit` / `edit_file`: simulate replacement on current disk text in memory (PreToolUse),
    //   or read disk file directly (PostToolUse / Cursor afterFileEdit).
    let disk_content = fs::read_to_string(file_path).ok();
    let hook_event = obj
        .get("hook_event_name")
        .or_else(|| obj.get("event"))
        .and_then(Value::as_str)
        .unwrap_or("");
    let is_post = hook_event.eq_ignore_ascii_case("PostToolUse")
        || hook_event.eq_ignore_ascii_case("afterFileEdit");

    let (baseline_opt, candidate_content) = if is_post {
        match disk_content {
            Some(c) => {
                let head_base = git_head_content_for_file(file_path).filter(|b| b != &c);
                (head_base, c)
            }
            None => return emit_hook_allow(format),
        }
    } else if let Some(new_full) = tool_input
        .get("content")
        .or_else(|| tool_input.get("Content"))
        .and_then(Value::as_str)
    {
        (disk_content, new_full.to_string())
    } else if let (Some(base), Some(old_s), Some(new_s)) = (
        disk_content.as_deref(),
        tool_input
            .get("old_string")
            .or_else(|| tool_input.get("Target"))
            .and_then(Value::as_str),
        tool_input
            .get("new_string")
            .or_else(|| tool_input.get("Replacement"))
            .and_then(Value::as_str),
    ) {
        let replace_all = tool_input
            .get("replace_all")
            .and_then(Value::as_bool)
            .unwrap_or(false)
            || tool_input.get("Target").is_some();
        let updated = if base.contains(old_s) {
            if replace_all {
                base.replace(old_s, new_s)
            } else {
                base.replacen(old_s, new_s, 1)
            }
        } else {
            base.to_string()
        };
        (Some(base.to_string()), updated)
    } else if let (Some(base), Some(edits)) = (
        disk_content.as_deref(),
        tool_input
            .get("edits")
            .or_else(|| tool_input.get("Edits"))
            .and_then(Value::as_array),
    ) {
        let mut cur = base.to_string();
        for ed in edits {
            if let (Some(o), Some(n)) = (
                ed.get("old_string")
                    .or_else(|| ed.get("Target"))
                    .and_then(Value::as_str),
                ed.get("new_string")
                    .or_else(|| ed.get("Replacement"))
                    .and_then(Value::as_str),
            ) {
                let replace_all = ed
                    .get("replace_all")
                    .and_then(Value::as_bool)
                    .unwrap_or(false)
                    || ed.get("Target").is_some();
                if cur.contains(o) {
                    cur = if replace_all {
                        cur.replace(o, n)
                    } else {
                        cur.replacen(o, n, 1)
                    };
                }
            }
        }
        (Some(base.to_string()), cur)
    } else if let Some(c) = disk_content {
        (None, c)
    } else {
        return emit_hook_allow(format);
    };

    // Fast lexical pre-filter before spawning Z3!
    let cand_route = classify_target(file_path_str, &candidate_content);
    let base_route = baseline_opt
        .as_deref()
        .map(|b| classify_target(file_path_str, b))
        .unwrap_or(RouteTarget::Unsupported);
    if cand_route == RouteTarget::Unsupported && base_route == RouteTarget::Unsupported {
        return emit_hook_allow(format);
    }

    let mut hook_cfg = cfg.clone();
    hook_cfg.hook_mode = true;
    let env: VerificationEnvelope = verify_inline_auto(
        file_path_str,
        &candidate_content,
        baseline_opt.as_deref(),
        &hook_cfg,
    );

    let exit_code = env.status.exit_code(hook_cfg.mode, true);
    if exit_code == 0 || matches!(env.status, ProofStatus::Proved | ProofStatus::Passthrough) {
        emit_hook_allow(format)
    } else {
        let reason = render_hook_reason(&env);
        emit_hook_block(format, &reason)
    }
}

fn emit_hook_allow(format: HookFormat) -> (i32, Option<String>, Option<String>) {
    match format {
        HookFormat::Antigravity => (0, Some(json!({ "decision": "allow" }).to_string()), None),
        HookFormat::Cursor => (0, Some(json!({ "permission": "allow" }).to_string()), None),
        HookFormat::Claude => (0, None, None),
    }
}

fn emit_hook_block(format: HookFormat, reason: &str) -> (i32, Option<String>, Option<String>) {
    let clean_reason = sanitize_untrusted(reason, 1200);
    match format {
        HookFormat::Antigravity => (
            0,
            Some(
                json!({
                    "decision": "deny",
                    "reason": clean_reason
                })
                .to_string(),
            ),
            None,
        ),
        HookFormat::Cursor => (
            2,
            Some(
                json!({
                    "permission": "deny",
                    "user_message": clean_reason,
                    "agent_message": clean_reason
                })
                .to_string(),
            ),
            None,
        ),
        HookFormat::Claude => {
            let safe_multiline = reason
                .lines()
                .map(|l| sanitize_untrusted(l, 600))
                .collect::<Vec<_>>()
                .join("\n");
            (2, None, Some(safe_multiline))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fast_path_allows_non_target_and_blocks_counterexample_edit_exit_2() {
        let cfg = VerifyConfig::default();

        // 1. Bash / Read / Markdown -> instant exit 0
        let (rc1, _, _) = evaluate_hook_stdin(
            r#"{"tool_name":"Bash","tool_input":{"command":"git status"}}"#,
            HookFormat::Claude,
            &cfg,
        );
        assert_eq!(rc1, 0);

        // 2. Malformed JSON -> fail-closed exit 2
        let (rc2, _, err2) = evaluate_hook_stdin("{broken", HookFormat::Claude, &cfg);
        assert_eq!(rc2, 2);
        assert!(err2.unwrap().contains("BLOCKED"));

        // 3. Write with violated @ensures -> exit 2 with witness!
        let bad_write = json!({
            "tool_name": "Write",
            "tool_input": {
                "file_path": "pricing.ts",
                "content": "/** @requires x >= 0\n * @ensures result > x */\nexport function bump(x: number): number { return x; }\n"
            }
        })
        .to_string();
        let (rc3, _, err3) = evaluate_hook_stdin(&bad_write, HookFormat::Claude, &cfg);
        assert_eq!(rc3, 2);
        assert!(err3.unwrap().contains("CODE_POSTCONDITION_VIOLATION"));
    }
}
