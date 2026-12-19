use crate::output::{ProofStatus, VerificationEnvelope};

pub fn render_text(env: &VerificationEnvelope) -> String {
    let mut lines = Vec::new();
    let tag = match env.status {
        ProofStatus::Proved => "PROVED",
        ProofStatus::Passthrough => "PASSTHROUGH",
        ProofStatus::Warn => "WARN",
        ProofStatus::Counterexample => "COUNTEREXAMPLE",
        ProofStatus::OutOfFragment => "OUT_OF_FRAGMENT",
        ProofStatus::Error => "ERROR",
    };
    lines.push(format!("[proofvouch] {tag}: {}", env.summary));

    for o in &env.obligations {
        lines.push(format!(
            "  obligation [{}] {} ({}) -> {:?} ({:.2} ms)",
            o.domain.as_str(),
            o.target,
            o.property,
            o.outcome,
            o.solver_ms
        ));
    }

    for f in &env.findings {
        lines.push(format!(
            "  finding [{} | {}] {} at {}",
            f.id,
            f.severity.as_str().to_ascii_uppercase(),
            f.title,
            f.span.display_short()
        ));
        if let Some(w) = &f.witness {
            if let Ok(s) = serde_json::to_string(w) {
                lines.push(format!("    witness: {s}"));
            }
        }
        lines.push(format!("    remediation: {}", f.remediation));
    }

    lines.join("\n")
}

pub fn render_hook_reason(env: &VerificationEnvelope) -> String {
    let mut parts = Vec::new();
    parts.push(format!(
        "BLOCKED [proofvouch {}]: {}",
        env.status.as_str().to_ascii_uppercase(),
        env.summary
    ));
    for f in env.findings.iter().take(5) {
        let mut line = format!("- [{}] {} ({})", f.id, f.title, f.span.display_short());
        if let Some(w) = &f.witness {
            if let Ok(ws) = serde_json::to_string(w) {
                line.push_str(&format!(" witness={ws}"));
            }
        }
        line.push_str(&format!(" -> {}", f.remediation));
        parts.push(line);
    }
    parts.join("\n")
}
