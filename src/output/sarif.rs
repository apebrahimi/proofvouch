use std::collections::BTreeMap;

use serde_json::{json, Value};

use crate::output::{Severity, VerificationEnvelope};
use crate::version::VERSION;

pub fn render_sarif(env: &VerificationEnvelope) -> String {
    let mut rules_map: BTreeMap<String, Value> = BTreeMap::new();
    let mut results: Vec<Value> = Vec::new();

    for f in &env.findings {
        let level = match f.severity {
            Severity::Critical | Severity::High => "error",
            Severity::Warn => "warning",
            Severity::Info => "note",
        };
        rules_map.entry(f.id.clone()).or_insert_with(|| {
            json!({
                "id": f.id,
                "shortDescription": { "text": f.title },
                "help": { "text": f.remediation },
                "properties": {
                    "domain": f.domain.as_str(),
                    "tags": ["security", "formal-verification", f.domain.as_str()]
                }
            })
        });

        let mut region = json!({
            "startLine": f.span.line.max(1),
            "startColumn": f.span.column.max(1)
        });
        if let Some(el) = f.span.end_line {
            region["endLine"] = json!(el.max(f.span.line.max(1)));
        }
        if let Some(ec) = f.span.end_column {
            region["endColumn"] = json!(ec.max(1));
        }

        let mut props = serde_json::Map::new();
        props.insert("domain".to_string(), json!(f.domain.as_str()));
        props.insert("remediation".to_string(), json!(f.remediation));
        if let Some(w) = &f.witness {
            props.insert("counterexampleWitness".to_string(), json!(w));
        }
        if let Some(sha) = &f.smt2_sha256 {
            props.insert("smt2Sha256".to_string(), json!(sha));
        }

        let msg = if let Some(w) = &f.witness {
            let witness_compact = serde_json::to_string(w).unwrap_or_default();
            format!(
                "{} | Witness: {} | Fix: {}",
                f.title, witness_compact, f.remediation
            )
        } else {
            format!("{} | Fix: {}", f.title, f.remediation)
        };

        results.push(json!({
            "ruleId": f.id,
            "level": level,
            "message": { "text": msg },
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {
                            "uri": f.span.file.replace('\\', "/")
                        },
                        "region": region
                    }
                }
            ],
            "properties": props
        }));
    }

    let rules: Vec<Value> = rules_map.into_values().collect();
    let doc = json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "proofvouch",
                        "version": VERSION,
                        "informationUri": "https://github.com/apebrahimi/proofvouch",
                        "rules": rules
                    }
                },
                "results": results
            }
        ]
    });

    serde_json::to_string_pretty(&doc).unwrap_or_else(|_| "{}".to_string())
}
