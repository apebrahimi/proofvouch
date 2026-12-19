use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::config::PolicyMode;
use crate::output::sanitize_untrusted;
use crate::version::VERSION;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProofStatus {
    Proved,
    Passthrough,
    Warn,
    Counterexample,
    OutOfFragment,
    Error,
}

impl ProofStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Proved => "proved",
            Self::Passthrough => "passthrough",
            Self::Warn => "warn",
            Self::Counterexample => "counterexample",
            Self::OutOfFragment => "out_of_fragment",
            Self::Error => "error",
        }
    }

    pub fn exit_code(self, mode: PolicyMode, hook_mode: bool) -> i32 {
        match self {
            Self::Proved | Self::Passthrough => 0,
            Self::Warn => {
                if mode == PolicyMode::Strict {
                    if hook_mode {
                        2
                    } else {
                        1
                    }
                } else {
                    0
                }
            }
            Self::Counterexample => {
                if mode == PolicyMode::Audit && !hook_mode {
                    0
                } else if hook_mode {
                    2
                } else {
                    1
                }
            }
            Self::OutOfFragment => {
                if mode == PolicyMode::Audit && !hook_mode {
                    0
                } else {
                    2
                }
            }
            Self::Error => 2,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DomainKind {
    Contracts,
    Rls,
    Iam,
    Rbac,
    Solver,
}

impl DomainKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Contracts => "contracts",
            Self::Rls => "rls",
            Self::Iam => "iam",
            Self::Rbac => "rbac",
            Self::Solver => "solver",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Info,
    Warn,
    High,
    Critical,
}

impl Severity {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Warn => "warn",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceSpan {
    pub file: String,
    pub line: usize,
    pub column: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub end_line: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub end_column: Option<usize>,
}

impl SourceSpan {
    pub fn new(file: impl Into<String>, line: usize, column: usize) -> Self {
        Self {
            file: sanitize_untrusted(&file.into(), 512),
            line: line.max(1),
            column: column.max(1),
            end_line: None,
            end_column: None,
        }
    }

    pub fn display_short(&self) -> String {
        format!("{}:{}:{}", self.file, self.line, self.column)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ObligationOutcome {
    Proved,
    Counterexample,
    OutOfFragment,
    Timeout,
    Error,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ObligationReport {
    pub id: String,
    pub domain: DomainKind,
    pub target: String,
    pub property: String,
    pub outcome: ObligationOutcome,
    pub solver_ms: f64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub smt2_sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub witness: Option<BTreeMap<String, Value>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Finding {
    pub id: String,
    pub domain: DomainKind,
    pub severity: Severity,
    pub title: String,
    pub span: SourceSpan,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub witness: Option<BTreeMap<String, Value>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub smt2_sha256: Option<String>,
    pub remediation: String,
}

fn sanitize_json_value(val: Value) -> Value {
    match val {
        Value::String(s) => Value::String(sanitize_untrusted(&s, 256)),
        Value::Array(arr) => Value::Array(arr.into_iter().map(sanitize_json_value).collect()),
        Value::Object(map) => Value::Object(
            map.into_iter()
                .map(|(k, v)| (sanitize_untrusted(&k, 128), sanitize_json_value(v)))
                .collect(),
        ),
        other => other,
    }
}

fn sanitize_witness_map(map: BTreeMap<String, Value>) -> BTreeMap<String, Value> {
    map.into_iter()
        .map(|(k, v)| (sanitize_untrusted(&k, 128), sanitize_json_value(v)))
        .collect()
}

impl ObligationReport {
    pub fn sanitized(mut self) -> Self {
        self.id = sanitize_untrusted(&self.id, 128);
        self.target = sanitize_untrusted(&self.target, 256);
        self.property = sanitize_untrusted(&self.property, 128);
        self.witness = self.witness.map(sanitize_witness_map);
        self
    }
}

impl Finding {
    pub fn sanitized(mut self) -> Self {
        self.id = sanitize_untrusted(&self.id, 96);
        self.title = sanitize_untrusted(&self.title, 320);
        self.remediation = sanitize_untrusted(&self.remediation, 400);
        self.span.file = sanitize_untrusted(&self.span.file, 512);
        self.witness = self.witness.map(sanitize_witness_map);
        self
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerificationEnvelope {
    pub tool: String,
    pub version: String,
    pub status: ProofStatus,
    pub summary: String,
    pub obligations_total: usize,
    pub obligations_proved: usize,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub findings: Vec<Finding>,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub obligations: Vec<ObligationReport>,
}

impl VerificationEnvelope {
    pub fn passthrough(reason: &str) -> Self {
        Self {
            tool: "proofvouch".to_string(),
            version: VERSION.to_string(),
            status: ProofStatus::Passthrough,
            summary: sanitize_untrusted(reason, 240),
            obligations_total: 0,
            obligations_proved: 0,
            findings: Vec::new(),
            obligations: Vec::new(),
        }
    }

    pub fn error(code: &str, file: &str, title: &str, remediation: &str) -> Self {
        let finding = Finding {
            id: code.to_string(),
            domain: DomainKind::Solver,
            severity: Severity::Critical,
            title: title.to_string(),
            span: SourceSpan::new(file, 1, 1),
            witness: None,
            smt2_sha256: None,
            remediation: remediation.to_string(),
        }
        .sanitized();
        Self {
            tool: "proofvouch".to_string(),
            version: VERSION.to_string(),
            status: ProofStatus::Error,
            summary: sanitize_untrusted(&format!("{code}: {title}"), 280),
            obligations_total: 0,
            obligations_proved: 0,
            findings: vec![finding],
            obligations: Vec::new(),
        }
    }

    pub fn from_parts(findings: Vec<Finding>, obligations: Vec<ObligationReport>) -> Self {
        let sanitized_findings: Vec<Finding> =
            findings.into_iter().map(Finding::sanitized).collect();
        let obligations: Vec<ObligationReport> = obligations
            .into_iter()
            .map(ObligationReport::sanitized)
            .collect();
        let total = obligations.len();
        let proved = obligations
            .iter()
            .filter(|o| o.outcome == ObligationOutcome::Proved)
            .count();

        let has_error = obligations
            .iter()
            .any(|o| o.outcome == ObligationOutcome::Error)
            || sanitized_findings
                .iter()
                .any(|f| f.id.starts_with("SOLVER_") || f.id.ends_with("_PARSE_ERROR"));
        let has_cex = obligations
            .iter()
            .any(|o| o.outcome == ObligationOutcome::Counterexample)
            || sanitized_findings.iter().any(|f| {
                matches!(f.severity, Severity::High | Severity::Critical)
                    && !f.id.contains("OUT_OF_FRAGMENT")
                    && !is_oof_code(&f.id)
                    && !f.id.starts_with("SOLVER_")
                    && !f.id.ends_with("_PARSE_ERROR")
            });
        let has_oof = obligations.iter().any(|o| {
            matches!(
                o.outcome,
                ObligationOutcome::OutOfFragment | ObligationOutcome::Timeout
            )
        }) || sanitized_findings.iter().any(|f| is_oof_code(&f.id));
        let has_warn = sanitized_findings
            .iter()
            .any(|f| matches!(f.severity, Severity::Warn | Severity::Info));

        let status = if has_error {
            ProofStatus::Error
        } else if has_cex {
            ProofStatus::Counterexample
        } else if has_oof {
            ProofStatus::OutOfFragment
        } else if has_warn {
            ProofStatus::Warn
        } else if total == 0 && sanitized_findings.is_empty() {
            ProofStatus::Passthrough
        } else {
            ProofStatus::Proved
        };

        let summary = match status {
            ProofStatus::Proved => format!(
                "Proved {proved}/{total} mathematical obligations within the supported SMT fragment."
            ),
            ProofStatus::Passthrough => "No verifiable targets detected in input.".to_string(),
            ProofStatus::Warn => format!(
                "Proved {proved}/{total} obligations with {} structural warning(s).",
                sanitized_findings.len()
            ),
            ProofStatus::Counterexample => format!(
                "Synthesized concrete counterexample or violation across {} finding(s) ({proved}/{total} obligations proved).",
                sanitized_findings.len()
            ),
            ProofStatus::OutOfFragment => format!(
                "Encountered unsupported construct or solver resource boundary across {} finding(s) ({proved}/{total} obligations proved); never silently marked proved.",
                sanitized_findings.len()
            ),
            ProofStatus::Error => format!(
                "Verification aborted fail-closed due to solver or parse error ({} finding(s)).",
                sanitized_findings.len()
            ),
        };

        Self {
            tool: "proofvouch".to_string(),
            version: VERSION.to_string(),
            status,
            summary,
            obligations_total: total,
            obligations_proved: proved,
            findings: sanitized_findings,
            obligations,
        }
    }
}

pub fn is_oof_code(id: &str) -> bool {
    matches!(
        id,
        "RLS_DO_BLOCK_DYNAMIC_DDL"
            | "RLS_OPAQUE_HELPER_FUNCTION"
            | "RLS_INVOKER_RECURSIVE_HELPER"
            | "RLS_DYNAMIC_STRING_SPLIT"
            | "RLS_COMPLEX_COLLECTION_OP"
            | "RLS_REGEX_NON_REGULAR"
            | "RLS_UNSUPPORTED_SUBQUERY_FEATURE"
            | "RLS_TEMPORAL_PREDICATE"
            | "IAM_DYNAMIC_VAR_INTERPOLATION"
            | "IAM_CALLED_VIA_ORDERING"
            | "IAM_NOT_PRINCIPAL_AMBIGUOUS"
            | "IAM_EXTERNAL_AUTHZ_MECHANISM"
            | "K8S_UNRENDERED_TEMPLATE"
            | "K8S_UNRESOLVED_AGGREGATION"
            | "CODE_LOOP_INVARIANT_V02"
            | "CODE_UNSUPPORTED_CONSTRUCT"
            | "CODE_FLOAT_DIVISION_FORBIDDEN"
            | "SOLVER_TIMEOUT_OR_UNKNOWN"
            | "DFA_STATE_CAP_EXCEEDED"
    )
}
