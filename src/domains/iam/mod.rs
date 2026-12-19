pub mod conditions;
pub mod eval;
pub mod model;

use std::fs;
use std::path::Path;

use crate::config::VerifyConfig;
use crate::domains::iam::eval::{verify_iam_bundle, verify_iam_diff};
use crate::domains::iam::model::{parse_iam_json, ParsedIamInput};
use crate::output::VerificationEnvelope;
use crate::solver::SolverPool;

pub fn verify_iam_str(
    file_label: &str,
    raw_json: &str,
    pool: &SolverPool,
    cfg: &VerifyConfig,
) -> VerificationEnvelope {
    match parse_iam_json(file_label, raw_json) {
        Ok(ParsedIamInput::NotIamJson) => {
            VerificationEnvelope::passthrough("JSON document is not an AWS IAM policy or bundle.")
        }
        Ok(ParsedIamInput::Bundle(bundle)) => verify_iam_bundle(file_label, &bundle, pool, cfg),
        Err(err) => VerificationEnvelope::error(
            "IAM_JSON_PARSE_ERROR",
            file_label,
            &err,
            "Ensure IAM policy document is valid JSON with 'Statement' and 'Effect' fields.",
        ),
    }
}

pub fn verify_iam_diff_strs(
    file_label: &str,
    old_json: &str,
    new_json: &str,
    pool: &SolverPool,
    cfg: &VerifyConfig,
) -> VerificationEnvelope {
    let old_parsed = match parse_iam_json(&format!("{file_label}@old"), old_json) {
        Ok(p) => p,
        Err(e) => {
            return VerificationEnvelope::error(
                "IAM_JSON_PARSE_ERROR",
                file_label,
                &e,
                "Fix baseline IAM JSON syntax.",
            )
        }
    };
    let new_parsed = match parse_iam_json(file_label, new_json) {
        Ok(p) => p,
        Err(e) => {
            return VerificationEnvelope::error(
                "IAM_JSON_PARSE_ERROR",
                file_label,
                &e,
                "Fix updated IAM JSON syntax.",
            )
        }
    };
    match (old_parsed, new_parsed) {
        (ParsedIamInput::Bundle(ob), ParsedIamInput::Bundle(nb)) => {
            verify_iam_diff(file_label, &ob, &nb, pool, cfg)
        }
        (_, ParsedIamInput::Bundle(nb)) => verify_iam_bundle(file_label, &nb, pool, cfg),
        _ => VerificationEnvelope::passthrough("JSON document is not an AWS IAM policy."),
    }
}

pub fn verify_iam_path(path: &Path, pool: &SolverPool, cfg: &VerifyConfig) -> VerificationEnvelope {
    match fs::read_to_string(path) {
        Ok(raw) => verify_iam_str(&path.display().to_string(), &raw, pool, cfg),
        Err(err) => VerificationEnvelope::error(
            "IO_READ_ERROR",
            &path.display().to_string(),
            &format!("Failed reading JSON file: {err}"),
            "Ensure JSON file exists and is readable UTF-8.",
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::output::ProofStatus;

    #[test]
    fn proves_least_privilege_iam_and_catches_negated_missing_key_and_forall_empty_bypasses() {
        let cfg = VerifyConfig::default();
        let pool = SolverPool::new(&cfg, 1).unwrap();

        // 1. Non-IAM package.json -> fast-path passthrough
        let pkg_env = verify_iam_str(
            "package.json",
            r#"{"name":"demo","version":"1.0.0"}"#,
            &pool,
            &cfg,
        );
        assert_eq!(pkg_env.status, ProofStatus::Passthrough);

        // 2. Least-privilege S3 + Null:false guarded ForAllValues -> PROVED
        let safe_iam = r#"{
          "Version": "2012-10-17",
          "Statement": [
            {
              "Sid": "ScopedS3Read",
              "Effect": "Allow",
              "Action": ["s3:GetObject"],
              "Resource": "arn:aws:s3:::acme-reports/*",
              "Condition": {
                "IpAddress": { "aws:SourceIp": ["10.20.0.0/16", "2001:db8:abcd::/48"] },
                "ForAllValues:StringEquals": { "aws:TagKeys": ["env", "team"] },
                "Null": { "aws:TagKeys": "false" }
              }
            }
          ]
        }"#;
        let safe_env = verify_iam_str("safe-iam.json", safe_iam, &pool, &cfg);
        assert_eq!(
            safe_env.status,
            ProofStatus::Proved,
            "{:?}",
            safe_env.findings
        );

        // 3. Buggy IAM: StringNotEquals without Null:false + ForAllValues without Null:false
        let buggy_iam = r#"{
          "Version": "2012-10-17",
          "Statement": [
            {
              "Sid": "BypassableGuard",
              "Effect": "Allow",
              "Action": ["s3:GetObject"],
              "Resource": "arn:aws:s3:::prod-secrets/*",
              "Condition": {
                "StringNotEquals": { "aws:PrincipalOrgID": "o-blocked999" },
                "ForAllValues:StringLike": { "aws:TagKeys": ["cost-*"] }
              }
            }
          ]
        }"#;
        let buggy_env = verify_iam_str("buggy-iam.json", buggy_iam, &pool, &cfg);
        assert_eq!(buggy_env.status, ProofStatus::Counterexample);
        let ids: Vec<&str> = buggy_env.findings.iter().map(|f| f.id.as_str()).collect();
        assert!(
            ids.contains(&"IAM_NEGATED_CONDITION_MISSING_KEY_BYPASS"),
            "{ids:?}"
        );
        assert!(ids.contains(&"IAM_FOR_ALL_VALUES_EMPTY_BYPASS"), "{ids:?}");
    }
}
