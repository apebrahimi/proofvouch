pub mod conditions;
pub mod eval;
pub mod model;

use std::collections::BTreeMap;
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
        Ok(ParsedIamInput::NotIamJson) => VerificationEnvelope::passthrough(
            "JSON document is not an AWS IAM policy, bundle, Terraform plan, or CloudFormation template.",
        ),
        Ok(ParsedIamInput::Bundle(bundle)) => verify_iam_bundle(file_label, &bundle, pool, cfg),
        Ok(ParsedIamInput::NamedBundles(bundles)) => {
            let mut findings = Vec::new();
            let mut obligations = Vec::new();
            for (res_name, bundle) in &bundles {
                let label = format!("{file_label}::{res_name}");
                let env = verify_iam_bundle(&label, bundle, pool, cfg);
                findings.extend(env.findings);
                obligations.extend(env.obligations);
            }
            VerificationEnvelope::from_parts(findings, obligations)
        }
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
        (ParsedIamInput::NamedBundles(old_list), ParsedIamInput::NamedBundles(new_list)) => {
            let old_map: BTreeMap<String, _> = old_list.into_iter().collect();
            let mut findings = Vec::new();
            let mut obligations = Vec::new();
            for (res_name, nb) in new_list {
                let label = format!("{file_label}::{res_name}");
                let env = if let Some(ob) = old_map.get(&res_name) {
                    verify_iam_diff(&label, ob, &nb, pool, cfg)
                } else {
                    verify_iam_bundle(&label, &nb, pool, cfg)
                };
                findings.extend(env.findings);
                obligations.extend(env.obligations);
            }
            VerificationEnvelope::from_parts(findings, obligations)
        }
        (_, ParsedIamInput::Bundle(nb)) => verify_iam_bundle(file_label, &nb, pool, cfg),
        (_, ParsedIamInput::NamedBundles(new_list)) => {
            let mut findings = Vec::new();
            let mut obligations = Vec::new();
            for (res_name, nb) in new_list {
                let label = format!("{file_label}::{res_name}");
                let env = verify_iam_bundle(&label, &nb, pool, cfg);
                findings.extend(env.findings);
                obligations.extend(env.obligations);
            }
            VerificationEnvelope::from_parts(findings, obligations)
        }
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

    #[test]
    fn verifies_terraform_plan_json_cfn_templates_and_privesc_catalog() {
        let cfg = VerifyConfig::default();
        let pool = SolverPool::new(&cfg, 1).unwrap();

        // 1. Targeted privilege-escalation actions (`AttachRolePolicy`, `DeleteRolePermissionsBoundary`) caught
        let privesc_json = r#"{
          "Version": "2012-10-17",
          "Statement": [{
            "Effect": "Allow",
            "Action": ["iam:AttachRolePolicy", "iam:DeleteRolePermissionsBoundary"],
            "Resource": "*"
          }]
        }"#;
        let pe = verify_iam_str("privesc.json", privesc_json, &pool, &cfg);
        assert_eq!(pe.status, ProofStatus::Counterexample);
        assert!(
            pe.findings
                .iter()
                .any(|f| f.id == "IAM_PRIVILEGE_ESCALATION"),
            "expected IAM_PRIVILEGE_ESCALATION, got: {:?}",
            pe.findings
        );

        // 2. Terraform `terraform show -json`: Role with `*` clamped by Permissions Boundary -> PROVED
        let tf_safe = r#"{
          "format_version": "1.2",
          "planned_values": {
            "root_module": {
              "resources": [
                {
                  "address": "aws_iam_policy.boundary",
                  "type": "aws_iam_policy",
                  "values": {
                    "name": "app-boundary",
                    "arn": "arn:aws:iam::111122223333:policy/app-boundary",
                    "policy": "{\"Version\":\"2012-10-17\",\"Statement\":[{\"Effect\":\"Allow\",\"Action\":\"s3:GetObject\",\"Resource\":\"arn:aws:s3:::acme-data/*\"}]}"
                  }
                },
                {
                  "address": "aws_iam_role.worker",
                  "type": "aws_iam_role",
                  "values": {
                    "name": "worker-role",
                    "permissions_boundary": "arn:aws:iam::111122223333:policy/app-boundary",
                    "assume_role_policy": "{\"Version\":\"2012-10-17\",\"Statement\":[{\"Effect\":\"Allow\",\"Principal\":{\"Service\":\"ecs-tasks.amazonaws.com\"},\"Action\":\"sts:AssumeRole\"}]}"
                  }
                },
                {
                  "address": "aws_iam_role_policy.worker_inline",
                  "type": "aws_iam_role_policy",
                  "values": {
                    "role": "worker-role",
                    "policy": "{\"Version\":\"2012-10-17\",\"Statement\":[{\"Effect\":\"Allow\",\"Action\":\"*\",\"Resource\":\"*\"}]}"
                  }
                }
              ]
            }
          }
        }"#;
        let tf_safe_env = verify_iam_str("plan.json", tf_safe, &pool, &cfg);
        assert_eq!(
            tf_safe_env.status,
            ProofStatus::Proved,
            "Expected Terraform role clamped by permissions_boundary to prove, got: {:?}",
            tf_safe_env.findings
        );

        // 3. Terraform diff: dropping the permissions_boundary in plan v2 -> IAM_PRIVILEGE_WIDENING + IAM_WILDCARD_ADMIN
        let tf_widened = tf_safe.replace(
            "\"permissions_boundary\": \"arn:aws:iam::111122223333:policy/app-boundary\",",
            "\"permissions_boundary\": null,",
        );
        let tf_diff_env = verify_iam_diff_strs("plan.json", tf_safe, &tf_widened, &pool, &cfg);
        assert_eq!(tf_diff_env.status, ProofStatus::Counterexample);
        let dids: Vec<&str> = tf_diff_env.findings.iter().map(|f| f.id.as_str()).collect();
        assert!(
            dids.contains(&"IAM_PRIVILEGE_WIDENING"),
            "expected IAM_PRIVILEGE_WIDENING on Terraform plan diff: {dids:?}"
        );
        assert!(
            dids.contains(&"IAM_WILDCARD_ADMIN"),
            "expected IAM_WILDCARD_ADMIN after boundary removal: {dids:?}"
        );

        // 4. AWS CloudFormation / CDK synth JSON with Fn::Sub + public S3 bucket + role escalation
        let cfn_template = r#"{
          "AWSTemplateFormatVersion": "2010-09-09",
          "Resources": {
            "DataBucketPolicy": {
              "Type": "AWS::S3::BucketPolicy",
              "Properties": {
                "PolicyDocument": {
                  "Version": "2012-10-17",
                  "Statement": [{
                    "Effect": "Allow",
                    "Principal": "*",
                    "Action": "s3:GetObject",
                    "Resource": { "Fn::Sub": "arn:aws:s3:::${DataBucket}/*" }
                  }]
                }
              }
            },
            "DeployRole": {
              "Type": "AWS::IAM::Role",
              "Properties": {
                "AssumeRolePolicyDocument": {
                  "Version": "2012-10-17",
                  "Statement": [{
                    "Effect": "Allow",
                    "Principal": { "AWS": { "Fn::Sub": "arn:aws:iam::${AWS::AccountId}:root" } },
                    "Action": "sts:AssumeRole"
                  }]
                },
                "Policies": [{
                  "PolicyName": "Escalator",
                  "PolicyDocument": {
                    "Version": "2012-10-17",
                    "Statement": [{
                      "Effect": "Allow",
                      "Action": "iam:UpdateAssumeRolePolicy",
                      "Resource": "*"
                    }]
                  }
                }]
              }
            }
          }
        }"#;
        let cfn_env = verify_iam_str("stack.template.json", cfn_template, &pool, &cfg);
        assert_eq!(cfn_env.status, ProofStatus::Counterexample);
        let cids: Vec<&str> = cfn_env.findings.iter().map(|f| f.id.as_str()).collect();
        assert!(
            cids.contains(&"IAM_PUBLIC_RESOURCE_EXPOSURE"),
            "missing public S3 bucket finding in CFN: {cids:?}"
        );
        assert!(
            cids.contains(&"IAM_PRIVILEGE_ESCALATION"),
            "missing UpdateAssumeRolePolicy escalation in CFN: {cids:?}"
        );
    }
}
