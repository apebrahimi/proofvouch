use std::collections::{BTreeMap, BTreeSet};
use std::net::{Ipv4Addr, Ipv6Addr};

use crate::domains::iam::model::{IamEvalBundle, IamPolicyDoc, IamStatement};
use crate::solver::dfa::{DfaError, MintermPartition, PatternSpec, SixSegmentArnPartition};
use crate::solver::smtlib::{SmtExpr, SmtModel, SmtObligation, SmtSort, SmtVal};

#[derive(Debug, Clone)]
pub struct IamFragmentError {
    pub code: &'static str,
    pub message: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SetQuantifier {
    Single,
    ForAllValues,
    ForAnyValue,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BaseCondOp {
    StringEquals,
    StringNotEquals,
    StringEqualsIgnoreCase,
    StringNotEqualsIgnoreCase,
    StringLike,
    StringNotLike,
    ArnEquals,
    ArnNotEquals,
    ArnLike,
    ArnNotLike,
    NumericEquals,
    NumericNotEquals,
    NumericLessThan,
    NumericLessThanEquals,
    NumericGreaterThan,
    NumericGreaterThanEquals,
    DateEquals,
    DateNotEquals,
    DateLessThan,
    DateLessThanEquals,
    DateGreaterThan,
    DateGreaterThanEquals,
    Bool,
    IpAddress,
    NotIpAddress,
    Null,
}

impl BaseCondOp {
    pub fn is_negated_single(self) -> bool {
        matches!(
            self,
            Self::StringNotEquals
                | Self::StringNotEqualsIgnoreCase
                | Self::StringNotLike
                | Self::ArnNotEquals
                | Self::ArnNotLike
                | Self::NumericNotEquals
                | Self::DateNotEquals
                | Self::NotIpAddress
        )
    }
}

pub fn parse_condition_operator(
    raw_op: &str,
) -> Result<(SetQuantifier, BaseCondOp, bool), IamFragmentError> {
    let mut s = raw_op.trim();
    let quant = if let Some(rest) = s.strip_prefix("ForAllValues:") {
        s = rest;
        SetQuantifier::ForAllValues
    } else if let Some(rest) = s.strip_prefix("ForAnyValue:") {
        s = rest;
        SetQuantifier::ForAnyValue
    } else {
        SetQuantifier::Single
    };

    let (base_name, if_exists) = if let Some(stem) = s.strip_suffix("IfExists") {
        if stem == "Null" {
            return Err(IamFragmentError {
                code: "IAM_JSON_PARSE_ERROR",
                message: "NullIfExists is not a valid AWS IAM condition operator".to_string(),
            });
        }
        (stem, true)
    } else {
        (s, false)
    };

    let base = match base_name {
        "StringEquals" => BaseCondOp::StringEquals,
        "StringNotEquals" => BaseCondOp::StringNotEquals,
        "StringEqualsIgnoreCase" => BaseCondOp::StringEqualsIgnoreCase,
        "StringNotEqualsIgnoreCase" => BaseCondOp::StringNotEqualsIgnoreCase,
        "StringLike" => BaseCondOp::StringLike,
        "StringNotLike" => BaseCondOp::StringNotLike,
        "ArnEquals" | "ARNEquals" => BaseCondOp::ArnEquals,
        "ArnNotEquals" | "ARNNotEquals" => BaseCondOp::ArnNotEquals,
        "ArnLike" | "ARNLike" => BaseCondOp::ArnLike,
        "ArnNotLike" | "ARNNotLike" => BaseCondOp::ArnNotLike,
        "NumericEquals" => BaseCondOp::NumericEquals,
        "NumericNotEquals" => BaseCondOp::NumericNotEquals,
        "NumericLessThan" => BaseCondOp::NumericLessThan,
        "NumericLessThanEquals" => BaseCondOp::NumericLessThanEquals,
        "NumericGreaterThan" => BaseCondOp::NumericGreaterThan,
        "NumericGreaterThanEquals" => BaseCondOp::NumericGreaterThanEquals,
        "DateEquals" => BaseCondOp::DateEquals,
        "DateNotEquals" => BaseCondOp::DateNotEquals,
        "DateLessThan" => BaseCondOp::DateLessThan,
        "DateLessThanEquals" => BaseCondOp::DateLessThanEquals,
        "DateGreaterThan" => BaseCondOp::DateGreaterThan,
        "DateGreaterThanEquals" => BaseCondOp::DateGreaterThanEquals,
        "Bool" => BaseCondOp::Bool,
        "IpAddress" => BaseCondOp::IpAddress,
        "NotIpAddress" => BaseCondOp::NotIpAddress,
        "Null" => BaseCondOp::Null,
        other => {
            return Err(IamFragmentError {
                code: "IAM_EXTERNAL_AUTHZ_MECHANISM",
                message: format!(
                    "Unsupported or service-external IAM condition operator '{other}'"
                ),
            });
        }
    };

    Ok((quant, base, if_exists))
}

/// Parses an IPv4 or IPv6 CIDR (or bare IP) into `(network_u128, mask_u128, is_ipv4)`.
pub fn parse_cidr_128(raw: &str) -> Result<(u128, u128, bool), IamFragmentError> {
    let (addr_part, prefix_opt) = match raw.split_once('/') {
        Some((a, p)) => (a.trim(), Some(p.trim())),
        None => (raw.trim(), None),
    };

    if let Ok(v4) = addr_part.parse::<Ipv4Addr>() {
        let pfx: u32 = match prefix_opt {
            Some(p) => p.parse().map_err(|_| IamFragmentError {
                code: "IAM_JSON_PARSE_ERROR",
                message: format!("Invalid IPv4 CIDR prefix in '{raw}'"),
            })?,
            None => 32,
        };
        if pfx > 32 {
            return Err(IamFragmentError {
                code: "IAM_JSON_PARSE_ERROR",
                message: format!("IPv4 CIDR prefix > 32 in '{raw}'"),
            });
        }
        let mask32: u32 = if pfx == 0 { 0 } else { u32::MAX << (32 - pfx) };
        let ip32 = u32::from(v4);
        let net128 = (ip32 & mask32) as u128;
        let mask128 = (!0_u128 << 32) | (mask32 as u128);
        return Ok((net128, mask128, true));
    }

    if let Ok(v6) = addr_part.parse::<Ipv6Addr>() {
        let pfx: u32 = match prefix_opt {
            Some(p) => p.parse().map_err(|_| IamFragmentError {
                code: "IAM_JSON_PARSE_ERROR",
                message: format!("Invalid IPv6 CIDR prefix in '{raw}'"),
            })?,
            None => 128,
        };
        if pfx > 128 {
            return Err(IamFragmentError {
                code: "IAM_JSON_PARSE_ERROR",
                message: format!("IPv6 CIDR prefix > 128 in '{raw}'"),
            });
        }
        let mask128: u128 = if pfx == 0 {
            0
        } else {
            u128::MAX << (128 - pfx)
        };
        let ip128 = u128::from(v6);
        let net128 = ip128 & mask128;
        return Ok((net128, mask128, false));
    }

    Err(IamFragmentError {
        code: "IAM_JSON_PARSE_ERROR",
        message: format!("Invalid IPv4/IPv6 CIDR literal '{raw}'"),
    })
}

/// Parses ISO-8601 (`YYYY-MM-DD` or `YYYY-MM-DDTHH:MM:SSZ`) or UNIX epoch string into integer seconds.
pub fn parse_iam_date_epoch(raw: &str) -> Result<i128, IamFragmentError> {
    let s = raw.trim();
    if let Ok(epoch) = s.parse::<i128>() {
        return Ok(epoch);
    }
    // Parse YYYY-MM-DD[THH:MM:SS...] deterministically without external timezone dependence
    let bytes = s.as_bytes();
    if bytes.len() >= 10 && bytes[4] == b'-' && bytes[7] == b'-' {
        let year: i128 = s[0..4].parse().map_err(|_| date_err(raw))?;
        let month: i128 = s[5..7].parse().map_err(|_| date_err(raw))?;
        let day: i128 = s[8..10].parse().map_err(|_| date_err(raw))?;
        let mut hour = 0_i128;
        let mut min = 0_i128;
        let mut sec = 0_i128;
        if bytes.len() >= 19 && (bytes[10] == b'T' || bytes[10] == b' ') {
            hour = s[11..13].parse().map_err(|_| date_err(raw))?;
            min = s[14..16].parse().map_err(|_| date_err(raw))?;
            sec = s[17..19].parse().map_err(|_| date_err(raw))?;
        }
        let days = civil_days_from_epoch(year, month, day);
        return Ok(days * 86_400 + hour * 3600 + min * 60 + sec);
    }
    Err(date_err(raw))
}

fn date_err(raw: &str) -> IamFragmentError {
    IamFragmentError {
        code: "IAM_JSON_PARSE_ERROR",
        message: format!("Invalid AWS IAM Date literal '{raw}'"),
    }
}

fn civil_days_from_epoch(y: i128, m: i128, d: i128) -> i128 {
    let y_adj = y - if m <= 2 { 1 } else { 0 };
    let era = if y_adj >= 0 { y_adj } else { y_adj - 399 } / 400;
    let yoe = y_adj - era * 400;
    let mp = m + if m > 2 { -3 } else { 9 };
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Checks policy value strings for `${...}` policy variable references.
/// - Pure exact variable reference `"${aws:PrincipalTag/team}"` -> `Ok(Some("aws:principaltag/team"))`
/// - Wildcard/affix interpolation `"arn:aws:s3:::b/${aws:username}/*"` -> `Err(IAM_DYNAMIC_VAR_INTERPOLATION)`
/// - Plain literal/pattern without `${` -> `Ok(None)`
pub fn classify_policy_variable(val: &str) -> Result<Option<String>, IamFragmentError> {
    if !val.contains("${") {
        return Ok(None);
    }
    if let Some(inner) = val.strip_prefix("${").and_then(|s| s.strip_suffix('}')) {
        if !inner.contains("${")
            && !inner.contains('*')
            && !inner.contains('?')
            && !inner.is_empty()
        {
            return Ok(Some(inner.to_ascii_lowercase()));
        }
    }
    Err(IamFragmentError {
        code: "IAM_DYNAMIC_VAR_INTERPOLATION",
        message: format!(
            "Dynamic string/wildcard interpolation '{val}' cannot be decided without runtime string concatenation theory"
        ),
    })
}

pub fn check_unsupported_context_key(key: &str) -> Result<(), IamFragmentError> {
    let low = key.to_ascii_lowercase();
    if low == "aws:calledviafirst" || low == "aws:calledvialast" {
        return Err(IamFragmentError {
            code: "IAM_CALLED_VIA_ORDERING",
            message: format!(
                "Ordered multi-hop chain context key '{key}' is outside static single-request fragment"
            ),
        });
    }
    if low.starts_with("cognito-identity.amazonaws.com:")
        || low == "kms:grantoperations"
        || low == "kms:grantconstraintType"
    {
        return Err(IamFragmentError {
            code: "IAM_EXTERNAL_AUTHZ_MECHANISM",
            message: format!(
                "External authorization mechanism key '{key}' is outside IAM fragment"
            ),
        });
    }
    Ok(())
}

/// Pre-compiled DFA minterm arenas for an entire IAM bundle (or old+new diff pair).
pub struct IamDfaArenas {
    pub action_specs: Vec<PatternSpec>,
    pub action_part: MintermPartition,
    pub resource_specs: Vec<PatternSpec>,
    pub resource_part: MintermPartition,
    pub principal_specs: Vec<PatternSpec>,
    pub principal_part: MintermPartition,
    /// Shared string condition partition (`StringEquals`/`StringLike` + `${var}` symbolic comparisons)
    pub cond_str_specs: Vec<PatternSpec>,
    pub cond_str_part: MintermPartition,
    /// 6-segment ARN condition partition (`ArnEquals`/`ArnLike`)
    pub cond_arn_specs: Vec<(String, bool)>,
    pub cond_arn_part: SixSegmentArnPartition,
    /// Canonical untrusted external account ID guaranteed not to collide with trusted accounts in bundle
    pub untrusted_external_principal: String,
}

impl IamDfaArenas {
    pub fn build(bundles: &[&IamEvalBundle]) -> Result<Self, IamFragmentError> {
        let mut action_specs = Vec::new();
        let mut resource_specs = Vec::new();
        let mut principal_specs = Vec::new();
        let mut cond_str_specs = Vec::new();
        let mut cond_arn_specs: Vec<(String, bool)> = Vec::new();

        // Pick an external probe account ID not explicitly trusted anywhere in `bundles`
        let mut mentioned_accounts = BTreeSet::new();
        for b in bundles {
            mentioned_accounts.insert(b.principal_account.clone());
            mentioned_accounts.insert(b.resource_account.clone());
            for doc in all_docs_in_bundle(b) {
                for st in &doc.statements {
                    for pclause in [&st.principals, &st.not_principals] {
                        if let Some(crate::domains::iam::model::PrincipalClause::List(plist)) =
                            pclause
                        {
                            for p in plist {
                                for cand in ["999988887777", "000099998888", "888877776666"] {
                                    if p.contains(cand) {
                                        mentioned_accounts.insert(cand.to_string());
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        let untrusted_acct = ["999988887777", "000099998888", "888877776666"]
            .into_iter()
            .find(|c| !mentioned_accounts.contains(*c))
            .unwrap_or("000099998888");
        let untrusted_external_principal = format!("arn:aws:iam::{untrusted_acct}:user/external");

        // Seed canonical probe actions (including AWS IAM privilege-escalation catalog),
        // resources, principals, and string tokens
        for a in [
            "iam:CreateAccessKey",
            "iam:PassRole",
            "sts:AssumeRole",
            "iam:CreatePolicyVersion",
            "iam:SetDefaultPolicyVersion",
            "iam:AttachUserPolicy",
            "iam:AttachRolePolicy",
            "iam:AttachGroupPolicy",
            "iam:PutUserPolicy",
            "iam:PutRolePolicy",
            "iam:PutGroupPolicy",
            "iam:UpdateAssumeRolePolicy",
            "iam:DeleteRolePermissionsBoundary",
            "iam:DeleteUserPermissionsBoundary",
            "iam:AddUserToGroup",
            "iam:CreateLoginProfile",
            "iam:UpdateLoginProfile",
            "s3:GetObject",
            "s3:PutObject",
            "s3:DeleteBucket",
            "ec2:RunInstances",
        ] {
            push_unique(
                &mut action_specs,
                PatternSpec::Exact {
                    value: a.to_string(),
                    case_insensitive: true,
                },
            );
        }
        let mut seed_accts = BTreeSet::new();
        seed_accts.insert("111122223333".to_string());
        for b in bundles {
            seed_accts.insert(b.principal_account.clone());
            seed_accts.insert(b.resource_account.clone());
        }
        for acct in &seed_accts {
            for r in [
                format!("arn:aws:iam::{acct}:user/admin"),
                format!("arn:aws:iam::{acct}:role/AdminRole"),
                format!("arn:aws:iam::{acct}:policy/AdminPolicy"),
            ] {
                push_unique(
                    &mut resource_specs,
                    PatternSpec::Exact {
                        value: r.clone(),
                        case_insensitive: false,
                    },
                );
                push_unique_arn(&mut cond_arn_specs, (r, false));
            }
        }
        push_unique(
            &mut resource_specs,
            PatternSpec::Exact {
                value: "arn:aws:s3:::prod-bucket/secret.txt".to_string(),
                case_insensitive: false,
            },
        );
        push_unique_arn(
            &mut cond_arn_specs,
            ("arn:aws:s3:::prod-bucket/secret.txt".to_string(), false),
        );

        for b in bundles {
            for acct in [&b.principal_account, &b.resource_account] {
                for p_seed in [
                    format!("arn:aws:iam::{acct}:user/alice"),
                    format!("arn:aws:iam::{acct}:role/app-role"),
                    format!("arn:aws:iam::{acct}:root"),
                ] {
                    push_unique(
                        &mut principal_specs,
                        PatternSpec::Exact {
                            value: p_seed,
                            case_insensitive: false,
                        },
                    );
                }
            }
        }
        for p_extra in [
            "anonymous".to_string(),
            untrusted_external_principal.clone(),
        ] {
            push_unique(
                &mut principal_specs,
                PatternSpec::Exact {
                    value: p_extra,
                    case_insensitive: false,
                },
            );
        }
        for s_seed in ["val_alpha", "val_beta", "o-111111", "o-999999"] {
            push_unique(
                &mut cond_str_specs,
                PatternSpec::Exact {
                    value: s_seed.to_string(),
                    case_insensitive: false,
                },
            );
        }

        for bundle in bundles {
            for doc in all_docs_in_bundle(bundle) {
                for st in &doc.statements {
                    if st.effect == crate::domains::iam::model::IamEffect::Allow
                        && st.not_principals.is_some()
                    {
                        return Err(IamFragmentError {
                            code: "IAM_NOT_PRINCIPAL_AMBIGUOUS",
                            message: "Effect 'Allow' combined with 'NotPrincipal' is prohibited/ambiguous in AWS IAM".to_string(),
                        });
                    }
                    for items in [&st.actions, &st.not_actions].into_iter().flatten() {
                        for pat in items {
                            let _ = classify_policy_variable(pat)?;
                            push_unique(
                                &mut action_specs,
                                PatternSpec::Glob {
                                    pattern: pat.clone(),
                                    case_insensitive: true,
                                },
                            );
                        }
                    }
                    for items in [&st.resources, &st.not_resources].into_iter().flatten() {
                        for pat in items {
                            let _ = classify_policy_variable(pat)?;
                            push_unique(
                                &mut resource_specs,
                                PatternSpec::Glob {
                                    pattern: pat.clone(),
                                    case_insensitive: false,
                                },
                            );
                        }
                    }
                    for pclause in [&st.principals, &st.not_principals] {
                        if let Some(crate::domains::iam::model::PrincipalClause::List(plist)) =
                            pclause
                        {
                            for p in plist {
                                let norm = normalize_principal_pattern(p);
                                push_unique(
                                    &mut principal_specs,
                                    PatternSpec::Glob {
                                        pattern: norm,
                                        case_insensitive: false,
                                    },
                                );
                            }
                        }
                    }

                    for (raw_op, kv_map) in &st.conditions {
                        let (_quant, base_op, _ife) = parse_condition_operator(raw_op)?;
                        for (ctx_key, vals) in kv_map {
                            check_unsupported_context_key(ctx_key)?;
                            for v in vals {
                                let var_ref = classify_policy_variable(v)?;
                                if var_ref.is_some() {
                                    continue;
                                }
                                match base_op {
                                    BaseCondOp::StringEquals | BaseCondOp::StringNotEquals => {
                                        push_unique(
                                            &mut cond_str_specs,
                                            PatternSpec::Exact {
                                                value: v.clone(),
                                                case_insensitive: false,
                                            },
                                        );
                                    }
                                    BaseCondOp::StringEqualsIgnoreCase
                                    | BaseCondOp::StringNotEqualsIgnoreCase => {
                                        push_unique(
                                            &mut cond_str_specs,
                                            PatternSpec::Exact {
                                                value: v.clone(),
                                                case_insensitive: true,
                                            },
                                        );
                                    }
                                    BaseCondOp::StringLike | BaseCondOp::StringNotLike => {
                                        push_unique(
                                            &mut cond_str_specs,
                                            PatternSpec::Glob {
                                                pattern: v.clone(),
                                                case_insensitive: false,
                                            },
                                        );
                                    }
                                    BaseCondOp::ArnEquals
                                    | BaseCondOp::ArnNotEquals
                                    | BaseCondOp::ArnLike
                                    | BaseCondOp::ArnNotLike => {
                                        push_unique_arn(&mut cond_arn_specs, (v.clone(), false));
                                    }
                                    BaseCondOp::IpAddress | BaseCondOp::NotIpAddress => {
                                        let _ = parse_cidr_128(v)?;
                                    }
                                    BaseCondOp::DateEquals
                                    | BaseCondOp::DateNotEquals
                                    | BaseCondOp::DateLessThan
                                    | BaseCondOp::DateLessThanEquals
                                    | BaseCondOp::DateGreaterThan
                                    | BaseCondOp::DateGreaterThanEquals => {
                                        let _ = parse_iam_date_epoch(v)?;
                                    }
                                    BaseCondOp::NumericEquals
                                    | BaseCondOp::NumericNotEquals
                                    | BaseCondOp::NumericLessThan
                                    | BaseCondOp::NumericLessThanEquals
                                    | BaseCondOp::NumericGreaterThan
                                    | BaseCondOp::NumericGreaterThanEquals => {
                                        v.parse::<i128>().map_err(|_| IamFragmentError {
                                            code: "IAM_JSON_PARSE_ERROR",
                                            message: format!(
                                                "Non-integer Numeric condition value '{v}'"
                                            ),
                                        })?;
                                    }
                                    BaseCondOp::Bool | BaseCondOp::Null => {}
                                }
                            }
                        }
                    }
                }
            }
        }

        let map_dfa =
            |r: Result<MintermPartition, DfaError>| -> Result<MintermPartition, IamFragmentError> {
                r.map_err(|e| IamFragmentError {
                    code: "DFA_STATE_CAP_EXCEEDED",
                    message: e.to_string(),
                })
            };

        Ok(Self {
            action_part: map_dfa(MintermPartition::build(&action_specs))?,
            action_specs,
            resource_part: map_dfa(MintermPartition::build(&resource_specs))?,
            resource_specs,
            principal_part: map_dfa(MintermPartition::build(&principal_specs))?,
            principal_specs,
            cond_str_part: map_dfa(MintermPartition::build(&cond_str_specs))?,
            cond_str_specs,
            cond_arn_part: SixSegmentArnPartition::build(&cond_arn_specs).map_err(|e| {
                IamFragmentError {
                    code: "DFA_STATE_CAP_EXCEEDED",
                    message: e.to_string(),
                }
            })?,
            cond_arn_specs,
            untrusted_external_principal,
        })
    }

    pub fn action_idx(&self, spec: &PatternSpec) -> Option<usize> {
        self.action_specs.iter().position(|s| s == spec)
    }

    pub fn resource_idx(&self, spec: &PatternSpec) -> Option<usize> {
        self.resource_specs.iter().position(|s| s == spec)
    }

    pub fn principal_idx(&self, spec: &PatternSpec) -> Option<usize> {
        self.principal_specs.iter().position(|s| s == spec)
    }

    pub fn cond_str_idx(&self, spec: &PatternSpec) -> Option<usize> {
        self.cond_str_specs.iter().position(|s| s == spec)
    }

    pub fn cond_arn_idx(&self, pat: &str, ci: bool) -> Option<usize> {
        self.cond_arn_specs
            .iter()
            .position(|(p, c)| p == pat && *c == ci)
    }
}

pub fn normalize_principal_pattern(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.len() == 12 && trimmed.chars().all(|c| c.is_ascii_digit()) {
        format!("arn:aws:iam::{trimmed}:root")
    } else {
        trimmed.to_string()
    }
}

pub fn all_docs_in_bundle(b: &IamEvalBundle) -> Vec<&IamPolicyDoc> {
    let mut out: Vec<&IamPolicyDoc> = Vec::new();
    out.extend(b.identity_policies.iter());
    if let Some(r) = &b.resource_policy {
        out.push(r);
    }
    if let Some(pb) = &b.permissions_boundary {
        out.push(pb);
    }
    if let Some(sp) = &b.session_policy {
        out.push(sp);
    }
    out.extend(b.scp_policies.iter());
    out.extend(b.rcp_policies.iter());
    if let Some(vp) = &b.vpce_policy {
        out.push(vp);
    }
    out
}

fn push_unique(vec: &mut Vec<PatternSpec>, item: PatternSpec) {
    if !vec.contains(&item) {
        vec.push(item);
    }
}

fn push_unique_arn(vec: &mut Vec<(String, bool)>, item: (String, bool)) {
    if !vec.contains(&item) {
        vec.push(item);
    }
}

pub struct IamRequestCtx<'a> {
    pub arenas: &'a IamDfaArenas,
    pub ob: &'a mut SmtObligation,
    pub declared_single_str_keys: BTreeSet<String>,
    pub declared_set_str_keys: BTreeSet<String>,
    pub declared_arn_keys: BTreeSet<String>,
    pub declared_num_keys: BTreeSet<String>,
    pub declared_bool_keys: BTreeSet<String>,
    pub declared_ip_keys: BTreeSet<String>,
    pub key_pretty_names: BTreeMap<String, String>,
}

impl<'a> IamRequestCtx<'a> {
    pub fn new(arenas: &'a IamDfaArenas, ob: &'a mut SmtObligation) -> Self {
        arenas
            .principal_part
            .declare_single_var(ob, "req__principal");
        arenas.action_part.declare_single_var(ob, "req__action");
        arenas.resource_part.declare_single_var(ob, "req__resource");
        Self {
            arenas,
            ob,
            declared_single_str_keys: BTreeSet::new(),
            declared_set_str_keys: BTreeSet::new(),
            declared_arn_keys: BTreeSet::new(),
            declared_num_keys: BTreeSet::new(),
            declared_bool_keys: BTreeSet::new(),
            declared_ip_keys: BTreeSet::new(),
            key_pretty_names: BTreeMap::new(),
        }
    }

    pub fn key_id(&mut self, raw_key: &str) -> String {
        let low = raw_key.to_ascii_lowercase();
        let clean: String = low
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
            .collect();
        self.key_pretty_names
            .entry(clean.clone())
            .or_insert_with(|| low);
        clean
    }

    pub fn ensure_present_var(&mut self, kid: &str) -> String {
        let p = format!("ctx__{kid}__present");
        self.ob.declare_const(&p, SmtSort::Bool);
        p
    }

    fn ensure_single_str_key(&mut self, kid: &str) -> (String, String) {
        let p = self.ensure_present_var(kid);
        let v = format!("ctx__{kid}__str");
        if self.declared_single_str_keys.insert(kid.to_string()) {
            self.arenas.cond_str_part.declare_single_var(self.ob, &v);
            if self.declared_set_str_keys.contains(kid) {
                self.couple_single_and_set_str_key(kid);
            }
        }
        (p, v)
    }

    fn ensure_set_str_key(&mut self, kid: &str) -> (String, String) {
        let p = format!("ctx__{kid}__present");
        let s = format!("ctx__{kid}__set");
        if self.declared_set_str_keys.insert(kid.to_string()) {
            self.arenas
                .cond_str_part
                .declare_multivalued_set(self.ob, &s, &p);
            if self.declared_single_str_keys.contains(kid) {
                self.couple_single_and_set_str_key(kid);
            }
        }
        (p, s)
    }

    fn couple_single_and_set_str_key(&mut self, kid: &str) {
        let p = format!("ctx__{kid}__present");
        let cls_v = format!("ctx__{kid}__str__cls");
        let set_v = format!("ctx__{kid}__set");
        for c in &self.arenas.cond_str_part.classes {
            let mb = format!("{set_v}__mb_{}", c.index);
            self.ob.assert(SmtExpr::implies(
                SmtExpr::and(vec![
                    SmtExpr::var(&p),
                    SmtExpr::eq(SmtExpr::var(&cls_v), SmtExpr::IntLit(c.index as i128)),
                ]),
                SmtExpr::var(&mb),
            ));
        }
    }

    fn ensure_arn_key(&mut self, kid: &str) -> (String, String) {
        let p = self.ensure_present_var(kid);
        let v = format!("ctx__{kid}__arn");
        if self.declared_arn_keys.insert(kid.to_string()) {
            self.arenas.cond_arn_part.declare_arn_var(self.ob, &v);
        }
        (p, v)
    }

    fn ensure_num_key(&mut self, kid: &str) -> (String, String) {
        let p = self.ensure_present_var(kid);
        let v = format!("ctx__{kid}__num");
        if self.declared_num_keys.insert(kid.to_string()) {
            self.ob.declare_const(&v, SmtSort::Int);
            self.ob.minimize(SmtExpr::Abs(Box::new(SmtExpr::var(&v))));
        }
        (p, v)
    }

    fn ensure_bool_key(&mut self, kid: &str) -> (String, String) {
        let p = self.ensure_present_var(kid);
        let v = format!("ctx__{kid}__bool");
        if self.declared_bool_keys.insert(kid.to_string()) {
            self.ob.declare_const(&v, SmtSort::Bool);
        }
        (p, v)
    }

    fn ensure_ip_key(&mut self, kid: &str) -> (String, String, String) {
        let p = self.ensure_present_var(kid);
        let bv = format!("ctx__{kid}__ip128");
        let v4 = format!("ctx__{kid}__ipv4");
        if self.declared_ip_keys.insert(kid.to_string()) {
            self.ob.declare_const(&bv, SmtSort::BitVec(128));
            self.ob.declare_const(&v4, SmtSort::Bool);
            // If IPv4, upper 96 bits of 128-bit BV must be zero
            let high_mask = SmtExpr::BvLit128(!0_u128 << 32, 128);
            self.ob.assert(SmtExpr::implies(
                SmtExpr::var(&v4),
                SmtExpr::eq(
                    SmtExpr::BvAnd(Box::new(SmtExpr::var(&bv)), Box::new(high_mask)),
                    SmtExpr::BvLit128(0, 128),
                ),
            ));
        }
        (p, bv, v4)
    }

    /// Lowers a statement's entire `Condition` block (AND across operators, AND across keys).
    pub fn lower_statement_conditions(
        &mut self,
        stmt: &IamStatement,
    ) -> Result<SmtExpr, IamFragmentError> {
        let mut conj = Vec::new();
        for (raw_op, kv_map) in &stmt.conditions {
            let (quant, base_op, if_exists) = parse_condition_operator(raw_op)?;
            for (raw_key, vals) in kv_map {
                conj.push(
                    self.lower_single_condition_entry(quant, base_op, if_exists, raw_key, vals)?,
                );
            }
        }
        Ok(SmtExpr::and(conj))
    }

    fn lower_single_condition_entry(
        &mut self,
        quant: SetQuantifier,
        base_op: BaseCondOp,
        if_exists: bool,
        raw_key: &str,
        vals: &[String],
    ) -> Result<SmtExpr, IamFragmentError> {
        let kid = self.key_id(raw_key);

        // 1. `Null` condition operator
        if base_op == BaseCondOp::Null {
            let p = self.ensure_present_var(&kid);
            let want_null = vals
                .first()
                .map(|s| s.eq_ignore_ascii_case("true"))
                .unwrap_or(true);
            return Ok(if want_null {
                SmtExpr::not(SmtExpr::var(&p))
            } else {
                SmtExpr::var(&p)
            });
        }

        // 2. Multivalued `ForAllValues:` / `ForAnyValue:` via DFA Minterm Boolean Vector
        if quant != SetQuantifier::Single {
            let (present_v, set_v) = self.ensure_set_str_key(&kid);
            let mut pat_indices = Vec::new();
            for v in vals {
                let spec = match base_op {
                    BaseCondOp::StringEquals | BaseCondOp::StringNotEquals => PatternSpec::Exact {
                        value: v.clone(),
                        case_insensitive: false,
                    },
                    BaseCondOp::StringEqualsIgnoreCase | BaseCondOp::StringNotEqualsIgnoreCase => {
                        PatternSpec::Exact {
                            value: v.clone(),
                            case_insensitive: true,
                        }
                    }
                    BaseCondOp::StringLike | BaseCondOp::StringNotLike => PatternSpec::Glob {
                        pattern: v.clone(),
                        case_insensitive: false,
                    },
                    _ => {
                        return Err(IamFragmentError {
                            code: "IAM_EXTERNAL_AUTHZ_MECHANISM",
                            message: format!(
                                "Set quantifier on non-string operator '{base_op:?}' is outside v0.1 fragment"
                            ),
                        });
                    }
                };
                if let Some(idx) = self.arenas.cond_str_idx(&spec) {
                    pat_indices.push(idx);
                }
            }
            let neg = base_op.is_negated_single();
            return Ok(match quant {
                SetQuantifier::ForAllValues => {
                    self.arenas
                        .cond_str_part
                        .expr_for_all_values(&set_v, &pat_indices, neg)
                }
                SetQuantifier::ForAnyValue => {
                    let any_expr =
                        self.arenas
                            .cond_str_part
                            .expr_for_any_value(&set_v, &pat_indices, neg);
                    if if_exists {
                        SmtExpr::or(vec![SmtExpr::not(SmtExpr::var(&present_v)), any_expr])
                    } else {
                        any_expr
                    }
                }
                SetQuantifier::Single => unreachable!(),
            });
        }

        // 3. Single-valued operators:
        //    - Positive: `present_K && OR_v Op(K, v)` (`IfExists`: `!present_K || OR_v Op(K, v)`)
        //    - Negated:  `!present_K || AND_v !Op(K, v)` (missing key -> TRUE per AWS IAM spec!)
        let is_neg = base_op.is_negated_single();
        match base_op {
            BaseCondOp::StringEquals
            | BaseCondOp::StringNotEquals
            | BaseCondOp::StringEqualsIgnoreCase
            | BaseCondOp::StringNotEqualsIgnoreCase
            | BaseCondOp::StringLike
            | BaseCondOp::StringNotLike => {
                let (present_v, str_v) = self.ensure_single_str_key(&kid);
                let mut pos_matches = Vec::with_capacity(vals.len());
                for v in vals {
                    if let Some(var_key) = classify_policy_variable(v)? {
                        let ref_kid = self.key_id(&var_key);
                        let (ref_p, ref_str) = self.ensure_single_str_key(&ref_kid);
                        pos_matches.push(SmtExpr::and(vec![
                            SmtExpr::var(&ref_p),
                            SmtExpr::eq(
                                SmtExpr::var(format!("{str_v}__cls")),
                                SmtExpr::var(format!("{ref_str}__cls")),
                            ),
                        ]));
                    } else {
                        let spec = match base_op {
                            BaseCondOp::StringEquals | BaseCondOp::StringNotEquals => {
                                PatternSpec::Exact {
                                    value: v.clone(),
                                    case_insensitive: false,
                                }
                            }
                            BaseCondOp::StringEqualsIgnoreCase
                            | BaseCondOp::StringNotEqualsIgnoreCase => PatternSpec::Exact {
                                value: v.clone(),
                                case_insensitive: true,
                            },
                            _ => PatternSpec::Glob {
                                pattern: v.clone(),
                                case_insensitive: false,
                            },
                        };
                        if let Some(pidx) = self.arenas.cond_str_idx(&spec) {
                            pos_matches
                                .push(self.arenas.cond_str_part.match_expr_single(&str_v, pidx));
                        }
                    }
                }
                Ok(combine_single_op(
                    &present_v,
                    pos_matches,
                    is_neg,
                    if_exists,
                ))
            }
            BaseCondOp::ArnEquals
            | BaseCondOp::ArnNotEquals
            | BaseCondOp::ArnLike
            | BaseCondOp::ArnNotLike => {
                let (present_v, arn_v) = self.ensure_arn_key(&kid);
                let mut pos_matches = Vec::with_capacity(vals.len());
                for v in vals {
                    if let Some(pidx) = self.arenas.cond_arn_idx(v, false) {
                        pos_matches.push(self.arenas.cond_arn_part.match_arn_expr(&arn_v, pidx));
                    }
                }
                Ok(combine_single_op(
                    &present_v,
                    pos_matches,
                    is_neg,
                    if_exists,
                ))
            }
            BaseCondOp::IpAddress | BaseCondOp::NotIpAddress => {
                let (present_v, ip_bv, ip_v4) = self.ensure_ip_key(&kid);
                let mut pos_matches = Vec::with_capacity(vals.len());
                for v in vals {
                    let (net, mask, want_v4) = parse_cidr_128(v)?;
                    let fam_match = if want_v4 {
                        SmtExpr::var(&ip_v4)
                    } else {
                        SmtExpr::not(SmtExpr::var(&ip_v4))
                    };
                    let masked_eq = SmtExpr::eq(
                        SmtExpr::BvAnd(
                            Box::new(SmtExpr::var(&ip_bv)),
                            Box::new(SmtExpr::BvLit128(mask, 128)),
                        ),
                        SmtExpr::BvLit128(net, 128),
                    );
                    pos_matches.push(SmtExpr::and(vec![fam_match, masked_eq]));
                }
                Ok(combine_single_op(
                    &present_v,
                    pos_matches,
                    is_neg,
                    if_exists,
                ))
            }
            BaseCondOp::Bool => {
                let (present_v, b_var) = self.ensure_bool_key(&kid);
                let mut pos_matches = Vec::with_capacity(vals.len());
                for v in vals {
                    let want = v.eq_ignore_ascii_case("true");
                    pos_matches.push(if want {
                        SmtExpr::var(&b_var)
                    } else {
                        SmtExpr::not(SmtExpr::var(&b_var))
                    });
                }
                Ok(combine_single_op(&present_v, pos_matches, false, if_exists))
            }
            BaseCondOp::NumericEquals
            | BaseCondOp::NumericNotEquals
            | BaseCondOp::NumericLessThan
            | BaseCondOp::NumericLessThanEquals
            | BaseCondOp::NumericGreaterThan
            | BaseCondOp::NumericGreaterThanEquals => {
                let (present_v, n_var) = self.ensure_num_key(&kid);
                let mut pos_matches = Vec::with_capacity(vals.len());
                for v in vals {
                    let num: i128 = v.parse().unwrap_or(0);
                    let cmp = match base_op {
                        BaseCondOp::NumericEquals | BaseCondOp::NumericNotEquals => {
                            SmtExpr::eq(SmtExpr::var(&n_var), SmtExpr::IntLit(num))
                        }
                        BaseCondOp::NumericLessThan => SmtExpr::Lt(
                            Box::new(SmtExpr::var(&n_var)),
                            Box::new(SmtExpr::IntLit(num)),
                        ),
                        BaseCondOp::NumericLessThanEquals => SmtExpr::Le(
                            Box::new(SmtExpr::var(&n_var)),
                            Box::new(SmtExpr::IntLit(num)),
                        ),
                        BaseCondOp::NumericGreaterThan => SmtExpr::Gt(
                            Box::new(SmtExpr::var(&n_var)),
                            Box::new(SmtExpr::IntLit(num)),
                        ),
                        _ => SmtExpr::Ge(
                            Box::new(SmtExpr::var(&n_var)),
                            Box::new(SmtExpr::IntLit(num)),
                        ),
                    };
                    pos_matches.push(cmp);
                }
                Ok(combine_single_op(
                    &present_v,
                    pos_matches,
                    is_neg,
                    if_exists,
                ))
            }
            BaseCondOp::DateEquals
            | BaseCondOp::DateNotEquals
            | BaseCondOp::DateLessThan
            | BaseCondOp::DateLessThanEquals
            | BaseCondOp::DateGreaterThan
            | BaseCondOp::DateGreaterThanEquals => {
                let (present_v, n_var) = self.ensure_num_key(&kid);
                let mut pos_matches = Vec::with_capacity(vals.len());
                for v in vals {
                    let ts = parse_iam_date_epoch(v)?;
                    let cmp = match base_op {
                        BaseCondOp::DateEquals | BaseCondOp::DateNotEquals => {
                            SmtExpr::eq(SmtExpr::var(&n_var), SmtExpr::IntLit(ts))
                        }
                        BaseCondOp::DateLessThan => SmtExpr::Lt(
                            Box::new(SmtExpr::var(&n_var)),
                            Box::new(SmtExpr::IntLit(ts)),
                        ),
                        BaseCondOp::DateLessThanEquals => SmtExpr::Le(
                            Box::new(SmtExpr::var(&n_var)),
                            Box::new(SmtExpr::IntLit(ts)),
                        ),
                        BaseCondOp::DateGreaterThan => SmtExpr::Gt(
                            Box::new(SmtExpr::var(&n_var)),
                            Box::new(SmtExpr::IntLit(ts)),
                        ),
                        _ => SmtExpr::Ge(
                            Box::new(SmtExpr::var(&n_var)),
                            Box::new(SmtExpr::IntLit(ts)),
                        ),
                    };
                    pos_matches.push(cmp);
                }
                Ok(combine_single_op(
                    &present_v,
                    pos_matches,
                    is_neg,
                    if_exists,
                ))
            }
            BaseCondOp::Null => unreachable!(),
        }
    }

    pub fn decode_witness(&self, model: &SmtModel) -> BTreeMap<String, serde_json::Value> {
        let mut out = BTreeMap::new();
        if let Some(p) = self
            .arenas
            .principal_part
            .decode_single_witness(model, "req__principal")
        {
            out.insert("principal".to_string(), serde_json::json!(p));
        }
        if let Some(a) = self
            .arenas
            .action_part
            .decode_single_witness(model, "req__action")
        {
            out.insert("action".to_string(), serde_json::json!(a));
        }
        if let Some(r) = self
            .arenas
            .resource_part
            .decode_single_witness(model, "req__resource")
        {
            out.insert("resource".to_string(), serde_json::json!(r));
        }

        for (kid, pretty) in &self.key_pretty_names {
            let p_var = format!("ctx__{kid}__present");
            let is_present = matches!(model.get(&p_var), Some(SmtVal::Bool(true)));
            if self.declared_set_str_keys.contains(kid) {
                let set_v = format!("ctx__{kid}__set");
                let elems = self.arenas.cond_str_part.decode_set_witness(model, &set_v);
                out.insert(format!("context.{pretty}"), serde_json::json!(elems));
            } else if !is_present {
                out.insert(format!("context.{pretty}"), serde_json::Value::Null);
            } else if self.declared_single_str_keys.contains(kid) {
                if let Some(w) = self
                    .arenas
                    .cond_str_part
                    .decode_single_witness(model, &format!("ctx__{kid}__str"))
                {
                    out.insert(format!("context.{pretty}"), serde_json::json!(w));
                }
            } else if self.declared_arn_keys.contains(kid) {
                if let Some(w) = self
                    .arenas
                    .cond_arn_part
                    .decode_arn_witness(model, &format!("ctx__{kid}__arn"))
                {
                    out.insert(format!("context.{pretty}"), serde_json::json!(w));
                }
            } else if self.declared_ip_keys.contains(kid) {
                let is_v4 = matches!(
                    model.get(&format!("ctx__{kid}__ipv4")),
                    Some(SmtVal::Bool(true))
                );
                if let Some(SmtVal::BitVec128(bits, _)) = model.get(&format!("ctx__{kid}__ip128")) {
                    let ip_str = if is_v4 {
                        Ipv4Addr::from(*bits as u32).to_string()
                    } else {
                        Ipv6Addr::from(*bits).to_string()
                    };
                    out.insert(format!("context.{pretty}"), serde_json::json!(ip_str));
                }
            } else if self.declared_bool_keys.contains(kid) {
                if let Some(SmtVal::Bool(b)) = model.get(&format!("ctx__{kid}__bool")) {
                    out.insert(format!("context.{pretty}"), serde_json::json!(*b));
                }
            } else if self.declared_num_keys.contains(kid) {
                if let Some(v) = model.get(&format!("ctx__{kid}__num")) {
                    out.insert(format!("context.{pretty}"), v.to_json_value());
                }
            }
        }
        out
    }
}

fn combine_single_op(
    present_var: &str,
    pos_matches: Vec<SmtExpr>,
    is_negated: bool,
    if_exists: bool,
) -> SmtExpr {
    if is_negated {
        // AWS IAM exact rule: negated single-valued ops evaluate to TRUE when key is missing,
        // and require ALL listed values to NOT match when key is present.
        let none_match = SmtExpr::and(pos_matches.into_iter().map(SmtExpr::not).collect());
        SmtExpr::or(vec![SmtExpr::not(SmtExpr::var(present_var)), none_match])
    } else if if_exists {
        SmtExpr::or(vec![
            SmtExpr::not(SmtExpr::var(present_var)),
            SmtExpr::or(pos_matches),
        ])
    } else {
        SmtExpr::and(vec![SmtExpr::var(present_var), SmtExpr::or(pos_matches)])
    }
}
