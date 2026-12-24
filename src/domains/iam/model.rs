use std::collections::BTreeMap;

use serde_json::Value;

use crate::output::SourceSpan;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IamEffect {
    Allow,
    Deny,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PrincipalClause {
    Any, // "*" or {"AWS": "*"}
    List(Vec<String>),
}

#[derive(Debug, Clone)]
pub struct IamStatement {
    pub sid: Option<String>,
    pub effect: IamEffect,
    pub principals: Option<PrincipalClause>,
    pub not_principals: Option<PrincipalClause>,
    pub actions: Option<Vec<String>>,
    pub not_actions: Option<Vec<String>>,
    pub resources: Option<Vec<String>>,
    pub not_resources: Option<Vec<String>>,
    /// `conditions[operator][context_key] = [val1, val2, ...]`
    pub conditions: BTreeMap<String, BTreeMap<String, Vec<String>>>,
    pub span: SourceSpan,
}

#[derive(Debug, Clone, Default)]
pub struct IamPolicyDoc {
    pub statements: Vec<IamStatement>,
}

#[derive(Debug, Clone)]
pub struct IamEvalBundle {
    pub principal_account: String,
    pub resource_account: String,
    pub identity_policies: Vec<IamPolicyDoc>,
    pub resource_policy: Option<IamPolicyDoc>,
    pub permissions_boundary: Option<IamPolicyDoc>,
    pub session_policy: Option<IamPolicyDoc>,
    pub scp_policies: Vec<IamPolicyDoc>,
    pub rcp_policies: Vec<IamPolicyDoc>,
    pub vpce_policy: Option<IamPolicyDoc>,
}

#[derive(Debug, Clone)]
pub enum ParsedIamInput {
    NotIamJson,
    Bundle(Box<IamEvalBundle>),
    NamedBundles(Vec<(String, IamEvalBundle)>),
}

pub fn parse_iam_json(file_label: &str, raw_json: &str) -> Result<ParsedIamInput, String> {
    let root: Value =
        serde_json::from_str(raw_json).map_err(|e| format!("Invalid JSON syntax: {e}"))?;
    let Some(obj) = root.as_object() else {
        return Ok(ParsedIamInput::NotIamJson);
    };

    // Format 1: 6-Layer Evaluation Bundle
    let is_bundle = obj.contains_key("identity_policies")
        || obj.contains_key("resource_policy")
        || obj.contains_key("permissions_boundary")
        || obj.contains_key("scp_policies")
        || obj.contains_key("rcp_policies")
        || obj.contains_key("vpce_policy");

    if is_bundle {
        let principal_account = obj
            .get("principal_account")
            .and_then(Value::as_str)
            .unwrap_or("111122223333")
            .to_string();
        let resource_account = obj
            .get("resource_account")
            .and_then(Value::as_str)
            .unwrap_or(&principal_account)
            .to_string();

        let identity_policies =
            parse_policy_array_or_single(obj.get("identity_policies"), file_label, raw_json)?;
        let resource_policy = match obj.get("resource_policy") {
            Some(v) if !v.is_null() => Some(parse_policy_doc(v, file_label, raw_json)?),
            _ => None,
        };
        let permissions_boundary = match obj.get("permissions_boundary") {
            Some(v) if !v.is_null() => Some(parse_policy_doc(v, file_label, raw_json)?),
            _ => None,
        };
        let session_policy = match obj.get("session_policy") {
            Some(v) if !v.is_null() => Some(parse_policy_doc(v, file_label, raw_json)?),
            _ => None,
        };
        let scp_policies =
            parse_policy_array_or_single(obj.get("scp_policies"), file_label, raw_json)?;
        let rcp_policies =
            parse_policy_array_or_single(obj.get("rcp_policies"), file_label, raw_json)?;
        let vpce_policy = match obj.get("vpce_policy") {
            Some(v) if !v.is_null() => Some(parse_policy_doc(v, file_label, raw_json)?),
            _ => None,
        };

        return Ok(ParsedIamInput::Bundle(Box::new(IamEvalBundle {
            principal_account,
            resource_account,
            identity_policies,
            resource_policy,
            permissions_boundary,
            session_policy,
            scp_policies,
            rcp_policies,
            vpce_policy,
        })));
    }

    // Format 2: Terraform Plan / State JSON (`terraform show -json`)
    if obj.contains_key("planned_values")
        || obj.contains_key("resource_changes")
        || (obj.contains_key("format_version") && obj.contains_key("values"))
    {
        let bundles = extract_terraform_iam_bundles(obj, file_label, raw_json)?;
        if bundles.is_empty() {
            return Ok(ParsedIamInput::NotIamJson);
        }
        return Ok(ParsedIamInput::NamedBundles(bundles));
    }

    // Format 3: AWS CloudFormation / CDK Synth JSON Template
    if let Some(resources) = obj.get("Resources").and_then(Value::as_object) {
        let has_aws_res = resources.values().any(|r| {
            r.get("Type")
                .and_then(Value::as_str)
                .map(|t| t.starts_with("AWS::"))
                .unwrap_or(false)
        });
        if has_aws_res {
            let bundles = extract_cfn_iam_bundles(resources, file_label, raw_json)?;
            if bundles.is_empty() {
                return Ok(ParsedIamInput::NotIamJson);
            }
            return Ok(ParsedIamInput::NamedBundles(bundles));
        }
    }

    // Format 4: Standalone IAM Policy Document (`{"Statement": ...}`)
    if !obj.contains_key("Statement") {
        return Ok(ParsedIamInput::NotIamJson);
    }

    let doc = parse_policy_doc(&root, file_label, raw_json)?;
    let has_principal = doc
        .statements
        .iter()
        .any(|s| s.principals.is_some() || s.not_principals.is_some());

    let bundle = if has_principal {
        IamEvalBundle {
            principal_account: "111122223333".to_string(),
            resource_account: "111122223333".to_string(),
            identity_policies: Vec::new(),
            resource_policy: Some(doc),
            permissions_boundary: None,
            session_policy: None,
            scp_policies: Vec::new(),
            rcp_policies: Vec::new(),
            vpce_policy: None,
        }
    } else {
        IamEvalBundle {
            principal_account: "111122223333".to_string(),
            resource_account: "111122223333".to_string(),
            identity_policies: vec![doc],
            resource_policy: None,
            permissions_boundary: None,
            session_policy: None,
            scp_policies: Vec::new(),
            rcp_policies: Vec::new(),
            vpce_policy: None,
        }
    };

    Ok(ParsedIamInput::Bundle(Box::new(bundle)))
}

fn parse_policy_array_or_single(
    val_opt: Option<&Value>,
    file_label: &str,
    raw_json: &str,
) -> Result<Vec<IamPolicyDoc>, String> {
    let Some(v) = val_opt else {
        return Ok(Vec::new());
    };
    if v.is_null() {
        return Ok(Vec::new());
    }
    if let Some(arr) = v.as_array() {
        let mut out = Vec::with_capacity(arr.len());
        for item in arr {
            out.push(parse_policy_doc(item, file_label, raw_json)?);
        }
        Ok(out)
    } else {
        Ok(vec![parse_policy_doc(v, file_label, raw_json)?])
    }
}

fn parse_policy_doc(val: &Value, file_label: &str, raw_json: &str) -> Result<IamPolicyDoc, String> {
    let obj = val
        .as_object()
        .ok_or_else(|| "IAM policy document must be a JSON object".to_string())?;
    let stmt_val = obj
        .get("Statement")
        .ok_or_else(|| "IAM policy document missing 'Statement' field".to_string())?;

    let stmt_items: Vec<&Value> = match stmt_val {
        Value::Array(arr) => arr.iter().collect(),
        Value::Object(_) => vec![stmt_val],
        _ => return Err("'Statement' must be a JSON object or array".to_string()),
    };

    let mut statements = Vec::with_capacity(stmt_items.len());
    for (idx, sv) in stmt_items.into_iter().enumerate() {
        statements.push(parse_statement(sv, idx, file_label, raw_json)?);
    }
    Ok(IamPolicyDoc { statements })
}

fn parse_statement(
    val: &Value,
    idx: usize,
    file_label: &str,
    raw_json: &str,
) -> Result<IamStatement, String> {
    let obj = val
        .as_object()
        .ok_or_else(|| format!("Statement[{idx}] must be a JSON object"))?;

    let sid = obj.get("Sid").and_then(Value::as_str).map(String::from);
    let line = sid
        .as_deref()
        .and_then(|s| locate_line_in_text(raw_json, s))
        .unwrap_or(1);
    let span = SourceSpan::new(file_label, line, 1);

    let effect_str = obj
        .get("Effect")
        .and_then(Value::as_str)
        .ok_or_else(|| format!("Statement[{idx}] missing 'Effect'"))?;
    let effect = match effect_str {
        "Allow" => IamEffect::Allow,
        "Deny" => IamEffect::Deny,
        other => {
            return Err(format!(
                "Statement[{idx}] has invalid Effect '{other}' (expected 'Allow' or 'Deny')"
            ))
        }
    };

    let principals = match obj.get("Principal") {
        Some(p) => Some(parse_principal(p)?),
        None => None,
    };
    let not_principals = match obj.get("NotPrincipal") {
        Some(p) => Some(parse_principal(p)?),
        None => None,
    };

    let actions = match obj.get("Action") {
        Some(v) => Some(parse_str_or_array(v, "Action")?),
        None => None,
    };
    let not_actions = match obj.get("NotAction") {
        Some(v) => Some(parse_str_or_array(v, "NotAction")?),
        None => None,
    };
    if actions.is_none() && not_actions.is_none() {
        return Err(format!(
            "Statement[{idx}] must specify 'Action' or 'NotAction'"
        ));
    }

    let resources = match obj.get("Resource") {
        Some(v) => Some(parse_str_or_array(v, "Resource")?),
        None => None,
    };
    let not_resources = match obj.get("NotResource") {
        Some(v) => Some(parse_str_or_array(v, "NotResource")?),
        None => None,
    };

    let mut conditions = BTreeMap::new();
    if let Some(cond_val) = obj.get("Condition") {
        let cond_obj = cond_val
            .as_object()
            .ok_or_else(|| format!("Statement[{idx}] 'Condition' must be an object"))?;
        for (op_name, kv_val) in cond_obj {
            let kv_obj = kv_val
                .as_object()
                .ok_or_else(|| format!("Condition operator '{op_name}' must map to an object"))?;
            let mut key_map = BTreeMap::new();
            for (ctx_key, raw_vals) in kv_obj {
                let vals = parse_condition_values(raw_vals)?;
                key_map.insert(ctx_key.clone(), vals);
            }
            conditions.insert(op_name.clone(), key_map);
        }
    }

    Ok(IamStatement {
        sid,
        effect,
        principals,
        not_principals,
        actions,
        not_actions,
        resources,
        not_resources,
        conditions,
        span,
    })
}

fn parse_principal(val: &Value) -> Result<PrincipalClause, String> {
    if let Some(s) = val.as_str() {
        if s == "*" {
            return Ok(PrincipalClause::Any);
        }
        return Ok(PrincipalClause::List(vec![s.to_string()]));
    }
    let obj = val
        .as_object()
        .ok_or_else(|| "Principal must be '*' or a JSON object".to_string())?;
    let mut items = Vec::new();
    for (ptype, pval) in obj {
        let list = parse_str_or_array(pval, ptype)?;
        for entry in list {
            if entry == "*" && (ptype == "AWS" || ptype == "*") {
                return Ok(PrincipalClause::Any);
            }
            if ptype == "Service" && !entry.starts_with("arn:") {
                items.push(format!("service:{entry}"));
            } else if ptype == "Federated" && !entry.starts_with("arn:") {
                items.push(format!("federated:{entry}"));
            } else {
                items.push(entry);
            }
        }
    }
    Ok(PrincipalClause::List(items))
}

fn parse_str_or_array(val: &Value, field: &str) -> Result<Vec<String>, String> {
    match val {
        Value::String(s) => Ok(vec![s.clone()]),
        Value::Array(arr) => {
            let mut out = Vec::with_capacity(arr.len());
            for v in arr {
                let s = v
                    .as_str()
                    .ok_or_else(|| format!("'{field}' array elements must be strings"))?;
                out.push(s.to_string());
            }
            Ok(out)
        }
        _ => Err(format!("'{field}' must be a string or array of strings")),
    }
}

fn parse_condition_values(val: &Value) -> Result<Vec<String>, String> {
    match val {
        Value::String(s) => Ok(vec![s.clone()]),
        Value::Bool(b) => Ok(vec![b.to_string()]),
        Value::Number(n) => Ok(vec![n.to_string()]),
        Value::Array(arr) => {
            let mut out = Vec::with_capacity(arr.len());
            for v in arr {
                match v {
                    Value::String(s) => out.push(s.clone()),
                    Value::Bool(b) => out.push(b.to_string()),
                    Value::Number(n) => out.push(n.to_string()),
                    _ => return Err("Condition value array elements must be scalars".to_string()),
                }
            }
            Ok(out)
        }
        _ => Err("Condition value must be scalar or array".to_string()),
    }
}

fn locate_line_in_text(raw: &str, needle: &str) -> Option<usize> {
    let idx = raw.find(needle)?;
    Some(raw[..idx].bytes().filter(|&b| b == b'\n').count() + 1)
}

fn parse_policy_json_or_str(
    val: &Value,
    file_label: &str,
    raw_json: &str,
) -> Result<Option<IamPolicyDoc>, String> {
    match val {
        Value::Null => Ok(None),
        Value::String(s) => {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                return Ok(None);
            }
            let parsed: Value = serde_json::from_str(trimmed)
                .map_err(|e| format!("Invalid embedded IAM policy JSON string: {e}"))?;
            if parsed.get("Statement").is_none() {
                return Ok(None);
            }
            Ok(Some(parse_policy_doc(&parsed, file_label, raw_json)?))
        }
        Value::Object(_) => {
            let normalized = normalize_cfn_value(val);
            if normalized.get("Statement").is_none() {
                return Ok(None);
            }
            Ok(Some(parse_policy_doc(&normalized, file_label, raw_json)?))
        }
        _ => Ok(None),
    }
}

fn collect_tf_module_resources<'a>(module: &'a Value, out: &mut Vec<(String, String, &'a Value)>) {
    if let Some(resources) = module.get("resources").and_then(Value::as_array) {
        for r in resources {
            let Some(rtype) = r.get("type").and_then(Value::as_str) else {
                continue;
            };
            let addr = r
                .get("address")
                .and_then(Value::as_str)
                .unwrap_or(rtype)
                .to_string();
            if let Some(vals) = r.get("values") {
                out.push((addr, rtype.to_string(), vals));
            }
        }
    }
    if let Some(children) = module.get("child_modules").and_then(Value::as_array) {
        for ch in children {
            collect_tf_module_resources(ch, out);
        }
    }
}

fn extract_terraform_iam_bundles(
    root_obj: &serde_json::Map<String, Value>,
    file_label: &str,
    raw_json: &str,
) -> Result<Vec<(String, IamEvalBundle)>, String> {
    let mut tf_resources: Vec<(String, String, &Value)> = Vec::new();
    if let Some(root_mod) = root_obj
        .get("planned_values")
        .and_then(|pv| pv.get("root_module"))
        .or_else(|| root_obj.get("values").and_then(|v| v.get("root_module")))
    {
        collect_tf_module_resources(root_mod, &mut tf_resources);
    } else if let Some(changes) = root_obj.get("resource_changes").and_then(Value::as_array) {
        for rc in changes {
            let Some(rtype) = rc.get("type").and_then(Value::as_str) else {
                continue;
            };
            let addr = rc
                .get("address")
                .and_then(Value::as_str)
                .unwrap_or(rtype)
                .to_string();
            if let Some(after) = rc.pointer("/change/after") {
                if after.is_object() {
                    tf_resources.push((addr, rtype.to_string(), after));
                }
            }
        }
    }

    let mut scp_policies: Vec<IamPolicyDoc> = Vec::new();
    let mut rcp_policies: Vec<IamPolicyDoc> = Vec::new();
    let mut vpce_policy: Option<IamPolicyDoc> = None;

    // Map policy ARN/name/address -> IamPolicyDoc
    let mut named_policies: BTreeMap<String, (String, IamPolicyDoc)> = BTreeMap::new();
    let mut attached_policy_keys: std::collections::BTreeSet<String> =
        std::collections::BTreeSet::new();

    struct TfRoleAcc {
        address: String,
        identity_policies: Vec<IamPolicyDoc>,
        permissions_boundary_ref: Option<String>,
        trust_policy: Option<IamPolicyDoc>,
    }
    let mut roles_by_name: BTreeMap<String, TfRoleAcc> = BTreeMap::new();
    let mut standalone_bundles: Vec<(String, IamEvalBundle)> = Vec::new();

    // Pass 1: Collect org guardrails, managed policies, and roles
    for (addr, rtype, vals) in &tf_resources {
        match rtype.as_str() {
            "aws_organizations_policy" => {
                if let Some(doc) = vals
                    .get("content")
                    .and_then(|v| parse_policy_json_or_str(v, file_label, raw_json).transpose())
                {
                    let doc = doc?;
                    let ptype = vals
                        .get("type")
                        .and_then(Value::as_str)
                        .unwrap_or("SERVICE_CONTROL_POLICY");
                    if ptype.eq_ignore_ascii_case("RESOURCE_CONTROL_POLICY") {
                        rcp_policies.push(doc);
                    } else {
                        scp_policies.push(doc);
                    }
                }
            }
            "aws_vpc_endpoint" => {
                if let Some(pol_val) = vals.get("policy") {
                    if let Some(doc) = parse_policy_json_or_str(pol_val, file_label, raw_json)? {
                        vpce_policy = Some(doc);
                    }
                }
            }
            "aws_iam_policy" => {
                if let Some(pol_val) = vals.get("policy") {
                    if let Some(doc) = parse_policy_json_or_str(pol_val, file_label, raw_json)? {
                        let key_arn = vals.get("arn").and_then(Value::as_str).map(String::from);
                        let key_name = vals.get("name").and_then(Value::as_str).map(String::from);
                        named_policies.insert(addr.clone(), (addr.clone(), doc.clone()));
                        if let Some(a) = key_arn {
                            named_policies.insert(a, (addr.clone(), doc.clone()));
                        }
                        if let Some(n) = key_name {
                            named_policies.insert(n, (addr.clone(), doc));
                        }
                    }
                }
            }
            "aws_iam_role" => {
                let rname = vals
                    .get("name")
                    .and_then(Value::as_str)
                    .unwrap_or(addr)
                    .to_string();
                let mut id_pols = Vec::new();
                if let Some(inlines) = vals.get("inline_policy").and_then(Value::as_array) {
                    for ip in inlines {
                        if let Some(pv) = ip.get("policy") {
                            if let Some(doc) = parse_policy_json_or_str(pv, file_label, raw_json)? {
                                id_pols.push(doc);
                            }
                        }
                    }
                }
                let trust_policy = match vals.get("assume_role_policy") {
                    Some(v) => parse_policy_json_or_str(v, file_label, raw_json)?,
                    None => None,
                };
                let pb_ref = vals
                    .get("permissions_boundary")
                    .and_then(Value::as_str)
                    .filter(|s| !s.trim().is_empty())
                    .map(String::from);
                roles_by_name.insert(
                    rname,
                    TfRoleAcc {
                        address: addr.clone(),
                        identity_policies: id_pols,
                        permissions_boundary_ref: pb_ref,
                        trust_policy,
                    },
                );
            }
            _ => {}
        }
    }

    // Pass 2: Attach inline role policies, policy attachments, user/group policies, and resource policies
    for (addr, rtype, vals) in &tf_resources {
        match rtype.as_str() {
            "aws_iam_role_policy" => {
                if let Some(pv) = vals.get("policy") {
                    if let Some(doc) = parse_policy_json_or_str(pv, file_label, raw_json)? {
                        if let Some(rname) = vals.get("role").and_then(Value::as_str) {
                            if let Some(acc) = roles_by_name.get_mut(rname) {
                                acc.identity_policies.push(doc);
                                continue;
                            }
                        }
                        standalone_bundles.push((
                            addr.clone(),
                            IamEvalBundle {
                                principal_account: "111122223333".to_string(),
                                resource_account: "111122223333".to_string(),
                                identity_policies: vec![doc],
                                resource_policy: None,
                                permissions_boundary: None,
                                session_policy: None,
                                scp_policies: scp_policies.clone(),
                                rcp_policies: rcp_policies.clone(),
                                vpce_policy: vpce_policy.clone(),
                            },
                        ));
                    }
                }
            }
            "aws_iam_role_policy_attachment" => {
                if let (Some(rname), Some(parn)) = (
                    vals.get("role").and_then(Value::as_str),
                    vals.get("policy_arn").and_then(Value::as_str),
                ) {
                    if let Some((src_addr, doc)) = lookup_tf_policy(&named_policies, parn) {
                        if let Some(acc) = roles_by_name.get_mut(rname) {
                            acc.identity_policies.push(doc);
                            attached_policy_keys.insert(src_addr);
                        }
                    }
                }
            }
            "aws_iam_user_policy" | "aws_iam_group_policy" => {
                if let Some(pv) = vals.get("policy") {
                    if let Some(doc) = parse_policy_json_or_str(pv, file_label, raw_json)? {
                        standalone_bundles.push((
                            addr.clone(),
                            IamEvalBundle {
                                principal_account: "111122223333".to_string(),
                                resource_account: "111122223333".to_string(),
                                identity_policies: vec![doc],
                                resource_policy: None,
                                permissions_boundary: None,
                                session_policy: None,
                                scp_policies: scp_policies.clone(),
                                rcp_policies: rcp_policies.clone(),
                                vpce_policy: vpce_policy.clone(),
                            },
                        ));
                    }
                }
            }
            "aws_s3_bucket_policy"
            | "aws_sqs_queue_policy"
            | "aws_sns_topic_policy"
            | "aws_kms_key"
            | "aws_secretsmanager_secret_policy"
            | "aws_ecr_repository_policy"
            | "aws_efs_file_system_policy"
            | "aws_opensearch_domain_policy" => {
                if let Some(pv) = vals.get("policy") {
                    if let Some(doc) = parse_policy_json_or_str(pv, file_label, raw_json)? {
                        standalone_bundles.push((
                            addr.clone(),
                            IamEvalBundle {
                                principal_account: "111122223333".to_string(),
                                resource_account: "111122223333".to_string(),
                                identity_policies: Vec::new(),
                                resource_policy: Some(doc),
                                permissions_boundary: None,
                                session_policy: None,
                                scp_policies: scp_policies.clone(),
                                rcp_policies: rcp_policies.clone(),
                                vpce_policy: vpce_policy.clone(),
                            },
                        ));
                    }
                }
            }
            _ => {}
        }
    }

    let mut out = Vec::new();
    for (_rname, acc) in roles_by_name {
        let pb_doc = acc
            .permissions_boundary_ref
            .as_deref()
            .and_then(|pb| lookup_tf_policy(&named_policies, pb))
            .map(|(src_addr, doc)| {
                attached_policy_keys.insert(src_addr);
                doc
            });
        if !acc.identity_policies.is_empty() {
            out.push((
                acc.address.clone(),
                IamEvalBundle {
                    principal_account: "111122223333".to_string(),
                    resource_account: "111122223333".to_string(),
                    identity_policies: acc.identity_policies,
                    resource_policy: None,
                    permissions_boundary: pb_doc,
                    session_policy: None,
                    scp_policies: scp_policies.clone(),
                    rcp_policies: rcp_policies.clone(),
                    vpce_policy: vpce_policy.clone(),
                },
            ));
        }
        if let Some(trust) = acc.trust_policy {
            out.push((
                format!("{}.assume_role_policy", acc.address),
                IamEvalBundle {
                    principal_account: "111122223333".to_string(),
                    resource_account: "111122223333".to_string(),
                    identity_policies: Vec::new(),
                    resource_policy: Some(trust),
                    permissions_boundary: None,
                    session_policy: None,
                    scp_policies: scp_policies.clone(),
                    rcp_policies: rcp_policies.clone(),
                    vpce_policy: vpce_policy.clone(),
                },
            ));
        }
    }

    // Emit any unattached standalone aws_iam_policy resources
    let mut emitted_addrs = std::collections::BTreeSet::new();
    for (_key, (src_addr, doc)) in named_policies {
        if attached_policy_keys.contains(&src_addr) || !emitted_addrs.insert(src_addr.clone()) {
            continue;
        }
        out.push((
            src_addr,
            IamEvalBundle {
                principal_account: "111122223333".to_string(),
                resource_account: "111122223333".to_string(),
                identity_policies: vec![doc],
                resource_policy: None,
                permissions_boundary: None,
                session_policy: None,
                scp_policies: scp_policies.clone(),
                rcp_policies: rcp_policies.clone(),
                vpce_policy: vpce_policy.clone(),
            },
        ));
    }

    out.extend(standalone_bundles);
    Ok(out)
}

fn lookup_tf_policy(
    named: &BTreeMap<String, (String, IamPolicyDoc)>,
    reference: &str,
) -> Option<(String, IamPolicyDoc)> {
    if let Some(hit) = named.get(reference) {
        return Some(hit.clone());
    }
    // Match by policy name suffix from ARN (`arn:aws:iam::111122223333:policy/MyBoundary`)
    if let Some(tail) = reference.rsplit('/').next() {
        if let Some(hit) = named.get(tail) {
            return Some(hit.clone());
        }
    }
    None
}

fn normalize_cfn_value(val: &Value) -> Value {
    match val {
        Value::Object(map) => {
            if map.len() == 1 {
                if let Some(ref_target) = map.get("Ref").and_then(Value::as_str) {
                    return Value::String(match ref_target {
                        "AWS::AccountId" => "111122223333".to_string(),
                        "AWS::Region" => "us-east-1".to_string(),
                        "AWS::Partition" => "aws".to_string(),
                        other => format!("cfn-ref-{other}"),
                    });
                }
                if let Some(sub_val) = map.get("Fn::Sub") {
                    let template = match sub_val {
                        Value::String(s) => Some(s.as_str()),
                        Value::Array(arr) => arr.first().and_then(Value::as_str),
                        _ => None,
                    };
                    if let Some(t) = template {
                        return Value::String(resolve_cfn_sub_str(t));
                    }
                }
                if let Some(Value::Array(join_args)) = map.get("Fn::Join") {
                    if join_args.len() == 2 {
                        if let (Some(delim), Some(items)) =
                            (join_args[0].as_str(), join_args[1].as_array())
                        {
                            let parts: Vec<String> = items
                                .iter()
                                .map(|it| match normalize_cfn_value(it) {
                                    Value::String(s) => s,
                                    other => other.to_string(),
                                })
                                .collect();
                            return Value::String(parts.join(delim));
                        }
                    }
                }
                if let Some(getatt) = map.get("Fn::GetAtt") {
                    let (res, attr) = match getatt {
                        Value::Array(arr) if arr.len() >= 2 => (
                            arr[0].as_str().unwrap_or("res"),
                            arr[1].as_str().unwrap_or("Arn"),
                        ),
                        Value::String(s) => s.split_once('.').unwrap_or((s.as_str(), "Arn")),
                        _ => ("res", "Arn"),
                    };
                    if attr.eq_ignore_ascii_case("arn") {
                        return Value::String(format!("arn:aws:iam::111122223333:role/cfn-{res}"));
                    }
                    return Value::String(format!("cfn-{res}-{attr}"));
                }
            }
            let mut out = serde_json::Map::new();
            for (k, v) in map {
                out.insert(k.clone(), normalize_cfn_value(v));
            }
            Value::Object(out)
        }
        Value::Array(arr) => Value::Array(arr.iter().map(normalize_cfn_value).collect()),
        other => other.clone(),
    }
}

fn resolve_cfn_sub_str(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    while let Some(start) = rest.find("${") {
        out.push_str(&rest[..start]);
        let after = &rest[start + 2..];
        let Some(end) = after.find('}') else {
            out.push_str(&rest[start..]);
            return out;
        };
        let var = &after[..end];
        if let Some(lit) = var.strip_prefix('!') {
            out.push_str("${");
            out.push_str(lit);
            out.push('}');
        } else {
            match var {
                "AWS::AccountId" => out.push_str("111122223333"),
                "AWS::Region" => out.push_str("us-east-1"),
                "AWS::Partition" => out.push_str("aws"),
                other => {
                    out.push_str("cfn-param-");
                    out.push_str(&other.replace('.', "-"));
                }
            }
        }
        rest = &after[end + 1..];
    }
    out.push_str(rest);
    out
}

fn extract_cfn_iam_bundles(
    resources: &serde_json::Map<String, Value>,
    file_label: &str,
    raw_json: &str,
) -> Result<Vec<(String, IamEvalBundle)>, String> {
    let mut scp_policies: Vec<IamPolicyDoc> = Vec::new();
    let mut rcp_policies: Vec<IamPolicyDoc> = Vec::new();
    let mut vpce_policy: Option<IamPolicyDoc> = None;
    let mut managed_by_id: BTreeMap<String, IamPolicyDoc> = BTreeMap::new();
    let mut attached_managed: std::collections::BTreeSet<String> =
        std::collections::BTreeSet::new();

    struct CfnRoleAcc {
        identity_policies: Vec<IamPolicyDoc>,
        pb_ref: Option<String>,
        trust_policy: Option<IamPolicyDoc>,
    }
    let mut roles: BTreeMap<String, CfnRoleAcc> = BTreeMap::new();
    let mut standalone: Vec<(String, IamEvalBundle)> = Vec::new();

    // Pass 1: Guardrails, ManagedPolicies, and Roles
    for (logical_id, res) in resources {
        let Some(rtype) = res.get("Type").and_then(Value::as_str) else {
            continue;
        };
        let Some(props) = res.get("Properties").and_then(Value::as_object) else {
            continue;
        };
        match rtype {
            "AWS::Organizations::Policy" => {
                if let Some(content) = props.get("Content") {
                    if let Some(doc) = parse_policy_json_or_str(content, file_label, raw_json)? {
                        let ptype = props
                            .get("Type")
                            .and_then(Value::as_str)
                            .unwrap_or("SERVICE_CONTROL_POLICY");
                        if ptype.eq_ignore_ascii_case("RESOURCE_CONTROL_POLICY") {
                            rcp_policies.push(doc);
                        } else {
                            scp_policies.push(doc);
                        }
                    }
                }
            }
            "AWS::EC2::VPCEndpoint" => {
                if let Some(pd) = props.get("PolicyDocument") {
                    if let Some(doc) = parse_policy_json_or_str(pd, file_label, raw_json)? {
                        vpce_policy = Some(doc);
                    }
                }
            }
            "AWS::IAM::ManagedPolicy" => {
                if let Some(pd) = props.get("PolicyDocument") {
                    if let Some(doc) = parse_policy_json_or_str(pd, file_label, raw_json)? {
                        managed_by_id.insert(logical_id.clone(), doc);
                    }
                }
            }
            "AWS::IAM::Role" => {
                let mut id_pols = Vec::new();
                if let Some(pols) = props.get("Policies").and_then(Value::as_array) {
                    for p in pols {
                        if let Some(pd) = p.get("PolicyDocument") {
                            if let Some(doc) = parse_policy_json_or_str(pd, file_label, raw_json)? {
                                id_pols.push(doc);
                            }
                        }
                    }
                }
                let trust_policy = match props.get("AssumeRolePolicyDocument") {
                    Some(v) => parse_policy_json_or_str(v, file_label, raw_json)?,
                    None => None,
                };
                let pb_ref = props.get("PermissionsBoundary").and_then(|v| {
                    v.get("Ref")
                        .and_then(Value::as_str)
                        .or_else(|| v.as_str())
                        .map(String::from)
                });
                roles.insert(
                    logical_id.clone(),
                    CfnRoleAcc {
                        identity_policies: id_pols,
                        pb_ref,
                        trust_policy,
                    },
                );
            }
            _ => {}
        }
    }

    // Pass 2: Attach AWS::IAM::Policy / ManagedPolicy to roles, and extract Resource Policies
    for (logical_id, res) in resources {
        let Some(rtype) = res.get("Type").and_then(Value::as_str) else {
            continue;
        };
        let Some(props) = res.get("Properties").and_then(Value::as_object) else {
            continue;
        };
        match rtype {
            "AWS::IAM::Policy" => {
                if let Some(pd) = props.get("PolicyDocument") {
                    if let Some(doc) = parse_policy_json_or_str(pd, file_label, raw_json)? {
                        let mut linked = false;
                        if let Some(role_refs) = props.get("Roles").and_then(Value::as_array) {
                            for rr in role_refs {
                                if let Some(rid) = rr
                                    .get("Ref")
                                    .and_then(Value::as_str)
                                    .or_else(|| rr.as_str())
                                {
                                    if let Some(acc) = roles.get_mut(rid) {
                                        acc.identity_policies.push(doc.clone());
                                        linked = true;
                                    }
                                }
                            }
                        }
                        if !linked {
                            standalone.push((
                                logical_id.clone(),
                                IamEvalBundle {
                                    principal_account: "111122223333".to_string(),
                                    resource_account: "111122223333".to_string(),
                                    identity_policies: vec![doc],
                                    resource_policy: None,
                                    permissions_boundary: None,
                                    session_policy: None,
                                    scp_policies: scp_policies.clone(),
                                    rcp_policies: rcp_policies.clone(),
                                    vpce_policy: vpce_policy.clone(),
                                },
                            ));
                        }
                    }
                }
            }
            "AWS::IAM::ManagedPolicy" => {
                if let Some(doc) = managed_by_id.get(logical_id).cloned() {
                    if let Some(role_refs) = props.get("Roles").and_then(Value::as_array) {
                        for rr in role_refs {
                            if let Some(rid) = rr
                                .get("Ref")
                                .and_then(Value::as_str)
                                .or_else(|| rr.as_str())
                            {
                                if let Some(acc) = roles.get_mut(rid) {
                                    acc.identity_policies.push(doc.clone());
                                    attached_managed.insert(logical_id.clone());
                                }
                            }
                        }
                    }
                }
            }
            "AWS::S3::BucketPolicy" | "AWS::SQS::QueuePolicy" | "AWS::SNS::TopicPolicy" => {
                if let Some(pd) = props.get("PolicyDocument") {
                    if let Some(doc) = parse_policy_json_or_str(pd, file_label, raw_json)? {
                        standalone.push((
                            logical_id.clone(),
                            IamEvalBundle {
                                principal_account: "111122223333".to_string(),
                                resource_account: "111122223333".to_string(),
                                identity_policies: Vec::new(),
                                resource_policy: Some(doc),
                                permissions_boundary: None,
                                session_policy: None,
                                scp_policies: scp_policies.clone(),
                                rcp_policies: rcp_policies.clone(),
                                vpce_policy: vpce_policy.clone(),
                            },
                        ));
                    }
                }
            }
            "AWS::KMS::Key" => {
                if let Some(kp) = props.get("KeyPolicy") {
                    if let Some(doc) = parse_policy_json_or_str(kp, file_label, raw_json)? {
                        standalone.push((
                            logical_id.clone(),
                            IamEvalBundle {
                                principal_account: "111122223333".to_string(),
                                resource_account: "111122223333".to_string(),
                                identity_policies: Vec::new(),
                                resource_policy: Some(doc),
                                permissions_boundary: None,
                                session_policy: None,
                                scp_policies: scp_policies.clone(),
                                rcp_policies: rcp_policies.clone(),
                                vpce_policy: vpce_policy.clone(),
                            },
                        ));
                    }
                }
            }
            "AWS::SecretsManager::ResourcePolicy" => {
                if let Some(rp) = props.get("ResourcePolicy") {
                    if let Some(doc) = parse_policy_json_or_str(rp, file_label, raw_json)? {
                        standalone.push((
                            logical_id.clone(),
                            IamEvalBundle {
                                principal_account: "111122223333".to_string(),
                                resource_account: "111122223333".to_string(),
                                identity_policies: Vec::new(),
                                resource_policy: Some(doc),
                                permissions_boundary: None,
                                session_policy: None,
                                scp_policies: scp_policies.clone(),
                                rcp_policies: rcp_policies.clone(),
                                vpce_policy: vpce_policy.clone(),
                            },
                        ));
                    }
                }
            }
            "AWS::ECR::Repository" => {
                if let Some(rp) = props.get("RepositoryPolicyText") {
                    if let Some(doc) = parse_policy_json_or_str(rp, file_label, raw_json)? {
                        standalone.push((
                            logical_id.clone(),
                            IamEvalBundle {
                                principal_account: "111122223333".to_string(),
                                resource_account: "111122223333".to_string(),
                                identity_policies: Vec::new(),
                                resource_policy: Some(doc),
                                permissions_boundary: None,
                                session_policy: None,
                                scp_policies: scp_policies.clone(),
                                rcp_policies: rcp_policies.clone(),
                                vpce_policy: vpce_policy.clone(),
                            },
                        ));
                    }
                }
            }
            _ => {}
        }
    }

    let mut out = Vec::new();
    for (rid, acc) in roles {
        let pb_doc = acc
            .pb_ref
            .as_deref()
            .and_then(|p| managed_by_id.get(p).cloned().map(|d| (p.to_string(), d)))
            .map(|(pid, d)| {
                attached_managed.insert(pid);
                d
            });
        if !acc.identity_policies.is_empty() {
            out.push((
                rid.clone(),
                IamEvalBundle {
                    principal_account: "111122223333".to_string(),
                    resource_account: "111122223333".to_string(),
                    identity_policies: acc.identity_policies,
                    resource_policy: None,
                    permissions_boundary: pb_doc,
                    session_policy: None,
                    scp_policies: scp_policies.clone(),
                    rcp_policies: rcp_policies.clone(),
                    vpce_policy: vpce_policy.clone(),
                },
            ));
        }
        if let Some(trust) = acc.trust_policy {
            out.push((
                format!("{rid}.AssumeRolePolicyDocument"),
                IamEvalBundle {
                    principal_account: "111122223333".to_string(),
                    resource_account: "111122223333".to_string(),
                    identity_policies: Vec::new(),
                    resource_policy: Some(trust),
                    permissions_boundary: None,
                    session_policy: None,
                    scp_policies: scp_policies.clone(),
                    rcp_policies: rcp_policies.clone(),
                    vpce_policy: vpce_policy.clone(),
                },
            ));
        }
    }

    for (mid, doc) in managed_by_id {
        if attached_managed.contains(&mid) {
            continue;
        }
        out.push((
            mid,
            IamEvalBundle {
                principal_account: "111122223333".to_string(),
                resource_account: "111122223333".to_string(),
                identity_policies: vec![doc],
                resource_policy: None,
                permissions_boundary: None,
                session_policy: None,
                scp_policies: scp_policies.clone(),
                rcp_policies: rcp_policies.clone(),
                vpce_policy: vpce_policy.clone(),
            },
        ));
    }

    out.extend(standalone);
    Ok(out)
}
