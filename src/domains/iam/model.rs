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

    // Format 2: Standalone IAM Policy Document (`{"Statement": ...}`)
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
