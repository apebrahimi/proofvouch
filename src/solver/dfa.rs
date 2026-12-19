use std::collections::{BTreeMap, HashMap, VecDeque};

use regex_automata::dfa::dense::{self, DFA};
use regex_automata::dfa::{Automaton, StartKind};
use regex_automata::util::primitives::StateID;
use regex_automata::util::syntax;
use regex_automata::{Anchored, Input, MatchKind};

use crate::solver::smtlib::{SmtExpr, SmtModel, SmtObligation, SmtSort, SmtVal};

pub const MAX_PRODUCT_STATES: usize = 20_000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PatternSpec {
    /// Exact literal match (optionally case-insensitive).
    Exact {
        value: String,
        case_insensitive: bool,
    },
    /// Glob pattern (`*` matches 0+ chars, `?` matches 1 char), used by IAM/RBAC.
    Glob {
        pattern: String,
        case_insensitive: bool,
    },
    /// SQL `LIKE` / `ILIKE` pattern (`%` matches 0+ chars, `_` matches 1 char, backslash escape).
    SqlLike {
        pattern: String,
        case_insensitive: bool,
        escape: Option<char>,
    },
    /// POSIX / RE2 regular expression (`~` or `~*`), unanchored unless `^` / `$` present.
    Regex {
        pattern: String,
        case_insensitive: bool,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DfaError {
    NonRegularOrInvalidRegex(String),
    TooManyPatterns(usize),
    StateCapExceeded(usize),
}

impl std::fmt::Display for DfaError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NonRegularOrInvalidRegex(msg) => write!(f, "Non-regular or invalid regex: {msg}"),
            Self::TooManyPatterns(n) => write!(f, "Pattern count {n} exceeds 64-bit minterm limit"),
            Self::StateCapExceeded(cap) => {
                write!(f, "Product DFA exceeded {cap} reachable states")
            }
        }
    }
}

pub fn pattern_to_anchored_regex(spec: &PatternSpec) -> (String, bool, Vec<u8>) {
    match spec {
        PatternSpec::Exact {
            value,
            case_insensitive,
        } => {
            let mut out = String::from(r"\A");
            push_escaped_literal(&mut out, value);
            out.push_str(r"\z");
            (out, *case_insensitive, non_ascii_bytes(value))
        }
        PatternSpec::Glob {
            pattern,
            case_insensitive,
        } => {
            let mut out = String::from(r"\A");
            for ch in pattern.chars() {
                match ch {
                    '*' => out.push_str(".*"),
                    '?' => out.push('.'),
                    other => push_escaped_char(&mut out, other),
                }
            }
            out.push_str(r"\z");
            (out, *case_insensitive, non_ascii_bytes(pattern))
        }
        PatternSpec::SqlLike {
            pattern,
            case_insensitive,
            escape,
        } => {
            let esc_ch = escape.unwrap_or('\\');
            let mut out = String::from(r"\A");
            let mut chars = pattern.chars();
            while let Some(ch) = chars.next() {
                if ch == esc_ch {
                    if let Some(next_ch) = chars.next() {
                        push_escaped_char(&mut out, next_ch);
                    } else {
                        push_escaped_char(&mut out, ch);
                    }
                } else if ch == '%' {
                    out.push_str(".*");
                } else if ch == '_' {
                    out.push('.');
                } else {
                    push_escaped_char(&mut out, ch);
                }
            }
            out.push_str(r"\z");
            (out, *case_insensitive, non_ascii_bytes(pattern))
        }
        PatternSpec::Regex {
            pattern,
            case_insensitive,
        } => {
            let out = format!(r"\A.*(?:{pattern}).*\z");
            (out, *case_insensitive, non_ascii_bytes(pattern))
        }
    }
}

fn non_ascii_bytes(s: &str) -> Vec<u8> {
    s.as_bytes()
        .iter()
        .copied()
        .filter(|&b| b >= 0x80)
        .collect()
}

fn push_escaped_literal(out: &mut String, s: &str) {
    for ch in s.chars() {
        push_escaped_char(out, ch);
    }
}

fn push_escaped_char(out: &mut String, ch: char) {
    if matches!(
        ch,
        '\\' | '.' | '+' | '*' | '?' | '(' | ')' | '|' | '[' | ']' | '{' | '}' | '^' | '$'
    ) {
        out.push('\\');
    }
    out.push(ch);
}

fn compile_dfa(regex: &str, case_insensitive: bool) -> Result<DFA<Vec<u32>>, DfaError> {
    let mut builder = dense::Builder::new();
    builder
        .configure(
            dense::Config::new()
                .match_kind(MatchKind::All)
                .start_kind(StartKind::Anchored)
                .byte_classes(true)
                .unicode_word_boundary(false)
                .dfa_size_limit(Some(8 * 1024 * 1024))
                .determinize_size_limit(Some(8 * 1024 * 1024)),
        )
        .syntax(
            syntax::Config::new()
                .case_insensitive(case_insensitive)
                .dot_matches_new_line(true)
                .multi_line(false)
                .unicode(false)
                .utf8(false),
        );
    builder
        .build(regex)
        .map_err(|e| DfaError::NonRegularOrInvalidRegex(e.to_string()))
}

#[derive(Debug, Clone)]
pub struct MintermClass {
    pub index: usize,
    pub mask: u64,
    pub witness: String,
}

#[derive(Debug, Clone)]
pub struct MintermPartition {
    pub pattern_count: usize,
    pub classes: Vec<MintermClass>,
}

impl MintermPartition {
    /// Builds disjoint minterm equivalence classes across `patterns` using
    /// product-DFA breadth-first exploration over joint byte equivalence classes,
    /// recording the shortest clean ASCII witness for every realizable minterm.
    pub fn build(patterns: &[PatternSpec]) -> Result<Self, DfaError> {
        if patterns.len() > 63 {
            return Err(DfaError::TooManyPatterns(patterns.len()));
        }
        if patterns.is_empty() {
            return Ok(Self {
                pattern_count: 0,
                classes: vec![MintermClass {
                    index: 0,
                    mask: 0,
                    witness: "a".to_string(),
                }],
            });
        }

        let mut dfas = Vec::with_capacity(patterns.len());
        let mut extra_utf8_bytes = Vec::new();
        for spec in patterns {
            let (rx, ci, hi_bytes) = pattern_to_anchored_regex(spec);
            extra_utf8_bytes.extend(hi_bytes);
            dfas.push(compile_dfa(&rx, ci)?);
        }

        // Preferred byte order so BFS picks clean readable witnesses ('a', '0', etc.) first.
        let mut candidate_bytes: Vec<u8> = Vec::with_capacity(128);
        candidate_bytes.extend(b'a'..=b'z');
        candidate_bytes.extend(b'0'..=b'9');
        candidate_bytes.extend(b'A'..=b'Z');
        for &b in b"-_:/.*@ " {
            if !candidate_bytes.contains(&b) {
                candidate_bytes.push(b);
            }
        }
        for b in 0x21_u8..=0x7E_u8 {
            if !candidate_bytes.contains(&b) {
                candidate_bytes.push(b);
            }
        }
        candidate_bytes.push(b'\n');
        candidate_bytes.push(b'\t');
        for b in extra_utf8_bytes {
            if !candidate_bytes.contains(&b) {
                candidate_bytes.push(b);
            }
        }

        // Joint byte-class deduplication: keep only the cleanest representative byte
        // for each distinct tuple of per-DFA byte classes.
        let mut seen_joint_classes: HashMap<Vec<u8>, u8> = HashMap::new();
        let mut alphabet_reps: Vec<u8> = Vec::new();
        for b in candidate_bytes {
            let sig: Vec<u8> = dfas.iter().map(|d| d.byte_classes().get(b)).collect();
            if let std::collections::hash_map::Entry::Vacant(e) = seen_joint_classes.entry(sig) {
                e.insert(b);
                alphabet_reps.push(b);
            }
        }

        let input_empty = Input::new(b"").anchored(Anchored::Yes);
        let mut start_tuple = Vec::with_capacity(dfas.len());
        for d in &dfas {
            let sid = d
                .start_state_forward(&input_empty)
                .map_err(|e| DfaError::NonRegularOrInvalidRegex(e.to_string()))?;
            start_tuple.push(sid);
        }

        // BFS tree stores `(parent_node_idx, byte)` to avoid cloning strings per state.
        let mut nodes_state: Vec<Vec<StateID>> = vec![start_tuple.clone()];
        let mut nodes_parent: Vec<Option<(usize, u8)>> = vec![None];
        let mut visited: HashMap<Vec<StateID>, usize> = HashMap::new();
        visited.insert(start_tuple, 0);

        let mut queue: VecDeque<usize> = VecDeque::new();
        queue.push_back(0);

        // Map from realizable minterm bitmask -> shortest valid UTF-8 witness.
        // Note: prefer non-empty witnesses when both "" and a 1-char witness have the same mask?
        // No: empty string "" is essential when testing empty vs non-empty patterns; BFS finds
        // "" at root (depth 0) and non-empty strings at depth >= 1 when masks differ.
        let mut minterms: BTreeMap<u64, String> = BTreeMap::new();

        while let Some(node_idx) = queue.pop_front() {
            let cur_tuple = &nodes_state[node_idx];

            // Compute accepting bitmask at EOI for `cur_tuple`.
            let mut mask: u64 = 0;
            for (i, d) in dfas.iter().enumerate() {
                let sid = cur_tuple[i];
                if !d.is_dead_state(sid) && !d.is_quit_state(sid) {
                    let eoi_sid = d.next_eoi_state(sid);
                    if d.is_match_state(eoi_sid) {
                        mask |= 1_u64 << i;
                    }
                }
            }

            if let std::collections::btree_map::Entry::Vacant(e) = minterms.entry(mask) {
                if let Some(w) = reconstruct_utf8(&nodes_parent, node_idx) {
                    e.insert(w);
                }
            }

            // If all DFAs are in dead states, all outgoing transitions stay dead (mask 0).
            if cur_tuple
                .iter()
                .enumerate()
                .all(|(i, &sid)| dfas[i].is_dead_state(sid))
            {
                continue;
            }

            let cur_clone = cur_tuple.clone();
            for &b in &alphabet_reps {
                let mut next_tuple = Vec::with_capacity(dfas.len());
                for (i, d) in dfas.iter().enumerate() {
                    let sid = cur_clone[i];
                    let nsid = if d.is_dead_state(sid) {
                        sid
                    } else {
                        d.next_state(sid, b)
                    };
                    next_tuple.push(nsid);
                }
                if !visited.contains_key(&next_tuple) {
                    if nodes_state.len() >= MAX_PRODUCT_STATES {
                        return Err(DfaError::StateCapExceeded(MAX_PRODUCT_STATES));
                    }
                    let new_idx = nodes_state.len();
                    visited.insert(next_tuple.clone(), new_idx);
                    nodes_state.push(next_tuple);
                    nodes_parent.push(Some((node_idx, b)));
                    queue.push_back(new_idx);
                }
            }
        }

        // Order classes so clean non-empty witnesses come nicely, keeping deterministic mask order.
        let classes: Vec<MintermClass> = minterms
            .into_iter()
            .enumerate()
            .map(|(index, (mask, witness))| MintermClass {
                index,
                mask,
                witness,
            })
            .collect();

        Ok(Self {
            pattern_count: patterns.len(),
            classes,
        })
    }

    /// Declares a single-valued symbolic string variable `var_name` as an integer
    /// equivalence class index `0 <= <var_name>__cls < |classes|` in `ob`.
    pub fn declare_single_var(&self, ob: &mut SmtObligation, var_name: &str) -> String {
        let cls_var = format!("{var_name}__cls");
        ob.declare_const(&cls_var, SmtSort::Int);
        let max_idx = (self.classes.len().saturating_sub(1)) as i128;
        ob.assert(SmtExpr::Ge(
            Box::new(SmtExpr::var(&cls_var)),
            Box::new(SmtExpr::IntLit(0)),
        ));
        ob.assert(SmtExpr::Le(
            Box::new(SmtExpr::var(&cls_var)),
            Box::new(SmtExpr::IntLit(max_idx)),
        ));
        ob.minimize(SmtExpr::var(&cls_var));
        cls_var
    }

    /// Returns the `QF_LIA` / `Bool` predicate asserting `var_name` matches `pattern_idx`.
    pub fn match_expr_single(&self, var_name: &str, pattern_idx: usize) -> SmtExpr {
        let cls_var = format!("{var_name}__cls");
        let bit = 1_u64 << pattern_idx;
        let matching: Vec<SmtExpr> = self
            .classes
            .iter()
            .filter(|c| (c.mask & bit) != 0)
            .map(|c| SmtExpr::eq(SmtExpr::var(&cls_var), SmtExpr::IntLit(c.index as i128)))
            .collect();
        if matching.len() == self.classes.len() {
            SmtExpr::BoolLit(true)
        } else {
            SmtExpr::or(matching)
        }
    }

    /// Decodes a concrete witness string from `model` for single-valued `var_name`.
    pub fn decode_single_witness(&self, model: &SmtModel, var_name: &str) -> Option<String> {
        let cls_var = format!("{var_name}__cls");
        if let Some(SmtVal::Int(idx)) = model.get(&cls_var) {
            let u = usize::try_from(*idx).ok()?;
            return self.classes.get(u).map(|c| c.witness.clone());
        }
        None
    }

    /// Declares a multi-valued string set variable `set_name` as a DFA Minterm
    /// Boolean Vector `(b_0, ..., b_{M-1})` coupled to `present_var`.
    pub fn declare_multivalued_set(
        &self,
        ob: &mut SmtObligation,
        set_name: &str,
        present_var: &str,
    ) {
        ob.declare_const(present_var, SmtSort::Bool);
        let mut vec_vars = Vec::with_capacity(self.classes.len());
        let mut card_terms = Vec::with_capacity(self.classes.len());
        for c in &self.classes {
            let b_name = format!("{set_name}__mb_{}", c.index);
            ob.declare_const(&b_name, SmtSort::Bool);
            vec_vars.push(SmtExpr::var(&b_name));
            card_terms.push(SmtExpr::ite(
                SmtExpr::var(&b_name),
                SmtExpr::IntLit(1),
                SmtExpr::IntLit(0),
            ));
        }
        // If absent (`!present_var`), set must be empty; if `present_var` is true,
        // AWS multivalued context keys may hold >= 1 values (empty set corresponds to `!present_var` or `[]`).
        let any_elem = SmtExpr::or(vec_vars);
        ob.assert(SmtExpr::Iff(
            Box::new(SmtExpr::var(present_var)),
            Box::new(any_elem),
        ));
        if !card_terms.is_empty() {
            ob.minimize(SmtExpr::Add(card_terms));
        }
    }

    /// `ForAnyValue`: true iff the set contains at least one element matching ANY pattern in `pattern_indices`
    /// (and `negated_op` inverts the per-element operator before existential quantification).
    /// Empty/absent set -> `false`.
    pub fn expr_for_any_value(
        &self,
        set_name: &str,
        pattern_indices: &[usize],
        negated_op: bool,
    ) -> SmtExpr {
        let mut disj = Vec::new();
        for c in &self.classes {
            let elem_matches = if negated_op {
                // Negated op (e.g. ForAnyValue:StringNotLike(K, [v1, v2])): element matches iff it matches NONE of v_i
                pattern_indices
                    .iter()
                    .all(|&pi| (c.mask & (1_u64 << pi)) == 0)
            } else {
                pattern_indices
                    .iter()
                    .any(|&pi| (c.mask & (1_u64 << pi)) != 0)
            };
            if elem_matches {
                disj.push(SmtExpr::var(format!("{set_name}__mb_{}", c.index)));
            }
        }
        SmtExpr::or(disj)
    }

    /// `ForAllValues`: true iff EVERY element in the set satisfies the condition against `pattern_indices`.
    /// Empty/absent set -> `true` (vacuously true per AWS IAM evaluation rules).
    pub fn expr_for_all_values(
        &self,
        set_name: &str,
        pattern_indices: &[usize],
        negated_op: bool,
    ) -> SmtExpr {
        let mut conj = Vec::new();
        for c in &self.classes {
            let elem_ok = if negated_op {
                pattern_indices
                    .iter()
                    .all(|&pi| (c.mask & (1_u64 << pi)) == 0)
            } else {
                pattern_indices
                    .iter()
                    .any(|&pi| (c.mask & (1_u64 << pi)) != 0)
            };
            if !elem_ok {
                conj.push(SmtExpr::not(SmtExpr::var(format!(
                    "{set_name}__mb_{}",
                    c.index
                ))));
            }
        }
        SmtExpr::and(conj)
    }

    pub fn decode_set_witness(&self, model: &SmtModel, set_name: &str) -> Vec<String> {
        let mut out = Vec::new();
        for c in &self.classes {
            let b_name = format!("{set_name}__mb_{}", c.index);
            if matches!(model.get(&b_name), Some(SmtVal::Bool(true))) {
                out.push(c.witness.clone());
            }
        }
        out
    }
}

/// 6-segment AWS ARN minterm partitioner (`arn:partition:service:region:account:resource`),
/// where wildcards `*` / `?` match independently per colon-delimited segment and
/// segment 6 (`resource`) preserves internal colons/slashes.
#[derive(Debug, Clone)]
pub struct SixSegmentArnPartition {
    pub segments: [MintermPartition; 6],
    pub pattern_seg_indices: Vec<Option<[usize; 6]>>,
}

impl SixSegmentArnPartition {
    pub fn split_arn_6(arn: &str) -> Option<[&str; 6]> {
        let parts: Vec<&str> = arn.splitn(6, ':').collect();
        if parts.len() == 6 {
            Some([parts[0], parts[1], parts[2], parts[3], parts[4], parts[5]])
        } else {
            None
        }
    }

    pub fn build(arn_patterns: &[(String, bool)]) -> Result<Self, DfaError> {
        let mut seg_specs: [Vec<PatternSpec>; 6] = Default::default();
        let mut pattern_seg_indices = Vec::with_capacity(arn_patterns.len());

        for (pat, ci) in arn_patterns {
            if pat == "*" {
                let mut idxs = [0usize; 6];
                for s in 0..6 {
                    let idx = seg_specs[s].len();
                    seg_specs[s].push(PatternSpec::Glob {
                        pattern: "*".to_string(),
                        case_insensitive: *ci,
                    });
                    idxs[s] = idx;
                }
                pattern_seg_indices.push(Some(idxs));
            } else if let Some(segs) = Self::split_arn_6(pat) {
                let mut idxs = [0usize; 6];
                for s in 0..6 {
                    let idx = seg_specs[s].len();
                    seg_specs[s].push(PatternSpec::Glob {
                        pattern: segs[s].to_string(),
                        case_insensitive: *ci,
                    });
                    idxs[s] = idx;
                }
                pattern_seg_indices.push(Some(idxs));
            } else {
                // Malformed <6-segment ARN pattern can never match a valid 6-segment ARN
                pattern_seg_indices.push(None);
            }
        }

        let segments = [
            MintermPartition::build(&seg_specs[0])?,
            MintermPartition::build(&seg_specs[1])?,
            MintermPartition::build(&seg_specs[2])?,
            MintermPartition::build(&seg_specs[3])?,
            MintermPartition::build(&seg_specs[4])?,
            MintermPartition::build(&seg_specs[5])?,
        ];

        Ok(Self {
            segments,
            pattern_seg_indices,
        })
    }

    pub fn declare_arn_var(&self, ob: &mut SmtObligation, var_prefix: &str) {
        for (s, seg) in self.segments.iter().enumerate() {
            let seg_var = format!("{var_prefix}__seg{s}");
            seg.declare_single_var(ob, &seg_var);
        }
    }

    pub fn match_arn_expr(&self, var_prefix: &str, pattern_idx: usize) -> SmtExpr {
        let Some(Some(idxs)) = self.pattern_seg_indices.get(pattern_idx) else {
            return SmtExpr::BoolLit(false);
        };
        let mut conj = Vec::with_capacity(6);
        for (s, &p_idx) in idxs.iter().enumerate() {
            let seg_var = format!("{var_prefix}__seg{s}");
            conj.push(self.segments[s].match_expr_single(&seg_var, p_idx));
        }
        SmtExpr::and(conj)
    }

    pub fn decode_arn_witness(&self, model: &SmtModel, var_prefix: &str) -> Option<String> {
        let mut parts = Vec::with_capacity(6);
        for (s, seg) in self.segments.iter().enumerate() {
            let seg_var = format!("{var_prefix}__seg{s}");
            parts.push(seg.decode_single_witness(model, &seg_var)?);
        }
        Some(parts.join(":"))
    }
}

fn reconstruct_utf8(parents: &[Option<(usize, u8)>], mut cur: usize) -> Option<String> {
    let mut bytes = Vec::new();
    while let Some((p, b)) = parents[cur] {
        bytes.push(b);
        cur = p;
    }
    bytes.reverse();
    String::from_utf8(bytes).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn subset_glob_eliminates_impossible_minterm() {
        let specs = vec![
            PatternSpec::Glob {
                pattern: "s3:*".into(),
                case_insensitive: true,
            },
            PatternSpec::Glob {
                pattern: "s3:GetObject".into(),
                case_insensitive: true,
            },
        ];
        let part = MintermPartition::build(&specs).unwrap();
        // Mask 0b10 (matches s3:GetObject=1, s3:*=0) MUST NOT exist!
        assert!(!part.classes.iter().any(|c| c.mask == 0b10));
        // Masks 0b00 (neither), 0b01 (s3:* but not s3:GetObject), 0b11 (both) MUST exist!
        assert!(part.classes.iter().any(|c| c.mask == 0b00));
        assert!(part.classes.iter().any(|c| c.mask == 0b01));
        assert!(part.classes.iter().any(|c| c.mask == 0b11));
    }

    #[test]
    fn sql_like_and_anchored_unanchored_regex_work_accurately() {
        let specs = vec![
            PatternSpec::SqlLike {
                pattern: r"admin\_%".into(),
                case_insensitive: false,
                escape: Some('\\'),
            },
            PatternSpec::Regex {
                pattern: "^admin_1$".into(),
                case_insensitive: false,
            },
            PatternSpec::Regex {
                pattern: "audit".into(),
                case_insensitive: true,
            },
        ];
        let part = MintermPartition::build(&specs).unwrap();
        // Should find a witness matching both admin\_% and ^admin_1$ (mask 0b011 = 3): "admin_1"
        let c3 = part.classes.iter().find(|c| c.mask == 0b011).unwrap();
        assert_eq!(c3.witness, "admin_1");
        // Should find a witness matching admin\_% AND audit (mask 0b101 = 5), e.g. "admin_audit"
        let c5 = part.classes.iter().find(|c| c.mask == 0b101).unwrap();
        assert!(c5.witness.starts_with("admin_"));
        assert!(c5.witness.to_ascii_lowercase().contains("audit"));
    }

    #[test]
    fn six_segment_arn_prevents_wildcard_crossing_colons_in_early_segments() {
        let arn_pats = vec![
            ("arn:aws:s3:*:111122223333:bucket/*".to_string(), false),
            (
                "arn:aws:s3:us-east-1:111122223333:bucket/secret:key".to_string(),
                false,
            ),
        ];
        let part = SixSegmentArnPartition::build(&arn_pats).unwrap();
        // Segment 5 (resource) allows `bucket/secret:key` to match `bucket/*`
        assert!(part.segments[5].classes.iter().any(|c| c.mask == 0b11));
    }
}
