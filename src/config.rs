use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum PolicyMode {
    Strict,
    #[default]
    Balanced,
    Audit,
}

impl PolicyMode {
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "strict" => Some(Self::Strict),
            "balanced" => Some(Self::Balanced),
            "audit" => Some(Self::Audit),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Strict => "strict",
            Self::Balanced => "balanced",
            Self::Audit => "audit",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum TsIntModel {
    #[default]
    I53,
    Unbounded,
}

impl TsIntModel {
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "i53" | "safe-int" => Some(Self::I53),
            "unbounded" | "int" => Some(Self::Unbounded),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::I53 => "i53",
            Self::Unbounded => "unbounded",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct FileConfig {
    pub mode: PolicyMode,
    pub timeout_ms: u64,
    pub optimize_timeout_ms: u64,
    pub rlimit: u64,
    pub offline: bool,
    pub ts_int_model: TsIntModel,
    pub model_time_as_int: bool,
    pub complete_snapshot: bool,
    pub cross_check: bool,
    pub ignore_rules: Vec<String>,
    pub identity_columns: Vec<String>,
    pub admin_roles: Vec<String>,
}

impl Default for FileConfig {
    fn default() -> Self {
        Self {
            mode: PolicyMode::Balanced,
            timeout_ms: 2000,
            optimize_timeout_ms: 1000,
            rlimit: 1_500_000,
            offline: false,
            ts_int_model: TsIntModel::I53,
            model_time_as_int: false,
            complete_snapshot: false,
            cross_check: false,
            ignore_rules: Vec::new(),
            identity_columns: Vec::new(),
            admin_roles: Vec::new(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct VerifyConfig {
    pub mode: PolicyMode,
    pub timeout_ms: u64,
    pub optimize_timeout_ms: u64,
    pub rlimit: u64,
    pub offline: bool,
    pub ts_int_model: TsIntModel,
    pub model_time_as_int: bool,
    pub complete_snapshot: bool,
    pub cross_check: bool,
    pub hook_mode: bool,
    pub z3_bin: Option<PathBuf>,
    pub cvc5_bin: Option<PathBuf>,
    pub cache_dir: Option<PathBuf>,
    pub emit_smt2_dir: Option<PathBuf>,
    pub cwd: PathBuf,
    pub ignore_rules: Vec<String>,
    pub identity_columns: Vec<String>,
    pub admin_roles: Vec<String>,
}

impl Default for VerifyConfig {
    fn default() -> Self {
        let fc = FileConfig::default();
        Self {
            mode: fc.mode,
            timeout_ms: fc.timeout_ms,
            optimize_timeout_ms: fc.optimize_timeout_ms,
            rlimit: fc.rlimit,
            offline: fc.offline,
            ts_int_model: fc.ts_int_model,
            model_time_as_int: fc.model_time_as_int,
            complete_snapshot: fc.complete_snapshot,
            cross_check: fc.cross_check,
            hook_mode: false,
            z3_bin: std::env::var_os("PROOFVOUCH_Z3_BIN")
                .or_else(|| std::env::var_os("PROOFVOUCH_Z3_PATH"))
                .map(PathBuf::from),
            cvc5_bin: std::env::var_os("PROOFVOUCH_CVC5_BIN").map(PathBuf::from),
            cache_dir: std::env::var_os("PROOFVOUCH_CACHE_DIR").map(PathBuf::from),
            emit_smt2_dir: None,
            cwd: std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")),
            ignore_rules: fc.ignore_rules,
            identity_columns: fc.identity_columns,
            admin_roles: fc.admin_roles,
        }
    }
}

impl VerifyConfig {
    pub fn load_from_workspace(cwd: &Path) -> Result<Self, String> {
        let mut cfg = Self {
            cwd: cwd.to_path_buf(),
            ..Self::default()
        };
        let cfg_path = cwd.join(".proofvouch.toml");
        if cfg_path.is_file() {
            let raw = std::fs::read_to_string(&cfg_path)
                .map_err(|e| format!("Failed reading {}: {e}", cfg_path.display()))?;
            let parsed: FileConfig = toml::from_str(&raw)
                .map_err(|e| format!("Invalid .proofvouch.toml at {}: {e}", cfg_path.display()))?;
            cfg.mode = parsed.mode;
            cfg.timeout_ms = parsed.timeout_ms;
            cfg.optimize_timeout_ms = parsed.optimize_timeout_ms;
            cfg.rlimit = parsed.rlimit;
            cfg.offline = parsed.offline;
            cfg.ts_int_model = parsed.ts_int_model;
            cfg.model_time_as_int = parsed.model_time_as_int;
            cfg.complete_snapshot = parsed.complete_snapshot;
            cfg.cross_check = parsed.cross_check;
            cfg.ignore_rules = parsed.ignore_rules;
            cfg.identity_columns = parsed.identity_columns;
            cfg.admin_roles = parsed.admin_roles;
        }
        Ok(cfg)
    }

    pub fn is_rule_ignored(&self, rule_id: &str) -> bool {
        self.ignore_rules
            .iter()
            .any(|r| r.eq_ignore_ascii_case(rule_id))
    }

    pub fn effective_cache_dir(&self) -> PathBuf {
        if let Some(dir) = &self.cache_dir {
            return dir.clone();
        }
        if let Some(env_dir) = std::env::var_os("PROOFVOUCH_CACHE_DIR") {
            return PathBuf::from(env_dir);
        }
        let home = std::env::var_os("HOME")
            .or_else(|| std::env::var_os("USERPROFILE"))
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("."));
        home.join(".cache").join("proofvouch")
    }
}
