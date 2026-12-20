pub mod bootstrap;
pub mod dfa;
pub mod smtlib;

use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::sync::Mutex;
use std::thread;
use std::time::{Duration, Instant};

use crate::config::VerifyConfig;
use crate::solver::bootstrap::{resolve_or_bootstrap_z3, BootstrapError, ResolvedSolver};
use crate::solver::smtlib::{parse_get_value_response, quote_symbol, SmtModel, SmtObligation};

static SENTINEL_SEQ: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone)]
pub enum SolveVerdict {
    Unsat {
        elapsed_ms: f64,
        smt2_sha256: String,
    },
    Sat {
        model: SmtModel,
        optimized: bool,
        elapsed_ms: f64,
        smt2_sha256: String,
    },
    Unknown {
        reason: String,
        elapsed_ms: f64,
        smt2_sha256: String,
    },
    Error {
        code: &'static str,
        message: String,
    },
}

struct Z3Worker {
    child: Child,
    stdin: ChildStdin,
    lines_rx: Receiver<String>,
}

impl Z3Worker {
    fn spawn(binary_path: &Path) -> Result<Self, String> {
        let mut spawn_attempts = 0usize;
        let mut child = loop {
            match Command::new(binary_path)
                .args(["-in", "-smt2"])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .spawn()
            {
                Ok(c) => break c,
                Err(e)
                    if e.kind() == std::io::ErrorKind::ExecutableFileBusy
                        && spawn_attempts < 10 =>
                {
                    spawn_attempts += 1;
                    thread::sleep(Duration::from_millis(5));
                }
                Err(e) => return Err(format!("Failed spawning {}: {e}", binary_path.display())),
            }
        };

        let stdin = child
            .stdin
            .take()
            .ok_or_else(|| "Missing child stdin pipe".to_string())?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| "Missing child stdout pipe".to_string())?;

        let (tx, rx) = mpsc::channel();
        thread::spawn(move || {
            let reader = BufReader::new(stdout);
            for line_res in reader.lines() {
                match line_res {
                    Ok(line) => {
                        if tx.send(line).is_err() {
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }
        });

        Ok(Self {
            child,
            stdin,
            lines_rx: rx,
        })
    }

    fn pid(&self) -> u32 {
        self.child.id()
    }

    fn kill_and_reap(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }

    fn send_and_collect(&mut self, payload: &str, timeout_ms: u64) -> Result<Vec<String>, String> {
        let seq = SENTINEL_SEQ.fetch_add(1, Ordering::Relaxed);
        let sentinel = format!("__PV_END_{seq}__");
        let framed = format!("{payload}\n(echo \"{sentinel}\")\n");

        self.stdin
            .write_all(framed.as_bytes())
            .and_then(|_| self.stdin.flush())
            .map_err(|e| format!("Failed writing to Z3 worker stdin: {e}"))?;

        let deadline = Instant::now() + Duration::from_millis(timeout_ms.saturating_add(500));
        let mut lines = Vec::new();
        loop {
            let now = Instant::now();
            if now >= deadline {
                return Err("Watchdog wall-clock timeout exceeded".to_string());
            }
            let rem = deadline - now;
            match self.lines_rx.recv_timeout(rem) {
                Ok(line) => {
                    let trimmed = line.trim();
                    if trimmed == sentinel || trimmed == format!("\"{sentinel}\"") {
                        return Ok(lines);
                    }
                    if !trimmed.is_empty() {
                        lines.push(line);
                    }
                }
                Err(RecvTimeoutError::Timeout) => {
                    return Err("Watchdog wall-clock timeout exceeded".to_string());
                }
                Err(RecvTimeoutError::Disconnected) => {
                    return Err("Z3 worker process terminated unexpectedly".to_string());
                }
            }
        }
    }

    /// Runs a single check-sat (+ optional get-value on sat) with mandatory
    /// post-`(reset)` option resets (`:timeout`, `:rlimit`, `:produce-models`, `:produce-unsat-cores`).
    fn execute_phase(
        &mut self,
        ob: &SmtObligation,
        include_optimize: bool,
        timeout_ms: u64,
        rlimit: u64,
    ) -> Result<PhaseOutcome, String> {
        let mut script = String::new();
        script.push_str("(reset)\n");
        script.push_str(&format!("(set-option :timeout {timeout_ms})\n"));
        script.push_str(&format!("(set-option :rlimit {rlimit})\n"));
        script.push_str("(set-option :produce-models true)\n");
        script.push_str("(set-option :produce-unsat-cores false)\n");
        script.push_str(&ob.render_script(include_optimize));
        script.push_str("\n(check-sat)");

        let check_lines = self.send_and_collect(&script, timeout_ms)?;
        let status_token = check_lines
            .iter()
            .map(|s| s.trim())
            .find(|s| matches!(*s, "sat" | "unsat" | "unknown") || s.starts_with("(error"))
            .ok_or_else(|| format!("Unexpected Z3 output: {:?}", check_lines))?;

        if status_token == "unsat" {
            return Ok(PhaseOutcome::Unsat);
        }
        if status_token == "unknown" {
            return Ok(PhaseOutcome::Unknown(
                "Z3 returned unknown (timeout or rlimit reached)".to_string(),
            ));
        }
        if status_token.starts_with("(error") {
            return Err(format!("Z3 SMT-LIB2 error: {status_token}"));
        }

        // `sat`: fetch model values for tracked variables
        if ob.tracked_vars.is_empty() {
            return Ok(PhaseOutcome::Sat(SmtModel::new()));
        }
        let vars = ob
            .tracked_vars
            .iter()
            .map(|v| quote_symbol(v))
            .collect::<Vec<_>>()
            .join(" ");
        let get_val_cmd = format!("(get-value ({vars}))");
        let val_lines = self.send_and_collect(&get_val_cmd, timeout_ms)?;
        let joined = val_lines.join("\n");
        let model = parse_get_value_response(&joined)?;
        Ok(PhaseOutcome::Sat(model))
    }
}

impl Drop for Z3Worker {
    fn drop(&mut self) {
        self.kill_and_reap();
    }
}

enum PhaseOutcome {
    Unsat,
    Sat(SmtModel),
    Unknown(String),
}

pub struct SolverPool {
    resolved: ResolvedSolver,
    workers: Vec<Mutex<Option<Z3Worker>>>,
    rr: AtomicU64,
}

impl SolverPool {
    pub fn new(cfg: &VerifyConfig, pool_size: usize) -> Result<Self, BootstrapError> {
        let resolved = resolve_or_bootstrap_z3(cfg)?;
        let count = pool_size.max(1);
        let mut workers = Vec::with_capacity(count);
        for _ in 0..count {
            workers.push(Mutex::new(None));
        }
        Ok(Self {
            resolved,
            workers,
            rr: AtomicU64::new(0),
        })
    }

    pub fn resolved_solver(&self) -> &ResolvedSolver {
        &self.resolved
    }

    /// Exposes the OS PID of worker slot 0 (spawning it if idle) for fault-injection testing.
    pub fn active_worker_pid(&self) -> Result<u32, String> {
        let mut guard = self.workers[0]
            .lock()
            .map_err(|_| "Worker mutex poisoned".to_string())?;
        if guard.is_none() {
            *guard = Some(Z3Worker::spawn(&self.resolved.binary_path)?);
        }
        Ok(guard.as_ref().unwrap().pid())
    }

    pub fn solve(&self, ob: &SmtObligation, cfg: &VerifyConfig) -> SolveVerdict {
        let start = Instant::now();
        let (unsat_smt2, unsat_sha256) = ob.render_standalone_smt2(false);

        let write_emitted_smt2 = |script: &str, sha: &str| {
            if let Some(emit_dir) = &cfg.emit_smt2_dir {
                if fs::create_dir_all(emit_dir).is_ok() {
                    let clean_id: String = ob
                        .id
                        .chars()
                        .map(|c| {
                            if c.is_ascii_alphanumeric() || c == '_' || c == '-' {
                                c
                            } else {
                                '_'
                            }
                        })
                        .take(48)
                        .collect();
                    let fname = format!("{}_{}.smt2", &sha[..12], clean_id);
                    let _ = fs::write(emit_dir.join(fname), script);
                }
            }
        };

        let slot_idx = (self.rr.fetch_add(1, Ordering::Relaxed) as usize) % self.workers.len();
        let mut guard = match self.workers[slot_idx].lock() {
            Ok(g) => g,
            Err(_) => {
                return SolveVerdict::Error {
                    code: "SOLVER_POOL_POISONED",
                    message: "Solver worker pool lock poisoned".to_string(),
                };
            }
        };

        // Run Phase 1 with automatic 1-time respawn if an external signal killed the idle/active child.
        let phase1_res = {
            let first_try = Self::ensure_and_run_phase(
                &mut guard,
                &self.resolved.binary_path,
                ob,
                false,
                cfg.timeout_ms,
                cfg.rlimit,
            );
            match first_try {
                Ok(res) => Ok(res),
                Err(err_msg) => {
                    if let Some(mut dead) = guard.take() {
                        dead.kill_and_reap();
                    }
                    // If watchdog timeout fired on a genuinely hung query, report Unknown/Timeout
                    // after reaping the wedged worker (leaving slot ready to respawn cleanly on next query).
                    if err_msg.contains("Watchdog") {
                        write_emitted_smt2(&unsat_smt2, &unsat_sha256);
                        return SolveVerdict::Unknown {
                            reason: err_msg,
                            elapsed_ms: start.elapsed().as_secs_f64() * 1000.0,
                            smt2_sha256: unsat_sha256,
                        };
                    }
                    // If child died mid-query (e.g. SIGKILL), respawn once and retry cleanly.
                    Self::ensure_and_run_phase(
                        &mut guard,
                        &self.resolved.binary_path,
                        ob,
                        false,
                        cfg.timeout_ms,
                        cfg.rlimit,
                    )
                }
            }
        };

        let phase1 = match phase1_res {
            Ok(p) => p,
            Err(msg) => {
                if let Some(mut dead) = guard.take() {
                    dead.kill_and_reap();
                }
                return SolveVerdict::Error {
                    code: "SOLVER_EXECUTION_ERROR",
                    message: msg,
                };
            }
        };

        match phase1 {
            PhaseOutcome::Unsat => {
                write_emitted_smt2(&unsat_smt2, &unsat_sha256);
                if cfg.cross_check {
                    if let Err(cc_err) = cross_check_cvc5(&unsat_smt2, cfg) {
                        return SolveVerdict::Error {
                            code: "SOLVER_CROSS_CHECK_FAILED",
                            message: cc_err,
                        };
                    }
                }
                SolveVerdict::Unsat {
                    elapsed_ms: start.elapsed().as_secs_f64() * 1000.0,
                    smt2_sha256: unsat_sha256,
                }
            }
            PhaseOutcome::Unknown(reason) => {
                write_emitted_smt2(&unsat_smt2, &unsat_sha256);
                SolveVerdict::Unknown {
                    reason,
                    elapsed_ms: start.elapsed().as_secs_f64() * 1000.0,
                    smt2_sha256: unsat_sha256,
                }
            }
            PhaseOutcome::Sat(phase1_model) => {
                let (sat_smt2, sat_sha256) = ob.render_standalone_smt2(true);
                write_emitted_smt2(&sat_smt2, &sat_sha256);
                let mut final_model = phase1_model;
                let mut optimized = false;

                // Phase 2: Timed Optimize for minimal witness if objectives exist
                if !ob.minimize_terms.is_empty() && cfg.optimize_timeout_ms > 0 {
                    match Self::ensure_and_run_phase(
                        &mut guard,
                        &self.resolved.binary_path,
                        ob,
                        true,
                        cfg.optimize_timeout_ms,
                        cfg.rlimit,
                    ) {
                        Ok(PhaseOutcome::Sat(opt_model)) => {
                            if ob.validate_model(&opt_model).is_ok() {
                                final_model = opt_model;
                                optimized = true;
                            }
                        }
                        Ok(_) => {}
                        Err(_) => {
                            // Reap wedged optimize child and fall back cleanly to Phase 1 model
                            if let Some(mut dead) = guard.take() {
                                dead.kill_and_reap();
                            }
                        }
                    }
                }

                // Mandatory In-Process IR Validation of the concrete counterexample model
                if let Err(val_err) = ob.validate_model(&final_model) {
                    return SolveVerdict::Error {
                        code: "SOLVER_MODEL_VALIDATION_FAILED",
                        message: val_err,
                    };
                }

                SolveVerdict::Sat {
                    model: final_model,
                    optimized,
                    elapsed_ms: start.elapsed().as_secs_f64() * 1000.0,
                    smt2_sha256: sat_sha256,
                }
            }
        }
    }

    fn ensure_and_run_phase(
        slot: &mut Option<Z3Worker>,
        binary_path: &Path,
        ob: &SmtObligation,
        include_optimize: bool,
        timeout_ms: u64,
        rlimit: u64,
    ) -> Result<PhaseOutcome, String> {
        if slot.is_none() {
            *slot = Some(Z3Worker::spawn(binary_path)?);
        }
        slot.as_mut()
            .unwrap()
            .execute_phase(ob, include_optimize, timeout_ms, rlimit)
    }
}

fn cross_check_cvc5(standalone_smt2: &str, cfg: &VerifyConfig) -> Result<(), String> {
    let cvc5_cmd = cfg
        .cvc5_bin
        .clone()
        .unwrap_or_else(|| PathBuf::from("cvc5"));
    let mut child = Command::new(&cvc5_cmd)
        .args(["--lang", "smt2", &format!("--tlimit={}", cfg.timeout_ms)])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| {
            format!(
                "--cross-check requested, failed launching {}: {e}",
                cvc5_cmd.display()
            )
        })?;

    if let Some(mut sin) = child.stdin.take() {
        let _ = sin.write_all(standalone_smt2.as_bytes());
    }
    let out = child
        .wait_with_output()
        .map_err(|e| format!("cvc5 wait failed: {e}"))?;
    let stdout = String::from_utf8_lossy(&out.stdout);
    let first_verdict = stdout
        .lines()
        .map(str::trim)
        .find(|l| matches!(*l, "unsat" | "sat" | "unknown"))
        .unwrap_or("");
    if first_verdict == "unsat" {
        Ok(())
    } else {
        Err(format!(
            "Dual-solver discrepancy: Z3 returned unsat, cvc5 returned '{}'",
            if first_verdict.is_empty() {
                stdout.trim()
            } else {
                first_verdict
            }
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::solver::smtlib::{SmtExpr, SmtSort, SmtVal};

    #[test]
    fn persistent_worker_proves_unsat_and_synthesizes_minimal_sat_witness() {
        let cfg = VerifyConfig::default();
        let pool = SolverPool::new(&cfg, 1).unwrap();

        // 1. UNSAT proof: x > 10 && x < 5
        let mut ob1 = SmtObligation::new("unsat_bounds");
        ob1.declare_const("x", SmtSort::Int);
        ob1.assert(SmtExpr::Gt(
            Box::new(SmtExpr::var("x")),
            Box::new(SmtExpr::IntLit(10)),
        ));
        ob1.assert(SmtExpr::Lt(
            Box::new(SmtExpr::var("x")),
            Box::new(SmtExpr::IntLit(5)),
        ));
        match pool.solve(&ob1, &cfg) {
            SolveVerdict::Unsat { smt2_sha256, .. } => assert_eq!(smt2_sha256.len(), 64),
            other => panic!("Expected Unsat, got {other:?}"),
        }

        // 2. SAT + Optimize on the same persistent worker: x < -10, minimize |x| -> x = -11
        let mut ob2 = SmtObligation::new("sat_min");
        ob2.declare_const("x", SmtSort::Int);
        ob2.assert(SmtExpr::Lt(
            Box::new(SmtExpr::var("x")),
            Box::new(SmtExpr::IntLit(-10)),
        ));
        ob2.minimize(SmtExpr::Abs(Box::new(SmtExpr::var("x"))));
        match pool.solve(&ob2, &cfg) {
            SolveVerdict::Sat {
                model, optimized, ..
            } => {
                assert!(optimized);
                assert_eq!(model.get("x"), Some(&SmtVal::Int(-11)));
            }
            other => panic!("Expected Sat, got {other:?}"),
        }
    }

    #[test]
    fn worker_recovers_after_rlimit_exhaustion_and_option_reset() {
        let mut low_cfg = VerifyConfig {
            rlimit: 5,
            timeout_ms: 500,
            ..VerifyConfig::default()
        };
        let pool = SolverPool::new(&low_cfg, 1).unwrap();

        // Hard nonlinear modular puzzle that exhausts rlimit=5 -> Unknown
        let mut hard = SmtObligation::new("hard_nonlinear");
        hard.declare_const("a", SmtSort::Int);
        hard.declare_const("b", SmtSort::Int);
        hard.declare_const("c", SmtSort::Int);
        hard.assert(SmtExpr::Gt(
            Box::new(SmtExpr::var("a")),
            Box::new(SmtExpr::IntLit(100)),
        ));
        hard.assert(SmtExpr::Gt(
            Box::new(SmtExpr::var("b")),
            Box::new(SmtExpr::IntLit(100)),
        ));
        hard.assert(SmtExpr::eq(
            SmtExpr::Add(vec![
                SmtExpr::Mul(vec![
                    SmtExpr::var("a"),
                    SmtExpr::var("a"),
                    SmtExpr::var("a"),
                ]),
                SmtExpr::Mul(vec![
                    SmtExpr::var("b"),
                    SmtExpr::var("b"),
                    SmtExpr::var("b"),
                ]),
            ]),
            SmtExpr::Mul(vec![
                SmtExpr::var("c"),
                SmtExpr::var("c"),
                SmtExpr::var("c"),
            ]),
        ));
        let v1 = pool.solve(&hard, &low_cfg);
        assert!(matches!(v1, SolveVerdict::Unknown { .. }));

        // Now restore normal rlimit and verify the EXACT SAME worker recovers via post-(reset) set-option!
        low_cfg.rlimit = 1_500_000;
        let mut easy = SmtObligation::new("easy_recovery");
        easy.declare_const("k", SmtSort::Int);
        easy.assert(SmtExpr::eq(SmtExpr::var("k"), SmtExpr::IntLit(7)));
        match pool.solve(&easy, &low_cfg) {
            SolveVerdict::Sat { model, .. } => {
                assert_eq!(model.get("k"), Some(&SmtVal::Int(7)));
            }
            other => panic!("Worker failed to recover after rlimit reset: {other:?}"),
        }
    }
}
