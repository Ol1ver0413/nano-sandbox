//! Chapter W2: Deterministic Wasm Sandbox Runtime & Built-In Security Probes.
//!
//! Runs any WASI Preview 1 (or Bytecode Alliance Sightglass) `.wasm` module with:
//! - Optional deterministic instruction metering (`fuel`): halts infinite loops
//!   in microseconds when enabled, or disables metering (`None`) for pure compute
//!   parity against JIT runtimes.
//! - Byte-granular linear memory cap (`ResourceLimiter`): rejects `memory.grow`
//!   bombs deterministically.
//! - Capability-gated workspace filesystem: zero ambient authority, zero network.

use std::path::PathBuf;
use std::time::Instant;

use wasmi::core::TrapCode;
use wasmi::{Config, Engine, Module, Store};

use crate::wasi::{register_wasi, HostState};

/// Execution configuration for a single `nano-wasm` sandbox invocation.
#[derive(Debug, Clone)]
pub struct WasmConfig {
    /// Host workspace directory mapped to preopened WASI `fd = 3`.
    pub workspace: PathBuf,
    /// Optional deterministic instruction budget (`None` disables fuel metering).
    pub max_fuel: Option<u64>,
    /// Hard upper bound on guest linear memory allocation in bytes.
    pub max_mem_bytes: usize,
    /// Guest `argv` passed through WASI `args_sizes_get` / `args_get`.
    pub args: Vec<String>,
}

/// Terminal execution state of a sandboxed WebAssembly module.
#[derive(Debug, PartialEq, Eq)]
pub enum Outcome {
    /// Guest returned normally from `_start` or called `proc_exit(code)`.
    Exited(i32),
    /// Guest exhausted its deterministic instruction fuel budget.
    OutOfFuel,
    /// Guest triggered a WebAssembly trap (e.g., `unreachable`, OOB, or memory cap).
    Trapped(String),
}

/// Structured execution telemetry returned by [`run_module`].
#[derive(Debug)]
pub struct RunReport {
    pub outcome: Outcome,
    pub fuel_consumed: u64,
    pub elapsed_us: u128,
    pub bench_elapsed_us: Option<u128>,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

/// Executes raw `.wasm` bytes inside a fresh, memory-capped WASI sandbox.
///
/// Args:
///   wasm_bytes: Valid WebAssembly binary payload exporting `memory` and `_start`.
///   cfg: Workspace capability root, optional fuel cap, memory cap, and `argv`.
///
/// Returns:
///   `Ok(RunReport)` containing outcome, fuel consumed, timing, and captured stdio.
///
/// Errors:
///   Returns `Err(String)` if workspace canonicalization, module validation,
///   WASI linking, instantiation, or `_start` lookup fails.
pub fn run_module(wasm_bytes: &[u8], cfg: &WasmConfig) -> Result<RunReport, String> {
    let t0 = Instant::now();
    let workspace = std::fs::canonicalize(&cfg.workspace)
        .map_err(|e| format!("cannot canonicalize workspace: {e}"))?;

    let mut engine_cfg = Config::default();
    if cfg.max_fuel.is_some() {
        engine_cfg.consume_fuel(true);
    }
    let engine = Engine::new(&engine_cfg);

    let module = Module::new(&engine, wasm_bytes).map_err(|e| format!("invalid wasm module: {e}"))?;
    let linker = register_wasi(&engine).map_err(|e| format!("wasi linker: {e}"))?;

    let mut store = Store::new(
        &engine,
        HostState::new(workspace, cfg.max_mem_bytes, cfg.args.clone()),
    );
    store.limiter(|state| &mut state.limits);
    if let Some(limit) = cfg.max_fuel {
        store.set_fuel(limit).map_err(|e| format!("set_fuel: {e}"))?;
    }

    let instance = linker
        .instantiate(&mut store, &module)
        .map_err(|e| format!("instantiate: {e}"))?
        .start(&mut store)
        .map_err(|e| format!("start: {e}"))?;

    let entry = instance
        .get_typed_func::<(), ()>(&store, "_start")
        .map_err(|e| format!("missing `_start` export: {e}"))?;

    let call_res = entry.call(&mut store, ());
    let fuel_consumed = match cfg.max_fuel {
        Some(limit) => limit.saturating_sub(store.get_fuel().unwrap_or(0)),
        None => 0,
    };

    let outcome = match call_res {
        Ok(()) => Outcome::Exited(0),
        Err(err) => {
            if let Some(code) = store.data().exit_code {
                Outcome::Exited(code)
            } else if err.as_trap_code() == Some(TrapCode::OutOfFuel) {
                Outcome::OutOfFuel
            } else {
                Outcome::Trapped(err.to_string())
            }
        }
    };

    Ok(RunReport {
        outcome,
        fuel_consumed,
        elapsed_us: t0.elapsed().as_micros(),
        bench_elapsed_us: store.data().bench_elapsed_us,
        stdout: std::mem::take(&mut store.data_mut().stdout),
        stderr: std::mem::take(&mut store.data_mut().stderr),
    })
}

// ---------------------------------------------------------------------------
// Minimal built-in Wasm binary probes (zero external assembler required)
// ---------------------------------------------------------------------------

fn wasm_section(id: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = vec![id];
    encode_uleb128(payload.len() as u64, &mut out);
    out.extend_from_slice(payload);
    out
}

fn encode_uleb128(mut v: u64, out: &mut Vec<u8>) {
    loop {
        let mut byte = (v & 0x7f) as u8;
        v >>= 7;
        if v != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if v == 0 {
            break;
        }
    }
}

/// Builds a minimal Wasm binary exporting 1 memory page (64 KiB) and `_start`.
fn build_minimal_module(body: &[u8]) -> Vec<u8> {
    let mut m = vec![0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];
    m.extend(wasm_section(1, &[1, 0x60, 0, 0]));
    m.extend(wasm_section(3, &[1, 0]));
    m.extend(wasm_section(5, &[1, 0x00, 1]));
    let mut exp = vec![2];
    exp.extend([6]);
    exp.extend(b"memory");
    exp.extend([0x02, 0]);
    exp.extend([6]);
    exp.extend(b"_start");
    exp.extend([0x00, 0]);
    m.extend(wasm_section(7, &exp));
    let mut func = vec![0];
    func.extend_from_slice(body);
    func.push(0x0b);
    let mut code = vec![1];
    encode_uleb128(func.len() as u64, &mut code);
    code.extend(func);
    m.extend(wasm_section(10, &code));
    m
}

/// Builds Probe 1: clean no-op computation exiting 0 with minimal fuel.
pub fn probe_noop() -> Vec<u8> {
    build_minimal_module(&[0x41, 40, 0x41, 2, 0x6a, 0x1a])
}

/// Builds Probe 2: infinite loop (`loop { br 0 }`) halted by deterministic fuel.
pub fn probe_infinite_loop() -> Vec<u8> {
    build_minimal_module(&[0x03, 0x40, 0x0c, 0x00, 0x0b])
}

/// Builds Probe 3: linear memory bomb attempting `memory.grow(256)` (16 MiB).
pub fn probe_memory_bomb() -> Vec<u8> {
    build_minimal_module(&[
        0x41, 0x80, 0x02, // i32.const 256 (16 MiB)
        0x40, 0x00,       // memory.grow 0
        0x41, 0x7f,       // i32.const -1
        0x46,             // i32.eq
        0x04, 0x40,       // if (void)
        0x00,             //   unreachable (signals host refused growth)
        0x0b,             // end
    ])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wasi::resolve_workspace_path;

    #[test]
    fn wasm_enforces_fuel_memory_and_workspace_capability() {
        let ws = std::env::temp_dir();
        let cfg = WasmConfig {
            workspace: ws.clone(),
            max_fuel: Some(10_000),
            max_mem_bytes: 2 * 1024 * 1024,
            args: vec!["probe.wasm".into()],
        };

        let r1 = run_module(&probe_noop(), &cfg).unwrap();
        assert_eq!(r1.outcome, Outcome::Exited(0));
        assert!(r1.fuel_consumed > 0 && r1.fuel_consumed < 100);

        let r2 = run_module(&probe_infinite_loop(), &cfg).unwrap();
        assert_eq!(r2.outcome, Outcome::OutOfFuel);
        assert!(r2.fuel_consumed >= 9_990 && r2.fuel_consumed <= 10_000);

        let r3 = run_module(&probe_memory_bomb(), &cfg).unwrap();
        assert!(
            matches!(r3.outcome, Outcome::Trapped(_)),
            "expected memory cap refusal trap, got {:?}",
            r3.outcome
        );

        let canon_ws = std::fs::canonicalize(&ws).unwrap();
        assert!(resolve_workspace_path(&canon_ws, "../etc/passwd").is_err());
        assert!(resolve_workspace_path(&canon_ws, "/etc/passwd").is_err());
        assert!(resolve_workspace_path(&canon_ws, "bad\0name").is_err());
    }
}
