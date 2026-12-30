//! Chapter W0: CLI Entry Point (`nano-wasm`).
//!
//! Paradigm 3 — Userspace Language/VM Sandbox (WebAssembly + WASI Preview 1).
//! Cross-platform (Linux, macOS, Windows), sub-millisecond cold start, deterministic
//! fuel metering, byte-granular memory caps, and capability-scoped workspace I/O.

mod runtime;
mod wasi;

use std::fs;
use std::path::PathBuf;
use std::process::ExitCode;

use runtime::{
    probe_infinite_loop, probe_memory_bomb, probe_noop, run_module, Outcome, WasmConfig,
};

const USAGE: &str = "\
nano-wasm v0.0.0 — Minimal WebAssembly + WASI capability sandbox

USAGE:
  nano-wasm [OPTIONS] <MODULE.wasm>
  nano-wasm --self-test [-w <DIR>]

OPTIONS:
  -w, --workspace <DIR>  Capability-scoped preopened workspace directory (default: cwd)
      --fuel <N>         Maximum Wasm instructions (default: 1000000)
      --max-mem-mb <MB>  Maximum linear memory in MiB (default: 16)
      --self-test        Run built-in compute, infinite-loop fuel, memory-cap & path probes
  -h, --help             Show this help message
";

fn main() -> ExitCode {
    match run_cli() {
        Ok(code) => ExitCode::from(code),
        Err(msg) => {
            eprintln!("nano-wasm: error: {msg}");
            ExitCode::from(2)
        }
    }
}

fn run_cli() -> Result<u8, String> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() || args[0] == "-h" || args[0] == "--help" {
        print!("{USAGE}");
        return Ok(0);
    }

    let mut workspace = std::env::current_dir().map_err(|e| format!("getcwd: {e}"))?;
    let mut max_fuel: u64 = 1_000_000;
    let mut max_mem_mb: usize = 16;
    let mut self_test = false;
    let mut module_path: Option<PathBuf> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-w" | "--workspace" => {
                i += 1;
                workspace = PathBuf::from(args.get(i).ok_or("--workspace requires a path")?);
            }
            "--fuel" => {
                i += 1;
                max_fuel = args
                    .get(i)
                    .ok_or("--fuel requires a count")?
                    .parse()
                    .map_err(|_| "invalid --fuel value")?;
            }
            "--max-mem-mb" => {
                i += 1;
                max_mem_mb = args
                    .get(i)
                    .ok_or("--max-mem-mb requires MiB")?
                    .parse()
                    .map_err(|_| "invalid --max-mem-mb value")?;
            }
            "--self-test" => self_test = true,
            other if other.starts_with('-') => return Err(format!("unknown flag '{other}'")),
            path => module_path = Some(PathBuf::from(path)),
        }
        i += 1;
    }

    let cfg = WasmConfig {
        workspace,
        max_fuel,
        max_mem_bytes: max_mem_mb.saturating_mul(1024 * 1024),
    };

    if self_test {
        let r_ok = run_module(&probe_noop(), &cfg)?;
        let r_loop = run_module(
            &probe_infinite_loop(),
            &WasmConfig { max_fuel: 50_000, ..cfg.clone() },
        )?;
        let r_mem = run_module(
            &probe_memory_bomb(),
            &WasmConfig { max_mem_bytes: 2 * 1024 * 1024, ..cfg.clone() },
        )?;
        println!(
            "probe_noop         : {:?} (fuel={}, {} us)",
            r_ok.outcome, r_ok.fuel_consumed, r_ok.elapsed_us
        );
        println!(
            "probe_infinite_loop: {:?} (fuel={}, {} us)",
            r_loop.outcome, r_loop.fuel_consumed, r_loop.elapsed_us
        );
        println!(
            "probe_memory_bomb  : {:?} (fuel={}, {} us)",
            r_mem.outcome, r_mem.fuel_consumed, r_mem.elapsed_us
        );
        if r_ok.outcome != Outcome::Exited(0)
            || r_loop.outcome != Outcome::OutOfFuel
            || !matches!(r_mem.outcome, Outcome::Trapped(_))
        {
            return Err("self-test assertion failed".into());
        }
        return Ok(0);
    }

    let path = module_path.ok_or("missing <MODULE.wasm> (or pass --self-test)")?;
    let bytes = fs::read(&path).map_err(|e| format!("read '{}': {e}", path.display()))?;
    let report = run_module(&bytes, &cfg)?;
    if !report.stdout.is_empty() {
        let _ = std::io::Write::write_all(&mut std::io::stdout(), &report.stdout);
    }
    if !report.stderr.is_empty() {
        let _ = std::io::Write::write_all(&mut std::io::stderr(), &report.stderr);
    }
    match report.outcome {
        Outcome::Exited(code) => Ok((code & 0xff) as u8),
        Outcome::OutOfFuel => {
            eprintln!("nano-wasm: terminated: out of fuel (limit={max_fuel})");
            Ok(124)
        }
        Outcome::Trapped(reason) => {
            eprintln!("nano-wasm: trapped: {reason}");
            Ok(137)
        }
    }
}
