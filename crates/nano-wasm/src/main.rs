//! Chapter W0: CLI Entry Point (`nano-wasm`).
//!
//! Paradigm 3 — Userspace Language/VM Sandbox (WebAssembly + WASI Preview 1).
//! Cross-platform (Linux, macOS, Windows), sub-millisecond cold start,
//! deterministic fuel metering, byte-granular memory caps, and capability-scoped
//! workspace I/O. Supports standard WASI Preview 1 binaries as well as native
//! Bytecode Alliance Sightglass (`bench.start` / `bench.end`) modules.

mod runtime;
mod wasi;
mod wasi_abi;
mod wasi_fd;

use std::fs;
use std::path::PathBuf;
use std::process::ExitCode;

use runtime::{
    probe_infinite_loop, probe_memory_bomb, probe_noop, run_module, Outcome, WasmConfig,
};

const USAGE: &str = "\
nano-wasm v0.0.1 — Minimal WebAssembly + WASI Preview 1 capability sandbox

USAGE:
  nano-wasm [OPTIONS] <MODULE.wasm> [-- <GUEST_ARGS>...]
  nano-wasm --self-test [-w <DIR>]

OPTIONS:
  -w, --workspace <DIR>  Capability-scoped preopened workspace directory (default: cwd)
      --fuel <N>         Maximum Wasm instructions (0 disables metering; default: 1000000)
      --max-mem-mb <MB>  Maximum linear memory in MiB (default: 64)
      --report-bench     Print Sightglass bench.start..bench.end timing to stderr
      --self-test        Run built-in noop compute, infinite-loop fuel & memory-bomb probes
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

/// Parses CLI arguments and executes either `--self-test` or a `.wasm` module.
///
/// Returns:
///   Process exit code (`0` on success, `124` on fuel exhaustion, `137` on trap).
///
/// Errors:
///   Returns `Err(String)` on invalid flags, missing files, or runtime init errors.
fn run_cli() -> Result<u8, String> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() || args[0] == "-h" || args[0] == "--help" {
        print!("{USAGE}");
        return Ok(0);
    }

    let mut workspace = std::env::current_dir().map_err(|e| format!("getcwd: {e}"))?;
    let mut max_fuel: Option<u64> = Some(1_000_000);
    let mut max_mem_mb: usize = 64;
    let mut report_bench = false;
    let mut self_test = false;
    let mut module_path: Option<PathBuf> = None;
    let mut guest_args: Vec<String> = Vec::new();

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => {
                print!("{USAGE}");
                return Ok(0);
            }
            "--" => {
                guest_args.extend(args[i + 1..].iter().cloned());
                break;
            }
            "-w" | "--workspace" => {
                i += 1;
                workspace = PathBuf::from(args.get(i).ok_or("--workspace requires a path")?);
            }
            "--fuel" => {
                i += 1;
                let parsed: u64 = args
                    .get(i)
                    .ok_or("--fuel requires a count")?
                    .parse()
                    .map_err(|_| "invalid --fuel value")?;
                max_fuel = if parsed == 0 { None } else { Some(parsed) };
            }
            "--max-mem-mb" => {
                i += 1;
                max_mem_mb = args
                    .get(i)
                    .ok_or("--max-mem-mb requires MiB")?
                    .parse()
                    .map_err(|_| "invalid --max-mem-mb value")?;
                if max_mem_mb == 0 {
                    return Err("--max-mem-mb must be >= 1".into());
                }
            }
            "--report-bench" => report_bench = true,
            "--self-test" => self_test = true,
            other if other.starts_with('-') => return Err(format!("unknown flag '{other}'")),
            path => {
                module_path = Some(PathBuf::from(path));
                if i + 1 < args.len() && args[i + 1] != "--" && !args[i + 1].starts_with('-') {
                    guest_args.extend(args[i + 1..].iter().cloned());
                    break;
                }
            }
        }
        i += 1;
    }

    if self_test {
        let base_cfg = WasmConfig {
            workspace,
            max_fuel: Some(1_000_000),
            max_mem_bytes: 16 * 1024 * 1024,
            args: vec!["self-test.wasm".into()],
        };
        let r_ok = run_module(&probe_noop(), &base_cfg)?;
        let r_loop = run_module(
            &probe_infinite_loop(),
            &WasmConfig { max_fuel: Some(50_000), ..base_cfg.clone() },
        )?;
        let r_mem = run_module(
            &probe_memory_bomb(),
            &WasmConfig { max_mem_bytes: 2 * 1024 * 1024, ..base_cfg.clone() },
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
    let mut argv = vec![path
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "module.wasm".into())];
    argv.extend(guest_args);

    let cfg = WasmConfig {
        workspace,
        max_fuel,
        max_mem_bytes: max_mem_mb.saturating_mul(1024 * 1024),
        args: argv,
    };

    let bytes = fs::read(&path).map_err(|e| format!("read '{}': {e}", path.display()))?;
    let report = run_module(&bytes, &cfg)?;
    if !report.stdout.is_empty() {
        let _ = std::io::Write::write_all(&mut std::io::stdout(), &report.stdout);
    }
    if !report.stderr.is_empty() {
        let _ = std::io::Write::write_all(&mut std::io::stderr(), &report.stderr);
    }
    if report_bench {
        if let Some(us) = report.bench_elapsed_us {
            eprintln!("nano-wasm: bench_us={us} total_us={}", report.elapsed_us);
        }
    }
    match report.outcome {
        Outcome::Exited(code) => Ok((code & 0xff) as u8),
        Outcome::OutOfFuel => {
            eprintln!("nano-wasm: terminated: out of fuel (limit={:?})", cfg.max_fuel);
            Ok(124)
        }
        Outcome::Trapped(reason) => {
            eprintln!("nano-wasm: trapped: {reason}");
            Ok(137)
        }
    }
}
