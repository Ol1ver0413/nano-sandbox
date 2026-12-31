//! Chapter 0: CLI Entry Point (`nano-sandbox`).
//!
//! `nano-os` — a production-grade, minimal 3-OS native AI agent sandbox in pure Rust:
//! - Linux:   Landlock LSM + architecture-checked Seccomp-BPF + User/Mount/Net Namespaces + `SCM_RIGHTS` proxy.
//! - macOS:   In-process Seatbelt `sandbox_init()` (`(deny default)`) + `libproc` resource limits.
//! - Windows: Native AppContainer + Windows Job Objects + protected read-only (RX) trust-handoff DACLs.
//!
//! Usage:
//!   nano-sandbox --workspace ./my-repo -- claude -p "fix tests"
//!   nano-sandbox --workspace . --allow-host api.anthropic.com --timeout 60 -- <cmd>
//!   nano-sandbox --explain --workspace . -- <cmd>

mod env;
mod policy;
mod proxy;

#[cfg(unix)]
mod limits;
#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
mod linux_uapi;
#[cfg(target_os = "macos")]
mod macos;
#[cfg(windows)]
mod win32;
#[cfg(windows)]
mod windows;

use std::fs;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use policy::Policy;

const USAGE: &str = "\
nano-sandbox v0.0.0 — Minimal 3-OS native AI agent sandbox (Linux / macOS / Windows)

USAGE:
  nano-sandbox [OPTIONS] -- <COMMAND> [ARGS...]

OPTIONS:
  -w, --workspace <DIR>     Writable workspace directory (default: current directory)
      --ro <PATH>           Additional read-only host path (repeatable)
      --rw <PATH>           Additional read-write host path (repeatable)
      --allow-host <HOST>   Allow egress to exact host or *.domain via proxy (repeatable;
                            omitting this blocks ALL network access fail-closed)
      --allow-private-net   Permit proxy to dial private/loopback IPs (local testing only)
      --env <KEY>           Pass through a specific host env var (forbidden hijacks blocked)
      --timeout <SECS>      Hard wall-clock timeout; kills entire process tree (exit 124)
      --max-procs <N>       Maximum concurrent processes in the sandbox
      --max-mem-mb <MB>     Maximum memory footprint in MiB
      --max-fsize-mb <MB>   Maximum single file size in MiB (Unix RLIMIT_FSIZE)
      --strict              Abort fail-closed if kernel isolation layers (e.g. Linux userns)
                            are unavailable (alias: --require-namespaces)
      --explain             Print compiled policy (and macOS SBPL) and exit without running
  -h, --help                Show this help message
";

fn main() -> ExitCode {
    match run_cli() {
        Ok(code) => ExitCode::from(code),
        Err(msg) => {
            eprintln!("nano-sandbox: error: {msg}");
            ExitCode::from(2)
        }
    }
}

/// Parses CLI flags, builds and validates the [`Policy`], and dispatches to the native OS engine.
///
/// Returns:
///   Process exit code (`0` on `--help`/`--explain`, child status otherwise) or a CLI error string.
fn run_cli() -> Result<u8, String> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() || args[0] == "-h" || args[0] == "--help" {
        print!("{USAGE}");
        return Ok(0);
    }

    let mut workspace = std::env::current_dir().map_err(|e| format!("getcwd: {e}"))?;
    let mut extra_ro_paths = Vec::new();
    let mut extra_rw_paths = Vec::new();
    let mut allow_hosts = Vec::new();
    let mut allow_private_net = false;
    let mut pass_env = Vec::new();
    let mut timeout_secs = None;
    let mut max_procs = None;
    let mut max_mem_mb = None;
    let mut max_fsize_mb = None;
    let mut strict = false;
    let mut explain = false;
    let mut command = Vec::new();

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--" => {
                command.extend_from_slice(&args[i + 1..]);
                break;
            }
            "-h" | "--help" => {
                print!("{USAGE}");
                return Ok(0);
            }
            "-w" | "--workspace" => {
                i += 1;
                let v = args.get(i).ok_or("--workspace requires a path")?;
                workspace = PathBuf::from(v);
            }
            "--ro" => {
                i += 1;
                let v = args.get(i).ok_or("--ro requires a path")?;
                extra_ro_paths.push(PathBuf::from(v));
            }
            "--rw" => {
                i += 1;
                let v = args.get(i).ok_or("--rw requires a path")?;
                extra_rw_paths.push(PathBuf::from(v));
            }
            "--allow-host" => {
                i += 1;
                let v = args.get(i).ok_or("--allow-host requires a hostname")?;
                allow_hosts.push(v.clone());
            }
            "--allow-private-net" => allow_private_net = true,
            "--env" => {
                i += 1;
                let v = args.get(i).ok_or("--env requires a variable name")?;
                pass_env.push(v.clone());
            }
            "--timeout" => {
                i += 1;
                let v = args.get(i).ok_or("--timeout requires seconds")?;
                timeout_secs = Some(v.parse::<u64>().map_err(|_| format!("invalid --timeout '{v}'"))?);
            }
            "--max-procs" => {
                i += 1;
                let v = args.get(i).ok_or("--max-procs requires an integer")?;
                max_procs = Some(v.parse::<u64>().map_err(|_| format!("invalid --max-procs '{v}'"))?);
            }
            "--max-mem-mb" => {
                i += 1;
                let v = args.get(i).ok_or("--max-mem-mb requires MiB")?;
                max_mem_mb = Some(v.parse::<u64>().map_err(|_| format!("invalid --max-mem-mb '{v}'"))?);
            }
            "--max-fsize-mb" => {
                i += 1;
                let v = args.get(i).ok_or("--max-fsize-mb requires MiB")?;
                max_fsize_mb = Some(v.parse::<u64>().map_err(|_| format!("invalid --max-fsize-mb '{v}'"))?);
            }
            "--strict" | "--require-namespaces" => strict = true,
            "--explain" => explain = true,
            other if other.starts_with('-') => {
                return Err(format!("unknown flag '{other}' (use `--` before command)"));
            }
            _ => {
                command.extend_from_slice(&args[i..]);
                break;
            }
        }
        i += 1;
    }

    // Create a clean per-run isolated sandbox temp dir (used as child HOME/USERPROFILE & TMPDIR).
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let sandbox_tmp = std::env::temp_dir().join(format!("nano-sandbox-{}-{nonce}", std::process::id()));
    fs::create_dir_all(&sandbox_tmp).map_err(|e| format!("cannot create sandbox_tmp: {e}"))?;

    let mut policy = Policy {
        workspace,
        sandbox_tmp: sandbox_tmp.clone(),
        extra_ro_paths,
        extra_rw_paths,
        allow_hosts,
        allow_private_net,
        pass_env,
        timeout_secs,
        max_procs,
        max_mem_mb,
        max_fsize_mb,
        strict,
        command,
    };

    // Why: Immediately-invoked closure acts as Rust's `try / finally`, guaranteeing
    // `sandbox_tmp` cleanup runs even when `?` short-circuits with `Err` inside.
    let res = (|| -> Result<u8, String> {
        policy.validate()?;

        if explain {
            println!("workspace    : {}", policy.workspace.display());
            println!("sandbox_tmp  : {}", policy.sandbox_tmp.display());
            println!("extra_ro     : {:?}", policy.extra_ro_paths);
            println!("extra_rw     : {:?}", policy.extra_rw_paths);
            println!("allow_hosts  : {:?}", policy.allow_hosts);
            println!("protected    : {:?}", policy.protected_paths());
            println!(
                "limits       : timeout={:?}s max_procs={:?} max_mem_mb={:?} max_fsize_mb={:?} strict={}",
                policy.timeout_secs, policy.max_procs, policy.max_mem_mb, policy.max_fsize_mb, policy.strict
            );
            #[cfg(target_os = "macos")]
            {
                let port = if policy.allow_hosts.is_empty() { None } else { Some(0) };
                println!("\n--- Generated macOS Seatbelt SBPL ---\n{}", macos::generate_sbpl(&policy, port)?);
            }
            return Ok(0);
        }

        #[cfg(target_os = "macos")]
        let code = macos::run(policy)?;

        #[cfg(target_os = "linux")]
        let code = linux::run(policy)?;

        #[cfg(windows)]
        let code = windows::run(policy)?;

        #[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
        let code: u8 = return Err("nano-sandbox supports Linux, macOS, and Windows only".into());

        Ok(code)
    })();

    let _ = fs::remove_dir_all(&sandbox_tmp);
    res
}
