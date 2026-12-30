//! Chapter 0: CLI Entry Point.
//!
//! `nano-sandbox` — an educational, readable OS-native AI agent sandbox in ~1,500 lines of Rust.
//!
//! Usage:
//!   nano-sandbox --workspace ./my-repo -- claude -p "fix tests"
//!   nano-sandbox --workspace . --allow-host api.anthropic.com --allow-host "*.github.com" -- <cmd>
//!   nano-sandbox --explain --workspace . -- <cmd>

mod env;
mod policy;
mod proxy;

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "macos")]
mod macos;

use std::fs;
use std::os::unix::process::ExitStatusExt;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use policy::Policy;

const USAGE: &str = "\
nano-sandbox v0.0.0 — Minimal OS-native AI agent sandbox (~1,500 LOC pure Rust)

USAGE:
  nano-sandbox [OPTIONS] -- <COMMAND> [ARGS...]

OPTIONS:
  -w, --workspace <DIR>     Writable workspace directory (default: current directory)
      --ro <PATH>           Additional read-only host path (repeatable)
      --allow-host <HOST>   Allow egress to exact host or *.domain via proxy (repeatable;
                            omitting this blocks ALL network access fail-closed)
      --allow-private-net   Permit proxy to dial private/loopback IPs (local testing only)
      --env <KEY>           Pass through a specific host env var (forbidden hijacks blocked)
      --require-namespaces  (Linux) Abort if unprivileged user/mount/net namespaces unavailable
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

fn run_cli() -> Result<u8, String> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() || args[0] == "-h" || args[0] == "--help" {
        print!("{USAGE}");
        return Ok(0);
    }

    let mut workspace = std::env::current_dir().map_err(|e| format!("getcwd: {e}"))?;
    let mut extra_ro_paths = Vec::new();
    let mut allow_hosts = Vec::new();
    let mut allow_private_net = false;
    let mut pass_env = Vec::new();
    let mut require_namespaces = false;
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
            "--require-namespaces" => require_namespaces = true,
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

    // Create a clean per-run isolated sandbox temp dir (used as child HOME & TMPDIR).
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
        allow_hosts,
        allow_private_net,
        pass_env,
        require_namespaces,
        command,
    };

    let res = (|| -> Result<u8, String> {
        policy.validate()?;

        if explain {
            println!("workspace   : {}", policy.workspace.display());
            println!("sandbox_tmp : {}", policy.sandbox_tmp.display());
            println!("allow_hosts : {:?}", policy.allow_hosts);
            println!("protected   : {:?}", policy.protected_paths());
            #[cfg(target_os = "macos")]
            {
                let port = if policy.allow_hosts.is_empty() { None } else { Some(0) };
                println!("\n--- Generated macOS Seatbelt SBPL ---\n{}", macos::generate_sbpl(&policy, port)?);
            }
            return Ok(0);
        }

        #[cfg(target_os = "macos")]
        let status = macos::run(policy)?;

        #[cfg(target_os = "linux")]
        let status = linux::run(policy)?;

        #[cfg(not(any(target_os = "macos", target_os = "linux")))]
        let status: std::process::ExitStatus =
            return Err("nano-sandbox supports Linux and macOS only".into());

        let code = status
            .code()
            .unwrap_or_else(|| status.signal().map(|s| 128 + s).unwrap_or(1));
        Ok(code as u8)
    })();

    let _ = fs::remove_dir_all(&sandbox_tmp);
    res
}
