//! Chapter C0: CLI Entry Point (`nano-container`).
//!
//! Paradigm 2 — Full Linux Container Sandbox built from raw kernel syscalls (~450 LOC).
//! Demonstrates everything Docker/runc actually does under the hood:
//! - 6 unprivileged Linux namespaces (`USER`, `MOUNT`, `PID`, `UTS`, `IPC`, `NET`)
//! - Real `pivot_root` + `umount2("/.oldroot", MNT_DETACH)` (defeats `bwrap` CVE-2026-87766)
//! - Fresh `/proc` mount inside the container PID namespace (zero host PID visibility)
//! - Real PID 1 init reaper + kernel-atomic namespace teardown on exit/timeout
//! - Optional `cgroup v2` limits (`memory.max`, `pids.max`) with `setrlimit` fallback
//! - Architecture-checked Seccomp-BPF filter

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
mod rootfs;
#[cfg(target_os = "linux")]
mod seccomp;

use std::path::PathBuf;
use std::process::ExitCode;

#[derive(Debug, Clone)]
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub struct ContainerConfig {
    pub workspace: PathBuf,
    pub rootfs: Option<PathBuf>,
    pub hostname: String,
    pub timeout_secs: Option<u64>,
    pub max_procs: Option<u64>,
    pub max_mem_mb: Option<u64>,
    pub max_fsize_mb: Option<u64>,
    pub cgroup_dir: Option<PathBuf>,
    pub command: Vec<String>,
}

const USAGE: &str = "\
nano-container v0.0.0 — Minimal Linux container runtime (namespaces + pivot_root + PID 1 + seccomp)

USAGE:
  nano-container [OPTIONS] -- <COMMAND> [ARGS...]

OPTIONS:
  -w, --workspace <DIR>    Host workspace mounted at /workspace (default: cwd)
      --rootfs <DIR>       Optional custom rootfs directory (default: minimal RO host-bind tmpfs)
      --hostname <NAME>    Container UTS hostname (default: nano-container)
      --timeout <SECS>     Hard wall-clock timeout; kills PID 1 & whole PID ns (exit 124)
      --max-procs <N>      Maximum processes (cgroup v2 pids.max / RLIMIT_NPROC)
      --max-mem-mb <MB>    Maximum memory in MiB (cgroup v2 memory.max / RLIMIT_AS)
      --max-fsize-mb <MB>  Maximum single file size in MiB (RLIMIT_FSIZE)
      --cgroup-dir <DIR>   Optional delegated cgroup v2 directory for memory/pids limits
  -h, --help               Show this help message
";

fn main() -> ExitCode {
    match run_cli() {
        Ok(code) => ExitCode::from(code),
        Err(msg) => {
            eprintln!("nano-container: error: {msg}");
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

    let mut cfg = ContainerConfig {
        workspace: std::env::current_dir().map_err(|e| format!("getcwd: {e}"))?,
        rootfs: None,
        hostname: "nano-container".into(),
        timeout_secs: None,
        max_procs: None,
        max_mem_mb: None,
        max_fsize_mb: None,
        cgroup_dir: None,
        command: Vec::new(),
    };

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--" => {
                cfg.command.extend_from_slice(&args[i + 1..]);
                break;
            }
            "-h" | "--help" => {
                print!("{USAGE}");
                return Ok(0);
            }
            "-w" | "--workspace" => {
                i += 1;
                cfg.workspace = PathBuf::from(args.get(i).ok_or("--workspace requires a path")?);
            }
            "--rootfs" => {
                i += 1;
                cfg.rootfs = Some(PathBuf::from(args.get(i).ok_or("--rootfs requires a path")?));
            }
            "--hostname" => {
                i += 1;
                cfg.hostname = args.get(i).ok_or("--hostname requires a value")?.clone();
            }
            "--timeout" => {
                i += 1;
                cfg.timeout_secs = Some(
                    args.get(i)
                        .ok_or("--timeout requires seconds")?
                        .parse()
                        .map_err(|_| "invalid --timeout")?,
                );
            }
            "--max-procs" => {
                i += 1;
                cfg.max_procs = Some(
                    args.get(i)
                        .ok_or("--max-procs requires an integer")?
                        .parse()
                        .map_err(|_| "invalid --max-procs")?,
                );
            }
            "--max-mem-mb" => {
                i += 1;
                cfg.max_mem_mb = Some(
                    args.get(i)
                        .ok_or("--max-mem-mb requires MiB")?
                        .parse()
                        .map_err(|_| "invalid --max-mem-mb")?,
                );
            }
            "--max-fsize-mb" => {
                i += 1;
                cfg.max_fsize_mb = Some(
                    args.get(i)
                        .ok_or("--max-fsize-mb requires MiB")?
                        .parse()
                        .map_err(|_| "invalid --max-fsize-mb")?,
                );
            }
            "--cgroup-dir" => {
                i += 1;
                cfg.cgroup_dir = Some(PathBuf::from(args.get(i).ok_or("--cgroup-dir requires a path")?));
            }
            other if other.starts_with('-') => return Err(format!("unknown flag '{other}'")),
            _ => {
                cfg.command.extend_from_slice(&args[i..]);
                break;
            }
        }
        i += 1;
    }

    if cfg.command.is_empty() {
        return Err("no command specified (usage: nano-container [opts] -- <cmd> [args...])".into());
    }

    #[cfg(target_os = "linux")]
    {
        linux::run(cfg)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = cfg;
        Err("nano-container requires Linux kernel namespaces (pivot_root, CLONE_NEWPID, cgroup v2). Use `nano-sandbox` (OS-native) or `nano-wasm` on macOS/Windows.".into())
    }
}
