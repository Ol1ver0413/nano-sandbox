//! Chapter C3: Linux Namespace Orchestration, PID 1 Init Reaper & Resource Limits.
//!
//! ```text
//!   Host Parent ──fork──▶ ns_helper (unshare 6 NS: USER|MOUNT|PID|UTS|IPC|NET)
//!     │                     └──fork──▶ Container PID 1 (pivot_root + /proc + zombie reaper)
//!     ├─ optional cgroup v2              └──fork──▶ Payload PID 2 (rlimit + seccomp + exec)
//!     └─ timeout watchdog (SIGKILL -pgid)
//! ```
//!
//! Execution flow:
//! 1. Host parent prepares staging dir + temporary stubs for absent protected paths.
//! 2. Host forks helper -> helper calls `unshare(USER|MOUNT|PID|UTS|IPC|NET)`, writes
//!    uid/gid maps, sets UTS hostname, then forks **container PID 1**.
//! 3. Container PID 1 runs `rootfs::setup_and_pivot` (`pivot_root` + unmount `/.oldroot`
//!    + fresh `/proc`), forks the payload (`PID 2`, which applies `rlimit` + `seccomp`
//!    before `execvpe`), and reaps all adopted zombies until `PID 2` exits.
//! 4. When PID 1 exits (or `--timeout` kills PID 1), the Linux kernel atomically destroys
//!    every process in the PID namespace (zero orphans).

#![cfg(target_os = "linux")]

use std::ffi::CString;
use std::fs;
use std::io::{self, Write};
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::ExitStatus;
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::rootfs::{setup_and_pivot, PROTECTED_DIRS, PROTECTED_FILES};
use crate::{seccomp, ContainerConfig};

/// Converts a raw `waitpid` status integer into a standard POSIX exit code.
fn exit_status_code(raw: libc::c_int) -> i32 {
    let es = ExitStatus::from_raw(raw);
    es.code().unwrap_or_else(|| es.signal().map(|s| 128 + s).unwrap_or(1))
}

/// Launches the container inside 6 unprivileged Linux namespaces and returns its exit code.
///
/// Args:
///   cfg: Validated [`ContainerConfig`] specifying workspace, rootfs, limits, and command.
///
/// Returns:
///   Container exit code (`124` on timeout, `126`/`127` on setup/exec failure).
pub fn run(mut cfg: ContainerConfig) -> Result<u8, String> {
    cfg.workspace = fs::canonicalize(&cfg.workspace)
        .map_err(|e| format!("cannot canonicalize workspace: {e}"))?;
    if let Some(ref r) = cfg.rootfs {
        cfg.rootfs = Some(fs::canonicalize(r).map_err(|e| format!("cannot canonicalize rootfs: {e}"))?);
    }

    let temp_guard = TempGuard::prepare(&cfg.workspace)?;
    let (uid, gid) = unsafe { (libc::getuid(), libc::getgid()) };
    let parent_pid = unsafe { libc::getpid() };

    let pid = unsafe { libc::fork() };
    if pid < 0 {
        return Err(format!("fork: {}", io::Error::last_os_error()));
    }
    if pid == 0 {
        ns_helper(&cfg, &temp_guard.staging, parent_pid, uid, gid);
    }

    // Best-effort cgroup v2 attachment if user passed a delegated `--cgroup-dir`.
    if let Some(ref cg_dir) = cfg.cgroup_dir {
        apply_cgroup_v2(cg_dir, pid, &cfg);
    }

    // Optional wall-clock timeout watchdog (kills helper & container PID 1).
    let timed_out = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let state = Arc::new((Mutex::new(false), Condvar::new()));
    let watchdog = cfg.timeout_secs.map(|secs| {
        let st = Arc::clone(&state);
        let flag = Arc::clone(&timed_out);
        thread::spawn(move || {
            let (lock, cvar) = &*st;
            let guard = lock.lock().unwrap();
            let (done, _) = cvar.wait_timeout(guard, Duration::from_secs(secs)).unwrap();
            if !*done {
                flag.store(true, std::sync::atomic::Ordering::Release);
                unsafe { libc::kill(-pid, libc::SIGKILL) };
            }
        })
    });

    let mut raw_status: libc::c_int = 0;
    loop {
        if unsafe { libc::waitpid(pid, &mut raw_status, 0) } >= 0 {
            break;
        }
        if io::Error::last_os_error().kind() != io::ErrorKind::Interrupted {
            return Err(format!("waitpid: {}", io::Error::last_os_error()));
        }
    }
    unsafe { libc::kill(-pid, libc::SIGKILL) };

    if let Some(handle) = watchdog {
        let (lock, cvar) = &*state;
        *lock.lock().unwrap() = true;
        cvar.notify_all();
        let _ = handle.join();
    }

    if timed_out.load(std::sync::atomic::Ordering::Acquire) {
        eprintln!("nano-container: command timed out");
        return Ok(124);
    }
    Ok(exit_status_code(raw_status) as u8)
}

fn apply_cgroup_v2(cg_dir: &Path, pid: libc::pid_t, cfg: &ContainerConfig) {
    if let Some(mb) = cfg.max_mem_mb {
        let _ = fs::write(cg_dir.join("memory.max"), format!("{}\n", mb.saturating_mul(1024 * 1024)));
    }
    if let Some(n) = cfg.max_procs {
        let _ = fs::write(cg_dir.join("pids.max"), format!("{n}\n"));
    }
    let _ = fs::write(cg_dir.join("cgroup.procs"), format!("{pid}\n"));
}

fn fail_exit(msg: &str) -> ! {
    let _ = writeln!(io::stderr(), "nano-container: fail-closed abort: {msg}");
    unsafe { libc::_exit(126) };
}

/// Enters all 6 unprivileged Linux namespaces, writes UID/GID maps, and forks container PID 1.
///
/// Args:
///   cfg: Container configuration (hostname, rootfs, limits, command).
///   staging: Ephemeral host staging directory used for `tmpfs` rootfs assembly.
///   parent_pid: Host parent PID verified after `PR_SET_PDEATHSIG` to close the reparent race.
///   uid: Host effective UID mapped to container root (`0`) inside the user namespace.
///   gid: Host effective GID mapped to container root (`0`) inside the user namespace.
fn ns_helper(
    cfg: &ContainerConfig,
    staging: &Path,
    parent_pid: libc::pid_t,
    uid: libc::uid_t,
    gid: libc::gid_t,
) -> ! {
    unsafe {
        libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0);
        if libc::getppid() != parent_pid {
            libc::_exit(126);
        }
        libc::setsid();
    }

    // Create all 6 container namespaces unprivileged.
    let flags = libc::CLONE_NEWUSER
        | libc::CLONE_NEWNS
        | libc::CLONE_NEWPID
        | libc::CLONE_NEWUTS
        | libc::CLONE_NEWIPC
        | libc::CLONE_NEWNET;
    if unsafe { libc::unshare(flags) } != 0 {
        fail_exit(&format!("unshare(6 namespaces): {}", io::Error::last_os_error()));
    }
    if let Err(e) = fs::write("/proc/self/setgroups", "deny") {
        fail_exit(&format!("setgroups: {e}"));
    }
    if let Err(e) = fs::write("/proc/self/uid_map", format!("0 {uid} 1\n")) {
        fail_exit(&format!("uid_map: {e}"));
    }
    if let Err(e) = fs::write("/proc/self/gid_map", format!("0 {gid} 1\n")) {
        fail_exit(&format!("gid_map: {e}"));
    }
    let _ = unsafe {
        libc::sethostname(cfg.hostname.as_ptr() as *const libc::c_char, cfg.hostname.len())
    };

    // Why: `unshare(CLONE_NEWPID)` only places *children* into the new PID namespace, so this
    // first fork creates container PID 1 (`container_pid1`). PID 1 then forks the payload as PID 2
    // because Linux PID 1 ignores default fatal signals and must reap adopted zombies via `waitpid(-1)`.
    let init_pid = unsafe { libc::fork() };
    if init_pid < 0 {
        fail_exit(&format!("fork PID 1: {}", io::Error::last_os_error()));
    }
    if init_pid == 0 {
        container_pid1(cfg, staging);
    }

    let mut status: libc::c_int = 0;
    while unsafe { libc::waitpid(init_pid, &mut status, 0) } < 0 {
        if io::Error::last_os_error().kind() != io::ErrorKind::Interrupted {
            unsafe { libc::_exit(1) };
        }
    }
    unsafe { libc::_exit(exit_status_code(status)) };
}

/// Runs as PID 1 inside the container PID namespace: pivots rootfs, spawns PID 2, and reaps zombies.
fn container_pid1(cfg: &ContainerConfig, staging: &Path) -> ! {
    if let Err(e) = setup_and_pivot(cfg, staging) {
        fail_exit(&e);
    }

    // Spawn payload as PID 2 so PID 1 acts as a proper zombie reaper.
    let payload_pid = unsafe { libc::fork() };
    if payload_pid < 0 {
        fail_exit(&format!("fork PID 2: {}", io::Error::last_os_error()));
    }
    if payload_pid == 0 {
        exec_payload(cfg);
    }

    // PID 1 reaper loop: reap all children until PID 2 terminates, then exit (kernel reaps rest).
    let mut payload_code: i32 = 1;
    loop {
        let mut status: libc::c_int = 0;
        let reaped = unsafe { libc::waitpid(-1, &mut status, 0) };
        if reaped == payload_pid {
            payload_code = exit_status_code(status);
            break;
        }
        if reaped < 0 && io::Error::last_os_error().raw_os_error() == Some(libc::ECHILD) {
            break;
        }
    }
    unsafe { libc::_exit(payload_code) };
}

/// Applies fail-closed rlimits + Seccomp-BPF and executes the container command.
fn exec_payload(cfg: &ContainerConfig) -> ! {
    if let Err(e) = std::env::set_current_dir("/workspace") {
        fail_exit(&format!("chdir /workspace: {e}"));
    }
    if let Err(e) = apply_rlimit(libc::RLIMIT_CORE, 0) {
        fail_exit(&format!("RLIMIT_CORE: {e}"));
    }
    if let Some(mb) = cfg.max_fsize_mb {
        if let Err(e) = apply_rlimit(libc::RLIMIT_FSIZE, mb.saturating_mul(1024 * 1024)) {
            fail_exit(&format!("RLIMIT_FSIZE: {e}"));
        }
    }
    if let Some(mb) = cfg.max_mem_mb {
        if let Err(e) = apply_rlimit(libc::RLIMIT_AS, mb.saturating_mul(1024 * 1024)) {
            fail_exit(&format!("RLIMIT_AS: {e}"));
        }
    }
    if let Some(n) = cfg.max_procs {
        if let Err(e) = apply_rlimit(libc::RLIMIT_NPROC, n) {
            fail_exit(&format!("RLIMIT_NPROC: {e}"));
        }
    }
    if let Err(e) = seccomp::apply() {
        fail_exit(&format!("seccomp: {e}"));
    }

    let c_args: Vec<CString> = cfg
        .command
        .iter()
        .map(|s| CString::new(s.as_bytes()).unwrap_or_else(|_| fail_exit("NUL arg")))
        .collect();
    let mut argv: Vec<*const libc::c_char> = c_args.iter().map(|s| s.as_ptr()).collect();
    argv.push(std::ptr::null());

    let env_list = [
        "PATH=/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin",
        "HOME=/tmp",
        "TMPDIR=/tmp",
        "TERM=xterm-256color",
        "LANG=C.UTF-8",
        "GIT_CONFIG_NOSYSTEM=1",
        "GIT_CEILING_DIRECTORIES=/",
        "GIT_TERMINAL_PROMPT=0",
    ];
    let c_envs: Vec<CString> = env_list.iter().map(|s| CString::new(*s).unwrap()).collect();
    let mut envp: Vec<*const libc::c_char> = c_envs.iter().map(|s| s.as_ptr()).collect();
    envp.push(std::ptr::null());

    // SAFETY: `argv` and `envp` point to live NUL-terminated `CString` buffers.
    unsafe { libc::execvpe(c_args[0].as_ptr(), argv.as_ptr(), envp.as_ptr()) };
    let _ = writeln!(io::stderr(), "nano-container: exec '{}': {}", cfg.command[0], io::Error::last_os_error());
    unsafe { libc::_exit(127) };
}

/// Sets both soft and hard POSIX resource limits fail-closed.
fn apply_rlimit(res: libc::__rlimit_resource_t, val: u64) -> io::Result<()> {
    let lim = libc::rlimit {
        rlim_cur: val as libc::rlim_t,
        rlim_max: val as libc::rlim_t,
    };
    if unsafe { libc::setrlimit(res, &lim) } != 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

/// Manages temporary rootfs staging dir and stub mountpoints for absent protected paths.
struct TempGuard {
    staging: PathBuf,
    stub_dirs: Vec<PathBuf>,
    stub_files: Vec<PathBuf>,
}

impl TempGuard {
    fn prepare(workspace: &Path) -> Result<Self, String> {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let staging = std::env::temp_dir().join(format!("nano-ctr-{}-{nonce}", std::process::id()));
        fs::create_dir_all(&staging).map_err(|e| format!("mkdir staging: {e}"))?;

        let mut stub_dirs = Vec::new();
        let mut stub_files = Vec::new();
        let git_dir = workspace.join(".git");
        for rel in PROTECTED_DIRS {
            let target = workspace.join(rel);
            if !target.exists() && !target.starts_with(&git_dir) && fs::create_dir(&target).is_ok() {
                stub_dirs.push(target);
            }
        }
        for rel in PROTECTED_FILES {
            let target = workspace.join(rel);
            if !target.exists()
                && !target.starts_with(&git_dir)
                && fs::OpenOptions::new().create_new(true).write(true).open(&target).is_ok()
            {
                stub_files.push(target);
            }
        }
        Ok(Self { staging, stub_dirs, stub_files })
    }
}

impl Drop for TempGuard {
    fn drop(&mut self) {
        for f in self.stub_files.iter().rev() {
            let _ = fs::remove_file(f);
        }
        for d in self.stub_dirs.iter().rev() {
            let _ = fs::remove_dir(d);
        }
        let _ = fs::remove_dir_all(&self.staging);
    }
}
