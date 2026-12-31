//! Chapter 3a: Unix Resource Limits, Signal Forwarding & Orphan-Free Lifecycle.
//!
//! Defends against:
//! - P25 (Fork bomb): `RLIMIT_NPROC` on Linux; `libproc` process-group cap on macOS.
//! - P26 (Memory / disk DoS): `RLIMIT_FSIZE` (Linux+macOS), `RLIMIT_AS` (Linux),
//!   `libproc` `ri_phys_footprint` process-group watchdog (macOS — because XNU ignores
//!   `RLIMIT_AS`/`RLIMIT_DATA` for `mmap` allocations).
//! - P27 (Timeout / SIGTERM orphan escape): `setsid()` makes the child a process-group
//!   leader (`pgid == child_pid`); `SIGINT`/`SIGTERM`, `--timeout`, and normal exit ALL
//!   sweep `-child_pid` with `SIGKILL` so zero background grandchildren survive.

#![cfg(unix)]

use std::io;
use std::os::unix::process::ExitStatusExt;
use std::process::ExitStatus;
use std::sync::atomic::{AtomicI32, AtomicU8, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use crate::policy::Policy;

/// Copy-able subset of limits safe to capture in a `pre_exec` closure with zero allocation.
#[derive(Clone, Copy, Debug)]
pub struct ChildLimits {
    #[cfg_attr(target_os = "macos", allow(dead_code))]
    pub max_procs: Option<u64>,
    #[cfg_attr(target_os = "macos", allow(dead_code))]
    pub max_mem_mb: Option<u64>,
    pub max_fsize_mb: Option<u64>,
}

impl From<&Policy> for ChildLimits {
    fn from(p: &Policy) -> Self {
        Self {
            max_procs: p.max_procs,
            max_mem_mb: p.max_mem_mb,
            max_fsize_mb: p.max_fsize_mb,
        }
    }
}

/// Lifecycle termination result returned by [`wait_with_lifecycle`].
pub enum WaitOutcome {
    /// Child process exited normally or was terminated by a signal.
    Exited(ExitStatus),
    /// Child process group exceeded `--timeout` and was killed with `SIGKILL`.
    TimedOut,
    /// Child process group exceeded a resource cap (`--max-mem-mb` / `--max-procs`).
    LimitExceeded(&'static str),
}

impl WaitOutcome {
    /// Converts a lifecycle outcome into a standard POSIX CLI exit code.
    ///
    /// Returns:
    ///   Child exit code (`128 + sig` for signals), `124` on timeout, or `137`
    ///   on resource-limit termination.
    pub fn into_exit_code(self) -> u8 {
        match self {
            Self::Exited(status) => status
                .code()
                .unwrap_or_else(|| status.signal().map(|s| 128 + s).unwrap_or(1))
                as u8,
            Self::TimedOut => {
                eprintln!("nano-sandbox: command timed out");
                124
            }
            Self::LimitExceeded(reason) => {
                eprintln!("nano-sandbox: {reason}");
                137
            }
        }
    }
}

const KILL_NONE: u8 = 0;
const KILL_TIMEOUT: u8 = 1;
const KILL_MEM: u8 = 2;
const KILL_PROCS: u8 = 3;

static ACTIVE_CHILD_PGID: AtomicI32 = AtomicI32::new(0);

extern "C" fn forward_termination_signal(_sig: libc::c_int) {
    let pgid = ACTIVE_CHILD_PGID.load(Ordering::Acquire);
    if pgid > 0 {
        unsafe {
            libc::kill(-pgid, libc::SIGKILL);
        }
    }
}

fn install_signal_handlers() {
    unsafe {
        let mut sa: libc::sigaction = std::mem::zeroed();
        sa.sa_sigaction = forward_termination_signal as *const () as usize;
        sa.sa_flags = 0; // Do not set SA_RESTART so waitpid wakes promptly if needed.
        libc::sigemptyset(&mut sa.sa_mask);
        libc::sigaction(libc::SIGINT, &sa, std::ptr::null_mut());
        libc::sigaction(libc::SIGTERM, &sa, std::ptr::null_mut());
    }
}

/// Apply kernel `setrlimit` caps inside the forked child before `exec`.
/// Async-signal-safe (zero heap allocations).
pub fn apply_child_rlimits(limits: &ChildLimits) -> io::Result<()> {
    // Always disable core dumps so crashed sandboxed processes never write memory dumps.
    set_rlimit(libc::RLIMIT_CORE, 0)?;

    if let Some(mb) = limits.max_fsize_mb {
        let bytes = mb.saturating_mul(1024 * 1024);
        set_rlimit(libc::RLIMIT_FSIZE, bytes)?;
    }

    #[cfg(target_os = "linux")]
    {
        if let Some(mb) = limits.max_mem_mb {
            let bytes = mb.saturating_mul(1024 * 1024);
            set_rlimit(libc::RLIMIT_AS, bytes)?;
        }
        if let Some(n) = limits.max_procs {
            set_rlimit(libc::RLIMIT_NPROC, n)?;
        }
    }

    Ok(())
}

#[cfg(target_os = "linux")]
type RlimitRes = libc::__rlimit_resource_t;
#[cfg(not(target_os = "linux"))]
type RlimitRes = libc::c_int;

fn set_rlimit(resource: RlimitRes, value: u64) -> io::Result<()> {
    let lim = libc::rlimit {
        rlim_cur: value as libc::rlim_t,
        rlim_max: value as libc::rlim_t,
    };
    if unsafe { libc::setrlimit(resource, &lim) } != 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

/// Wait for a session-leader child (`pgid == child_pid`) while enforcing `--timeout`,
/// `SIGINT`/`SIGTERM` forwarding, macOS process-group memory/proc caps, and guaranteed
/// process-group `SIGKILL` cleanup on exit (zero orphans, P27).
pub fn wait_with_lifecycle(child_pid: libc::pid_t, policy: &Policy) -> Result<WaitOutcome, String> {
    install_signal_handlers();
    ACTIVE_CHILD_PGID.store(child_pid, Ordering::Release);

    let timeout = policy.timeout_secs.map(Duration::from_secs);
    #[cfg(target_os = "macos")]
    let need_macos_monitor = policy.max_mem_mb.is_some() || policy.max_procs.is_some();
    #[cfg(not(target_os = "macos"))]
    let need_macos_monitor = false;

    let kill_reason = Arc::new(AtomicU8::new(KILL_NONE));
    let state = Arc::new((Mutex::new(false), Condvar::new()));

    // Spawn watchdog ONLY when timeout or macOS libproc monitoring is requested (zero
    // thread overhead in the default fast path).
    let watchdog = if timeout.is_some() || need_macos_monitor {
        let state_bg = Arc::clone(&state);
        let reason_bg = Arc::clone(&kill_reason);
        let max_mem_bytes = policy.max_mem_mb.map(|mb| mb.saturating_mul(1024 * 1024));
        let max_procs = policy.max_procs;
        Some(thread::spawn(move || {
            let deadline = timeout.map(|d| Instant::now() + d);
            let (lock, cvar) = &*state_bg;
            let mut done = lock.lock().unwrap();
            while !*done {
                if let Some(dl) = deadline {
                    if Instant::now() >= dl {
                        reason_bg.store(KILL_TIMEOUT, Ordering::Release);
                        if child_pid > 1 {
                            unsafe { libc::kill(-child_pid, libc::SIGKILL) };
                        }
                        break;
                    }
                }
                #[cfg(target_os = "macos")]
                if max_mem_bytes.is_some() || max_procs.is_some() {
                    if let Some(code) = check_macos_pgrp_limits(child_pid, max_mem_bytes, max_procs) {
                        reason_bg.store(code, Ordering::Release);
                        if child_pid > 1 {
                            unsafe { libc::kill(-child_pid, libc::SIGKILL) };
                        }
                        break;
                    }
                }
                #[cfg(not(target_os = "macos"))]
                let _ = (max_mem_bytes, max_procs);

                let step = match (need_macos_monitor, deadline) {
                    (true, Some(dl)) => Duration::from_millis(15).min(dl.saturating_duration_since(Instant::now())),
                    (true, None) => Duration::from_millis(15),
                    (false, Some(dl)) => dl.saturating_duration_since(Instant::now()),
                    (false, None) => break,
                };
                if step.is_zero() {
                    continue;
                }
                let (guard, _) = cvar.wait_timeout(done, step).unwrap();
                done = guard;
            }
        }))
    } else {
        None
    };

    let mut raw_status: libc::c_int = 0;
    let wait_res = loop {
        if unsafe { libc::waitpid(child_pid, &mut raw_status, 0) } >= 0 {
            break Ok(ExitStatus::from_raw(raw_status));
        }
        let err = io::Error::last_os_error();
        if err.kind() != io::ErrorKind::Interrupted {
            break Err(format!("waitpid: {err}"));
        }
    };

    // Immediately sweep the entire process group so no detached grandchildren survive (P27).
    if child_pid > 1 {
        unsafe { libc::kill(-child_pid, libc::SIGKILL) };
    }
    ACTIVE_CHILD_PGID.store(0, Ordering::Release);

    if let Some(handle) = watchdog {
        let (lock, cvar) = &*state;
        *lock.lock().unwrap() = true;
        cvar.notify_all();
        let _ = handle.join();
    }

    let status = wait_res?;
    match kill_reason.load(Ordering::Acquire) {
        KILL_TIMEOUT => Ok(WaitOutcome::TimedOut),
        KILL_MEM => Ok(WaitOutcome::LimitExceeded("memory limit exceeded (--max-mem-mb)")),
        KILL_PROCS => Ok(WaitOutcome::LimitExceeded("process limit exceeded (--max-procs)")),
        _ => Ok(WaitOutcome::Exited(status)),
    }
}

/// macOS process-group memory (`ri_phys_footprint`) and process-count enforcement via `libproc`.
#[cfg(target_os = "macos")]
fn check_macos_pgrp_limits(
    pgid: libc::pid_t,
    max_mem_bytes: Option<u64>,
    max_procs: Option<u64>,
) -> Option<u8> {
    const PROC_PGRP_ONLY: u32 = 2;
    const RUSAGE_INFO_V2: libc::c_int = 2;
    extern "C" {
        fn proc_listpids(
            r#type: u32,
            typeinfo: u32,
            buffer: *mut libc::c_void,
            buffersize: libc::c_int,
        ) -> libc::c_int;
        fn proc_pid_rusage(
            pid: libc::c_int,
            flavor: libc::c_int,
            buffer: *mut u64,
        ) -> libc::c_int;
    }

    let mut pids = [0i32; 512];
    let nbytes = unsafe {
        proc_listpids(
            PROC_PGRP_ONLY,
            pgid as u32,
            pids.as_mut_ptr() as *mut libc::c_void,
            std::mem::size_of_val(&pids) as libc::c_int,
        )
    };
    if nbytes <= 0 {
        return None;
    }
    let count = (nbytes as usize) / std::mem::size_of::<i32>();
    if let Some(limit) = max_procs {
        if count as u64 > limit {
            return Some(KILL_PROCS);
        }
    }
    if let Some(mem_limit) = max_mem_bytes {
        // Why: macOS XNU ignores `RLIMIT_AS`/`RLIMIT_DATA` for `mmap` allocations; reading
        // `rusage_info_v2.ri_phys_footprint` (byte offset 72 = 9th `u64`) tracks live physical +
        // compressed memory across the process group without pulling in a `mach` crate.
        const RI_PHYS_FOOTPRINT_IDX: usize = 9;
        let mut total_bytes: u64 = 0;
        let mut rusage = [0u64; 64];
        for &pid in &pids[..count] {
            if pid > 0 && unsafe { proc_pid_rusage(pid, RUSAGE_INFO_V2, rusage.as_mut_ptr()) } == 0 {
                total_bytes = total_bytes.saturating_add(rusage[RI_PHYS_FOOTPRINT_IDX]);
            }
        }
        if total_bytes > mem_limit {
            return Some(KILL_MEM);
        }
    }
    None
}
