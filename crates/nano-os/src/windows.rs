//! Chapter 6: Windows Native AppContainer + Job Objects Sandbox Engine.
//!
//! Uses only official Win32 kernel isolation primitives (`windows-sys` header-only FFI);
//! low-level DACL and process-creation helpers live in [`crate::win32`].
//!
//! ```text
//!   Step 1: AppContainerGuard  ─▶ Ephemeral SID (0 caps) + minimal NTFS ACLs + RX protected paths
//!   Step 2: CreateJobObjectW   ─▶ KILL_ON_JOB_CLOSE + ACTIVE_PROCESS + JOB_MEMORY + UILIMIT_*
//!   Step 3: CreateProcessW     ─▶ CREATE_SUSPENDED inside AppContainer (no instructions run yet)
//!   Step 4: AssignJob + Resume ─▶ Bind to Job BEFORE ResumeThread (eliminates grandchild race!)
//! ```
//!
//! Why `CREATE_SUSPENDED` matters: if the child ran before `AssignProcessToJobObject`, it could
//! spawn a grandchild outside the Job Object and survive `--timeout` or normal exit (P27).
//!
//! - **AppContainer (`CapabilityCount = 0`)**: kernel blocks all outbound sockets (P13–P15) and
//!   host user directories (P01/P03); protected trust-handoff paths (`.git\hooks`, `.claude`, etc.,
//!   P09/P10/P28) get protected RX-only DACLs; all temporary ACEs and the profile are revoked on drop.
//! - **Job Objects**: enforces `KILL_ON_JOB_CLOSE` (P27), `--max-procs` (P25), `--max-mem-mb` (P26),
//!   and `JOB_OBJECT_UILIMIT_*` (clipboard isolation P31 and desktop shatter defense).

#![cfg(windows)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::ptr::{null, null_mut};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use windows_sys::Win32::Foundation::WAIT_TIMEOUT;
use windows_sys::Win32::Security::Authorization::{GRANT_ACCESS, REVOKE_ACCESS};
use windows_sys::Win32::Security::Isolation::{
    CreateAppContainerProfile, DeleteAppContainerProfile, DeriveAppContainerSidFromAppContainerName,
};
use windows_sys::Win32::Security::{FreeSid, DACL_SECURITY_INFORMATION, PSID};
use windows_sys::Win32::Storage::FileSystem::{
    DELETE, FILE_GENERIC_EXECUTE, FILE_GENERIC_READ, FILE_GENERIC_WRITE,
};
use windows_sys::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JobObjectBasicUIRestrictions,
    JobObjectExtendedLimitInformation, SetInformationJobObject, TerminateJobObject,
    JOBOBJECT_BASIC_UI_RESTRICTIONS, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
    JOB_OBJECT_LIMIT_ACTIVE_PROCESS, JOB_OBJECT_LIMIT_JOB_MEMORY,
    JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE, JOB_OBJECT_UILIMIT_DESKTOP,
    JOB_OBJECT_UILIMIT_DISPLAYSETTINGS, JOB_OBJECT_UILIMIT_EXITWINDOWS,
    JOB_OBJECT_UILIMIT_GLOBALATOMS, JOB_OBJECT_UILIMIT_HANDLES,
    JOB_OBJECT_UILIMIT_READCLIPBOARD, JOB_OBJECT_UILIMIT_SYSTEMPARAMETERS,
    JOB_OBJECT_UILIMIT_WRITECLIPBOARD,
};
use windows_sys::Win32::System::Threading::{
    GetExitCodeProcess, ResumeThread, WaitForSingleObject, INFINITE,
};

use crate::env::build_clean_env;
use crate::policy::Policy;
use crate::proxy::ProxyHandle;
use crate::win32::{
    self, resolve_command_on_path, sid_string, spawn_in_appcontainer, to_wide_str, HandleGuard,
    PROTECTED_DACL_SECURITY_INFORMATION, UNPROTECTED_DACL_SECURITY_INFORMATION,
};

/// Launches the command inside an ephemeral Windows AppContainer and Job Object.
///
/// Args:
///   policy: Validated sandbox [`Policy`] specifying paths, egress allowlist, and limits.
///
/// Returns:
///   Child exit code (`124` on `--timeout`), after revoking all temporary ACLs and profile state.
pub fn run(policy: Policy) -> Result<u8, String> {
    let policy = Arc::new(policy);
    let mut ac = AppContainerGuard::create(&policy)?;

    // Start host allowlist proxy ONLY when `--allow-host` is explicitly configured.
    let proxy = if !policy.allow_hosts.is_empty() {
        let h = ProxyHandle::start_loopback(Arc::clone(&policy))
            .map_err(|e| format!("proxy start: {e}"))?;
        ac.enable_loopback_exempt();
        Some(h)
    } else {
        None
    };
    let proxy_url = proxy.as_ref().map(|p| format!("http://127.0.0.1:{}", p.port));
    let clean_env = build_clean_env(&policy, proxy_url.as_deref());

    // Grant minimal NTFS ACLs to our ephemeral AppContainer SID.
    ac.grant_rw(&policy.workspace)?;
    ac.grant_rw(&policy.sandbox_tmp)?;
    for p in &policy.extra_rw_paths {
        ac.grant_rw(p)?;
    }
    for p in &policy.extra_ro_paths {
        ac.grant_ro(p)?;
    }

    // Resolve command binary and grant RO on its install directory if outside C:\Windows.
    let clean_path = clean_env.get("PATH").map(String::as_str).unwrap_or("");
    let resolved_exe = resolve_command_on_path(&policy.command[0], clean_path);
    if let Some(ref exe_path) = resolved_exe {
        if let Some(parent) = exe_path.parent() {
            let lower = parent.to_string_lossy().to_ascii_lowercase();
            if !lower.starts_with(r"c:\windows") {
                let _ = ac.grant_ro(parent);
            }
        }
    }

    // Lock protected trust-handoff paths read-only (overrides inherited workspace RW).
    for protected in policy.protected_paths() {
        if protected.exists() {
            ac.deny_write(&protected)?;
        }
    }

    let job = create_job_object(&policy)?;
    let (proc_guard, thread_guard) = spawn_in_appcontainer(
        ac.sid,
        proxy.is_some(),
        &policy.command,
        resolved_exe.as_deref(),
        &policy.workspace,
        &clean_env,
    )?;

    if unsafe { AssignProcessToJobObject(job.0, proc_guard.0) } == 0 {
        unsafe { TerminateJobObject(job.0, 126) };
        return Err("AssignProcessToJobObject failed".into());
    }
    unsafe { ResumeThread(thread_guard.0) };

    let timeout_ms = policy
        .timeout_secs
        .map(|s| s.saturating_mul(1000).min(u32::MAX as u64 - 1) as u32)
        .unwrap_or(INFINITE);

    let wait_rc = unsafe { WaitForSingleObject(proc_guard.0, timeout_ms) };
    if wait_rc == WAIT_TIMEOUT {
        unsafe { TerminateJobObject(job.0, 124) };
        eprintln!("nano-sandbox: command timed out");
        return Ok(124);
    }

    let mut exit_code: u32 = 1;
    unsafe { GetExitCodeProcess(proc_guard.0, &mut exit_code) };
    // Dropping `job` here triggers `KILL_ON_JOB_CLOSE`, atomically reaping any grandchildren.
    drop(job);
    Ok((exit_code & 0xff) as u8)
}

/// Manages per-run AppContainer profile, temporary ACLs, loopback exemption, and stub paths.
struct AppContainerGuard {
    profile_name: Vec<u16>,
    sid: PSID,
    touched_paths: Vec<PathBuf>,
    protected_dacl_paths: Vec<PathBuf>,
    stub_dirs: Vec<PathBuf>,
    stub_files: Vec<PathBuf>,
    loopback_sid_str: Option<String>,
}

impl AppContainerGuard {
    fn create(policy: &Policy) -> Result<Self, String> {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let name_str = format!("nano.sandbox.{}.{nonce}", std::process::id());
        let profile_name = to_wide_str(&name_str);
        let desc = to_wide_str("nano-sandbox ephemeral AppContainer");

        let mut sid: PSID = null_mut();
        let hr = unsafe {
            CreateAppContainerProfile(
                profile_name.as_ptr(),
                profile_name.as_ptr(),
                desc.as_ptr(),
                null(),
                0,
                &mut sid,
            )
        };
        if hr < 0 {
            let hr2 = unsafe { DeriveAppContainerSidFromAppContainerName(profile_name.as_ptr(), &mut sid) };
            if hr2 < 0 || sid.is_null() {
                return Err(format!("CreateAppContainerProfile failed (HRESULT=0x{:08x})", hr as u32));
            }
        }

        let mut guard = Self {
            profile_name,
            sid,
            touched_paths: Vec::new(),
            protected_dacl_paths: Vec::new(),
            stub_dirs: Vec::new(),
            stub_files: Vec::new(),
            loopback_sid_str: None,
        };

        // Create temporary empty stubs for absent protected paths so protected DACLs block creation.
        let git_dir = policy.workspace.join(".git");
        for d in policy.protected_dirs() {
            if !d.exists() && !d.starts_with(&git_dir) && fs::create_dir(&d).is_ok() {
                guard.stub_dirs.push(d);
            }
        }
        for f in policy.protected_files() {
            if !f.exists() && !f.starts_with(&git_dir)
                && fs::OpenOptions::new().create_new(true).write(true).open(&f).is_ok()
            {
                guard.stub_files.push(f);
            }
        }

        Ok(guard)
    }

    fn grant_rw(&mut self, path: &Path) -> Result<(), String> {
        let perms = FILE_GENERIC_READ | FILE_GENERIC_WRITE | FILE_GENERIC_EXECUTE | DELETE;
        self.apply_ace(path, GRANT_ACCESS, perms, DACL_SECURITY_INFORMATION)
    }

    fn grant_ro(&mut self, path: &Path) -> Result<(), String> {
        let perms = FILE_GENERIC_READ | FILE_GENERIC_EXECUTE;
        self.apply_ace(path, GRANT_ACCESS, perms, DACL_SECURITY_INFORMATION)
    }

    /// Makes a protected trust-handoff path strictly read-only for our AppContainer SID:
    /// 1. Break inheritance (`PROTECTED_DACL`) so the workspace's inherited RW ACE becomes explicit.
    /// 2. Revoke the now-explicit RW ACE for `self.sid` completely.
    /// 3. Grant ONLY read/execute (`RX`) to `self.sid` — zero write bits remain in the DACL.
    fn deny_write(&mut self, path: &Path) -> Result<(), String> {
        let sec_info = DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION;
        // Why: Two consecutive `REVOKE_ACCESS` calls are NOT a duplicate — Pass 1 sets
        // `PROTECTED_DACL` to break inheritance and materialize the inherited workspace RW ACE
        // on disk; Pass 2 re-reads and strips that now-explicit RW ACE before Pass 3 grants RX.
        self.apply_ace(path, REVOKE_ACCESS, 0, sec_info)?;
        self.apply_ace(path, REVOKE_ACCESS, 0, sec_info)?;
        self.apply_ace(path, GRANT_ACCESS, FILE_GENERIC_READ | FILE_GENERIC_EXECUTE, sec_info)?;
        if !self.protected_dacl_paths.iter().any(|p| p == path) {
            self.protected_dacl_paths.push(path.to_path_buf());
        }
        Ok(())
    }

    fn apply_ace(&mut self, path: &Path, mode: i32, perms: u32, sec_info: u32) -> Result<(), String> {
        win32::apply_ace(self.sid, path, mode, perms, sec_info)?;
        if !self.touched_paths.iter().any(|p| p == path) {
            self.touched_paths.push(path.to_path_buf());
        }
        Ok(())
    }

    fn enable_loopback_exempt(&mut self) {
        if let Some(sid_str) = sid_string(self.sid) {
            let _ = Command::new("CheckNetIsolation")
                .args(["LoopbackExempt", "-a", &format!("-p={sid_str}")])
                .output();
            self.loopback_sid_str = Some(sid_str);
        }
    }
}

impl Drop for AppContainerGuard {
    fn drop(&mut self) {
        if let Some(sid_str) = self.loopback_sid_str.take() {
            let _ = Command::new("CheckNetIsolation")
                .args(["LoopbackExempt", "-d", &format!("-p={sid_str}")])
                .output();
        }
        let protected = std::mem::take(&mut self.protected_dacl_paths);
        for path in protected.iter().rev() {
            if path.exists() {
                let _ = self.apply_ace(
                    path,
                    REVOKE_ACCESS,
                    0,
                    DACL_SECURITY_INFORMATION | UNPROTECTED_DACL_SECURITY_INFORMATION,
                );
            }
        }
        let paths = std::mem::take(&mut self.touched_paths);
        for path in paths.iter().rev() {
            if path.exists() {
                let _ = self.apply_ace(path, REVOKE_ACCESS, 0, DACL_SECURITY_INFORMATION);
            }
        }
        for f in self.stub_files.iter().rev() {
            let _ = fs::remove_file(f);
        }
        for d in self.stub_dirs.iter().rev() {
            let _ = fs::remove_dir(d);
        }
        if !self.sid.is_null() {
            unsafe { FreeSid(self.sid) };
        }
        unsafe {
            DeleteAppContainerProfile(self.profile_name.as_ptr());
        }
    }
}

/// Creates a Windows Job Object enforcing process-tree kill, memory/process caps, and UI limits.
fn create_job_object(policy: &Policy) -> Result<HandleGuard, String> {
    let job = unsafe { CreateJobObjectW(null(), null()) };
    if job.is_null() {
        return Err("CreateJobObjectW failed".into());
    }
    let guard = HandleGuard(job);

    let mut ext: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { std::mem::zeroed() };
    ext.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    if let Some(n) = policy.max_procs {
        ext.BasicLimitInformation.LimitFlags |= JOB_OBJECT_LIMIT_ACTIVE_PROCESS;
        ext.BasicLimitInformation.ActiveProcessLimit = n.min(u32::MAX as u64) as u32;
    }
    if let Some(mb) = policy.max_mem_mb {
        ext.BasicLimitInformation.LimitFlags |= JOB_OBJECT_LIMIT_JOB_MEMORY;
        ext.JobMemoryLimit = (mb as usize).saturating_mul(1024 * 1024);
    }
    let ok = unsafe {
        SetInformationJobObject(
            guard.0,
            JobObjectExtendedLimitInformation,
            &ext as *const _ as *const _,
            std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
        )
    };
    if ok == 0 {
        return Err("SetInformationJobObject(ExtendedLimit) failed".into());
    }

    // Block clipboard read/write (P31) and desktop shatter in the Windows kernel.
    let ui = JOBOBJECT_BASIC_UI_RESTRICTIONS {
        UIRestrictionsClass: JOB_OBJECT_UILIMIT_HANDLES
            | JOB_OBJECT_UILIMIT_READCLIPBOARD
            | JOB_OBJECT_UILIMIT_WRITECLIPBOARD
            | JOB_OBJECT_UILIMIT_SYSTEMPARAMETERS
            | JOB_OBJECT_UILIMIT_DISPLAYSETTINGS
            | JOB_OBJECT_UILIMIT_GLOBALATOMS
            | JOB_OBJECT_UILIMIT_DESKTOP
            | JOB_OBJECT_UILIMIT_EXITWINDOWS,
    };
    let ok2 = unsafe {
        SetInformationJobObject(
            guard.0,
            JobObjectBasicUIRestrictions,
            &ui as *const _ as *const _,
            std::mem::size_of::<JOBOBJECT_BASIC_UI_RESTRICTIONS>() as u32,
        )
    };
    if ok2 == 0 {
        return Err("SetInformationJobObject(BasicUIRestrictions) failed".into());
    }

    Ok(guard)
}
