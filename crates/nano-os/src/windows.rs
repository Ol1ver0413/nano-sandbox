//! Chapter 6: Windows Native AppContainer + Job Objects Sandbox Engine.
//!
//! Uses only official Win32 kernel isolation primitives (`windows-sys` header-only FFI):
//! 1. **AppContainer (`SECURITY_CAPABILITIES`)**:
//!    - Launches the child inside a per-run low-privilege AppContainer SID with ZERO
//!      capabilities by default (`CapabilityCount = 0`) -> kernel blocks ALL outbound
//!      network sockets (P13–P15) and ALL host user directories (`%USERPROFILE%`, `.ssh`,
//!      `.aws`, browser profiles, P01/P03).
//!    - Grants explicit per-run NTFS ACLs ONLY for `workspace`, `sandbox_tmp`, `--rw`,
//!      `--ro`, and the executable's install tree; adds explicit **DENY-WRITE ACEs** on
//!      protected trust-handoff paths (`.git\hooks`, `.git\config`, `.claude`, `.cursor`,
//!      `.vscode`, `.envrc`, P09/P10/P28), overriding inherited workspace write access.
//!    - Revokes every temporary ACE and deletes the AppContainer profile on exit.
//! 2. **Windows Job Objects**:
//!    - `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`: atomically reaps the entire process tree on
//!      exit or `--timeout` (zero orphans, P27).
//!    - `JOB_OBJECT_LIMIT_ACTIVE_PROCESS` (`--max-procs`, P25) and
//!      `JOB_OBJECT_LIMIT_JOB_MEMORY` (`--max-mem-mb`, P26).
//!    - `JOB_OBJECT_UILIMIT_*`: blocks clipboard read/write (`P31`), desktop shatter, and
//!      global atom snooping directly in the Windows kernel.

#![cfg(windows)]

use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::fs;
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::ptr::{null, null_mut};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use windows_sys::Win32::Foundation::{
    CloseHandle, LocalFree, ERROR_SUCCESS, HANDLE, HLOCAL, INVALID_HANDLE_VALUE, WAIT_TIMEOUT,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSidToSidW, GetNamedSecurityInfoW, SetEntriesInAclW,
    SetNamedSecurityInfoW, EXPLICIT_ACCESS_W, GRANT_ACCESS, REVOKE_ACCESS, SE_FILE_OBJECT,
    TRUSTEE_IS_SID, TRUSTEE_IS_UNKNOWN, TRUSTEE_W,
};
use windows_sys::Win32::Security::Isolation::{
    CreateAppContainerProfile, DeleteAppContainerProfile, DeriveAppContainerSidFromAppContainerName,
};
use windows_sys::Win32::Security::{
    FreeSid, ACL, CONTAINER_INHERIT_ACE, DACL_SECURITY_INFORMATION, OBJECT_INHERIT_ACE, PSID,
    SECURITY_CAPABILITIES, SID_AND_ATTRIBUTES,
};

const SE_GROUP_ENABLED: u32 = 0x0000_0004;
const PROTECTED_DACL_SECURITY_INFORMATION: u32 = 0x8000_0000;
const UNPROTECTED_DACL_SECURITY_INFORMATION: u32 = 0x2000_0000;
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
    CreateProcessW, DeleteProcThreadAttributeList, GetExitCodeProcess,
    InitializeProcThreadAttributeList, ResumeThread, UpdateProcThreadAttribute,
    WaitForSingleObject, CREATE_SUSPENDED, CREATE_UNICODE_ENVIRONMENT,
    EXTENDED_STARTUPINFO_PRESENT, INFINITE, LPPROC_THREAD_ATTRIBUTE_LIST,
    PROCESS_INFORMATION, PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES, STARTUPINFOEXW,
};

use crate::env::build_clean_env;
use crate::policy::Policy;
use crate::proxy::ProxyHandle;

fn to_wide(s: &OsStr) -> Vec<u16> {
    s.encode_wide().chain(std::iter::once(0)).collect()
}

fn to_wide_str(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

struct HandleGuard(HANDLE);
impl Drop for HandleGuard {
    fn drop(&mut self) {
        if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
            unsafe { CloseHandle(self.0) };
        }
    }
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

        // Create temporary empty stubs for absent protected paths so DENY ACEs block creation.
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

    fn sid_string(&self) -> Option<String> {
        let mut ptr: *mut u16 = null_mut();
        if unsafe { ConvertSidToStringSidW(self.sid, &mut ptr) } == 0 || ptr.is_null() {
            return None;
        }
        let mut len = 0usize;
        while unsafe { *ptr.add(len) } != 0 {
            len += 1;
        }
        let s = String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(ptr, len) });
        unsafe { LocalFree(ptr as HLOCAL) };
        Some(s)
    }

    fn grant_rw(&mut self, path: &Path) -> Result<(), String> {
        let perms = FILE_GENERIC_READ | FILE_GENERIC_WRITE | FILE_GENERIC_EXECUTE | DELETE;
        self.apply_ace(path, GRANT_ACCESS, perms, DACL_SECURITY_INFORMATION)
    }

    fn grant_ro(&mut self, path: &Path) -> Result<(), String> {
        let perms = FILE_GENERIC_READ | FILE_GENERIC_EXECUTE;
        self.apply_ace(path, GRANT_ACCESS, perms, DACL_SECURITY_INFORMATION)
    }

    /// Make a protected trust-handoff path strictly read-only for our AppContainer SID:
    /// 1. Break inheritance (`PROTECTED_DACL`) so the workspace's inherited RW ACE becomes explicit.
    /// 2. Revoke the now-explicit RW ACE for `self.sid` completely.
    /// 3. Grant ONLY read/execute (`RX`) to `self.sid` — zero write bits remain in the DACL.
    fn deny_write(&mut self, path: &Path) -> Result<(), String> {
        let sec_info = DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION;
        // Pass 1 breaks inheritance (converting inherited workspace RW ACE to explicit);
        // Pass 2 revokes that explicit RW ACE; Pass 3 grants read-only.
        self.apply_ace(path, REVOKE_ACCESS, 0, sec_info)?;
        self.apply_ace(path, REVOKE_ACCESS, 0, sec_info)?;
        self.apply_ace(path, GRANT_ACCESS, FILE_GENERIC_READ | FILE_GENERIC_EXECUTE, sec_info)?;
        if !self.protected_dacl_paths.iter().any(|p| p == path) {
            self.protected_dacl_paths.push(path.to_path_buf());
        }
        Ok(())
    }

    fn apply_ace(&mut self, path: &Path, mode: i32, perms: u32, sec_info: u32) -> Result<(), String> {
        let wpath = to_wide(path.as_os_str());
        let mut old_dacl: *mut ACL = null_mut();
        let mut sd: *mut core::ffi::c_void = null_mut();
        let rc = unsafe {
            GetNamedSecurityInfoW(
                wpath.as_ptr(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION,
                null_mut(),
                null_mut(),
                &mut old_dacl,
                null_mut(),
                &mut sd,
            )
        };
        if rc != ERROR_SUCCESS {
            return Err(format!("GetNamedSecurityInfoW('{}') failed: {rc}", path.display()));
        }

        let ea = EXPLICIT_ACCESS_W {
            grfAccessPermissions: perms,
            grfAccessMode: mode,
            grfInheritance: CONTAINER_INHERIT_ACE | OBJECT_INHERIT_ACE,
            Trustee: TRUSTEE_W {
                pMultipleTrustee: null_mut(),
                MultipleTrusteeOperation: 0,
                TrusteeForm: TRUSTEE_IS_SID,
                TrusteeType: TRUSTEE_IS_UNKNOWN,
                ptstrName: self.sid as *mut u16,
            },
        };

        let mut new_dacl: *mut ACL = null_mut();
        let rc2 = unsafe { SetEntriesInAclW(1, &ea, old_dacl, &mut new_dacl) };
        if rc2 != ERROR_SUCCESS {
            if !sd.is_null() {
                unsafe { LocalFree(sd as HLOCAL) };
            }
            return Err(format!("SetEntriesInAclW('{}') failed: {rc2}", path.display()));
        }

        let rc3 = unsafe {
            SetNamedSecurityInfoW(
                wpath.as_ptr() as *mut u16,
                SE_FILE_OBJECT,
                sec_info,
                null_mut(),
                null_mut(),
                new_dacl,
                null_mut(),
            )
        };
        unsafe {
            if !new_dacl.is_null() {
                LocalFree(new_dacl as HLOCAL);
            }
            if !sd.is_null() {
                LocalFree(sd as HLOCAL);
            }
        }
        if rc3 != ERROR_SUCCESS {
            return Err(format!("SetNamedSecurityInfoW('{}') failed: {rc3}", path.display()));
        }
        if !self.touched_paths.iter().any(|p| p == path) {
            self.touched_paths.push(path.to_path_buf());
        }
        Ok(())
    }

    fn enable_loopback_exempt(&mut self) {
        if let Some(sid_str) = self.sid_string() {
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

fn resolve_command_on_path(cmd: &str, clean_path: &str) -> Option<PathBuf> {
    let p = Path::new(cmd);
    if p.is_absolute() || cmd.contains('\\') || cmd.contains('/') {
        return fs::canonicalize(p).ok();
    }
    let exts = ["", ".exe", ".cmd", ".bat", ".com"];
    for dir in clean_path.split(';').filter(|s| !s.is_empty()) {
        for ext in exts {
            let candidate = Path::new(dir).join(format!("{cmd}{ext}"));
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    None
}

fn quote_windows_arg(arg: &str) -> String {
    if !arg.is_empty() && !arg.bytes().any(|b| b == b' ' || b == b'\t' || b == b'"') {
        return arg.to_string();
    }
    let mut out = String::from('"');
    let mut backslashes = 0usize;
    for ch in arg.chars() {
        match ch {
            '\\' => backslashes += 1,
            '"' => {
                for _ in 0..(backslashes * 2 + 1) {
                    out.push('\\');
                }
                out.push('"');
                backslashes = 0;
            }
            _ => {
                for _ in 0..backslashes {
                    out.push('\\');
                }
                backslashes = 0;
                out.push(ch);
            }
        }
    }
    for _ in 0..(backslashes * 2) {
        out.push('\\');
    }
    out.push('"');
    out
}

fn build_env_block(env_map: &BTreeMap<String, String>) -> Vec<u16> {
    let mut block = Vec::new();
    for (k, v) in env_map {
        block.extend(k.encode_utf16());
        block.push(b'=' as u16);
        block.extend(v.encode_utf16());
        block.push(0);
    }
    block.push(0);
    block
}

pub fn run(policy: Policy) -> Result<u8, String> {
    let policy = Arc::new(policy);
    let mut ac = AppContainerGuard::create(&policy)?;

    // Start host allowlist proxy ONLY when `--allow-host` is explicitly configured.
    let _proxy = if !policy.allow_hosts.is_empty() {
        let h = ProxyHandle::start_loopback(Arc::clone(&policy))
            .map_err(|e| format!("proxy start: {e}"))?;
        ac.enable_loopback_exempt();
        Some(h)
    } else {
        None
    };
    let proxy_url = _proxy.as_ref().map(|p| format!("http://127.0.0.1:{}", p.port));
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
    // Also ensure Git for Windows install dir (if present) is readable for child `git` invocations.
    let git_root = Path::new(r"C:\Program Files\Git");
    if git_root.is_dir() {
        let _ = ac.grant_ro(git_root);
    }

    // Apply explicit DENY-WRITE ACEs on protected trust-handoff paths (override inherited RW).
    for protected in policy.protected_paths() {
        if protected.exists() {
            ac.deny_write(&protected)?;
        }
    }

    let job = create_job_object(&policy)?;

    // Build capability list: empty (ZERO network) by default; `privateNetworkClientServer`
    // only when loopback proxy is active.
    let mut cap_sid: PSID = null_mut();
    let mut cap_attr = SID_AND_ATTRIBUTES {
        Sid: null_mut(),
        Attributes: SE_GROUP_ENABLED,
    };
    let mut sec_caps = SECURITY_CAPABILITIES {
        AppContainerSid: ac.sid,
        Capabilities: null_mut(),
        CapabilityCount: 0,
        Reserved: 0,
    };
    if _proxy.is_some() {
        let cap_str = to_wide_str("S-1-15-3-3"); // privateNetworkClientServer (for localhost proxy)
        if unsafe { ConvertStringSidToSidW(cap_str.as_ptr(), &mut cap_sid) } != 0 && !cap_sid.is_null() {
            cap_attr.Sid = cap_sid;
            sec_caps.Capabilities = &mut cap_attr;
            sec_caps.CapabilityCount = 1;
        }
    }

    // Initialize StartupInfoEx with PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES.
    let mut attr_size: usize = 0;
    unsafe { InitializeProcThreadAttributeList(null_mut(), 1, 0, &mut attr_size) };
    let mut attr_buf = vec![0u8; attr_size];
    let attr_list = attr_buf.as_mut_ptr() as LPPROC_THREAD_ATTRIBUTE_LIST;
    if unsafe { InitializeProcThreadAttributeList(attr_list, 1, 0, &mut attr_size) } == 0 {
        if !cap_sid.is_null() {
            unsafe { LocalFree(cap_sid as HLOCAL) };
        }
        return Err("InitializeProcThreadAttributeList failed".into());
    }

    let upd = unsafe {
        UpdateProcThreadAttribute(
            attr_list,
            0,
            PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES as usize,
            &mut sec_caps as *mut _ as *mut _,
            std::mem::size_of::<SECURITY_CAPABILITIES>(),
            null_mut(),
            null_mut(),
        )
    };
    if upd == 0 {
        unsafe {
            DeleteProcThreadAttributeList(attr_list);
            if !cap_sid.is_null() {
                LocalFree(cap_sid as HLOCAL);
            }
        }
        return Err("UpdateProcThreadAttribute(SECURITY_CAPABILITIES) failed".into());
    }

    let mut si: STARTUPINFOEXW = unsafe { std::mem::zeroed() };
    si.StartupInfo.cb = std::mem::size_of::<STARTUPINFOEXW>() as u32;
    si.lpAttributeList = attr_list;

    let cmdline_str = policy
        .command
        .iter()
        .enumerate()
        .map(|(idx, arg)| {
            if idx == 0 {
                if let Some(ref exe) = resolved_exe {
                    return quote_windows_arg(&exe.to_string_lossy());
                }
            }
            quote_windows_arg(arg)
        })
        .collect::<Vec<_>>()
        .join(" ");
    let mut cmdline_w = to_wide_str(&cmdline_str);
    let cwd_w = to_wide(policy.workspace.as_os_str());
    let mut env_block = build_env_block(&clean_env);
    let mut pi: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };

    let ok = unsafe {
        CreateProcessW(
            null(),
            cmdline_w.as_mut_ptr(),
            null(),
            null(),
            1, // inherit stdin/stdout/stderr handles
            CREATE_SUSPENDED | EXTENDED_STARTUPINFO_PRESENT | CREATE_UNICODE_ENVIRONMENT,
            env_block.as_mut_ptr() as *const _,
            cwd_w.as_ptr(),
            &si.StartupInfo,
            &mut pi,
        )
    };

    unsafe {
        DeleteProcThreadAttributeList(attr_list);
        if !cap_sid.is_null() {
            LocalFree(cap_sid as HLOCAL);
        }
    }

    if ok == 0 {
        return Err(format!(
            "CreateProcessW('{}') failed: {}",
            policy.command[0],
            std::io::Error::last_os_error()
        ));
    }

    let proc_guard = HandleGuard(pi.hProcess);
    let thread_guard = HandleGuard(pi.hThread);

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
