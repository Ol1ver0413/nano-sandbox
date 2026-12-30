//! Chapter 6a: Windows Win32 FFI Helpers, NTFS DACLs & AppContainer Process Launch.
//!
//! Header-only `windows-sys` building blocks used by [`crate::windows`]:
//! - UTF-16 string conversion, RAII `HANDLE` guard, and SID formatting.
//! - Explicit NTFS DACL mutation (`GetNamedSecurityInfoW` -> `SetEntriesInAclW` -> `SetNamedSecurityInfoW`).
//! - Windows `PATH` resolution, MSVC command-line quoting, and UTF-16 environment blocks.
//! - Suspended AppContainer launch (`SECURITY_CAPABILITIES` + `STARTUPINFOEXW` + `CreateProcessW`).

#![cfg(windows)]

use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::fs;
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};

use windows_sys::Win32::Foundation::{
    CloseHandle, LocalFree, ERROR_SUCCESS, HANDLE, HLOCAL, INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSidToSidW, GetNamedSecurityInfoW, SetEntriesInAclW,
    SetNamedSecurityInfoW, EXPLICIT_ACCESS_W, SE_FILE_OBJECT, TRUSTEE_IS_SID, TRUSTEE_IS_UNKNOWN,
    TRUSTEE_W,
};
use windows_sys::Win32::Security::{
    ACL, CONTAINER_INHERIT_ACE, DACL_SECURITY_INFORMATION, OBJECT_INHERIT_ACE, PSID,
    SECURITY_CAPABILITIES, SID_AND_ATTRIBUTES,
};
use windows_sys::Win32::System::Threading::{
    CreateProcessW, DeleteProcThreadAttributeList, InitializeProcThreadAttributeList,
    UpdateProcThreadAttribute, CREATE_SUSPENDED, CREATE_UNICODE_ENVIRONMENT,
    EXTENDED_STARTUPINFO_PRESENT, LPPROC_THREAD_ATTRIBUTE_LIST, PROCESS_INFORMATION,
    PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES, STARTUPINFOEXW,
};

const SE_GROUP_ENABLED: u32 = 0x0000_0004;
pub(crate) const PROTECTED_DACL_SECURITY_INFORMATION: u32 = 0x8000_0000;
pub(crate) const UNPROTECTED_DACL_SECURITY_INFORMATION: u32 = 0x2000_0000;

fn to_wide(s: &OsStr) -> Vec<u16> {
    s.encode_wide().chain(std::iter::once(0)).collect()
}

/// Encodes a UTF-8 string as a NUL-terminated UTF-16 buffer for Win32 `*W` APIs.
pub(crate) fn to_wide_str(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// RAII wrapper that closes a Win32 kernel `HANDLE` on drop.
pub(crate) struct HandleGuard(pub(crate) HANDLE);

impl Drop for HandleGuard {
    fn drop(&mut self) {
        if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
            unsafe { CloseHandle(self.0) };
        }
    }
}

/// Converts a Win32 `PSID` into its canonical string form (e.g. `S-1-15-2-...`).
pub(crate) fn sid_string(sid: PSID) -> Option<String> {
    let mut ptr: *mut u16 = null_mut();
    if unsafe { ConvertSidToStringSidW(sid, &mut ptr) } == 0 || ptr.is_null() {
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

/// Applies a single explicit ACE (grant or revoke) for `sid` on `path`'s NTFS DACL.
///
/// Args:
///   sid: Target AppContainer SID.
///   path: Existing file or directory whose DACL will be updated.
///   mode: Win32 `ACCESS_MODE` (`GRANT_ACCESS` or `REVOKE_ACCESS`).
///   perms: Access mask bits (`FILE_GENERIC_*`, `DELETE`, or `0` on revoke).
///   sec_info: `SECURITY_INFORMATION` bitmask (e.g. `DACL_SECURITY_INFORMATION`).
pub(crate) fn apply_ace(
    sid: PSID,
    path: &Path,
    mode: i32,
    perms: u32,
    sec_info: u32,
) -> Result<(), String> {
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
            ptstrName: sid as *mut u16,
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
    Ok(())
}

/// Resolves an executable name against the sanitized Windows `PATH` list.
pub(crate) fn resolve_command_on_path(cmd: &str, clean_path: &str) -> Option<PathBuf> {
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

/// Quotes a single argument according to Windows `CommandLineToArgvW` escaping rules.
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

/// Serializes an environment map into a double-NUL-terminated UTF-16 block.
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

/// Spawns a `CREATE_SUSPENDED` child process inside an AppContainer security context.
///
/// The process is returned suspended so the caller can assign it to a Windows Job Object
/// before any user-mode instruction executes (eliminating the grandchild escape race).
///
/// Args:
///   app_container_sid: Ephemeral AppContainer `PSID`.
///   allow_loopback_proxy: If true, attaches `S-1-15-3-3` (`privateNetworkClientServer`).
///   command: Command and arguments (`command[0]` is executable name).
///   resolved_exe: Optional resolved absolute path replacing `command[0]`.
///   cwd: Working directory for the child process.
///   clean_env: Sanitized environment variables.
///
/// Returns:
///   `(process_handle, primary_thread_handle)` wrapped in RAII [`HandleGuard`]s.
pub(crate) fn spawn_in_appcontainer(
    app_container_sid: PSID,
    allow_loopback_proxy: bool,
    command: &[String],
    resolved_exe: Option<&Path>,
    cwd: &Path,
    clean_env: &BTreeMap<String, String>,
) -> Result<(HandleGuard, HandleGuard), String> {
    // Build capability list: empty (ZERO network) by default; `privateNetworkClientServer`
    // only when loopback proxy is active.
    let mut cap_sid: PSID = null_mut();
    let mut cap_attr = SID_AND_ATTRIBUTES {
        Sid: null_mut(),
        Attributes: SE_GROUP_ENABLED,
    };
    let mut sec_caps = SECURITY_CAPABILITIES {
        AppContainerSid: app_container_sid,
        Capabilities: null_mut(),
        CapabilityCount: 0,
        Reserved: 0,
    };
    if allow_loopback_proxy {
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

    let cmdline_str = command
        .iter()
        .enumerate()
        .map(|(idx, arg)| {
            if idx == 0 {
                if let Some(exe) = resolved_exe {
                    return quote_windows_arg(&exe.to_string_lossy());
                }
            }
            quote_windows_arg(arg)
        })
        .collect::<Vec<_>>()
        .join(" ");
    let mut cmdline_w = to_wide_str(&cmdline_str);
    let cwd_w = to_wide(cwd.as_os_str());
    let mut env_block = build_env_block(clean_env);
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
            command[0],
            std::io::Error::last_os_error()
        ));
    }

    Ok((HandleGuard(pi.hProcess), HandleGuard(pi.hThread)))
}
