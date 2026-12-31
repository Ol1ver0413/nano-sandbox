//! Chapter 4: macOS Seatbelt (SBPL) In-Process Sandbox Engine.
//!
//! Calls `sandbox_init()` directly inside the forked child (`pre_exec`) before `execvp`,
//! avoiding the `/usr/bin/sandbox-exec` helper process and temp-file overhead while keeping
//! the exact `(version 1) (deny default)` kernel Seatbelt profile.
//!
//! ```text
//!   Host Parent ──bind listener──▶ fork ──pre_exec──▶ Agent Process
//!     │                              ├─ 1. setsid() (detach TTY, own pgid)
//!     ├─ spawn ProxyHandle (after)   ├─ 2. setrlimit (CORE=0, FSIZE)
//!     └─ wait_with_lifecycle +       └─ 3. sandbox_init(SBPL): deny-default +
//!        libproc pgrp memory/procs         workspace RW + trailing RO carve-outs
//! ```
//!
//! Defends against:
//! - P01/P03/P04: No `$HOME`, Keychains, or `com.apple.SecurityServer`.
//! - P05–P07: Workspace-only writes + `(deny file-link)` (srt#957).
//! - P09/P10/P28: Mandatory deny carve-outs placed LAST (last matching rule wins;
//!   agent-safehouse#213) protecting `.git/hooks`, `.git/config`, `.claude`, `.cursor`,
//!   `.vscode`, `.envrc` even when absent.
//! - P13/P15/P22: Deny-default network (TCP, UDP, DNS, AF_UNIX).
//! - P21/P31: Excludes `launchservicesd` and `com.apple.pasteboard.1` (clipboard).
//! - P23/P25–P27: `setsid()` detaches TTY; `limits` enforces `RLIMIT_FSIZE`, `--timeout`,
//!   and `libproc` process-group memory/proc limits with zero orphan processes.

#![cfg(target_os = "macos")]

use std::collections::BTreeSet;
use std::ffi::{c_char, c_int, CString};
use std::net::TcpListener;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;

use crate::env::build_clean_env;
use crate::limits::{apply_child_rlimits, wait_with_lifecycle, ChildLimits};
use crate::policy::{ancestor_dirs, Policy};
use crate::proxy::ProxyHandle;

extern "C" {
    fn sandbox_init(profile: *const c_char, flags: u64, errorbuf: *mut *mut c_char) -> c_int;
    fn sandbox_free_error(errorbuf: *mut c_char);
}

const MACOS_SYSTEM_RO: &[&str] = &[
    "/System", "/usr/lib", "/usr/share", "/usr/bin", "/bin", "/sbin", "/usr/sbin",
    "/usr/local", "/opt/homebrew", "/Library/Apple", "/Library/Frameworks", "/Library/Developer",
    "/Applications/Xcode.app", "/Library/Preferences/Logging",
    "/Library/Preferences/com.apple.dt.Xcode.plist",
    "/private/var/select", "/private/var/db/xcode_select_link",
    "/private/var/db/dyld", "/private/var/db/timezone", "/private/etc", "/dev",
];

/// Minimal Mach services needed by dyld/libSystem — excludes SecurityServer (P03),
/// LaunchServices (P21), and Pasteboard/Clipboard (P31).
const MACOS_SAFE_MACH: &[&str] = &[
    "com.apple.system.logger",
    "com.apple.system.notification_center",
    "com.apple.bsd.dirhelper",
];

fn sbpl_escape(path: &Path) -> Result<String, String> {
    let s = path.to_str().ok_or_else(|| format!("non-UTF-8 path: {}", path.display()))?;
    if s.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(format!("control character in path: {s:?}"));
    }
    Ok(s.replace('\\', "\\\\").replace('"', "\\\""))
}

/// Compiles a deny-default macOS Seatbelt (SBPL) profile from a validated [`Policy`].
///
/// Args:
///   policy: Validated sandbox [`Policy`] specifying workspace, extra mounts, and carve-outs.
///   proxy_port: Optional loopback proxy port to allow for outbound TCP egress.
///
/// Returns:
///   Complete SBPL source text ready for `sandbox_init()`, or an error on invalid path bytes.
pub fn generate_sbpl(policy: &Policy, proxy_port: Option<u16>) -> Result<String, String> {
    let ws = sbpl_escape(&policy.workspace)?;
    let tmp = sbpl_escape(&policy.sandbox_tmp)?;
    let mut sb = String::with_capacity(2048);

    sb.push_str("(version 1)\n(deny default)\n\n");
    sb.push_str("(allow process-exec* process-fork sysctl-read)\n");
    sb.push_str("(allow process-info-pidinfo (target self))\n(allow signal (target self))\n");
    sb.push_str("(allow pseudo-tty)\n(allow file-ioctl (literal \"/dev/null\") (literal \"/dev/tty\"))\n\n");

    sb.push_str("(allow mach-lookup\n");
    for svc in MACOS_SAFE_MACH {
        sb.push_str(&format!("  (global-name \"{svc}\")\n"));
    }

    // Collect deduplicated ancestor dirs for `file-read-metadata` so `realpath`/`getcwd` work
    // without ever granting `file-read-data` on `$HOME` or `/Users` (P01).
    let mut meta: BTreeSet<PathBuf> = ["/", "/var", "/tmp", "/private", "/etc"]
        .into_iter()
        .map(PathBuf::from)
        .collect();
    for p in MACOS_SYSTEM_RO
        .iter()
        .map(Path::new)
        .chain([policy.workspace.as_path(), policy.sandbox_tmp.as_path()])
        .chain(policy.extra_ro_paths.iter().map(PathBuf::as_path))
        .chain(policy.extra_rw_paths.iter().map(PathBuf::as_path))
    {
        for anc in ancestor_dirs(p) {
            meta.insert(anc);
        }
    }
    sb.push_str(")\n\n(allow file-read-metadata\n");
    for dir in &meta {
        sb.push_str(&format!("  (literal \"{}\")\n", sbpl_escape(dir)?));
    }

    sb.push_str(")\n\n(allow file-read*\n  (literal \"/\")\n");
    for p in MACOS_SYSTEM_RO {
        sb.push_str(&format!("  (subpath \"{p}\")\n"));
    }
    sb.push_str(&format!("  (subpath \"{ws}\")\n  (subpath \"{tmp}\")\n"));
    for extra in policy.extra_ro_paths.iter().chain(policy.extra_rw_paths.iter()) {
        sb.push_str(&format!("  (subpath \"{}\")\n", sbpl_escape(extra)?));
    }

    sb.push_str(&format!(
        ")\n\n(allow file-write*\n  (literal \"/dev/null\")\n  (subpath \"{ws}\")\n  (subpath \"{tmp}\")\n"
    ));
    for extra in &policy.extra_rw_paths {
        sb.push_str(&format!("  (subpath \"{}\")\n", sbpl_escape(extra)?));
    }
    sb.push_str(")\n\n");

    // Mandatory trust-handoff deny carve-outs placed LAST so they override workspace writes (P09, P10, P28).
    // Why: Denying `(literal "{ws}/.git")` blocks `mv .git .git_bak` while letting `git commit`
    // update `.git/index`; emitting both `subpath` + `literal` blocks both edits inside and renames of each target.
    sb.push_str(&format!("(deny file-write*\n  (literal \"{ws}/.git\")\n"));
    for protected in policy.protected_paths() {
        let esc = sbpl_escape(&protected)?;
        sb.push_str(&format!("  (subpath \"{esc}\")\n  (literal \"{esc}\")\n"));
    }
    sb.push_str(")\n(deny file-link)\n\n"); // Blocks hardlink bypass of read-only files (P07: srt#957).

    // Network denied by default (TCP, UDP, DNS, AF_UNIX — P13, P15, P22).
    if let Some(port) = proxy_port {
        sb.push_str(&format!("(allow network-outbound (remote ip \"localhost:{port}\"))\n"));
    }
    Ok(sb)
}

/// Launches the command inside an in-process macOS Seatbelt sandbox with `libproc` resource limits.
///
/// Args:
///   policy: Validated sandbox [`Policy`] specifying paths, egress allowlist, and limits.
///
/// Returns:
///   Child exit code (`124` on timeout, `137` on limit breach, `126` on Seatbelt init failure).
pub fn run(policy: Policy) -> Result<u8, String> {
    let policy = Arc::new(policy);

    // Bind proxy listener BEFORE `cmd.spawn()` while the parent process is still single-threaded
    // (guarantees strict fork-safety inside `pre_exec`, then spawn the accept thread after fork).
    let pending_proxy = if !policy.allow_hosts.is_empty() {
        let listener = TcpListener::bind("127.0.0.1:0").map_err(|e| format!("proxy bind: {e}"))?;
        let port = listener.local_addr().map_err(|e| format!("proxy addr: {e}"))?.port();
        Some((listener, port))
    } else {
        None
    };

    let proxy_port = pending_proxy.as_ref().map(|(_, p)| *p);
    let proxy_url = proxy_port.map(|p| format!("http://127.0.0.1:{p}"));
    let sbpl = generate_sbpl(&policy, proxy_port)?;
    let sbpl_cstr = CString::new(sbpl.as_bytes()).map_err(|_| "NUL byte in Seatbelt profile".to_string())?;
    let child_limits = ChildLimits::from(policy.as_ref());

    let mut cmd = Command::new(&policy.command[0]);
    cmd.args(&policy.command[1..])
        .current_dir(&policy.workspace)
        .env_clear()
        .envs(build_clean_env(&policy, proxy_url.as_deref()));

    // Inside the forked child (before execvp): detach controlling TTY (P23), apply rlimits,
    // and attach the Seatbelt profile in-process via `sandbox_init()` (fail-closed on any error).
    unsafe {
        cmd.pre_exec(move || {
            // Why: Between `fork()` and `execvp()` only async-signal-safe calls are legal, so we
            // use raw `libc::write(2, ...)` and `libc::_exit(126)` instead of `eprintln!`/`exit`,
            // and bound `TcpListener` above while single-threaded before `spawn()`.
            let _ = libc::setsid();
            apply_child_rlimits(&child_limits)?;
            let mut err_buf: *mut c_char = std::ptr::null_mut();
            let rc = sandbox_init(sbpl_cstr.as_ptr(), 0, &mut err_buf);
            if rc != 0 {
                if !err_buf.is_null() {
                    let msg = std::ffi::CStr::from_ptr(err_buf).to_bytes();
                    let _ = libc::write(2, b"nano-sandbox: sandbox_init failed: ".as_ptr() as *const _, 35);
                    let _ = libc::write(2, msg.as_ptr() as *const _, msg.len());
                    let _ = libc::write(2, b"\n".as_ptr() as *const _, 1);
                    sandbox_free_error(err_buf);
                }
                libc::_exit(126);
            }
            Ok(())
        });
    }

    let child = cmd.spawn().map_err(|e| format!("spawn '{}': {e}", policy.command[0]))?;
    let child_pid = child.id() as libc::pid_t;

    // Now safe to spawn proxy accept thread in parent.
    let _proxy = match pending_proxy {
        Some((listener, port)) => Some(
            ProxyHandle::spawn_on_listener(listener, port, Arc::clone(&policy))
                .map_err(|e| format!("proxy start: {e}"))?,
        ),
        None => None,
    };

    let outcome = wait_with_lifecycle(child_pid, &policy)?;
    drop(child);
    Ok(outcome.into_exit_code())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sbpl_is_deny_default_and_blocks_keychain_launchservices_and_clipboard() {
        let p = Policy {
            workspace: PathBuf::from("/private/tmp/ws"),
            sandbox_tmp: PathBuf::from("/private/tmp/st"),
            extra_ro_paths: vec![],
            extra_rw_paths: vec![],
            allow_hosts: vec![],
            allow_private_net: false,
            pass_env: vec![],
            timeout_secs: None,
            max_procs: None,
            max_mem_mb: None,
            max_fsize_mb: None,
            strict: false,
            command: vec!["/bin/true".into()],
        };
        let sbpl = generate_sbpl(&p, None).unwrap();
        assert!(sbpl.contains("(deny default)") && sbpl.contains("(deny file-link)"));
        assert!(sbpl.contains(".claude") && sbpl.contains(".envrc") && !sbpl.contains("network-outbound"));
        assert!(!sbpl.contains("launchservicesd") && !sbpl.contains("SecurityServer") && !sbpl.contains("pasteboard"));
    }
}
