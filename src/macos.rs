//! Chapter 4: macOS Seatbelt (SBPL) Sandbox Engine.
//!
//! Starts from `(version 1) (deny default)` — NEVER `(allow default)` — and places
//! mandatory deny carve-outs LAST (last matching rule wins; fixes agent-safehouse#213).
//!
//! Defends against: P01/P03/P04 (no $HOME/Keychains/SecurityServer), P05–P07 (workspace-only
//! writes + `(deny file-link)` for srt#957), P09/P10 (protected `.git/hooks`, `.git/config`,
//! `.claude/settings.json` even when absent), P13/P15/P22 (deny-default network + AF_UNIX),
//! P21 (no LaunchServices), P23 (`setsid()` detaches host TTY), P24 (`-f` profile file).

#![cfg(target_os = "macos")]

use std::collections::BTreeSet;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus};
use std::sync::Arc;

use crate::env::build_clean_env;
use crate::policy::{ancestor_dirs, Policy};
use crate::proxy::ProxyHandle;

const MACOS_SYSTEM_RO: &[&str] = &[
    "/System", "/usr/lib", "/usr/share", "/usr/bin", "/bin", "/sbin", "/usr/sbin",
    "/usr/local", "/opt/homebrew", "/Library/Frameworks", "/Library/Developer",
    "/Applications/Xcode.app/Contents/Developer", "/Library/Preferences/Logging",
    "/private/var/select", "/private/var/db/xcode_select_link",
    "/private/var/db/dyld", "/private/var/db/timezone", "/private/etc", "/dev",
];

/// Minimal Mach services needed by dyld/libSystem — excludes SecurityServer & LaunchServices (P03, P21).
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
    for p in MACOS_SYSTEM_RO.iter().map(Path::new)
        .chain([policy.workspace.as_path(), policy.sandbox_tmp.as_path()])
        .chain(policy.extra_ro_paths.iter().map(PathBuf::as_path))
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
    for extra in &policy.extra_ro_paths {
        sb.push_str(&format!("  (subpath \"{}\")\n", sbpl_escape(extra)?));
    }

    sb.push_str(&format!(")\n\n(allow file-write*\n  (literal \"/dev/null\")\n  (subpath \"{ws}\")\n  (subpath \"{tmp}\")\n)\n\n"));

    // Mandatory trust-handoff deny carve-outs placed LAST so they override workspace writes (P09, P10).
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

pub fn run(policy: Policy) -> Result<ExitStatus, String> {
    let policy = Arc::new(policy);
    let proxy = if !policy.allow_hosts.is_empty() {
        Some(ProxyHandle::start_loopback(Arc::clone(&policy)).map_err(|e| format!("proxy start: {e}"))?)
    } else {
        None
    };
    let proxy_port = proxy.as_ref().map(|p| p.port);
    let proxy_url = proxy_port.map(|p| format!("http://127.0.0.1:{p}"));
    let sbpl = generate_sbpl(&policy, proxy_port)?;

    // Fast path: pass compact SBPL inline via `-p` (skips temp-file create/write/unlink on APFS).
    // Automatically falls back to a parent-owned `0600` `-f` file for large policies (> 32 KiB, P24).
    let mut profile_file: Option<PathBuf> = None;
    let mut cmd = Command::new("/usr/bin/sandbox-exec");
    if sbpl.len() <= 32 * 1024 {
        cmd.arg("-p").arg(&sbpl);
    } else {
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let p = std::env::temp_dir().join(format!("nano-sandbox-{}-{nonce}.sb", std::process::id()));
        OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(&p)
            .and_then(|mut f| f.write_all(sbpl.as_bytes()))
            .map_err(|e| format!("write Seatbelt profile: {e}"))?;
        cmd.arg("-f").arg(&p);
        profile_file = Some(p);
    }
    cmd.arg("--")
        .args(&policy.command)
        .current_dir(&policy.workspace)
        .env_clear()
        .envs(build_clean_env(&policy, proxy_url.as_deref()));

    // Detach controlling host TTY pre-exec so TIOCSTI cannot inject into parent shell (P23).
    unsafe {
        cmd.pre_exec(|| {
            let _ = libc::setsid();
            Ok(())
        });
    }

    let status = cmd.status().map_err(|e| format!("launch sandbox-exec: {e}"));
    if let Some(p) = profile_file {
        let _ = fs::remove_file(p);
    }
    drop(proxy);
    status
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sbpl_is_deny_default_and_blocks_keychain_and_launchservices() {
        let p = Policy {
            workspace: PathBuf::from("/private/tmp/ws"),
            sandbox_tmp: PathBuf::from("/private/tmp/st"),
            extra_ro_paths: vec![],
            allow_hosts: vec![],
            allow_private_net: false,
            pass_env: vec![],
            require_namespaces: false,
            command: vec!["/bin/true".into()],
        };
        let sbpl = generate_sbpl(&p, None).unwrap();
        assert!(sbpl.contains("(deny default)") && sbpl.contains("(deny file-link)"));
        assert!(sbpl.contains(".claude") && !sbpl.contains("network-outbound"));
        assert!(!sbpl.contains("launchservicesd") && !sbpl.contains("SecurityServer"));
    }
}
