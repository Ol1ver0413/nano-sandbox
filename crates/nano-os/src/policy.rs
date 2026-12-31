//! Chapter 1: Policy, Canonicalization & Trust-Handoff Protection.
//!
//! ```text
//!   CLI args ─▶ Policy::validate() ─▶ canonical workspace + protected_paths()
//!                                       ├─▶ macos.rs / linux.rs / windows.rs (kernel FS walls)
//!                                       └─▶ proxy.rs (pre-DNS domain allowlist)
//! ```
//!
//! `Policy` itself is pure data — it does not enforce isolation in userspace; the
//! native OS engines translate it into kernel rules (Seatbelt / Landlock / AppContainer).
//! Probe IDs (`P01`–`P28`) map directly to `catalog/VULNERABILITY_CATALOG.md`:
//! - P01/P05/P06: Canonical workspace boundary (never lexical string matching).
//! - P08: Never parses untrusted `.git` `gitdir:` redirect files (worktree/submodule pointers).
//! - P09/P10/P28: Mandatory read-only/non-writable trust-handoff carve-outs.
//! - P13/P15/P16: Fail-closed host allowlist with strict canonicalization.

use std::fs;
use std::path::{Path, PathBuf};

/// Workspace subdirectories that host tools execute unsandboxed later (P09: agent-safehouse#206,
/// nono GHSA-222m; P10/P28: CVE-2026-25725, srt#961). Protecting whole directories
/// (`.claude`, `.cursor`, `.vscode`) also defeats `mv .claude .claude_bak` rename-swap attacks.
pub const PROTECTED_WORKSPACE_DIRS: &[&str] = &[
    ".git/hooks",
    ".claude",
    ".cursor",
    ".vscode",
];

/// Workspace files that host tools interpret unsandboxed later (`.git/config`, `.envrc`).
pub const PROTECTED_WORKSPACE_FILES: &[&str] = &[
    ".git/config",
    ".envrc",
];

#[derive(Debug, Clone)]
pub struct Policy {
    pub workspace: PathBuf,
    pub sandbox_tmp: PathBuf,
    pub extra_ro_paths: Vec<PathBuf>,
    pub extra_rw_paths: Vec<PathBuf>,
    pub allow_hosts: Vec<String>,
    pub allow_private_net: bool,
    pub pass_env: Vec<String>,
    pub timeout_secs: Option<u64>,
    pub max_procs: Option<u64>,
    pub max_mem_mb: Option<u64>,
    pub max_fsize_mb: Option<u64>,
    /// Linux-only: fail closed instead of falling back to Landlock-only when
    /// unprivileged user namespaces are disabled by host AppArmor/sysctl.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub strict: bool,
    pub command: Vec<String>,
}

/// Canonicalize a path via the OS kernel. On Windows, strip the `\\?\` extended prefix for
/// standard drive paths so child tools (`cmd`, `git`, `python`) and Win32 ACL APIs stay uniform.
pub fn canonicalize_clean(path: &Path) -> Result<PathBuf, String> {
    let canon = fs::canonicalize(path)
        .map_err(|e| format!("cannot canonicalize '{}': {e}", path.display()))?;
    #[cfg(windows)]
    {
        if let Some(s) = canon.to_str() {
            if let Some(stripped) = s.strip_prefix(r"\\?\") {
                if !stripped.starts_with(r"UNC\") {
                    return Ok(PathBuf::from(stripped));
                }
            }
        }
    }
    Ok(canon)
}

impl Policy {
    /// Validate and canonicalize all paths, limits, and allowed hostnames fail-closed.
    pub fn validate(&mut self) -> Result<(), String> {
        if self.command.is_empty() {
            return Err("no command specified (usage: nano-sandbox [opts] -- <cmd> [args...])".into());
        }
        if self.timeout_secs == Some(0) {
            return Err("--timeout must be >= 1 second".into());
        }
        if self.max_procs == Some(0) {
            return Err("--max-procs must be >= 1".into());
        }
        if self.max_mem_mb == Some(0) {
            return Err("--max-mem-mb must be >= 1".into());
        }
        if self.max_fsize_mb == Some(0) {
            return Err("--max-fsize-mb must be >= 1".into());
        }

        // Resolve symlinks via OS kernel (e.g. macOS /var -> /private/var).
        // Intentionally NEVER parses `.git` files (defeats P08 `gitdir:` traversal).
        self.workspace = canonicalize_clean(&self.workspace)?;
        if !self.workspace.is_dir() {
            return Err(format!("workspace '{}' is not a directory", self.workspace.display()));
        }
        self.sandbox_tmp = canonicalize_clean(&self.sandbox_tmp)?;
        self.extra_ro_paths = self
            .extra_ro_paths
            .iter()
            .map(|p| canonicalize_clean(p))
            .collect::<Result<Vec<_>, _>>()?;
        self.extra_rw_paths = self
            .extra_rw_paths
            .iter()
            .map(|p| canonicalize_clean(p))
            .collect::<Result<Vec<_>, _>>()?;
        self.allow_hosts = self
            .allow_hosts
            .iter()
            .map(|h| normalize_allowlist_entry(h))
            .collect::<Result<Vec<_>, _>>()?;
        Ok(())
    }

    /// Returns canonical workspace subdirectories protected from sandbox writes.
    ///
    /// Returns:
    ///   Absolute paths for every entry in [`PROTECTED_WORKSPACE_DIRS`].
    pub fn protected_dirs(&self) -> Vec<PathBuf> {
        PROTECTED_WORKSPACE_DIRS.iter().map(|rel| join_rel(&self.workspace, rel)).collect()
    }

    /// Returns canonical workspace files protected from sandbox writes.
    ///
    /// Returns:
    ///   Absolute paths for every entry in [`PROTECTED_WORKSPACE_FILES`].
    pub fn protected_files(&self) -> Vec<PathBuf> {
        PROTECTED_WORKSPACE_FILES.iter().map(|rel| join_rel(&self.workspace, rel)).collect()
    }

    /// Returns all workspace paths (directories then files) carved out as read-only.
    ///
    /// Returns:
    ///   Combined list of [`Self::protected_dirs`] and [`Self::protected_files`].
    pub fn protected_paths(&self) -> Vec<PathBuf> {
        let mut out = self.protected_dirs();
        out.extend(self.protected_files());
        out
    }

    /// Empty `allow_hosts` ALWAYS returns `false` (P13: fixes CVE-2025-66479 fail-open).
    pub fn is_host_allowed(&self, raw_host: &str) -> bool {
        if self.allow_hosts.is_empty() {
            return false;
        }
        let Ok(host) = normalize_request_host(raw_host) else {
            return false;
        };
        self.allow_hosts.iter().any(|pattern| match pattern.strip_prefix("*.") {
            Some(suffix) => {
                // Why: Checking a literal `.` boundary prevents `evil-allowed.com` and bare
                // `allowed.com` from matching `*.allowed.com` without allocating a `.suffix` string.
                host.len() > suffix.len() + 1
                    && host.ends_with(suffix)
                    && host.as_bytes()[host.len() - suffix.len() - 1] == b'.'
            }
            None => host == *pattern,
        })
    }
}

fn join_rel(base: &Path, rel: &str) -> PathBuf {
    let mut p = base.to_path_buf();
    for part in rel.split('/') {
        p.push(part);
    }
    p
}

/// Validates and normalizes an `--allow-host` pattern (exact host or `*.domain` wildcard).
///
/// Args:
///   raw: Raw hostname or wildcard pattern from CLI configuration.
///
/// Returns:
///   Lowercased canonical allowlist entry, or an error if malformed or wildcarding an IP literal.
pub fn normalize_allowlist_entry(raw: &str) -> Result<String, String> {
    if let Some(rest) = raw.strip_prefix("*.") {
        let norm = normalize_request_host(rest)?;
        if norm.parse::<std::net::IpAddr>().is_ok() {
            return Err(format!("wildcard not permitted on IP literal '{raw}'"));
        }
        Ok(format!("*.{norm}"))
    } else {
        normalize_request_host(raw)
    }
}

/// Strictly canonicalize a host BEFORE any DNS query (P15, P16): rejects NUL/control bytes,
/// leading/trailing/double dots, non-ASCII, and obfuscated numeric IPs (`0x7f000001`, `2130706433`).
pub fn normalize_request_host(raw: &str) -> Result<String, String> {
    if raw.is_empty() || raw.len() > 253 || raw.bytes().any(|b| b <= 0x20 || b >= 0x7f) {
        return Err("invalid host length or control/NUL/non-ASCII byte".into());
    }
    let trimmed = raw.strip_prefix('[').and_then(|s| s.strip_suffix(']')).unwrap_or(raw);
    if let Ok(ip) = trimmed.parse::<std::net::IpAddr>() {
        return Ok(ip.to_string());
    }
    let lower = raw.to_ascii_lowercase();
    if lower.starts_with('.') || lower.ends_with('.') || lower.contains("..") {
        return Err("host has leading, trailing, or consecutive dots".into());
    }
    let labels: Vec<&str> = lower.split('.').collect();
    // Why: Legacy BSD `inet_aton` forms (`2130706433`, `0x7f000001`, `0177.0.0.1`) slip past
    // `IpAddr::parse()` yet OS `getaddrinfo()` still resolves them to `127.0.0.1`.
    let numeric_like = labels.iter().all(|l| {
        !l.is_empty()
            && ((l.starts_with("0x") && l[2..].bytes().all(|b| b.is_ascii_hexdigit()))
                || l.bytes().all(|b| b.is_ascii_digit()))
    });
    if numeric_like {
        return Err("obfuscated numeric IP host rejected".into());
    }
    for l in &labels {
        if l.is_empty()
            || l.len() > 63
            || l.starts_with('-')
            || l.ends_with('-')
            || !l.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return Err("invalid DNS label".into());
        }
    }
    Ok(lower)
}

/// Returns ancestor directories of `path` (from immediate parent up to `/`).
/// macOS Seatbelt `(deny default)` requires `file-read-metadata` (`stat`) on every
/// parent directory leading to `--workspace` so tools like `git` can resolve `cwd`.
#[cfg(target_os = "macos")]
pub fn ancestor_dirs(path: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut cur = path.parent();
    while let Some(p) = cur {
        out.push(p.to_path_buf());
        cur = p.parent();
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk(allow: &[&str]) -> Policy {
        Policy {
            workspace: PathBuf::from("/tmp"),
            sandbox_tmp: PathBuf::from("/tmp"),
            extra_ro_paths: vec![],
            extra_rw_paths: vec![],
            allow_hosts: allow.iter().map(|s| normalize_allowlist_entry(s).unwrap()).collect(),
            allow_private_net: false,
            pass_env: vec![],
            timeout_secs: None,
            max_procs: None,
            max_mem_mb: None,
            max_fsize_mb: None,
            strict: false,
            command: vec!["true".into()],
        }
    }

    #[test]
    fn p13_p16_allowlist_and_canonicalization() {
        assert!(!mk(&[]).is_host_allowed("example.com"));
        let p = mk(&["allowed.com", "*.sub.allowed.com"]);
        assert!(p.is_host_allowed("ALLOWED.COM") && p.is_host_allowed("api.sub.allowed.com"));
        for bad in [
            "attacker.com\0.allowed.com",
            "allowed.com.",
            "allowed..com",
            ".allowed.com",
            "evil-allowed.com",
            "sub.allowed.com",
        ] {
            assert!(!p.is_host_allowed(bad), "should reject {bad:?}");
        }
        for bad_ip in ["2130706433", "0x7f000001", "0177.0.0.1"] {
            assert!(normalize_request_host(bad_ip).is_err());
        }
    }
}
