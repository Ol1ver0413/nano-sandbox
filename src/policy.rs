//! Chapter 1: Policy, Canonicalization & Trust-Handoff Protection.
//!
//! Defends against:
//! - P01/P05/P06: Canonical workspace boundary (never lexical).
//! - P08: Never follows untrusted workspace `.git` `gitdir:` pointers.
//! - P09/P10: Mandatory read-only/non-writable trust-handoff carve-outs.
//! - P13/P15/P16: Fail-closed host allowlist with strict canonicalization.

use std::fs;
use std::path::PathBuf;

/// Workspace paths that host tools execute unsandboxed later (P09: agent-safehouse#206,
/// nono GHSA-222m; P10: CVE-2026-25725, srt#961). Always protected from agent writes.
pub const PROTECTED_WORKSPACE_SUBPATHS: &[&str] = &[
    ".git/hooks",
    ".git/config",
    ".claude/settings.json",
    ".claude/settings.local.json",
    ".cursor/mcp.json",
    ".vscode/tasks.json",
    ".vscode/settings.json",
];

#[derive(Debug, Clone)]
pub struct Policy {
    pub workspace: PathBuf,
    pub sandbox_tmp: PathBuf,
    pub extra_ro_paths: Vec<PathBuf>,
    pub allow_hosts: Vec<String>,
    pub allow_private_net: bool,
    pub pass_env: Vec<String>,
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub require_namespaces: bool,
    pub command: Vec<String>,
}

impl Policy {
    /// Validate and canonicalize all paths and allowed hostnames fail-closed.
    pub fn validate(&mut self) -> Result<(), String> {
        if self.command.is_empty() {
            return Err("no command specified (usage: nano-sandbox [opts] -- <cmd> [args...])".into());
        }
        // Resolve symlinks via OS kernel (e.g. macOS /var -> /private/var).
        // Intentionally NEVER parses `.git` files (defeats P08 `gitdir:` traversal).
        self.workspace = fs::canonicalize(&self.workspace)
            .map_err(|e| format!("cannot canonicalize workspace '{}': {e}", self.workspace.display()))?;
        if !self.workspace.is_dir() {
            return Err(format!("workspace '{}' is not a directory", self.workspace.display()));
        }
        self.sandbox_tmp = fs::canonicalize(&self.sandbox_tmp)
            .map_err(|e| format!("cannot canonicalize sandbox_tmp '{}': {e}", self.sandbox_tmp.display()))?;
        self.extra_ro_paths = self
            .extra_ro_paths
            .iter()
            .map(|p| fs::canonicalize(p).map_err(|e| format!("cannot canonicalize --ro '{}': {e}", p.display())))
            .collect::<Result<Vec<_>, _>>()?;
        self.allow_hosts = self
            .allow_hosts
            .iter()
            .map(|h| normalize_allowlist_entry(h))
            .collect::<Result<Vec<_>, _>>()?;
        Ok(())
    }

    pub fn protected_paths(&self) -> Vec<PathBuf> {
        PROTECTED_WORKSPACE_SUBPATHS.iter().map(|rel| self.workspace.join(rel)).collect()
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
                host.len() > suffix.len() + 1
                    && host.ends_with(suffix)
                    && host.as_bytes()[host.len() - suffix.len() - 1] == b'.'
            }
            None => host == *pattern,
        })
    }
}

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

#[cfg(target_os = "macos")]
pub fn ancestor_dirs(path: &std::path::Path) -> Vec<PathBuf> {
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
            allow_hosts: allow.iter().map(|s| normalize_allowlist_entry(s).unwrap()).collect(),
            allow_private_net: false,
            pass_env: vec![],
            require_namespaces: false,
            command: vec!["true".into()],
        }
    }

    #[test]
    fn p13_p16_allowlist_and_canonicalization() {
        assert!(!mk(&[]).is_host_allowed("example.com"));
        let p = mk(&["allowed.com", "*.sub.allowed.com"]);
        assert!(p.is_host_allowed("ALLOWED.COM") && p.is_host_allowed("api.sub.allowed.com"));
        for bad in ["attacker.com\0.allowed.com", "allowed.com.", "allowed..com", ".allowed.com", "evil-allowed.com", "sub.allowed.com"] {
            assert!(!p.is_host_allowed(bad), "should reject {bad:?}");
        }
        for bad_ip in ["2130706433", "0x7f000001", "0177.0.0.1"] {
            assert!(normalize_request_host(bad_ip).is_err());
        }
    }
}
