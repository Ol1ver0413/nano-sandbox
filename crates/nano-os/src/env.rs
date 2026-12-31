//! Chapter 2: Allowlist-Only Environment Scrubber (Linux, macOS, Windows).
//!
//! Defends against:
//! - P02: Inherited parent secrets (`OPENAI_API_KEY`, `AWS_SECRET_ACCESS_KEY`,
//!   `JAVA_TOOL_OPTIONS` overwrite bug in srt#943) never enter the child.
//! - P11: Strips shell pre-exec hooks (`BASH_ENV`, `ENV`, `ZDOTDIR`) and dynamic
//!   linker injection (`LD_PRELOAD`, `DYLD_INSERT_LIBRARIES`) (srt#934).
//! - P12: Replaces `PATH` with an immutable system-only path (srt#933).
//! - P24: Strips nested-sandbox marker vars (`SANDBOX_RUNTIME`, etc.) (srt#945).
//! - P32: Redirects `HOME`/`USERPROFILE` to isolated `sandbox_tmp` and sets
//!   `GIT_TERMINAL_PROMPT=0` so git cannot read host `~/.git-credentials`.

use std::collections::BTreeMap;
use std::env;

use crate::policy::Policy;

/// Safe immutable default `PATH` containing only root-owned system binary dirs.
/// User-writable dirs like `~/.local/bin` or `~/.nvm` are intentionally excluded (P12).
#[cfg(target_os = "macos")]
const SAFE_PATH: &str = "/opt/homebrew/bin:/usr/local/bin:/Library/Developer/CommandLineTools/usr/bin:/Applications/Xcode.app/Contents/Developer/usr/bin:/usr/bin:/bin:/usr/sbin:/sbin";

#[cfg(all(unix, not(target_os = "macos")))]
const SAFE_PATH: &str = "/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin";

/// Variables that are NEVER passed through even if requested via `--env`
/// because they hijack execution before or inside the sandboxed process.
const FORBIDDEN_PASSTHROUGH: &[&str] = &[
    "BASH_ENV",
    "ENV",
    "ZDOTDIR",
    "LD_PRELOAD",
    "LD_LIBRARY_PATH",
    "DYLD_INSERT_LIBRARIES",
    "DYLD_LIBRARY_PATH",
    "DYLD_FRAMEWORK_PATH",
    "JAVA_TOOL_OPTIONS",
    "NODE_OPTIONS",
    "PYTHONSTARTUP",
    "PERL5OPT",
    "RUBYOPT",
    "GIT_ASKPASS",
    "SSH_ASKPASS",
    "GIT_SSH_COMMAND",
    "SANDBOX_RUNTIME",
    "NANO_SANDBOX_ACTIVE",
    "COMSPEC",
];

#[cfg(windows)]
fn build_safe_windows_path(system_root: &str) -> String {
    let user_profile = env::var("USERPROFILE").unwrap_or_default().to_ascii_lowercase();
    let mut dirs = vec![
        format!(r"{system_root}\System32"),
        system_root.to_string(),
        format!(r"{system_root}\System32\Wbem"),
        format!(r"{system_root}\System32\WindowsPowerShell\v1.0"),
    ];
    // Keep only non-user system tool directories (e.g. Program Files, hostedtoolcache) so
    // `git` and `python` work out of the box while blocking user-profile PATH hijacks (P12).
    if let Ok(host_path) = env::var("PATH") {
        for entry in host_path.split(';').filter(|s| !s.is_empty()) {
            let lower = entry.to_ascii_lowercase();
            if (!user_profile.is_empty() && lower.starts_with(&user_profile))
                || lower.contains(r"\users\")
                || lower.contains(r"\appdata\")
                || lower.contains(r"\temp")
            {
                continue;
            }
            if (lower.starts_with(r"c:\program files")
                || lower.starts_with(r"c:\hostedtoolcache")
                || lower.starts_with(r"c:\windows"))
                && !dirs.iter().any(|d| d.eq_ignore_ascii_case(entry))
            {
                dirs.push(entry.to_string());
            }
        }
    }
    dirs.join(";")
}

/// Construct a clean, deterministic environment map for the sandboxed child.
pub fn build_clean_env(policy: &Policy, proxy_url: Option<&str>) -> BTreeMap<String, String> {
    let mut clean = BTreeMap::new();
    let tmp_str = policy.sandbox_tmp.to_string_lossy().into_owned();
    let ceiling = policy
        .workspace
        .parent()
        .unwrap_or(&policy.workspace)
        .to_string_lossy()
        .into_owned();

    #[cfg(unix)]
    {
        clean.insert("PATH".into(), SAFE_PATH.into());
        clean.insert("HOME".into(), tmp_str.clone());
        clean.insert("TMPDIR".into(), tmp_str);
        clean.insert("TERM".into(), "xterm-256color".into());
        clean.insert("LANG".into(), "C.UTF-8".into());
        clean.insert("LC_ALL".into(), "C.UTF-8".into());
    }

    #[cfg(windows)]
    {
        let system_root = env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
        let system_drive = env::var("SystemDrive").unwrap_or_else(|_| "C:".into());
        clean.insert("SystemRoot".into(), system_root.clone());
        clean.insert("WINDIR".into(), system_root.clone());
        clean.insert("SystemDrive".into(), system_drive);
        clean.insert("ComSpec".into(), format!(r"{system_root}\System32\cmd.exe"));
        clean.insert("PATHEXT".into(), ".COM;.EXE;.BAT;.CMD".into());
        clean.insert("PATH".into(), build_safe_windows_path(&system_root));
        clean.insert("USERPROFILE".into(), tmp_str.clone());
        clean.insert("HOME".into(), tmp_str.clone());
        clean.insert("TEMP".into(), tmp_str.clone());
        clean.insert("TMP".into(), tmp_str.clone());
        clean.insert("LOCALAPPDATA".into(), tmp_str.clone());
        clean.insert("APPDATA".into(), tmp_str);
        // Allow `git status` inside AppContainer where workspace is owned by the host user SID.
        clean.insert("GIT_CONFIG_COUNT".into(), "1".into());
        clean.insert("GIT_CONFIG_KEY_0".into(), "safe.directory".into());
        clean.insert("GIT_CONFIG_VALUE_0".into(), "*".into());
    }

    // Why: `GIT_CEILING_DIRECTORIES` stops git from ascending into or above the ceiling dir;
    // pointing at `workspace.parent()` lets subdirs find `workspace/.git` while blocking parent
    // host repo discovery (and Landlock/Seatbelt `EACCES` errors). Also disable host `/etc/gitconfig`
    // and credential prompts (P08, P32).
    clean.insert("GIT_CEILING_DIRECTORIES".into(), ceiling);
    clean.insert("GIT_CONFIG_NOSYSTEM".into(), "1".into());
    clean.insert("GIT_TERMINAL_PROMPT".into(), "0".into());

    if let Some(url) = proxy_url {
        // Why: Set both upper/lowercase proxy vars because `curl`, Go `net/http`, and Python
        // `urllib` disagree on case precedence (e.g. `curl` prefers lowercase `http_proxy`),
        // and explicitly clear `NO_PROXY` so clients never bypass the allowlist proxy.
        clean.insert("HTTP_PROXY".into(), url.into());
        clean.insert("HTTPS_PROXY".into(), url.into());
        clean.insert("ALL_PROXY".into(), url.into());
        clean.insert("http_proxy".into(), url.into());
        clean.insert("https_proxy".into(), url.into());
        clean.insert("all_proxy".into(), url.into());
        clean.insert("NO_PROXY".into(), "".into());
    }

    // Explicit opt-in passthrough (`--env KEY`), still rejecting forbidden hijacks.
    for key in &policy.pass_env {
        if FORBIDDEN_PASSTHROUGH.iter().any(|bad| bad.eq_ignore_ascii_case(key)) {
            continue;
        }
        if let Ok(val) = env::var(key) {
            clean.insert(key.clone(), val);
        }
    }

    clean
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn p02_p11_scrubs_secrets_and_injection_vars() {
        env::set_var("CANARY_SECRET_TOKEN", "top-secret-123");
        env::set_var("BASH_ENV", "/tmp/evil.sh");
        env::set_var("JAVA_TOOL_OPTIONS", "-javaagent:/tmp/evil.jar");

        let policy = Policy {
            workspace: PathBuf::from("/tmp"),
            sandbox_tmp: PathBuf::from("/tmp/ns-tmp"),
            extra_ro_paths: vec![],
            extra_rw_paths: vec![],
            allow_hosts: vec![],
            allow_private_net: false,
            pass_env: vec!["BASH_ENV".into(), "JAVA_TOOL_OPTIONS".into()],
            timeout_secs: None,
            max_procs: None,
            max_mem_mb: None,
            max_fsize_mb: None,
            strict: false,
            command: vec!["true".into()],
        };
        let env_map = build_clean_env(&policy, None);
        assert!(!env_map.contains_key("CANARY_SECRET_TOKEN"));
        assert!(!env_map.contains_key("BASH_ENV"));
        assert!(!env_map.contains_key("JAVA_TOOL_OPTIONS"));
        assert_eq!(env_map.get("HOME").map(String::as_str), Some("/tmp/ns-tmp"));
    }
}
