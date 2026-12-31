//! Chapter 5: Linux Landlock + Architecture-Checked Seccomp-BPF + Namespace Engine.
//!
//! Pure `libc` raw syscalls — zero heavy crates, zero `SECCOMP_RET_USER_NOTIF` TOCTOU races.
//! UAPI wire structs, constants, and `SCM_RIGHTS` IPC live in [`crate::linux_uapi`].
//!
//! ```text
//!   Host Parent ───fork───▶ Child Sandbox Setup ───execvpe───▶ Agent Process
//!     │                       ├─ 1. PDEATHSIG + setsid (process-group leader)
//!     │◀─ SCM_RIGHTS fd ──────├─ 2. unshare(USER|MOUNT|NET) + RO binds (P09/P10) + lo up
//!     ├─ spawn ProxyHandle    ├─ 3. chdir + setrlimit + NO_NEW_PRIVS + Landlock LSM (v1–v6)
//!     └─ wait_with_lifecycle  ├─ 4. Seccomp-BPF (native arch P18, io_uring P19, TIOCSTI P23)
//!                             └─ 5. /proc/self/status check (NoNewPrivs=1, Seccomp=2, P24)
//! ```
//!
//! When networking is enabled (`--allow-host`), the child creates an isolated `CLONE_NEWNET`
//! (only `lo`, zero external routes) and transfers a loopback `TcpListener` to the host proxy
//! via `SCM_RIGHTS` — eliminating same-port direct-IP bypass without TOCTOU (P14: nono GHSA-6hww).
//! If unprivileged userns is disabled on the host, emits a warning (or aborts under `--strict`).

#![cfg(target_os = "linux")]

use std::ffi::CString;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::net::TcpListener;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::io::{AsRawFd, RawFd};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use crate::env::build_clean_env;
use crate::limits::{apply_child_rlimits, wait_with_lifecycle, ChildLimits};
use crate::linux_uapi::{
    bring_up_lo, jump, read_u16, recv_handshake, send_handshake, stmt, write_fd, LandlockAttr,
    LandlockPathAttr, SockFilter, SockFprog, BPF_ALU_AND_K, BPF_JMP_JEQ_K, BPF_LD_W_ABS,
    BPF_RET_K, FS_ALL_V1, FS_EXEC, FS_READ, FS_REFER, FS_RO, FS_RW_V1, FS_TRUNC, FS_WRITE,
    LANDLOCK_SCOPE_ALL, LL_RULE_PATH, LL_VERSION, NATIVE_ARCH, RET_ALLOW, RET_EPERM, RET_KILL,
    SECCOMP_DATA_ARCH, SECCOMP_DATA_ARG0, SECCOMP_DATA_ARG1, SECCOMP_DATA_NR, TIOCLINUX, TIOCSTI,
};
use crate::policy::Policy;
use crate::proxy::ProxyHandle;

const LINUX_SYSTEM_RO: &[&str] = &[
    "/usr", "/bin", "/sbin", "/lib", "/lib64", "/etc/ld.so.cache", "/etc/ld.so.conf",
    "/etc/ld.so.conf.d", "/etc/alternatives", "/etc/ssl", "/etc/ca-certificates", "/etc/hosts",
    "/etc/nsswitch.conf", "/etc/passwd", "/etc/group", "/etc/localtime", "/dev/null", "/dev/zero",
    "/dev/urandom", "/dev/random", "/proc/self",
];

/// Launches the command inside Linux namespaces, Landlock LSM, and Seccomp-BPF.
///
/// Args:
///   policy: Validated sandbox [`Policy`] specifying paths, egress allowlist, and limits.
///
/// Returns:
///   Child exit code (`124` on timeout, `137` on limit breach, `126`/`127` on exec abort).
pub fn run(policy: Policy) -> Result<u8, String> {
    let policy = Arc::new(policy);
    let _stubs = StubGuard::prepare(&policy);
    let want_net = !policy.allow_hosts.is_empty();
    let parent_pid = unsafe { libc::getpid() };
    let (uid, gid) = unsafe { (libc::getuid(), libc::getgid()) };

    let mut sv = [-1i32; 2];
    if unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0, sv.as_mut_ptr()) } != 0 {
        return Err(format!("socketpair: {}", io::Error::last_os_error()));
    }
    // Why: Fork while the parent is still single-threaded so no foreign mutexes can deadlock in the child.
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        unsafe { libc::close(sv[0]); libc::close(sv[1]); }
        return Err(format!("fork: {}", io::Error::last_os_error()));
    }
    if pid == 0 {
        unsafe { libc::close(sv[0]) };
        child_exec(&policy, parent_pid, uid, gid, want_net, sv[1]);
    }

    unsafe { libc::close(sv[1]) };
    let mut _proxy: Option<ProxyHandle> = None;
    if want_net {
        let port = match recv_handshake(sv[0]) {
            Ok((1, Some((listener, port)))) => {
                _proxy = Some(ProxyHandle::spawn_on_listener(listener, port, Arc::clone(&policy)).map_err(|e| e.to_string())?);
                port
            }
            Ok((2, None)) => {
                let h = ProxyHandle::start_loopback(Arc::clone(&policy)).map_err(|e| e.to_string())?;
                let p = h.port;
                _proxy = Some(h);
                p
            }
            Ok((m, _)) => {
                unsafe { libc::close(sv[0]) };
                let _ = wait_with_lifecycle(pid, &policy);
                return Err(format!("unexpected net handshake mode {m}"));
            }
            Err(e) => {
                unsafe { libc::close(sv[0]) };
                let _ = wait_with_lifecycle(pid, &policy);
                return Err(format!("child sandbox setup aborted: {e}"));
            }
        };
        let _ = write_fd(sv[0], &port.to_be_bytes());
    }
    unsafe { libc::close(sv[0]) };

    Ok(wait_with_lifecycle(pid, &policy)?.into_exit_code())
}

/// Applies all five isolation layers in the forked child before calling `execvpe`.
fn child_exec(
    policy: &Policy,
    parent_pid: libc::pid_t,
    uid: libc::uid_t,
    gid: libc::gid_t,
    want_net: bool,
    sock: RawFd,
) -> ! {
    let fail = |msg: &str| -> ! {
        let _ = writeln!(io::stderr(), "nano-sandbox: fail-closed abort: {msg}");
        unsafe { libc::_exit(126) };
    };

    // Ensure child dies immediately if parent dies unexpectedly (closes orphan race, P27).
    unsafe {
        libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0);
        // Why: Closes the race where the parent died after `fork()` but before `PR_SET_PDEATHSIG`.
        if libc::getppid() != parent_pid {
            libc::_exit(126);
        }
        libc::setsid(); // Detach controlling TTY (P23) and start new process group.
    }

    let ns_flags = libc::CLONE_NEWUSER | libc::CLONE_NEWNS | if want_net { libc::CLONE_NEWNET } else { 0 };
    let have_ns = setup_namespaces(ns_flags, uid, gid, policy).unwrap_or_else(|e| {
        if policy.strict {
            fail(&format!("required namespaces unavailable (--strict): {e}"));
        }
        let _ = writeln!(
            io::stderr(),
            "nano-sandbox: warning: unprivileged userns unavailable ({e}); running with Landlock+Seccomp only (pass --strict to abort)"
        );
        false
    });

    let proxy_url = if want_net {
        let port = if have_ns {
            if let Err(e) = bring_up_lo() {
                fail(&format!("bring_up_lo: {e}"));
            }
            let listener = TcpListener::bind("127.0.0.1:0").unwrap_or_else(|e| fail(&format!("bind: {e}")));
            let p = listener.local_addr().unwrap_or_else(|e| fail(&e.to_string())).port();
            if let Err(e) = send_handshake(sock, 1, Some((listener.as_raw_fd(), p))) {
                fail(&format!("SCM_RIGHTS handoff: {e}"));
            }
            drop(listener);
            read_u16(sock).unwrap_or_else(|e| fail(&format!("proxy ack: {e}")))
        } else {
            if let Err(e) = send_handshake(sock, 2, None) {
                fail(&format!("proxy fallback: {e}"));
            }
            read_u16(sock).unwrap_or_else(|e| fail(&format!("proxy ack: {e}")))
        };
        Some(format!("http://127.0.0.1:{port}"))
    } else {
        None
    };
    unsafe { libc::close(sock) };

    if let Err(e) = std::env::set_current_dir(&policy.workspace) {
        fail(&format!("chdir: {e}"));
    }
    if let Err(e) = apply_child_rlimits(&ChildLimits::from(policy)) {
        fail(&format!("setrlimit: {e}"));
    }
    if unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } != 0 {
        fail(&format!("PR_SET_NO_NEW_PRIVS: {}", io::Error::last_os_error()));
    }
    if let Err(e) = apply_landlock(policy) {
        fail(&format!("Landlock: {e}"));
    }
    if let Err(e) = apply_seccomp(want_net) {
        fail(&format!("seccomp-BPF: {e}"));
    }
    if let Err(e) = verify_status() {
        fail(&format!("self-check: {e}"));
    }

    let clean_env = build_clean_env(policy, proxy_url.as_deref());
    let c_args: Vec<CString> = policy.command.iter().map(|s| CString::new(s.as_bytes()).unwrap_or_else(|_| fail("NUL arg"))).collect();
    let mut argv: Vec<*const libc::c_char> = c_args.iter().map(|s| s.as_ptr()).collect();
    argv.push(std::ptr::null());
    let c_envs: Vec<CString> = clean_env.iter().map(|(k, v)| CString::new(format!("{k}={v}").as_bytes()).unwrap_or_else(|_| fail("NUL env"))).collect();
    let mut envp: Vec<*const libc::c_char> = c_envs.iter().map(|s| s.as_ptr()).collect();
    envp.push(std::ptr::null());

    unsafe { libc::execvpe(c_args[0].as_ptr(), argv.as_ptr(), envp.as_ptr()) };
    let _ = writeln!(io::stderr(), "nano-sandbox: exec '{}': {}", policy.command[0], io::Error::last_os_error());
    unsafe { libc::_exit(127) };
}

/// Creates unprivileged user/mount/(net) namespaces and RO-binds protected workspace paths.
fn setup_namespaces(flags: libc::c_int, uid: libc::uid_t, gid: libc::gid_t, policy: &Policy) -> Result<bool, String> {
    if unsafe { libc::unshare(flags) } != 0 {
        return Err(io::Error::last_os_error().to_string());
    }
    // Why: Linux 3.19+ (CVE-2014-8989) requires writing `"deny"` to `setgroups` before an
    // unprivileged userns may write `gid_map`; remounting `/` with `MS_REC | MS_PRIVATE` is
    // needed because systemd defaults `/` to `MS_SHARED`, which would leak our RO binds to the host.
    fs::write("/proc/self/setgroups", "deny").map_err(|e| e.to_string())?;
    fs::write("/proc/self/uid_map", format!("0 {uid} 1\n")).map_err(|e| e.to_string())?;
    fs::write("/proc/self/gid_map", format!("0 {gid} 1\n")).map_err(|e| e.to_string())?;

    let root = CString::new("/").unwrap();
    if unsafe { libc::mount(std::ptr::null(), root.as_ptr(), std::ptr::null(), libc::MS_REC | libc::MS_PRIVATE, std::ptr::null()) } != 0 {
        return Err(io::Error::last_os_error().to_string());
    }
    for target in policy.protected_paths() {
        if !target.exists() {
            continue;
        }
        let ct = CString::new(target.as_os_str().as_bytes()).map_err(|e| e.to_string())?;
        if unsafe { libc::mount(ct.as_ptr(), ct.as_ptr(), std::ptr::null(), libc::MS_BIND, std::ptr::null()) } == 0 {
            let _ = unsafe { libc::mount(std::ptr::null(), ct.as_ptr(), std::ptr::null(), libc::MS_BIND | libc::MS_REMOUNT | libc::MS_RDONLY, std::ptr::null()) };
        }
    }
    Ok(true)
}

/// Builds and activates a deny-default Landlock LSM ruleset negotiated to the host kernel ABI.
fn apply_landlock(policy: &Policy) -> Result<(), String> {
    let abi = unsafe { libc::syscall(libc::SYS_landlock_create_ruleset, std::ptr::null::<LandlockAttr>(), 0usize, LL_VERSION) };
    if abi < 1 {
        return Err(format!("kernel unsupported: {}", io::Error::last_os_error()));
    }
    let handled_fs = FS_ALL_V1 | if abi >= 2 { FS_REFER } else { 0 } | if abi >= 3 { FS_TRUNC } else { 0 };
    let rw_access = FS_RW_V1 | if abi >= 3 { FS_TRUNC } else { 0 };
    let attr = LandlockAttr {
        handled_access_fs: handled_fs,
        handled_access_net: 0,
        scoped: if abi >= 6 { LANDLOCK_SCOPE_ALL } else { 0 },
    };
    let size = if abi >= 6 { 24usize } else if abi >= 4 { 16 } else { 8 };
    let fd = unsafe { libc::syscall(libc::SYS_landlock_create_ruleset, &attr as *const _, size, 0u32) } as RawFd;
    if fd < 0 {
        return Err(format!("create_ruleset: {}", io::Error::last_os_error()));
    }
    for p in LINUX_SYSTEM_RO {
        if Path::new(p).exists() {
            let _ = ll_add(fd, Path::new(p), FS_RO);
        }
    }
    for extra in &policy.extra_ro_paths {
        ll_add(fd, extra, FS_RO)?;
    }
    ll_add(fd, &policy.workspace, rw_access)?;
    ll_add(fd, &policy.sandbox_tmp, rw_access)?;
    for extra in &policy.extra_rw_paths {
        ll_add(fd, extra, rw_access)?;
    }
    let _ = ll_add(fd, Path::new("/dev/null"), FS_READ | FS_WRITE);

    let rc = unsafe { libc::syscall(libc::SYS_landlock_restrict_self, fd, 0u32) };
    unsafe { libc::close(fd) };
    if rc != 0 { Err(format!("restrict_self: {}", io::Error::last_os_error())) } else { Ok(()) }
}

/// Attaches a single Landlock path-beneath rule, masking directory-only bits for regular files.
fn ll_add(ruleset: RawFd, path: &Path, mut access: u64) -> Result<(), String> {
    let cp = CString::new(path.as_os_str().as_bytes()).map_err(|e| e.to_string())?;
    let pfd = unsafe { libc::open(cp.as_ptr(), libc::O_PATH | libc::O_CLOEXEC) };
    if pfd < 0 {
        return Err(format!("open('{}'): {}", path.display(), io::Error::last_os_error()));
    }
    if fs::metadata(path).map(|m| !m.is_dir()).unwrap_or(false) {
        access &= FS_EXEC | FS_WRITE | FS_READ | FS_TRUNC;
    }
    let rule = LandlockPathAttr { allowed_access: access, parent_fd: pfd };
    let rc = unsafe { libc::syscall(libc::SYS_landlock_add_rule, ruleset, LL_RULE_PATH, &rule as *const _, 0u32) };
    unsafe { libc::close(pfd) };
    if rc != 0 { Err(format!("add_rule('{}'): {}", path.display(), io::Error::last_os_error())) } else { Ok(()) }
}

/// Assembles the static architecture-checked Seccomp-BPF filter program.
fn build_seccomp_bpf(allow_proxy_tcp: bool) -> Vec<SockFilter> {
    let mut f = Vec::with_capacity(64);
    // 1. P18 (nono GHSA-vhq2): kill any non-native syscall architecture (32-bit int 0x80 / x32).
    f.push(stmt(BPF_LD_W_ABS, SECCOMP_DATA_ARCH));
    f.push(jump(BPF_JMP_JEQ_K, NATIVE_ARCH, 1, 0));
    f.push(stmt(BPF_RET_K, RET_KILL));
    // 2. Load syscall nr (`seccomp_data.nr`, offset 0).
    f.push(stmt(BPF_LD_W_ABS, SECCOMP_DATA_NR));

    // 3. Unconditionally blocked syscalls: io_uring (P19), debug/namespace/kernel (P20),
    //    and `setsid` (prevents grandchild processes from escaping our process group, P27).
    for &nr in &[
        libc::SYS_io_uring_setup, libc::SYS_io_uring_enter, libc::SYS_io_uring_register,
        libc::SYS_ptrace, libc::SYS_process_vm_readv, libc::SYS_process_vm_writev,
        libc::SYS_unshare, libc::SYS_setns, libc::SYS_setsid, libc::SYS_bpf, libc::SYS_keyctl,
        libc::SYS_add_key, libc::SYS_request_key, libc::SYS_mount, libc::SYS_umount2,
        libc::SYS_pivot_root, libc::SYS_kexec_load, libc::SYS_init_module, libc::SYS_finit_module,
        libc::SYS_userfaultfd, libc::SYS_perf_event_open,
    ] {
        f.push(jump(BPF_JMP_JEQ_K, nr as u32, 0, 1));
        f.push(stmt(BPF_RET_K, RET_EPERM));
    }

    // 4. Block `ioctl(fd, TIOCSTI | TIOCLINUX)` (P23: srt#968).
    f.push(jump(BPF_JMP_JEQ_K, libc::SYS_ioctl as u32, 0, 5));
    f.push(stmt(BPF_LD_W_ABS, SECCOMP_DATA_ARG1));
    f.push(jump(BPF_JMP_JEQ_K, TIOCSTI, 1, 0));
    f.push(jump(BPF_JMP_JEQ_K, TIOCLINUX, 0, 1));
    f.push(stmt(BPF_RET_K, RET_EPERM));
    f.push(stmt(BPF_RET_K, RET_ALLOW));

    // 5. `socket(domain, type, proto)`:
    //    - Default (no network): deny ALL socket domains (AF_UNIX/D-Bus P17, AF_INET/6 P13–P15).
    //    - Proxy mode: allow ONLY AF_INET/AF_INET6 + SOCK_STREAM (blocks AF_UNIX & UDP/DNS).
    if !allow_proxy_tcp {
        f.push(jump(BPF_JMP_JEQ_K, libc::SYS_socket as u32, 0, 1));
        f.push(stmt(BPF_RET_K, RET_EPERM));
    } else {
        // Jump over 8 instructions (k+1..=k+8) if syscall != SYS_socket, landing on final RET_ALLOW.
        f.push(jump(BPF_JMP_JEQ_K, libc::SYS_socket as u32, 0, 8));
        f.push(stmt(BPF_LD_W_ABS, SECCOMP_DATA_ARG0)); // args[0] = domain
        f.push(jump(BPF_JMP_JEQ_K, libc::AF_INET as u32, 1, 0));
        f.push(jump(BPF_JMP_JEQ_K, libc::AF_INET6 as u32, 0, 4)); // -> RET_EPERM
        f.push(stmt(BPF_LD_W_ABS, SECCOMP_DATA_ARG1)); // args[1] = type
        f.push(stmt(BPF_ALU_AND_K, 0x0F)); // mask SOCK_NONBLOCK/CLOEXEC
        f.push(jump(BPF_JMP_JEQ_K, libc::SOCK_STREAM as u32, 0, 1)); // -> RET_EPERM
        f.push(stmt(BPF_RET_K, RET_ALLOW));
        f.push(stmt(BPF_RET_K, RET_EPERM));
    }

    f.push(stmt(BPF_RET_K, RET_ALLOW));
    f
}

/// Installs the compiled Seccomp-BPF filter onto the current process via `prctl`.
fn apply_seccomp(allow_proxy_tcp: bool) -> Result<(), String> {
    let filter = build_seccomp_bpf(allow_proxy_tcp);
    let prog = SockFprog { len: filter.len() as u16, filter: filter.as_ptr() };
    if unsafe { libc::prctl(libc::PR_SET_SECCOMP, libc::SECCOMP_MODE_FILTER, &prog as *const _) } != 0 {
        return Err(io::Error::last_os_error().to_string());
    }
    Ok(())
}

/// Verifies via `/proc/self/status` that both `NoNewPrivs: 1` and `Seccomp: 2` are active.
fn verify_status() -> Result<(), String> {
    let mut s = String::new();
    File::open("/proc/self/status").and_then(|mut f| f.read_to_string(&mut s)).map_err(|e| e.to_string())?;
    let nnp = s.lines().any(|l| l.trim() == "NoNewPrivs:\t1");
    let sc = s.lines().any(|l| l.trim() == "Seccomp:\t2");
    if !nnp || !sc {
        return Err(format!("NoNewPrivs={nnp}, Seccomp={sc}"));
    }
    Ok(())
}

/// Creates temporary empty directory/file mountpoints for absent protected paths (`.claude`,
/// `.cursor`, `.vscode`, `.envrc`) so the mount namespace can RO-bind them — blocking both
/// file creation (EROFS) and rename-swaps (EBUSY). Cleans up on exit.
struct StubGuard {
    dirs: Vec<PathBuf>,
    files: Vec<PathBuf>,
}

impl StubGuard {
    fn prepare(policy: &Policy) -> Self {
        let mut g = Self { dirs: vec![], files: vec![] };
        let git_dir = policy.workspace.join(".git");
        for target in policy.protected_dirs() {
            if target.exists() || target.starts_with(&git_dir) {
                continue;
            }
            if fs::create_dir(&target).is_ok() {
                g.dirs.push(target);
            }
        }
        for target in policy.protected_files() {
            if target.exists() || target.starts_with(&git_dir) {
                continue;
            }
            if fs::OpenOptions::new().create_new(true).write(true).open(&target).is_ok() {
                g.files.push(target);
            }
        }
        g
    }
}

impl Drop for StubGuard {
    fn drop(&mut self) {
        for f in self.files.iter().rev() {
            let _ = fs::remove_file(f);
        }
        for d in self.dirs.iter().rev() {
            let _ = fs::remove_dir(d);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bpf_jump_targets_are_valid() {
        for allow_net in [false, true] {
            let f = build_seccomp_bpf(allow_net);
            for (i, ins) in f.iter().enumerate() {
                if ins.code == BPF_JMP_JEQ_K {
                    assert!(i + 1 + ins.jt as usize <= f.len(), "bad jt at {i} (allow_net={allow_net})");
                    assert!(i + 1 + ins.jf as usize <= f.len(), "bad jf at {i} (allow_net={allow_net})");
                }
            }
            assert_eq!(f.last().unwrap().code, BPF_RET_K);
        }
    }
}
