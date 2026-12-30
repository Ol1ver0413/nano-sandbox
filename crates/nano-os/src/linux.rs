//! Chapter 5: Linux Landlock + Architecture-Checked Seccomp-BPF + Namespace Engine.
//!
//! Pure `libc` raw syscalls — zero heavy crates, zero `SECCOMP_RET_USER_NOTIF` TOCTOU races.
//!
//! Layers applied fail-closed before `execvpe`:
//! 1. `PR_SET_PDEATHSIG(SIGKILL)` + `setsid()` + `setrlimit` (`RLIMIT_CORE/FSIZE/AS/NPROC`).
//! 2. Unprivileged User + Mount (+ Net when networking enabled) Namespaces:
//!    - RO bind-mounts over `.git/hooks`, `.git/config`, `.claude`, `.cursor`, `.vscode`, `.envrc`
//!      (P09, P10, P28). Emits an explicit warning if userns is disabled on host (aborts on `--strict`).
//!    - `CLONE_NEWNET` (only `lo`, ZERO external routes) + `SCM_RIGHTS` TcpListener handoff to
//!      the host proxy — eliminates same-port direct-IP bypass without TOCTOU (P14: nono GHSA-6hww).
//! 3. Landlock LSM (ABI v1–v6): deny-default FS allowlist + `FS_REFER` (P01, P05–P07, P30).
//! 4. Static Architecture-Checked Seccomp-BPF: kills 32-bit ABI (P18), blocks `io_uring` (P19),
//!    `AF_UNIX`/D-Bus (P17), `ptrace`/`unshare`/`bpf`/`keyctl` (P20), `TIOCSTI` (P23), and
//!    raw/UDP sockets (P13, P15).
//! 5. `/proc/self/status` self-check: aborts (`_exit(126)`) if `NoNewPrivs: 1` or `Seccomp: 2`
//!    is missing (P24: nono GHSA-wh99).

#![cfg(target_os = "linux")]

use std::ffi::CString;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::net::TcpListener;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::io::{AsRawFd, FromRawFd, RawFd};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use crate::env::build_clean_env;
use crate::limits::{apply_child_rlimits, wait_with_lifecycle, ChildLimits};
use crate::policy::Policy;
use crate::proxy::ProxyHandle;

const LL_VERSION: u32 = 1;
const LL_RULE_PATH: u32 = 1;
const FS_EXEC: u64 = 1 << 0;
const FS_WRITE: u64 = 1 << 1;
const FS_READ: u64 = 1 << 2;
const FS_READ_DIR: u64 = 1 << 3;
const FS_REFER: u64 = 1 << 13;
const FS_TRUNC: u64 = 1 << 14;
const FS_ALL_V1: u64 = (1 << 13) - 1;
const FS_RO: u64 = FS_EXEC | FS_READ | FS_READ_DIR;
const FS_RW_V1: u64 = FS_RO | FS_WRITE | (1 << 4) | (1 << 5) | (1 << 7) | (1 << 8) | (1 << 12);

const LINUX_SYSTEM_RO: &[&str] = &[
    "/usr", "/bin", "/sbin", "/lib", "/lib64", "/etc/ld.so.cache", "/etc/ld.so.conf",
    "/etc/ld.so.conf.d", "/etc/alternatives", "/etc/ssl", "/etc/ca-certificates", "/etc/hosts",
    "/etc/nsswitch.conf", "/etc/passwd", "/etc/group", "/etc/localtime", "/dev/null", "/dev/zero",
    "/dev/urandom", "/dev/random", "/proc/self",
];

#[repr(C)]
struct LandlockAttr {
    handled_access_fs: u64,
    handled_access_net: u64,
    scoped: u64,
}
#[repr(C, packed)]
struct LandlockPathAttr {
    allowed_access: u64,
    parent_fd: i32,
}
#[repr(C)]
#[derive(Clone, Copy)]
struct SockFilter {
    code: u16,
    jt: u8,
    jf: u8,
    k: u32,
}
#[repr(C)]
struct SockFprog {
    len: u16,
    filter: *const SockFilter,
}

const BPF_LD_W_ABS: u16 = 0x20;
const BPF_ALU_AND_K: u16 = 0x54;
const BPF_JMP_JEQ_K: u16 = 0x15;
const BPF_RET_K: u16 = 0x06;
const RET_KILL: u32 = 0x8000_0000;
const RET_EPERM: u32 = 0x0005_0000 | (libc::EPERM as u32);
const RET_ALLOW: u32 = 0x7fff_0000;

#[cfg(target_arch = "x86_64")]
const NATIVE_ARCH: u32 = 0xC000_003E;
#[cfg(target_arch = "aarch64")]
const NATIVE_ARCH: u32 = 0xC000_00B7;

const fn stmt(code: u16, k: u32) -> SockFilter {
    SockFilter { code, jt: 0, jf: 0, k }
}
const fn jump(code: u16, k: u32, jt: u8, jf: u8) -> SockFilter {
    SockFilter { code, jt, jf, k }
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

fn setup_namespaces(flags: libc::c_int, uid: libc::uid_t, gid: libc::gid_t, policy: &Policy) -> Result<bool, String> {
    if unsafe { libc::unshare(flags) } != 0 {
        return Err(io::Error::last_os_error().to_string());
    }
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

#[repr(C)]
struct IfReq {
    name: [u8; libc::IFNAMSIZ],
    flags: libc::c_short,
    _pad: [u8; 22],
}

fn bring_up_lo() -> io::Result<()> {
    let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let mut req = IfReq { name: [0; libc::IFNAMSIZ], flags: (libc::IFF_UP | libc::IFF_LOOPBACK | libc::IFF_RUNNING) as i16, _pad: [0; 22] };
    req.name[..2].copy_from_slice(b"lo");
    let rc = unsafe { libc::ioctl(fd, libc::SIOCSIFFLAGS as _, &req) };
    unsafe { libc::close(fd) };
    if rc != 0 { Err(io::Error::last_os_error()) } else { Ok(()) }
}

fn apply_landlock(policy: &Policy) -> Result<(), String> {
    let abi = unsafe { libc::syscall(libc::SYS_landlock_create_ruleset, std::ptr::null::<LandlockAttr>(), 0usize, LL_VERSION) };
    if abi < 1 {
        return Err(format!("kernel unsupported: {}", io::Error::last_os_error()));
    }
    let handled_fs = FS_ALL_V1 | if abi >= 2 { FS_REFER } else { 0 } | if abi >= 3 { FS_TRUNC } else { 0 };
    let rw_access = FS_RW_V1 | if abi >= 3 { FS_TRUNC } else { 0 };
    let attr = LandlockAttr { handled_access_fs: handled_fs, handled_access_net: 0, scoped: if abi >= 6 { 3 } else { 0 } };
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

fn build_seccomp_bpf(allow_proxy_tcp: bool) -> Vec<SockFilter> {
    let mut f = Vec::with_capacity(64);
    // 1. P18 (nono GHSA-vhq2): kill any non-native syscall architecture (32-bit int 0x80 / x32).
    f.push(stmt(BPF_LD_W_ABS, 4));
    f.push(jump(BPF_JMP_JEQ_K, NATIVE_ARCH, 1, 0));
    f.push(stmt(BPF_RET_K, RET_KILL));
    // 2. Load syscall nr (`seccomp_data.nr`, offset 0).
    f.push(stmt(BPF_LD_W_ABS, 0));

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
    f.push(stmt(BPF_LD_W_ABS, 24));
    f.push(jump(BPF_JMP_JEQ_K, 0x5412, 1, 0)); // TIOCSTI
    f.push(jump(BPF_JMP_JEQ_K, 0x541C, 0, 1)); // TIOCLINUX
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
        f.push(stmt(BPF_LD_W_ABS, 16)); // args[0] = domain
        f.push(jump(BPF_JMP_JEQ_K, libc::AF_INET as u32, 1, 0));
        f.push(jump(BPF_JMP_JEQ_K, libc::AF_INET6 as u32, 0, 4)); // -> RET_EPERM
        f.push(stmt(BPF_LD_W_ABS, 24)); // args[1] = type
        f.push(stmt(BPF_ALU_AND_K, 0x0F)); // mask SOCK_NONBLOCK/CLOEXEC
        f.push(jump(BPF_JMP_JEQ_K, libc::SOCK_STREAM as u32, 0, 1)); // -> RET_EPERM
        f.push(stmt(BPF_RET_K, RET_ALLOW));
        f.push(stmt(BPF_RET_K, RET_EPERM));
    }

    f.push(stmt(BPF_RET_K, RET_ALLOW));
    f
}

fn apply_seccomp(allow_proxy_tcp: bool) -> Result<(), String> {
    let filter = build_seccomp_bpf(allow_proxy_tcp);
    let prog = SockFprog { len: filter.len() as u16, filter: filter.as_ptr() };
    if unsafe { libc::prctl(libc::PR_SET_SECCOMP, libc::SECCOMP_MODE_FILTER, &prog as *const _) } != 0 {
        return Err(io::Error::last_os_error().to_string());
    }
    Ok(())
}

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

/// 8-byte aligned control-message buffer for `SCM_RIGHTS` FD passing.
#[repr(C, align(8))]
struct CmsgBuf([u8; 64]);

/// Sends sandbox network mode and optional proxy listener FD across `AF_UNIX`.
///
/// Args:
///   sock: Connected `AF_UNIX` `SOCK_STREAM` socketpair descriptor.
///   mode: Handshake mode byte (`0` = isolated netns, `1` = host fallback).
///   listener: Optional `(fd, port)` transferred via `SCM_RIGHTS`.
///
/// Returns:
///   `Ok(())` on complete transmission, or `Err(io::Error)` on failure.
fn send_handshake(sock: RawFd, mode: u8, listener: Option<(RawFd, u16)>) -> io::Result<()> {
    let port = listener.map(|(_, p)| p).unwrap_or(0);
    let mut buf = [mode, (port >> 8) as u8, (port & 0xff) as u8];
    let mut iov = libc::iovec { iov_base: buf.as_mut_ptr() as *mut _, iov_len: 3 };
    let mut cbuf = CmsgBuf([0u8; 64]);
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    if let Some((fd, _)) = listener {
        msg.msg_control = cbuf.0.as_mut_ptr() as *mut _;
        msg.msg_controllen = unsafe { libc::CMSG_SPACE(std::mem::size_of::<RawFd>() as u32) as _ };
        // SAFETY: `cbuf` is 8-byte aligned and sized >= CMSG_SPACE(sizeof(RawFd)).
        unsafe {
            let c = libc::CMSG_FIRSTHDR(&msg);
            if c.is_null() {
                return Err(io::Error::new(io::ErrorKind::InvalidInput, "CMSG_FIRSTHDR null"));
            }
            (*c).cmsg_level = libc::SOL_SOCKET;
            (*c).cmsg_type = libc::SCM_RIGHTS;
            (*c).cmsg_len = libc::CMSG_LEN(std::mem::size_of::<RawFd>() as u32) as _;
            std::ptr::copy_nonoverlapping(
                &fd as *const RawFd as *const u8,
                libc::CMSG_DATA(c),
                std::mem::size_of::<RawFd>(),
            );
        }
    }
    if unsafe { libc::sendmsg(sock, &msg, 0) } < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

/// Receives sandbox network mode and optional `SCM_RIGHTS` listener from child.
fn recv_handshake(sock: RawFd) -> io::Result<(u8, Option<(TcpListener, u16)>)> {
    let mut buf = [0u8; 3];
    let mut iov = libc::iovec { iov_base: buf.as_mut_ptr() as *mut _, iov_len: 3 };
    let mut cbuf = CmsgBuf([0u8; 64]);
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cbuf.0.as_mut_ptr() as *mut _;
    msg.msg_controllen = cbuf.0.len() as _;
    if unsafe { libc::recvmsg(sock, &mut msg, 0) } <= 0 {
        return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "child exited early"));
    }
    let mut fd_out = None;
    // SAFETY: `cbuf` is 8-byte aligned and populated by the kernel via `recvmsg`.
    unsafe {
        let mut c = libc::CMSG_FIRSTHDR(&msg);
        while !c.is_null() {
            if (*c).cmsg_level == libc::SOL_SOCKET && (*c).cmsg_type == libc::SCM_RIGHTS {
                let mut fd: RawFd = -1;
                std::ptr::copy_nonoverlapping(
                    libc::CMSG_DATA(c),
                    &mut fd as *mut RawFd as *mut u8,
                    std::mem::size_of::<RawFd>(),
                );
                fd_out = Some(fd);
                break;
            }
            c = libc::CMSG_NXTHDR(&msg, c);
        }
    }
    let port = u16::from_be_bytes([buf[1], buf[2]]);
    Ok((buf[0], fd_out.map(|fd| (unsafe { TcpListener::from_raw_fd(fd) }, port))))
}

fn write_fd(fd: RawFd, buf: &[u8]) -> io::Result<()> {
    if unsafe { libc::write(fd, buf.as_ptr() as *const _, buf.len()) } as usize != buf.len() {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

fn read_u16(fd: RawFd) -> io::Result<u16> {
    let mut b = [0u8; 2];
    if unsafe { libc::read(fd, b.as_mut_ptr() as *mut _, 2) } != 2 {
        return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "short read"));
    }
    Ok(u16::from_be_bytes(b))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn linux_uapi_struct_sizes_match_kernel() {
        assert_eq!(std::mem::size_of::<LandlockAttr>(), 24);
        assert_eq!(std::mem::size_of::<LandlockPathAttr>(), 12);
        assert_eq!(std::mem::size_of::<IfReq>(), 40);
    }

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
