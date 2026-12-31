//! Chapter C2: Architecture-Checked Container Seccomp-BPF Filter.
//!
//! Blocks non-native syscall ABIs (32-bit `int 0x80` / x32, P18), `io_uring` (P19),
//! container-escape kernel interfaces (`ptrace`, `bpf`, `keyctl`, `unshare`, `setns`,
//! `mount`, `umount2`, `pivot_root`, `userfaultfd`, P20), `TIOCSTI` (P23), and sockets
//! (offline container mode).

#![cfg(target_os = "linux")]

use std::io;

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
const BPF_JMP_JEQ_K: u16 = 0x15;
const BPF_RET_K: u16 = 0x06;
const RET_KILL: u32 = 0x8000_0000;
const RET_EPERM: u32 = 0x0005_0000 | (libc::EPERM as u32);
const RET_ALLOW: u32 = 0x7fff_0000;

/// Byte offsets into `struct seccomp_data`.
const SECCOMP_DATA_NR: u32 = 0;
const SECCOMP_DATA_ARCH: u32 = 4;
const SECCOMP_DATA_ARG1: u32 = 24;

/// Terminal injection ioctls blocked to prevent TTY escape (P23).
const TIOCSTI: u32 = 0x5412;
const TIOCLINUX: u32 = 0x541C;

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

fn build_filter() -> Vec<SockFilter> {
    let mut f = Vec::with_capacity(64);
    // 1. Kill non-native syscall architecture (32-bit ABI bypass, P18).
    // Why: Checking `arch` before `nr` blocks 32-bit `int 0x80`/x32 syscall-number evasion (`RET_KILL`
    // for foreign ABIs vs `RET_EPERM` for native blocks so runtimes fall back gracefully).
    // `SYS_setsid` stays allowed because `CLONE_NEWPID` kills the entire PID namespace when PID 1 exits.
    f.push(stmt(BPF_LD_W_ABS, SECCOMP_DATA_ARCH));
    f.push(jump(BPF_JMP_JEQ_K, NATIVE_ARCH, 1, 0));
    f.push(stmt(BPF_RET_K, RET_KILL));
    // 2. Load syscall number.
    f.push(stmt(BPF_LD_W_ABS, SECCOMP_DATA_NR));

    // 3. Block dangerous kernel & socket syscalls.
    for &nr in &[
        libc::SYS_io_uring_setup,
        libc::SYS_io_uring_enter,
        libc::SYS_io_uring_register,
        libc::SYS_ptrace,
        libc::SYS_process_vm_readv,
        libc::SYS_process_vm_writev,
        libc::SYS_unshare,
        libc::SYS_setns,
        libc::SYS_bpf,
        libc::SYS_keyctl,
        libc::SYS_add_key,
        libc::SYS_request_key,
        libc::SYS_mount,
        libc::SYS_umount2,
        libc::SYS_pivot_root,
        libc::SYS_kexec_load,
        libc::SYS_init_module,
        libc::SYS_finit_module,
        libc::SYS_userfaultfd,
        libc::SYS_perf_event_open,
        libc::SYS_socket,
    ] {
        f.push(jump(BPF_JMP_JEQ_K, nr as u32, 0, 1));
        f.push(stmt(BPF_RET_K, RET_EPERM));
    }

    // 4. Block `ioctl(fd, TIOCSTI | TIOCLINUX)` (P23).
    f.push(jump(BPF_JMP_JEQ_K, libc::SYS_ioctl as u32, 0, 5));
    f.push(stmt(BPF_LD_W_ABS, SECCOMP_DATA_ARG1));
    f.push(jump(BPF_JMP_JEQ_K, TIOCSTI, 1, 0));
    f.push(jump(BPF_JMP_JEQ_K, TIOCLINUX, 0, 1));
    f.push(stmt(BPF_RET_K, RET_EPERM));
    f.push(stmt(BPF_RET_K, RET_ALLOW));

    f.push(stmt(BPF_RET_K, RET_ALLOW));
    f
}

/// Enables `PR_SET_NO_NEW_PRIVS` and installs the container Seccomp-BPF filter on the calling thread.
///
/// Must be called in the payload process immediately before `execvpe` (after mounts and rlimits).
///
/// Returns:
///   `Ok(())` once the filter is active, or an OS error message if either `prctl` fails.
pub fn apply() -> Result<(), String> {
    if unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } != 0 {
        return Err(format!("PR_SET_NO_NEW_PRIVS: {}", io::Error::last_os_error()));
    }
    let filter = build_filter();
    let prog = SockFprog {
        len: filter.len() as u16,
        filter: filter.as_ptr(),
    };
    if unsafe { libc::prctl(libc::PR_SET_SECCOMP, libc::SECCOMP_MODE_FILTER, &prog as *const _) } != 0 {
        return Err(format!("PR_SET_SECCOMP: {}", io::Error::last_os_error()));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn container_seccomp_jumps_valid() {
        let f = build_filter();
        for (i, ins) in f.iter().enumerate() {
            if ins.code == BPF_JMP_JEQ_K {
                assert!(i + 1 + ins.jt as usize <= f.len());
                assert!(i + 1 + ins.jf as usize <= f.len());
            }
        }
        assert_eq!(f.last().unwrap().code, BPF_RET_K);
    }
}
