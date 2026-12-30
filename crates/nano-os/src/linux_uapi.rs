//! Chapter 5a: Linux Kernel UAPI Structs, Landlock/BPF Constants & `SCM_RIGHTS` IPC.
//!
//! Pure `libc` wire definitions and low-level kernel primitives used by [`crate::linux`]:
//! - Landlock ABI v1–v6 access flags and `#[repr(C)]` syscall attribute structs.
//! - Classic BPF (`sock_filter` / `sock_fprog`) instruction builders and `seccomp_data` offsets.
//! - Loopback interface activation (`SIOCSIFFLAGS` on `lo`) inside `CLONE_NEWNET`.
//! - `AF_UNIX` `SCM_RIGHTS` listener handoff between child netns and host proxy.

#![cfg(target_os = "linux")]

use std::io;
use std::net::TcpListener;
use std::os::unix::io::{FromRawFd, RawFd};

// --- Landlock LSM ABI v1–v6 constants (`linux/landlock.h`) ---

pub(crate) const LL_VERSION: u32 = 1;
pub(crate) const LL_RULE_PATH: u32 = 1;

pub(crate) const FS_EXEC: u64 = 1 << 0;
pub(crate) const FS_WRITE: u64 = 1 << 1;
pub(crate) const FS_READ: u64 = 1 << 2;
const FS_READ_DIR: u64 = 1 << 3;
const FS_REMOVE_DIR: u64 = 1 << 4;
const FS_REMOVE_FILE: u64 = 1 << 5;
// Bits 6 (`MAKE_CHAR`), 9 (`MAKE_SOCK`), 10 (`MAKE_FIFO`), and 11 (`MAKE_BLOCK`) are
// intentionally excluded so sandboxed code cannot create device nodes, FIFOs, or UNIX
// domain sockets even inside writable directories.
const FS_MAKE_DIR: u64 = 1 << 7;
const FS_MAKE_REG: u64 = 1 << 8;
const FS_MAKE_SYM: u64 = 1 << 12;
pub(crate) const FS_REFER: u64 = 1 << 13;
pub(crate) const FS_TRUNC: u64 = 1 << 14;

pub(crate) const FS_ALL_V1: u64 = (1 << 13) - 1;
pub(crate) const FS_RO: u64 = FS_EXEC | FS_READ | FS_READ_DIR;
pub(crate) const FS_RW_V1: u64 =
    FS_RO | FS_WRITE | FS_REMOVE_DIR | FS_REMOVE_FILE | FS_MAKE_DIR | FS_MAKE_REG | FS_MAKE_SYM;

const LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET: u64 = 1 << 0;
const LANDLOCK_SCOPE_SIGNAL: u64 = 1 << 1;
pub(crate) const LANDLOCK_SCOPE_ALL: u64 =
    LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET | LANDLOCK_SCOPE_SIGNAL;

#[repr(C)]
pub(crate) struct LandlockAttr {
    pub(crate) handled_access_fs: u64,
    pub(crate) handled_access_net: u64,
    pub(crate) scoped: u64,
}

#[repr(C, packed)]
pub(crate) struct LandlockPathAttr {
    pub(crate) allowed_access: u64,
    pub(crate) parent_fd: i32,
}

// --- Classic Seccomp-BPF UAPI (`linux/filter.h`, `linux/seccomp.h`) ---

#[repr(C)]
#[derive(Clone, Copy)]
pub(crate) struct SockFilter {
    pub(crate) code: u16,
    pub(crate) jt: u8,
    pub(crate) jf: u8,
    pub(crate) k: u32,
}

#[repr(C)]
pub(crate) struct SockFprog {
    pub(crate) len: u16,
    pub(crate) filter: *const SockFilter,
}

pub(crate) const BPF_LD_W_ABS: u16 = 0x20;
pub(crate) const BPF_ALU_AND_K: u16 = 0x54;
pub(crate) const BPF_JMP_JEQ_K: u16 = 0x15;
pub(crate) const BPF_RET_K: u16 = 0x06;
pub(crate) const RET_KILL: u32 = 0x8000_0000;
pub(crate) const RET_EPERM: u32 = 0x0005_0000 | (libc::EPERM as u32);
pub(crate) const RET_ALLOW: u32 = 0x7fff_0000;

/// Byte offsets into `struct seccomp_data`.
pub(crate) const SECCOMP_DATA_NR: u32 = 0;
pub(crate) const SECCOMP_DATA_ARCH: u32 = 4;
pub(crate) const SECCOMP_DATA_ARG0: u32 = 16;
pub(crate) const SECCOMP_DATA_ARG1: u32 = 24;

/// Terminal injection ioctls blocked to prevent TTY escape (P23: srt#968).
pub(crate) const TIOCSTI: u32 = 0x5412;
pub(crate) const TIOCLINUX: u32 = 0x541C;

#[cfg(target_arch = "x86_64")]
pub(crate) const NATIVE_ARCH: u32 = 0xC000_003E;
#[cfg(target_arch = "aarch64")]
pub(crate) const NATIVE_ARCH: u32 = 0xC000_00B7;

pub(crate) const fn stmt(code: u16, k: u32) -> SockFilter {
    SockFilter { code, jt: 0, jf: 0, k }
}

pub(crate) const fn jump(code: u16, k: u32, jt: u8, jf: u8) -> SockFilter {
    SockFilter { code, jt, jf, k }
}

// --- Network Namespace Loopback Activation (`linux/if.h`) ---

#[repr(C)]
struct IfReq {
    name: [u8; libc::IFNAMSIZ],
    flags: libc::c_short,
    _pad: [u8; 22],
}

/// Brings up the `lo` interface inside a fresh `CLONE_NEWNET` namespace.
pub(crate) fn bring_up_lo() -> io::Result<()> {
    let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let mut req = IfReq {
        name: [0; libc::IFNAMSIZ],
        flags: (libc::IFF_UP | libc::IFF_LOOPBACK | libc::IFF_RUNNING) as i16,
        _pad: [0; 22],
    };
    req.name[..2].copy_from_slice(b"lo");
    let rc = unsafe { libc::ioctl(fd, libc::SIOCSIFFLAGS as _, &req) };
    unsafe { libc::close(fd) };
    if rc != 0 { Err(io::Error::last_os_error()) } else { Ok(()) }
}

// --- `SCM_RIGHTS` Proxy Listener Handoff ---

/// 8-byte aligned control-message buffer for `SCM_RIGHTS` FD passing.
#[repr(C, align(8))]
struct CmsgBuf([u8; 64]);

/// Sends sandbox network mode and optional proxy listener FD across `AF_UNIX`.
///
/// Args:
///   sock: Connected `AF_UNIX` `SOCK_STREAM` socketpair descriptor.
///   mode: Handshake mode byte (`1` = isolated netns, `2` = host fallback).
///   listener: Optional `(fd, port)` transferred via `SCM_RIGHTS`.
///
/// Returns:
///   `Ok(())` on complete transmission, or `Err(io::Error)` on failure.
pub(crate) fn send_handshake(sock: RawFd, mode: u8, listener: Option<(RawFd, u16)>) -> io::Result<()> {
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
pub(crate) fn recv_handshake(sock: RawFd) -> io::Result<(u8, Option<(TcpListener, u16)>)> {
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

/// Writes an exact byte slice to a raw file descriptor.
pub(crate) fn write_fd(fd: RawFd, buf: &[u8]) -> io::Result<()> {
    if unsafe { libc::write(fd, buf.as_ptr() as *const _, buf.len()) } as usize != buf.len() {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

/// Reads a big-endian `u16` acknowledgment from a raw file descriptor.
pub(crate) fn read_u16(fd: RawFd) -> io::Result<u16> {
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
}
