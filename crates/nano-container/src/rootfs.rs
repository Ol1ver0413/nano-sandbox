//! Chapter C1: Rootfs Assembly, `pivot_root` & Oldroot Unmount.
//!
//! Unlike naive `chroot` (or `bwrap` without detaching the host root — CVE-2026-87766),
//! `pivot_root` swaps the mount namespace's root mount and `umount2("/.oldroot", MNT_DETACH)`
//! removes the entire host filesystem tree from the container's reach.

#![cfg(target_os = "linux")]

use std::ffi::CString;
use std::fs;
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};

use crate::ContainerConfig;

const SYSTEM_TOP_DIRS: &[&str] = &["/usr", "/bin", "/sbin", "/lib", "/lib64"];

const ETC_RO_ENTRIES: &[&str] = &[
    "/etc/ld.so.cache",
    "/etc/ld.so.conf",
    "/etc/ld.so.conf.d",
    "/etc/alternatives",
    "/etc/ssl",
    "/etc/ca-certificates",
    "/etc/passwd",
    "/etc/group",
    "/etc/hosts",
    "/etc/nsswitch.conf",
    "/etc/localtime",
];

const DEV_ENTRIES: &[&str] = &["/dev/null", "/dev/zero", "/dev/urandom", "/dev/random"];

// Intentionally mirrors `nano-os` so `nano-container` stays a standalone, self-contained crate.
/// Protected workspace subdirectories mounted read-only inside the container.
pub const PROTECTED_DIRS: &[&str] = &[".git/hooks", ".claude", ".cursor", ".vscode"];

/// Protected workspace files mounted read-only inside the container.
pub const PROTECTED_FILES: &[&str] = &[".git/config", ".envrc"];

fn cstr(p: &Path) -> Result<CString, String> {
    CString::new(p.as_os_str().as_bytes()).map_err(|_| format!("NUL byte in path: {}", p.display()))
}

/// Recursively bind-mounts `src` onto `dst`, optionally remounting read-only.
///
/// Args:
///   src: Existing host source file or directory path.
///   dst: Existing target mountpoint path inside the container staging tree.
///   readonly: When `true`, performs a second remount pass with `MS_RDONLY | MS_NOSUID | MS_NODEV`.
///
/// Returns:
///   `Ok(())` on success, or an OS error message on mount/remount failure.
fn bind_mount(src: &Path, dst: &Path, readonly: bool) -> Result<(), String> {
    let cs = cstr(src)?;
    let cd = cstr(dst)?;
    let rc = unsafe {
        libc::mount(
            cs.as_ptr(),
            cd.as_ptr(),
            std::ptr::null(),
            libc::MS_BIND | libc::MS_REC,
            std::ptr::null(),
        )
    };
    if rc != 0 {
        return Err(format!("bind mount '{}' -> '{}': {}", src.display(), dst.display(), io::Error::last_os_error()));
    }
    if readonly {
        // Why: Linux silently ignores `MS_RDONLY` on an initial `MS_BIND` mount, so a second
        // `MS_BIND | MS_REMOUNT | MS_RDONLY` pass is mandatory to enforce read-only access.
        // We ignore `EPERM` here because unprivileged userns cannot alter kernel-locked host submount flags.
        let rc2 = unsafe {
            libc::mount(
                std::ptr::null(),
                cd.as_ptr(),
                std::ptr::null(),
                libc::MS_BIND | libc::MS_REMOUNT | libc::MS_RDONLY | libc::MS_NOSUID | libc::MS_NODEV,
                std::ptr::null(),
            )
        };
        if rc2 != 0 && io::Error::last_os_error().raw_os_error() != Some(libc::EPERM) {
            return Err(format!("remount RO '{}': {}", dst.display(), io::Error::last_os_error()));
        }
    }
    Ok(())
}

/// Prepare a clean container rootfs (either custom `--rootfs` or ephemeral `tmpfs` with minimal
/// RO system binds), swap `/` via `pivot_root`, detach & delete `/.oldroot`, and mount fresh `/proc`.
pub fn setup_and_pivot(cfg: &ContainerConfig, staging_dir: &Path) -> Result<(), String> {
    // 1. Prevent mount propagation back to host namespace.
    let slash = CString::new("/").unwrap();
    if unsafe {
        libc::mount(
            std::ptr::null(),
            slash.as_ptr(),
            std::ptr::null(),
            libc::MS_REC | libc::MS_PRIVATE,
            std::ptr::null(),
        )
    } != 0
    {
        return Err(format!("MS_PRIVATE /: {}", io::Error::last_os_error()));
    }

    // 2. Prepare new rootfs mountpoint.
    let new_root: PathBuf = if let Some(ref custom) = cfg.rootfs {
        // Why: `pivot_root` fails with `EINVAL` unless `new_root` is itself a mountpoint;
        // self-bind-mounting converts any plain host directory into a valid mountpoint.
        bind_mount(custom, custom, false)?;
        custom.clone()
    } else {
        assemble_minimal_tmpfs_root(staging_dir, &cfg.workspace)?
    };

    // 3. Mount fresh `/proc` scoped to this container's PID namespace BEFORE `umount2("/.oldroot")`.
    //    Linux kernel's `fs_fully_visible()` requires an existing unmasked `proc` mount to be
    //    visible in the current mount namespace when mounting a new `proc` unprivileged (P30).
    let proc_dst = new_root.join("proc");
    let _ = fs::create_dir_all(&proc_dst);
    let c_proc = CString::new("proc").unwrap();
    let c_proc_dir = cstr(&proc_dst)?;
    if unsafe {
        libc::mount(
            c_proc.as_ptr(),
            c_proc_dir.as_ptr(),
            c_proc.as_ptr(),
            libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC,
            std::ptr::null(),
        )
    } != 0
    {
        return Err(format!("mount /proc: {}", io::Error::last_os_error()));
    }

    // 4. `pivot_root(new_root, new_root/.oldroot)` -> `chdir("/")` -> unmount & remove `/.oldroot`.
    let put_old = new_root.join(".oldroot");
    fs::create_dir_all(&put_old).map_err(|e| format!("mkdir .oldroot: {e}"))?;

    let c_new = cstr(&new_root)?;
    let c_old = cstr(&put_old)?;
    if unsafe { libc::syscall(libc::SYS_pivot_root, c_new.as_ptr(), c_old.as_ptr()) } != 0 {
        return Err(format!("pivot_root: {}", io::Error::last_os_error()));
    }
    if unsafe { libc::chdir(slash.as_ptr()) } != 0 {
        return Err(format!("chdir /: {}", io::Error::last_os_error()));
    }
    let old_in_new = CString::new("/.oldroot").unwrap();
    if unsafe { libc::umount2(old_in_new.as_ptr(), libc::MNT_DETACH) } != 0 {
        return Err(format!("umount2 /.oldroot: {}", io::Error::last_os_error()));
    }
    let _ = fs::remove_dir("/.oldroot");

    Ok(())
}

/// Mounts an ephemeral 64 MiB `tmpfs` at `staging` and populates a minimal read-only rootfs.
///
/// Binds core system directories, minimal `/etc` entries, safe `/dev` nodes, and the writable
/// host workspace at `/workspace` (with protected trust-handoff subpaths remounted read-only).
///
/// Args:
///   staging: Temporary directory that becomes the `tmpfs` mountpoint.
///   host_ws: Canonical host workspace directory bound at `/workspace`.
///
/// Returns:
///   Path to the assembled rootfs (`staging`) ready for `pivot_root`.
fn assemble_minimal_tmpfs_root(staging: &Path, host_ws: &Path) -> Result<PathBuf, String> {
    let c_tmpfs = CString::new("tmpfs").unwrap();
    let c_dst = cstr(staging)?;
    let c_opts = CString::new("size=64m,mode=0755").unwrap();
    if unsafe {
        libc::mount(
            c_tmpfs.as_ptr(),
            c_dst.as_ptr(),
            c_tmpfs.as_ptr(),
            libc::MS_NOSUID | libc::MS_NODEV,
            c_opts.as_ptr() as *const libc::c_void,
        )
    } != 0
    {
        return Err(format!("mount tmpfs root: {}", io::Error::last_os_error()));
    }

    for dir in ["etc", "dev", "proc", "tmp", "workspace"] {
        fs::create_dir_all(staging.join(dir)).map_err(|e| format!("mkdir {dir}: {e}"))?;
    }

    // Bind read-only system dirs, preserving merged-/usr symlinks (e.g. /bin -> usr/bin on Ubuntu 24.04).
    for top in SYSTEM_TOP_DIRS {
        let src = Path::new(top);
        let Ok(meta) = fs::symlink_metadata(src) else {
            continue;
        };
        let dst = staging.join(top.trim_start_matches('/'));
        if meta.file_type().is_symlink() {
            if let Ok(target) = fs::read_link(src) {
                let _ = symlink(target, &dst);
            }
        } else if meta.is_dir() {
            fs::create_dir_all(&dst).map_err(|e| e.to_string())?;
            bind_mount(src, &dst, true)?;
        }
    }

    // Minimal read-only `/etc` entries (excludes `/etc/shadow`, `/etc/sudoers`, host secrets).
    for entry in ETC_RO_ENTRIES {
        let src = Path::new(entry);
        if !src.exists() {
            continue;
        }
        let dst = staging.join(entry.trim_start_matches('/'));
        if src.is_dir() {
            fs::create_dir_all(&dst).map_err(|e| e.to_string())?;
        } else {
            if let Some(p) = dst.parent() {
                let _ = fs::create_dir_all(p);
            }
            let _ = fs::File::create(&dst);
        }
        let _ = bind_mount(src, &dst, true);
    }

    // Safe character device nodes only (no `/dev/kvm`, `/dev/mem`, `/dev/sda`, `/dev/shm`).
    for dev in DEV_ENTRIES {
        let src = Path::new(dev);
        if !src.exists() {
            continue;
        }
        let dst = staging.join(dev.trim_start_matches('/'));
        let _ = fs::File::create(&dst);
        let _ = bind_mount(src, &dst, false);
    }

    // Bind host workspace RW at `/workspace`, then lock protected trust-handoff subpaths RO (fail-closed).
    let ws_dst = staging.join("workspace");
    bind_mount(host_ws, &ws_dst, false)?;
    for rel in PROTECTED_DIRS.iter().chain(PROTECTED_FILES.iter()) {
        let target = ws_dst.join(rel);
        if target.exists() {
            bind_mount(&target, &target, true)?;
        }
    }

    Ok(staging.to_path_buf())
}
