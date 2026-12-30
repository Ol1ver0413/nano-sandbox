//! Chapter W1: Minimal Capability-Based WASI Host (`wasi_snapshot_preview1`).
//!
//! Instead of hiding capability enforcement behind a large external WASI crate, this module
//! implements the core WASI Preview 1 boundary directly in ~140 lines so readers can see every
//! check:
//! - Linear memory bounds & `ResourceLimiter` cap (blocks `memory.grow` DoS deterministically).
//! - Preopened workspace directory (`fd = 3`): `path_open` canonicalizes and rejects absolute
//!   paths, `..` traversal, NUL bytes, and symlinks pointing outside `--workspace`.
//! - Zero host environment variables (`environ_sizes_get` returns 0) and ZERO network imports
//!   (network access is structurally unrepresentable in the sandbox).

use std::collections::BTreeMap;
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};

use wasmi::{Caller, Engine, Linker, Memory, StoreLimits, StoreLimitsBuilder};

pub const ERRNO_SUCCESS: i32 = 0;
pub const ERRNO_ACCES: i32 = 2;
pub const ERRNO_BADF: i32 = 8;
pub const ERRNO_INVAL: i32 = 28;
pub const ERRNO_IO: i32 = 29;
pub const ERRNO_NOENT: i32 = 44;

/// Host state attached to a `wasmi::Store<HostState>`.
pub struct HostState {
    pub workspace: PathBuf,
    pub limits: StoreLimits,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub exit_code: Option<i32>,
    files: BTreeMap<u32, File>,
    next_fd: u32,
}

impl HostState {
    pub fn new(workspace: PathBuf, max_mem_bytes: usize) -> Self {
        let limits = StoreLimitsBuilder::new()
            .memory_size(max_mem_bytes)
            .table_elements(1024)
            .instances(4)
            .memories(2)
            .build();
        Self {
            workspace,
            limits,
            stdout: Vec::new(),
            stderr: Vec::new(),
            exit_code: None,
            files: BTreeMap::new(),
            next_fd: 4, // 0=stdin, 1=stdout, 2=stderr, 3=preopened workspace dir
        }
    }
}

/// Strictly resolve a guest relative path inside `workspace`.
/// Rejects NUL bytes, absolute/prefix paths, `..` traversal, and symlinks escaping `workspace`.
pub fn resolve_workspace_path(workspace: &Path, raw: &str) -> Result<PathBuf, i32> {
    if raw.is_empty() || raw.bytes().any(|b| b == 0) {
        return Err(ERRNO_INVAL);
    }
    let rel = Path::new(raw);
    let mut joined = workspace.to_path_buf();
    for comp in rel.components() {
        match comp {
            Component::Normal(part) => joined.push(part),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(ERRNO_ACCES);
            }
        }
    }
    // Verify canonicalized ancestor/target never escapes `workspace` via symlinks.
    let check_target = if joined.exists() {
        std::fs::canonicalize(&joined).map_err(|_| ERRNO_ACCES)?
    } else {
        let parent = joined.parent().ok_or(ERRNO_ACCES)?;
        std::fs::canonicalize(parent).map_err(|_| ERRNO_NOENT)?
    };
    if !check_target.starts_with(workspace) {
        return Err(ERRNO_ACCES);
    }
    Ok(joined)
}

fn guest_mem(caller: &Caller<'_, HostState>) -> Result<Memory, wasmi::Error> {
    caller
        .get_export("memory")
        .and_then(|e| e.into_memory())
        .ok_or_else(|| wasmi::Error::new("missing exported linear memory"))
}

/// Register the minimal capability-checked `wasi_snapshot_preview1` imports.
pub fn register_wasi(engine: &Engine) -> Result<Linker<HostState>, wasmi::Error> {
    let mut linker = Linker::<HostState>::new(engine);

    // fd_write(fd, iovs_ptr, iovs_len, nwritten_ptr) -> errno
    linker.func_wrap(
        "wasi_snapshot_preview1",
        "fd_write",
        |mut caller: Caller<'_, HostState>, fd: i32, iovs: i32, iovs_len: i32, nwritten_ptr: i32| -> Result<i32, wasmi::Error> {
            let mem = guest_mem(&caller)?;
            let mut total: u32 = 0;
            for idx in 0..iovs_len.max(0) as usize {
                let mut hdr = [0u8; 8];
                if mem.read(&caller, (iovs as usize) + idx * 8, &mut hdr).is_err() {
                    return Ok(ERRNO_INVAL);
                }
                let ptr = u32::from_le_bytes(hdr[0..4].try_into().unwrap()) as usize;
                let len = u32::from_le_bytes(hdr[4..8].try_into().unwrap()) as usize;
                let mut chunk = vec![0u8; len.min(64 * 1024)];
                if mem.read(&caller, ptr, &mut chunk).is_err() {
                    return Ok(ERRNO_INVAL);
                }
                let st = caller.data_mut();
                match fd {
                    1 => st.stdout.extend_from_slice(&chunk),
                    2 => st.stderr.extend_from_slice(&chunk),
                    n if n >= 4 => match st.files.get_mut(&(n as u32)) {
                        Some(f) => {
                            if f.write_all(&chunk).is_err() {
                                return Ok(ERRNO_IO);
                            }
                        }
                        None => return Ok(ERRNO_BADF),
                    },
                    _ => return Ok(ERRNO_BADF),
                }
                total = total.saturating_add(chunk.len() as u32);
            }
            let _ = mem.write(&mut caller, nwritten_ptr as usize, &total.to_le_bytes());
            Ok(ERRNO_SUCCESS)
        },
    )?;

    // fd_read(fd, iovs_ptr, iovs_len, nread_ptr) -> errno
    linker.func_wrap(
        "wasi_snapshot_preview1",
        "fd_read",
        |mut caller: Caller<'_, HostState>, fd: i32, iovs: i32, iovs_len: i32, nread_ptr: i32| -> Result<i32, wasmi::Error> {
            let mem = guest_mem(&caller)?;
            let mut total: u32 = 0;
            for idx in 0..iovs_len.max(0) as usize {
                let mut hdr = [0u8; 8];
                if mem.read(&caller, (iovs as usize) + idx * 8, &mut hdr).is_err() {
                    return Ok(ERRNO_INVAL);
                }
                let ptr = u32::from_le_bytes(hdr[0..4].try_into().unwrap()) as usize;
                let len = u32::from_le_bytes(hdr[4..8].try_into().unwrap()) as usize;
                let mut buf = vec![0u8; len.min(64 * 1024)];
                let n = match caller.data_mut().files.get_mut(&(fd as u32)) {
                    Some(f) => f.read(&mut buf).map_err(|_| ERRNO_IO),
                    None => Err(ERRNO_BADF),
                };
                let Ok(n) = n else {
                    return Ok(n.unwrap_err());
                };
                if mem.write(&mut caller, ptr, &buf[..n]).is_err() {
                    return Ok(ERRNO_INVAL);
                }
                total = total.saturating_add(n as u32);
            }
            let _ = mem.write(&mut caller, nread_ptr as usize, &total.to_le_bytes());
            Ok(ERRNO_SUCCESS)
        },
    )?;

    // path_open(dirfd, dirflags, path_ptr, path_len, oflags, rights_base, rights_inh, fdflags, opened_fd_ptr) -> errno
    linker.func_wrap(
        "wasi_snapshot_preview1",
        "path_open",
        |mut caller: Caller<'_, HostState>,
         dirfd: i32,
         _dirflags: i32,
         path_ptr: i32,
         path_len: i32,
         oflags: i32,
         _rights_base: i64,
         _rights_inh: i64,
         _fdflags: i32,
         opened_fd_ptr: i32|
         -> Result<i32, wasmi::Error> {
            if dirfd != 3 || path_len < 0 || path_len > 4096 {
                return Ok(ERRNO_ACCES);
            }
            let mem = guest_mem(&caller)?;
            let mut raw = vec![0u8; path_len as usize];
            if mem.read(&caller, path_ptr as usize, &mut raw).is_err() {
                return Ok(ERRNO_INVAL);
            }
            let Ok(path_str) = std::str::from_utf8(&raw) else {
                return Ok(ERRNO_INVAL);
            };
            let target = match resolve_workspace_path(&caller.data().workspace, path_str) {
                Ok(p) => p,
                Err(code) => return Ok(code),
            };
            let create = (oflags & 1) != 0;
            let trunc = (oflags & 8) != 0;
            let file = OpenOptions::new()
                .read(true)
                .write(create || trunc)
                .create(create)
                .truncate(trunc)
                .open(&target);
            let Ok(f) = file else {
                return Ok(ERRNO_NOENT);
            };
            let fd = caller.data().next_fd;
            caller.data_mut().next_fd += 1;
            caller.data_mut().files.insert(fd, f);
            let _ = mem.write(&mut caller, opened_fd_ptr as usize, &fd.to_le_bytes());
            Ok(ERRNO_SUCCESS)
        },
    )?;

    // fd_close(fd) -> errno
    linker.func_wrap(
        "wasi_snapshot_preview1",
        "fd_close",
        |mut caller: Caller<'_, HostState>, fd: i32| -> i32 {
            if caller.data_mut().files.remove(&(fd as u32)).is_some() {
                ERRNO_SUCCESS
            } else {
                ERRNO_BADF
            }
        },
    )?;

    // proc_exit(code) -> trap
    linker.func_wrap(
        "wasi_snapshot_preview1",
        "proc_exit",
        |mut caller: Caller<'_, HostState>, code: i32| -> Result<(), wasmi::Error> {
            caller.data_mut().exit_code = Some(code);
            Err(wasmi::Error::new("wasi:proc_exit"))
        },
    )?;

    // environ_sizes_get / args_sizes_get -> always expose 0 host env vars & 0 args (P02).
    linker.func_wrap(
        "wasi_snapshot_preview1",
        "environ_sizes_get",
        |mut caller: Caller<'_, HostState>, count_ptr: i32, size_ptr: i32| -> Result<i32, wasmi::Error> {
            let mem = guest_mem(&caller)?;
            let _ = mem.write(&mut caller, count_ptr as usize, &0u32.to_le_bytes());
            let _ = mem.write(&mut caller, size_ptr as usize, &0u32.to_le_bytes());
            Ok(ERRNO_SUCCESS)
        },
    )?;
    linker.func_wrap(
        "wasi_snapshot_preview1",
        "environ_get",
        |_caller: Caller<'_, HostState>, _a: i32, _b: i32| -> i32 { ERRNO_SUCCESS },
    )?;
    linker.func_wrap(
        "wasi_snapshot_preview1",
        "args_sizes_get",
        |mut caller: Caller<'_, HostState>, count_ptr: i32, size_ptr: i32| -> Result<i32, wasmi::Error> {
            let mem = guest_mem(&caller)?;
            let _ = mem.write(&mut caller, count_ptr as usize, &0u32.to_le_bytes());
            let _ = mem.write(&mut caller, size_ptr as usize, &0u32.to_le_bytes());
            Ok(ERRNO_SUCCESS)
        },
    )?;
    linker.func_wrap(
        "wasi_snapshot_preview1",
        "args_get",
        |_caller: Caller<'_, HostState>, _a: i32, _b: i32| -> i32 { ERRNO_SUCCESS },
    )?;

    Ok(linker)
}
