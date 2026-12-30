//! Chapter W1: Capability-Based WASI Preview 1 Host (`wasi_snapshot_preview1`).
//!
//! Implements the WASI Preview 1 system-call boundary directly in pure Rust so
//! readers can audit every capability check without hidden third-party runtime
//! layers:
//! - Linear memory bounds & `ResourceLimiter` cap (blocks `memory.grow` DoS).
//! - Single preopened workspace directory (`fd = 3`, virtual path `"."`):
//!   `path_open` and `path_filestat_get` canonicalize and reject absolute paths,
//!   `..` traversal, NUL bytes, and symlinks escaping `--workspace`.
//! - Zero host environment variables (`environ_sizes_get` returns 0) and zero
//!   network imports (network exfiltration is structurally unrepresentable).
//! - Native Bytecode Alliance Sightglass timing hooks (`bench.start` / `bench.end`).

use std::collections::BTreeMap;
use std::fs::{File, Metadata, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Component, Path, PathBuf};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use wasmi::{Caller, Engine, Linker, Memory, StoreLimits, StoreLimitsBuilder};

// Standard WASI Preview 1 errno constants.
pub const ERRNO_SUCCESS: i32 = 0;
pub const ERRNO_ACCES: i32 = 2;
pub const ERRNO_BADF: i32 = 8;
pub const ERRNO_INVAL: i32 = 28;
pub const ERRNO_IO: i32 = 29;
pub const ERRNO_NOENT: i32 = 44;
pub const ERRNO_SPIPE: i32 = 70;

// WASI Preview 1 file types and open flags.
const FILETYPE_CHARACTER_DEVICE: u8 = 2;
const FILETYPE_DIRECTORY: u8 = 3;
const FILETYPE_REGULAR_FILE: u8 = 4;
const OFLAG_CREAT: i32 = 1 << 0;
const OFLAG_DIRECTORY: i32 = 1 << 1;
const OFLAG_EXCL: i32 = 1 << 2;
const OFLAG_TRUNC: i32 = 1 << 3;
const RIGHT_FD_WRITE: i64 = 1 << 6;
const ALL_FILE_RIGHTS: u64 = 0x1FFF_FFFF;

/// Host-side state bound to each `wasmi::Store<HostState>`.
///
/// Tracks the canonicalized workspace capability root, memory/instance limits,
/// open guest file descriptors, captured stdio streams, and optional Sightglass
/// benchmark phase timestamps.
pub struct HostState {
    pub workspace: PathBuf,
    pub limits: StoreLimits,
    pub args: Vec<String>,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub exit_code: Option<i32>,
    pub bench_started: Option<Instant>,
    pub bench_elapsed_us: Option<u128>,
    files: BTreeMap<u32, File>,
    next_fd: u32,
    rng_state: u64,
}

impl HostState {
    /// Creates a new isolated host state for a single sandbox invocation.
    ///
    /// Args:
    ///   workspace: Canonicalized host directory exposed as preopened `fd = 3`.
    ///   max_mem_bytes: Hard upper bound on guest linear memory in bytes.
    ///   args: Guest command-line arguments (`argv[0]` is typically module name).
    ///
    /// Returns:
    ///   Initialized `HostState` with stdio (`0..=2`), preopen (`3`), and empty
    ///   file table starting at `fd = 4`.
    pub fn new(workspace: PathBuf, max_mem_bytes: usize, args: Vec<String>) -> Self {
        let limits = StoreLimitsBuilder::new()
            .memory_size(max_mem_bytes)
            .table_elements(4096)
            .instances(4)
            .memories(2)
            .build();
        let seed = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(0x9E37_79B9_7F4A_7C15);
        Self {
            workspace,
            limits,
            args,
            stdout: Vec::new(),
            stderr: Vec::new(),
            exit_code: None,
            bench_started: None,
            bench_elapsed_us: None,
            files: BTreeMap::new(),
            next_fd: 4, // 0=stdin, 1=stdout, 2=stderr, 3=preopened workspace dir
            rng_state: seed ^ 0xA076_1D64_78BD_642F,
        }
    }

    /// Generates the next pseudo-random 64-bit value via SplitMix64.
    ///
    /// Returns:
    ///   A 64-bit word suitable for WASI `random_get` (e.g., HashMap seeding).
    fn next_u64(&mut self) -> u64 {
        self.rng_state = self.rng_state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.rng_state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
}

/// Strictly resolves a guest relative path inside the preopened workspace.
///
/// Rejects empty strings, embedded NUL bytes, absolute/prefix paths, `..`
/// parent-directory components, and symlinks whose canonical target escapes
/// `workspace`.
///
/// Args:
///   workspace: Canonicalized host workspace root.
///   raw: Guest-supplied UTF-8 path string relative to `fd = 3`.
///
/// Returns:
///   `Ok(PathBuf)` confined inside `workspace`, or `Err(wasi_errno)`.
pub fn resolve_workspace_path(workspace: &Path, raw: &str) -> Result<PathBuf, i32> {
    if raw.is_empty() || raw.bytes().any(|b| b == 0) {
        return Err(ERRNO_INVAL);
    }
    let mut joined = workspace.to_path_buf();
    for comp in Path::new(raw).components() {
        match comp {
            Component::Normal(part) => joined.push(part),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(ERRNO_ACCES);
            }
        }
    }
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

/// Extracts the guest's exported linear `"memory"` handle from a host callback.
fn guest_mem(caller: &Caller<'_, HostState>) -> Result<Memory, wasmi::Error> {
    caller
        .get_export("memory")
        .and_then(|e| e.into_memory())
        .ok_or_else(|| wasmi::Error::new("missing exported linear memory"))
}

/// Reads a UTF-8 guest string slice from linear memory with a 4 KiB safety cap.
fn read_guest_path(
    caller: &Caller<'_, HostState>,
    mem: &Memory,
    ptr: i32,
    len: i32,
) -> Result<String, i32> {
    if ptr < 0 || len < 0 || len > 4096 {
        return Err(ERRNO_INVAL);
    }
    let mut raw = vec![0u8; len as usize];
    mem.read(caller, ptr as usize, &mut raw)
        .map_err(|_| ERRNO_INVAL)?;
    String::from_utf8(raw).map_err(|_| ERRNO_INVAL)
}

/// Serializes a 64-byte WASI Preview 1 `filestat` struct into guest memory.
///
/// Args:
///   caller: Active `wasmi` host callback context.
///   mem: Guest linear memory handle.
///   buf_ptr: Guest pointer to a 64-byte `filestat` buffer.
///   filetype: WASI `filetype` discriminant (character device, directory, or file).
///   meta: Optional host `Metadata` supplying file size and modification time.
fn write_filestat(
    caller: &mut Caller<'_, HostState>,
    mem: &Memory,
    buf_ptr: i32,
    filetype: u8,
    meta: Option<&Metadata>,
) -> i32 {
    let mut buf = [0u8; 64];
    let size = meta.map(|m| m.len()).unwrap_or(0);
    let mtime_ns = meta
        .and_then(|m| m.modified().ok())
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0);
    // Layout: dev(0..8), ino(8..16), filetype(16), pad(17..24),
    //         nlink(24..32), size(32..40), atim(40..48), mtim(48..56), ctim(56..64).
    buf[16] = filetype;
    buf[24..32].copy_from_slice(&1u64.to_le_bytes());
    buf[32..40].copy_from_slice(&size.to_le_bytes());
    buf[40..48].copy_from_slice(&mtime_ns.to_le_bytes());
    buf[48..56].copy_from_slice(&mtime_ns.to_le_bytes());
    buf[56..64].copy_from_slice(&mtime_ns.to_le_bytes());
    if mem.write(caller, buf_ptr as usize, &buf).is_err() {
        return ERRNO_INVAL;
    }
    ERRNO_SUCCESS
}

/// Registers the capability-checked `wasi_snapshot_preview1` and Sightglass
/// `bench` imports on a fresh `wasmi::Linker`.
///
/// Args:
///   engine: Shared `wasmi::Engine` used to validate host function signatures.
///
/// Returns:
///   A configured `Linker<HostState>` ready to instantiate any WASI Preview 1
///   or Sightglass benchmark module.
///
/// Errors:
///   Returns `wasmi::Error` if any host binding fails to register.
pub fn register_wasi(engine: &Engine) -> Result<Linker<HostState>, wasmi::Error> {
    let mut linker = Linker::<HostState>::new(engine);
    register_fd_ops(&mut linker)?;
    register_path_ops(&mut linker)?;
    register_process_and_env_ops(&mut linker)?;
    register_bench_hooks(&mut linker)?;
    Ok(linker)
}

/// Registers file-descriptor I/O, seek, preopen, and metadata WASI imports.
fn register_fd_ops(linker: &mut Linker<HostState>) -> Result<(), wasmi::Error> {
    // fd_write(fd, iovs_ptr, iovs_len, nwritten_ptr) -> errno
    linker.func_wrap(
        "wasi_snapshot_preview1",
        "fd_write",
        |mut caller: Caller<'_, HostState>,
         fd: i32,
         iovs: i32,
         iovs_len: i32,
         nwritten_ptr: i32|
         -> Result<i32, wasmi::Error> {
            let mem = guest_mem(&caller)?;
            let mut total: u32 = 0;
            let mut scratch = vec![0u8; 64 * 1024];
            for idx in 0..iovs_len.max(0) as usize {
                let mut hdr = [0u8; 8];
                if mem.read(&caller, (iovs as usize) + idx * 8, &mut hdr).is_err() {
                    return Ok(ERRNO_INVAL);
                }
                let ptr = u32::from_le_bytes(hdr[0..4].try_into().unwrap()) as usize;
                let mut rem = u32::from_le_bytes(hdr[4..8].try_into().unwrap()) as usize;
                let mut off = 0usize;
                while rem > 0 {
                    let take = rem.min(scratch.len());
                    if mem.read(&caller, ptr + off, &mut scratch[..take]).is_err() {
                        return Ok(ERRNO_INVAL);
                    }
                    let st = caller.data_mut();
                    match fd {
                        1 => st.stdout.extend_from_slice(&scratch[..take]),
                        2 => st.stderr.extend_from_slice(&scratch[..take]),
                        n if n >= 4 => match st.files.get_mut(&(n as u32)) {
                            Some(f) => {
                                if f.write_all(&scratch[..take]).is_err() {
                                    return Ok(ERRNO_IO);
                                }
                            }
                            None => return Ok(ERRNO_BADF),
                        },
                        _ => return Ok(ERRNO_BADF),
                    }
                    off += take;
                    rem -= take;
                    total = total.saturating_add(take as u32);
                }
            }
            let _ = mem.write(&mut caller, nwritten_ptr as usize, &total.to_le_bytes());
            Ok(ERRNO_SUCCESS)
        },
    )?;

    // fd_read(fd, iovs_ptr, iovs_len, nread_ptr) -> errno
    linker.func_wrap(
        "wasi_snapshot_preview1",
        "fd_read",
        |mut caller: Caller<'_, HostState>,
         fd: i32,
         iovs: i32,
         iovs_len: i32,
         nread_ptr: i32|
         -> Result<i32, wasmi::Error> {
            let mem = guest_mem(&caller)?;
            let mut total: u32 = 0;
            for idx in 0..iovs_len.max(0) as usize {
                let mut hdr = [0u8; 8];
                if mem.read(&caller, (iovs as usize) + idx * 8, &mut hdr).is_err() {
                    return Ok(ERRNO_INVAL);
                }
                let ptr = u32::from_le_bytes(hdr[0..4].try_into().unwrap()) as usize;
                let len = u32::from_le_bytes(hdr[4..8].try_into().unwrap()) as usize;
                if len == 0 || fd == 0 {
                    continue;
                }
                let cap = len.min(4 * 1024 * 1024);
                let mut buf = vec![0u8; cap];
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
                if n < cap {
                    break;
                }
            }
            let _ = mem.write(&mut caller, nread_ptr as usize, &total.to_le_bytes());
            Ok(ERRNO_SUCCESS)
        },
    )?;

    // fd_seek(fd, offset, whence, newoffset_ptr) -> errno
    linker.func_wrap(
        "wasi_snapshot_preview1",
        "fd_seek",
        |mut caller: Caller<'_, HostState>,
         fd: i32,
         offset: i64,
         whence: i32,
         newoffset_ptr: i32|
         -> Result<i32, wasmi::Error> {
            if fd <= 2 {
                return Ok(ERRNO_SPIPE);
            }
            let seek_pos = match whence {
                0 => SeekFrom::Start(offset.max(0) as u64),
                1 => SeekFrom::Current(offset),
                2 => SeekFrom::End(offset),
                _ => return Ok(ERRNO_INVAL),
            };
            let pos = match caller.data_mut().files.get_mut(&(fd as u32)) {
                Some(f) => f.seek(seek_pos).map_err(|_| ERRNO_IO),
                None => Err(ERRNO_BADF),
            };
            let Ok(pos) = pos else {
                return Ok(pos.unwrap_err());
            };
            let mem = guest_mem(&caller)?;
            let _ = mem.write(&mut caller, newoffset_ptr as usize, &pos.to_le_bytes());
            Ok(ERRNO_SUCCESS)
        },
    )?;

    // fd_tell(fd, offset_ptr) -> errno
    linker.func_wrap(
        "wasi_snapshot_preview1",
        "fd_tell",
        |mut caller: Caller<'_, HostState>, fd: i32, offset_ptr: i32| -> Result<i32, wasmi::Error> {
            let pos = match caller.data_mut().files.get_mut(&(fd as u32)) {
                Some(f) => f.stream_position().map_err(|_| ERRNO_IO),
                None => Err(ERRNO_BADF),
            };
            let Ok(pos) = pos else {
                return Ok(pos.unwrap_err());
            };
            let mem = guest_mem(&caller)?;
            let _ = mem.write(&mut caller, offset_ptr as usize, &pos.to_le_bytes());
            Ok(ERRNO_SUCCESS)
        },
    )?;

    // fd_prestat_get(fd, prestat_ptr) -> errno (only fd=3 is preopened as ".")
    linker.func_wrap(
        "wasi_snapshot_preview1",
        "fd_prestat_get",
        |mut caller: Caller<'_, HostState>, fd: i32, prestat_ptr: i32| -> Result<i32, wasmi::Error> {
            if fd != 3 {
                return Ok(ERRNO_BADF);
            }
            let mem = guest_mem(&caller)?;
            let mut buf = [0u8; 8];
            // tag = 0 (PREOPENTYPE_DIR), pr_name_len = 1 (".")
            buf[4..8].copy_from_slice(&1u32.to_le_bytes());
            if mem.write(&mut caller, prestat_ptr as usize, &buf).is_err() {
                return Ok(ERRNO_INVAL);
            }
            Ok(ERRNO_SUCCESS)
        },
    )?;

    // fd_prestat_dir_name(fd, path_ptr, path_len) -> errno
    linker.func_wrap(
        "wasi_snapshot_preview1",
        "fd_prestat_dir_name",
        |mut caller: Caller<'_, HostState>,
         fd: i32,
         path_ptr: i32,
         path_len: i32|
         -> Result<i32, wasmi::Error> {
            if fd != 3 {
                return Ok(ERRNO_BADF);
            }
            if path_len < 1 {
                return Ok(ERRNO_INVAL);
            }
            let mem = guest_mem(&caller)?;
            if mem.write(&mut caller, path_ptr as usize, b".").is_err() {
                return Ok(ERRNO_INVAL);
            }
            Ok(ERRNO_SUCCESS)
        },
    )?;

    // fd_fdstat_get(fd, stat_ptr) -> errno (24-byte WASI fdstat struct)
    linker.func_wrap(
        "wasi_snapshot_preview1",
        "fd_fdstat_get",
        |mut caller: Caller<'_, HostState>, fd: i32, stat_ptr: i32| -> Result<i32, wasmi::Error> {
            let filetype = match fd {
                0..=2 => FILETYPE_CHARACTER_DEVICE,
                3 => FILETYPE_DIRECTORY,
                n if n >= 4 && caller.data().files.contains_key(&(n as u32)) => FILETYPE_REGULAR_FILE,
                _ => return Ok(ERRNO_BADF),
            };
            let mem = guest_mem(&caller)?;
            let mut buf = [0u8; 24];
            buf[0] = filetype;
            buf[8..16].copy_from_slice(&ALL_FILE_RIGHTS.to_le_bytes());
            buf[16..24].copy_from_slice(&ALL_FILE_RIGHTS.to_le_bytes());
            if mem.write(&mut caller, stat_ptr as usize, &buf).is_err() {
                return Ok(ERRNO_INVAL);
            }
            Ok(ERRNO_SUCCESS)
        },
    )?;

    // fd_filestat_get(fd, buf_ptr) -> errno
    linker.func_wrap(
        "wasi_snapshot_preview1",
        "fd_filestat_get",
        |mut caller: Caller<'_, HostState>, fd: i32, buf_ptr: i32| -> Result<i32, wasmi::Error> {
            let mem = guest_mem(&caller)?;
            match fd {
                0..=2 => Ok(write_filestat(&mut caller, &mem, buf_ptr, FILETYPE_CHARACTER_DEVICE, None)),
                3 => Ok(write_filestat(&mut caller, &mem, buf_ptr, FILETYPE_DIRECTORY, None)),
                n if n >= 4 => {
                    let meta = match caller.data().files.get(&(n as u32)) {
                        Some(f) => f.metadata().ok(),
                        None => return Ok(ERRNO_BADF),
                    };
                    let ft = if meta.as_ref().is_some_and(|m| m.is_dir()) {
                        FILETYPE_DIRECTORY
                    } else {
                        FILETYPE_REGULAR_FILE
                    };
                    Ok(write_filestat(&mut caller, &mem, buf_ptr, ft, meta.as_ref()))
                }
                _ => Ok(ERRNO_BADF),
            }
        },
    )?;

    // fd_close(fd) -> errno
    linker.func_wrap(
        "wasi_snapshot_preview1",
        "fd_close",
        |mut caller: Caller<'_, HostState>, fd: i32| -> i32 {
            if (0..=2).contains(&fd) {
                return ERRNO_SUCCESS;
            }
            if caller.data_mut().files.remove(&(fd as u32)).is_some() {
                ERRNO_SUCCESS
            } else {
                ERRNO_BADF
            }
        },
    )?;

    // Benign metadata/sync no-ops required by WASI libc runtimes.
    linker.func_wrap(
        "wasi_snapshot_preview1",
        "fd_fdstat_set_flags",
        |_c: Caller<'_, HostState>, _fd: i32, _flags: i32| -> i32 { ERRNO_SUCCESS },
    )?;
    linker.func_wrap(
        "wasi_snapshot_preview1",
        "fd_advise",
        |_c: Caller<'_, HostState>, _fd: i32, _off: i64, _len: i64, _adv: i32| -> i32 {
            ERRNO_SUCCESS
        },
    )?;
    linker.func_wrap(
        "wasi_snapshot_preview1",
        "fd_sync",
        |_c: Caller<'_, HostState>, _fd: i32| -> i32 { ERRNO_SUCCESS },
    )?;
    linker.func_wrap(
        "wasi_snapshot_preview1",
        "fd_datasync",
        |_c: Caller<'_, HostState>, _fd: i32| -> i32 { ERRNO_SUCCESS },
    )?;
    Ok(())
}

/// Registers workspace-confined path resolution imports (`path_open`, `path_filestat_get`).
fn register_path_ops(linker: &mut Linker<HostState>) -> Result<(), wasmi::Error> {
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
         rights_base: i64,
         _rights_inh: i64,
         _fdflags: i32,
         opened_fd_ptr: i32|
         -> Result<i32, wasmi::Error> {
            if dirfd != 3 {
                return Ok(ERRNO_ACCES);
            }
            let mem = guest_mem(&caller)?;
            let path_str = match read_guest_path(&caller, &mem, path_ptr, path_len) {
                Ok(s) => s,
                Err(code) => return Ok(code),
            };
            let target = match resolve_workspace_path(&caller.data().workspace, &path_str) {
                Ok(p) => p,
                Err(code) => return Ok(code),
            };
            let create = (oflags & OFLAG_CREAT) != 0;
            let excl = (oflags & OFLAG_EXCL) != 0;
            let trunc = (oflags & OFLAG_TRUNC) != 0;
            let want_dir = (oflags & OFLAG_DIRECTORY) != 0;
            let want_write = create || trunc || ((rights_base & RIGHT_FD_WRITE) != 0 && !want_dir && !target.is_dir());

            let file = if want_dir {
                File::open(&target)
            } else {
                OpenOptions::new()
                    .read(true)
                    .write(want_write)
                    .create(create)
                    .create_new(create && excl)
                    .truncate(trunc)
                    .open(&target)
                    .or_else(|_| File::open(&target))
            };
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

    // path_filestat_get(dirfd, flags, path_ptr, path_len, buf_ptr) -> errno
    linker.func_wrap(
        "wasi_snapshot_preview1",
        "path_filestat_get",
        |mut caller: Caller<'_, HostState>,
         dirfd: i32,
         _flags: i32,
         path_ptr: i32,
         path_len: i32,
         buf_ptr: i32|
         -> Result<i32, wasmi::Error> {
            if dirfd != 3 {
                return Ok(ERRNO_ACCES);
            }
            let mem = guest_mem(&caller)?;
            let path_str = match read_guest_path(&caller, &mem, path_ptr, path_len) {
                Ok(s) => s,
                Err(code) => return Ok(code),
            };
            let target = match resolve_workspace_path(&caller.data().workspace, &path_str) {
                Ok(p) => p,
                Err(code) => return Ok(code),
            };
            let Ok(meta) = std::fs::metadata(&target) else {
                return Ok(ERRNO_NOENT);
            };
            let ft = if meta.is_dir() {
                FILETYPE_DIRECTORY
            } else {
                FILETYPE_REGULAR_FILE
            };
            Ok(write_filestat(&mut caller, &mem, buf_ptr, ft, Some(&meta)))
        },
    )?;
    Ok(())
}

/// Registers process lifecycle, argv, zero-env hygiene, clock, and entropy imports.
fn register_process_and_env_ops(linker: &mut Linker<HostState>) -> Result<(), wasmi::Error> {
    // proc_exit(code) -> trap with captured exit status
    linker.func_wrap(
        "wasi_snapshot_preview1",
        "proc_exit",
        |mut caller: Caller<'_, HostState>, code: i32| -> Result<(), wasmi::Error> {
            caller.data_mut().exit_code = Some(code);
            Err(wasmi::Error::new("wasi:proc_exit"))
        },
    )?;

    // environ_sizes_get / environ_get -> always expose 0 host env vars (zero ambient secrets).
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
        |_c: Caller<'_, HostState>, _argv: i32, _buf: i32| -> i32 { ERRNO_SUCCESS },
    )?;

    // args_sizes_get / args_get -> pass configured guest argv cleanly.
    linker.func_wrap(
        "wasi_snapshot_preview1",
        "args_sizes_get",
        |mut caller: Caller<'_, HostState>, count_ptr: i32, size_ptr: i32| -> Result<i32, wasmi::Error> {
            let mem = guest_mem(&caller)?;
            let count = caller.data().args.len() as u32;
            let buf_size: u32 = caller
                .data()
                .args
                .iter()
                .map(|a| (a.len() + 1) as u32)
                .sum();
            let _ = mem.write(&mut caller, count_ptr as usize, &count.to_le_bytes());
            let _ = mem.write(&mut caller, size_ptr as usize, &buf_size.to_le_bytes());
            Ok(ERRNO_SUCCESS)
        },
    )?;
    linker.func_wrap(
        "wasi_snapshot_preview1",
        "args_get",
        |mut caller: Caller<'_, HostState>, argv_ptr: i32, argv_buf_ptr: i32| -> Result<i32, wasmi::Error> {
            let mem = guest_mem(&caller)?;
            let args = caller.data().args.clone();
            let mut cur_buf = argv_buf_ptr as usize;
            for (idx, arg) in args.iter().enumerate() {
                if mem
                    .write(&mut caller, (argv_ptr as usize) + idx * 4, &(cur_buf as u32).to_le_bytes())
                    .is_err()
                {
                    return Ok(ERRNO_INVAL);
                }
                let mut bytes = arg.as_bytes().to_vec();
                bytes.push(0);
                if mem.write(&mut caller, cur_buf, &bytes).is_err() {
                    return Ok(ERRNO_INVAL);
                }
                cur_buf += bytes.len();
            }
            Ok(ERRNO_SUCCESS)
        },
    )?;

    // random_get(buf_ptr, buf_len) -> fill guest memory with SplitMix64 entropy.
    linker.func_wrap(
        "wasi_snapshot_preview1",
        "random_get",
        |mut caller: Caller<'_, HostState>, buf_ptr: i32, buf_len: i32| -> Result<i32, wasmi::Error> {
            if buf_len < 0 {
                return Ok(ERRNO_INVAL);
            }
            let mem = guest_mem(&caller)?;
            let mut out = vec![0u8; buf_len as usize];
            for chunk in out.chunks_mut(8) {
                let word = caller.data_mut().next_u64().to_le_bytes();
                chunk.copy_from_slice(&word[..chunk.len()]);
            }
            if mem.write(&mut caller, buf_ptr as usize, &out).is_err() {
                return Ok(ERRNO_INVAL);
            }
            Ok(ERRNO_SUCCESS)
        },
    )?;

    // clock_time_get / clock_res_get / sched_yield.
    linker.func_wrap(
        "wasi_snapshot_preview1",
        "clock_time_get",
        |mut caller: Caller<'_, HostState>,
         _clock_id: i32,
         _precision: i64,
         time_ptr: i32|
         -> Result<i32, wasmi::Error> {
            let mem = guest_mem(&caller)?;
            let ns = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos() as u64)
                .unwrap_or(0);
            if mem.write(&mut caller, time_ptr as usize, &ns.to_le_bytes()).is_err() {
                return Ok(ERRNO_INVAL);
            }
            Ok(ERRNO_SUCCESS)
        },
    )?;
    linker.func_wrap(
        "wasi_snapshot_preview1",
        "clock_res_get",
        |mut caller: Caller<'_, HostState>, _clock_id: i32, res_ptr: i32| -> Result<i32, wasmi::Error> {
            let mem = guest_mem(&caller)?;
            let _ = mem.write(&mut caller, res_ptr as usize, &1_000u64.to_le_bytes());
            Ok(ERRNO_SUCCESS)
        },
    )?;
    linker.func_wrap(
        "wasi_snapshot_preview1",
        "sched_yield",
        |_c: Caller<'_, HostState>| -> i32 { ERRNO_SUCCESS },
    )?;
    Ok(())
}

/// Registers Bytecode Alliance Sightglass `bench.start` / `bench.end` markers.
fn register_bench_hooks(linker: &mut Linker<HostState>) -> Result<(), wasmi::Error> {
    linker.func_wrap("bench", "start", |mut caller: Caller<'_, HostState>| {
        caller.data_mut().bench_started = Some(Instant::now());
    })?;
    linker.func_wrap("bench", "end", |mut caller: Caller<'_, HostState>| {
        if let Some(t0) = caller.data().bench_started {
            caller.data_mut().bench_elapsed_us = Some(t0.elapsed().as_micros());
        }
    })?;
    Ok(())
}
