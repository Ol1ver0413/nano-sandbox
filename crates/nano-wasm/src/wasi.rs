//! Chapter W1: Capability-Based WASI Preview 1 Host (`wasi_snapshot_preview1`).
//!
//! Implements the WASI Preview 1 system-call boundary directly in pure Rust so
//! readers can audit every capability check without hidden third-party runtime
//! layers:
//! - Linear memory bounds & `ResourceLimiter` cap (blocks `memory.grow` DoS).
//! - Single preopened workspace directory (`fd = 3`, virtual path `"."`):
//!   `resolve_workspace_path` rejects absolute paths, `..` traversal, NUL
//!   bytes, dangling symlinks, and symlinks escaping `--workspace`.
//!   *(Production note: host-side symlink races can be closed further with
//!   `cap-std` / Linux `openat2(RESOLVE_BENEATH)`.)*
//! - Bounded host resources: `MAX_OPEN_FDS = 64`, `MAX_STDIO_BYTES = 16 MiB`,
//!   `MAX_IOVS = 1024`, zero-alloc in-place `random_get`, and stack-buffered
//!   `fd_write` so a single WASI call cannot OOM the host.
//! - Zero host environment variables (`environ_sizes_get` returns 0) and zero
//!   network imports (network exfiltration is structurally unrepresentable).
//! - Native Bytecode Alliance Sightglass timing hooks (`bench.start` / `bench.end`).

use std::collections::BTreeMap;
use std::fs::{File, Metadata, OpenOptions};
use std::io::{ErrorKind, Read, Seek, SeekFrom, Write};
use std::path::{Component, Path, PathBuf};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use wasmi::{Caller, Engine, Linker, Memory, StoreLimits, StoreLimitsBuilder};

// Standard WASI Preview 1 errno constants (module-private).
const ERRNO_SUCCESS: i32 = 0;
const ERRNO_ACCES: i32 = 2;
const ERRNO_BADF: i32 = 8;
const ERRNO_EXIST: i32 = 20;
const ERRNO_INVAL: i32 = 28;
const ERRNO_IO: i32 = 29;
const ERRNO_MFILE: i32 = 33;
const ERRNO_NOENT: i32 = 44;
const ERRNO_SPIPE: i32 = 70;

// WASI Preview 1 file types, open flags, and host resource caps.
const FILETYPE_CHARACTER_DEVICE: u8 = 2;
const FILETYPE_DIRECTORY: u8 = 3;
const FILETYPE_REGULAR_FILE: u8 = 4;
const OFLAG_CREAT: i32 = 1 << 0;
const OFLAG_DIRECTORY: i32 = 1 << 1;
const OFLAG_EXCL: i32 = 1 << 2;
const OFLAG_TRUNC: i32 = 1 << 3;
const RIGHT_FD_WRITE: i64 = 1 << 6;
const ALL_FILE_RIGHTS: u64 = 0x1FFF_FFFF;
const MAX_OPEN_FDS: usize = 64;
const MAX_IOVS: usize = 1024;
const MAX_STDIO_BYTES: usize = 16 * 1024 * 1024;
const MAX_READ_CHUNK: usize = 64 * 1024;

/// Host-side capability state bound to each `wasmi::Store<HostState>`.
///
/// Tracks the canonicalized workspace root, linear-memory/instance limits,
/// bounded open file table, capped stdio capture buffers, and optional
/// Sightglass phase timestamps.
pub struct HostState {
    /// Canonical host directory mapped to preopened WASI `fd = 3`.
    pub workspace: PathBuf,
    /// `wasmi` resource limiter enforcing `--max-mem-mb`.
    pub limits: StoreLimits,
    /// Guest `argv` exposed via `args_sizes_get` / `args_get`.
    pub args: Vec<String>,
    /// Captured guest stdout (capped at `MAX_STDIO_BYTES`).
    pub stdout: Vec<u8>,
    /// Captured guest stderr (capped at `MAX_STDIO_BYTES`).
    pub stderr: Vec<u8>,
    /// Exit status recorded by `proc_exit`.
    pub exit_code: Option<i32>,
    /// Start timestamp recorded by Sightglass `bench.start`.
    pub bench_started: Option<Instant>,
    /// Elapsed microseconds recorded between `bench.start` and `bench.end`.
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
    ///   Initialized `HostState` with stdio (`0..=2`), preopen (`3`), and an
    ///   empty file table starting at `fd = 4`.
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

    /// Generates the next 64-bit pseudo-random word via SplitMix64.
    ///
    /// Note: Non-cryptographic PRNG intended for `HashMap` seeding and
    /// deterministic benchmarks; production hosts should back `random_get`
    /// with OS `getrandom(2)`.
    fn next_u64(&mut self) -> u64 {
        self.rng_state = self.rng_state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.rng_state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    /// Appends bytes to captured stdout/stderr while enforcing `MAX_STDIO_BYTES`.
    fn push_stdio(dst: &mut Vec<u8>, data: &[u8]) -> Result<(), i32> {
        if dst.len().saturating_add(data.len()) > MAX_STDIO_BYTES {
            return Err(ERRNO_IO);
        }
        dst.extend_from_slice(data);
        Ok(())
    }
}

/// Strictly resolves a guest relative path inside the preopened workspace.
///
/// Rejects empty paths, embedded NUL bytes, absolute/prefix paths, `..`
/// components, **dangling symlinks**, and symlinks pointing outside `workspace`.
///
/// Args:
///   workspace: Canonicalized host workspace root.
///   raw: Guest-supplied UTF-8 path string relative to `fd = 3`.
///
/// Returns:
///   `Ok(PathBuf)` canonicalized strictly inside `workspace`, or `Err(wasi_errno)`.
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

    // Use `symlink_metadata` (never `exists()`) so dangling symlinks pointing
    // outside the workspace cannot bypass canonicalization during `O_CREAT`.
    if let Ok(meta) = std::fs::symlink_metadata(&joined) {
        if meta.file_type().is_symlink() {
            let canon = std::fs::canonicalize(&joined).map_err(|_| ERRNO_ACCES)?;
            if !canon.starts_with(workspace) {
                return Err(ERRNO_ACCES);
            }
            return Ok(canon);
        }
        let canon = std::fs::canonicalize(&joined).map_err(|_| ERRNO_ACCES)?;
        if !canon.starts_with(workspace) {
            return Err(ERRNO_ACCES);
        }
        Ok(canon)
    } else {
        let parent = joined.parent().ok_or(ERRNO_ACCES)?;
        let file_name = joined.file_name().ok_or(ERRNO_INVAL)?;
        let canon_parent = std::fs::canonicalize(parent).map_err(|_| ERRNO_NOENT)?;
        if !canon_parent.starts_with(workspace) {
            return Err(ERRNO_ACCES);
        }
        Ok(canon_parent.join(file_name))
    }
}

/// Converts a Wasm32 `i32` guest pointer to an unsigned `usize` without sign-extension.
#[inline]
fn guest_ptr(p: i32) -> usize {
    (p as u32) as usize
}

/// Extracts the guest's exported linear `"memory"` handle.
fn guest_mem(caller: &Caller<'_, HostState>) -> Result<Memory, wasmi::Error> {
    caller
        .get_export("memory")
        .and_then(|e| e.into_memory())
        .ok_or_else(|| wasmi::Error::new("missing exported linear memory"))
}

/// Writes a little-endian `u32` into guest linear memory at `ptr`.
fn write_u32(caller: &mut Caller<'_, HostState>, mem: &Memory, ptr: i32, val: u32) -> Result<(), i32> {
    mem.write(caller, guest_ptr(ptr), &val.to_le_bytes())
        .map_err(|_| ERRNO_INVAL)
}

/// Writes a little-endian `u64` into guest linear memory at `ptr`.
fn write_u64(caller: &mut Caller<'_, HostState>, mem: &Memory, ptr: i32, val: u64) -> Result<(), i32> {
    mem.write(caller, guest_ptr(ptr), &val.to_le_bytes())
        .map_err(|_| ERRNO_INVAL)
}

/// Reads the `idx`-th `(buf_ptr, buf_len)` WASI `ciovec`/`iovec` entry safely.
fn read_iovec(caller: &Caller<'_, HostState>, mem: &Memory, iovs: i32, idx: usize) -> Result<(usize, usize), i32> {
    let off = idx
        .checked_mul(8)
        .and_then(|d| guest_ptr(iovs).checked_add(d))
        .ok_or(ERRNO_INVAL)?;
    let mut hdr = [0u8; 8];
    mem.read(caller, off, &mut hdr).map_err(|_| ERRNO_INVAL)?;
    let ptr = u32::from_le_bytes(hdr[0..4].try_into().unwrap()) as usize;
    let len = u32::from_le_bytes(hdr[4..8].try_into().unwrap()) as usize;
    Ok((ptr, len))
}

/// Reads a UTF-8 guest path string from linear memory (capped at 4 KiB).
fn read_guest_path(caller: &Caller<'_, HostState>, mem: &Memory, ptr: i32, len: i32) -> Result<String, i32> {
    if len < 0 || len > 4096 {
        return Err(ERRNO_INVAL);
    }
    let mut raw = vec![0u8; len as usize];
    mem.read(caller, guest_ptr(ptr), &mut raw)
        .map_err(|_| ERRNO_INVAL)?;
    String::from_utf8(raw).map_err(|_| ERRNO_INVAL)
}

/// Serializes a 64-byte WASI Preview 1 `filestat` struct into guest memory.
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
    buf[16] = filetype;
    buf[24..32].copy_from_slice(&1u64.to_le_bytes());
    buf[32..40].copy_from_slice(&size.to_le_bytes());
    buf[40..48].copy_from_slice(&mtime_ns.to_le_bytes());
    buf[48..56].copy_from_slice(&mtime_ns.to_le_bytes());
    buf[56..64].copy_from_slice(&mtime_ns.to_le_bytes());
    if mem.write(caller, guest_ptr(buf_ptr), &buf).is_err() {
        return ERRNO_INVAL;
    }
    ERRNO_SUCCESS
}

/// Registers capability-checked `wasi_snapshot_preview1` and Sightglass `bench`
/// imports on a fresh `wasmi::Linker`.
///
/// Args:
///   engine: Shared `wasmi::Engine` used to validate host function signatures.
///
/// Returns:
///   Configured `Linker<HostState>` ready to instantiate WASI Preview 1 or
///   Sightglass `.wasm` modules.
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
    linker.func_wrap(
        "wasi_snapshot_preview1",
        "fd_write",
        |mut caller: Caller<'_, HostState>,
         fd: i32,
         iovs: i32,
         iovs_len: i32,
         nwritten_ptr: i32|
         -> Result<i32, wasmi::Error> {
            if iovs_len < 0 || (iovs_len as usize) > MAX_IOVS {
                return Ok(ERRNO_INVAL);
            }
            let mem = guest_mem(&caller)?;
            let mut total: u32 = 0;
            let mut scratch = [0u8; 8192];
            for idx in 0..iovs_len as usize {
                let (ptr, mut rem) = match read_iovec(&caller, &mem, iovs, idx) {
                    Ok(v) => v,
                    Err(e) => return Ok(e),
                };
                let mut off = 0usize;
                while rem > 0 {
                    let take = rem.min(scratch.len());
                    let Some(src_addr) = ptr.checked_add(off) else {
                        return Ok(ERRNO_INVAL);
                    };
                    if mem.read(&caller, src_addr, &mut scratch[..take]).is_err() {
                        return Ok(ERRNO_INVAL);
                    }
                    let st = caller.data_mut();
                    match fd {
                        1 => {
                            if let Err(e) = HostState::push_stdio(&mut st.stdout, &scratch[..take]) {
                                return Ok(e);
                            }
                        }
                        2 => {
                            if let Err(e) = HostState::push_stdio(&mut st.stderr, &scratch[..take]) {
                                return Ok(e);
                            }
                        }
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
            Ok(write_u32(&mut caller, &mem, nwritten_ptr, total).err().unwrap_or(ERRNO_SUCCESS))
        },
    )?;

    linker.func_wrap(
        "wasi_snapshot_preview1",
        "fd_read",
        |mut caller: Caller<'_, HostState>,
         fd: i32,
         iovs: i32,
         iovs_len: i32,
         nread_ptr: i32|
         -> Result<i32, wasmi::Error> {
            if iovs_len < 0 || (iovs_len as usize) > MAX_IOVS {
                return Ok(ERRNO_INVAL);
            }
            let mem = guest_mem(&caller)?;
            let mem_len = mem.data_size(&caller);
            let mut total: u32 = 0;
            let mut buf = [0u8; MAX_READ_CHUNK];
            for idx in 0..iovs_len as usize {
                let (ptr, mut rem) = match read_iovec(&caller, &mem, iovs, idx) {
                    Ok(v) => v,
                    Err(e) => return Ok(e),
                };
                if ptr.checked_add(rem).is_none_or(|end| end > mem_len) {
                    return Ok(ERRNO_INVAL);
                }
                if rem == 0 || fd == 0 {
                    continue;
                }
                let mut off = 0usize;
                let mut short_read = false;
                while rem > 0 {
                    let take = rem.min(buf.len());
                    let n = match caller.data_mut().files.get_mut(&(fd as u32)) {
                        Some(f) => f.read(&mut buf[..take]).map_err(|_| ERRNO_IO),
                        None => Err(ERRNO_BADF),
                    };
                    let Ok(n) = n else {
                        return Ok(n.unwrap_err());
                    };
                    if n == 0 {
                        short_read = true;
                        break;
                    }
                    if mem.write(&mut caller, ptr + off, &buf[..n]).is_err() {
                        return Ok(ERRNO_INVAL);
                    }
                    off += n;
                    rem -= n;
                    total = total.saturating_add(n as u32);
                    if n < take {
                        short_read = true;
                        break;
                    }
                }
                if short_read {
                    break;
                }
            }
            Ok(write_u32(&mut caller, &mem, nread_ptr, total).err().unwrap_or(ERRNO_SUCCESS))
        },
    )?;

    linker.func_wrap(
        "wasi_snapshot_preview1",
        "fd_seek",
        |mut caller: Caller<'_, HostState>,
         fd: i32,
         offset: i64,
         whence: i32,
         newoffset_ptr: i32|
         -> Result<i32, wasmi::Error> {
            if fd < 0 {
                return Ok(ERRNO_BADF);
            }
            if fd <= 2 {
                return Ok(ERRNO_SPIPE);
            }
            let seek_pos = match whence {
                0 if offset >= 0 => SeekFrom::Start(offset as u64),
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
            Ok(write_u64(&mut caller, &mem, newoffset_ptr, pos).err().unwrap_or(ERRNO_SUCCESS))
        },
    )?;

    linker.func_wrap(
        "wasi_snapshot_preview1",
        "fd_tell",
        |mut caller: Caller<'_, HostState>, fd: i32, offset_ptr: i32| -> Result<i32, wasmi::Error> {
            if fd < 0 {
                return Ok(ERRNO_BADF);
            }
            let pos = match caller.data_mut().files.get_mut(&(fd as u32)) {
                Some(f) => f.stream_position().map_err(|_| ERRNO_IO),
                None => Err(ERRNO_BADF),
            };
            let Ok(pos) = pos else {
                return Ok(pos.unwrap_err());
            };
            let mem = guest_mem(&caller)?;
            Ok(write_u64(&mut caller, &mem, offset_ptr, pos).err().unwrap_or(ERRNO_SUCCESS))
        },
    )?;

    linker.func_wrap(
        "wasi_snapshot_preview1",
        "fd_prestat_get",
        |mut caller: Caller<'_, HostState>, fd: i32, prestat_ptr: i32| -> Result<i32, wasmi::Error> {
            if fd != 3 {
                return Ok(ERRNO_BADF);
            }
            let mem = guest_mem(&caller)?;
            let mut buf = [0u8; 8];
            buf[4..8].copy_from_slice(&1u32.to_le_bytes()); // tag=DIR(0), pr_name_len=1 (".")
            if mem.write(&mut caller, guest_ptr(prestat_ptr), &buf).is_err() {
                return Ok(ERRNO_INVAL);
            }
            Ok(ERRNO_SUCCESS)
        },
    )?;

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
            if mem.write(&mut caller, guest_ptr(path_ptr), b".").is_err() {
                return Ok(ERRNO_INVAL);
            }
            Ok(ERRNO_SUCCESS)
        },
    )?;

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
            if mem.write(&mut caller, guest_ptr(stat_ptr), &buf).is_err() {
                return Ok(ERRNO_INVAL);
            }
            Ok(ERRNO_SUCCESS)
        },
    )?;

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

    linker.func_wrap(
        "wasi_snapshot_preview1",
        "fd_close",
        |mut caller: Caller<'_, HostState>, fd: i32| -> i32 {
            if (0..=2).contains(&fd) {
                return ERRNO_SUCCESS;
            }
            if fd >= 4 && caller.data_mut().files.remove(&(fd as u32)).is_some() {
                ERRNO_SUCCESS
            } else {
                ERRNO_BADF
            }
        },
    )?;

    // Benign metadata/sync no-ops required by WASI libc runtimes.
    linker.func_wrap("wasi_snapshot_preview1", "fd_fdstat_set_flags", |_: Caller<'_, HostState>, _: i32, _: i32| ERRNO_SUCCESS)?;
    linker.func_wrap("wasi_snapshot_preview1", "fd_advise", |_: Caller<'_, HostState>, _: i32, _: i64, _: i64, _: i32| ERRNO_SUCCESS)?;
    linker.func_wrap("wasi_snapshot_preview1", "fd_sync", |_: Caller<'_, HostState>, _: i32| ERRNO_SUCCESS)?;
    linker.func_wrap("wasi_snapshot_preview1", "fd_datasync", |_: Caller<'_, HostState>, _: i32| ERRNO_SUCCESS)?;
    Ok(())
}

/// Registers workspace-confined path resolution imports (`path_open`, `path_filestat_get`).
fn register_path_ops(linker: &mut Linker<HostState>) -> Result<(), wasmi::Error> {
    // Textbook simplification: only preopened workspace root `dirfd == 3` is accepted.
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
            if caller.data().files.len() >= MAX_OPEN_FDS {
                return Ok(ERRNO_MFILE);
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
                let mut opts = OpenOptions::new();
                opts.read(true).write(want_write);
                if create && excl {
                    opts.create_new(true);
                } else {
                    opts.create(create).truncate(trunc);
                }
                match opts.open(&target) {
                    Ok(f) => Ok(f),
                    // Only allow read-only fallback when caller requested default open (not create/excl/trunc).
                    Err(_) if !create && !excl && !trunc => File::open(&target),
                    Err(e) => Err(e),
                }
            };
            let f = match file {
                Ok(f) => f,
                Err(e) => {
                    return Ok(match e.kind() {
                        ErrorKind::AlreadyExists => ERRNO_EXIST,
                        ErrorKind::PermissionDenied => ERRNO_ACCES,
                        ErrorKind::NotFound => ERRNO_NOENT,
                        _ => ERRNO_IO,
                    });
                }
            };

            let Some(next_fd) = caller.data().next_fd.checked_add(1) else {
                return Ok(ERRNO_MFILE);
            };
            let fd = caller.data().next_fd;
            if write_u32(&mut caller, &mem, opened_fd_ptr, fd).is_err() {
                return Ok(ERRNO_INVAL);
            }
            caller.data_mut().next_fd = next_fd;
            caller.data_mut().files.insert(fd, f);
            Ok(ERRNO_SUCCESS)
        },
    )?;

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
    linker.func_wrap(
        "wasi_snapshot_preview1",
        "proc_exit",
        |mut caller: Caller<'_, HostState>, code: i32| -> Result<(), wasmi::Error> {
            caller.data_mut().exit_code = Some(code);
            Err(wasmi::Error::new("wasi:proc_exit"))
        },
    )?;

    // Always expose 0 host environment variables (zero ambient secret leakage).
    linker.func_wrap(
        "wasi_snapshot_preview1",
        "environ_sizes_get",
        |mut caller: Caller<'_, HostState>, count_ptr: i32, size_ptr: i32| -> Result<i32, wasmi::Error> {
            let mem = guest_mem(&caller)?;
            if write_u32(&mut caller, &mem, count_ptr, 0).is_err()
                || write_u32(&mut caller, &mem, size_ptr, 0).is_err()
            {
                return Ok(ERRNO_INVAL);
            }
            Ok(ERRNO_SUCCESS)
        },
    )?;
    linker.func_wrap("wasi_snapshot_preview1", "environ_get", |_: Caller<'_, HostState>, _: i32, _: i32| ERRNO_SUCCESS)?;

    linker.func_wrap(
        "wasi_snapshot_preview1",
        "args_sizes_get",
        |mut caller: Caller<'_, HostState>, count_ptr: i32, size_ptr: i32| -> Result<i32, wasmi::Error> {
            let mem = guest_mem(&caller)?;
            let count = caller.data().args.len() as u32;
            let buf_size: u32 = caller.data().args.iter().map(|a| (a.len() + 1) as u32).sum();
            if write_u32(&mut caller, &mem, count_ptr, count).is_err()
                || write_u32(&mut caller, &mem, size_ptr, buf_size).is_err()
            {
                return Ok(ERRNO_INVAL);
            }
            Ok(ERRNO_SUCCESS)
        },
    )?;

    linker.func_wrap(
        "wasi_snapshot_preview1",
        "args_get",
        |mut caller: Caller<'_, HostState>, argv_ptr: i32, argv_buf_ptr: i32| -> Result<i32, wasmi::Error> {
            let mem = guest_mem(&caller)?;
            let args = caller.data().args.clone();
            let argv_base = guest_ptr(argv_ptr);
            let mut cur_buf = guest_ptr(argv_buf_ptr);
            for (idx, arg) in args.iter().enumerate() {
                let Some(slot) = idx.checked_mul(4).and_then(|d| argv_base.checked_add(d)) else {
                    return Ok(ERRNO_INVAL);
                };
                if mem.write(&mut caller, slot, &(cur_buf as u32).to_le_bytes()).is_err() {
                    return Ok(ERRNO_INVAL);
                }
                let mut bytes = arg.as_bytes().to_vec();
                bytes.push(0);
                if mem.write(&mut caller, cur_buf, &bytes).is_err() {
                    return Ok(ERRNO_INVAL);
                }
                let Some(next_buf) = cur_buf.checked_add(bytes.len()) else {
                    return Ok(ERRNO_INVAL);
                };
                cur_buf = next_buf;
            }
            Ok(ERRNO_SUCCESS)
        },
    )?;

    // Zero-allocation in-place fill after bounds-checking guest linear memory.
    linker.func_wrap(
        "wasi_snapshot_preview1",
        "random_get",
        |mut caller: Caller<'_, HostState>, buf_ptr: i32, buf_len: i32| -> Result<i32, wasmi::Error> {
            if buf_len < 0 {
                return Ok(ERRNO_INVAL);
            }
            let mem = guest_mem(&caller)?;
            let start = guest_ptr(buf_ptr);
            let len = buf_len as usize;
            let Some(end) = start.checked_add(len) else {
                return Ok(ERRNO_INVAL);
            };
            if end > mem.data_size(&caller) {
                return Ok(ERRNO_INVAL);
            }
            let (data, st) = mem.data_and_store_mut(&mut caller);
            for chunk in data[start..end].chunks_mut(8) {
                let word = st.next_u64().to_le_bytes();
                chunk.copy_from_slice(&word[..chunk.len()]);
            }
            Ok(ERRNO_SUCCESS)
        },
    )?;

    linker.func_wrap(
        "wasi_snapshot_preview1",
        "clock_time_get",
        |mut caller: Caller<'_, HostState>, _clock_id: i32, _prec: i64, time_ptr: i32| -> Result<i32, wasmi::Error> {
            let mem = guest_mem(&caller)?;
            let ns = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos() as u64)
                .unwrap_or(0);
            Ok(write_u64(&mut caller, &mem, time_ptr, ns).err().unwrap_or(ERRNO_SUCCESS))
        },
    )?;

    linker.func_wrap(
        "wasi_snapshot_preview1",
        "clock_res_get",
        |mut caller: Caller<'_, HostState>, _clock_id: i32, res_ptr: i32| -> Result<i32, wasmi::Error> {
            let mem = guest_mem(&caller)?;
            Ok(write_u64(&mut caller, &mem, res_ptr, 1_000).err().unwrap_or(ERRNO_SUCCESS))
        },
    )?;
    linker.func_wrap("wasi_snapshot_preview1", "sched_yield", |_: Caller<'_, HostState>| ERRNO_SUCCESS)?;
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
