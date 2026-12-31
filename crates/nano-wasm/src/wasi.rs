//! Chapter W1: Capability-Based WASI Preview 1 Host (`wasi_snapshot_preview1`).
//!
//! Enforces the WebAssembly capability boundary in pure Rust so every security
//! invariant can be audited top-to-bottom without hidden third-party runtimes:
//!
//! ```text
//!   Wasm call ─▶ wasmi Linker ─▶ bounds-check linear memory
//!                                      │
//!                                      ▼
//!                 fd=3 workspace / fd-table cap check ─▶ host OS
//! ```
//!
//! Security invariants:
//! - Linear memory bounds & `ResourceLimiter` cap (blocks `memory.grow` DoS).
//! - Single preopened workspace (`fd = 3`, virtual `"."`): [`resolve_workspace_path`]
//!   rejects absolute paths, `..`, NUL bytes, dangling symlinks, and escaping
//!   symlinks. *(Production: pair with `cap-std` / `openat2(RESOLVE_BENEATH)`.)*
//! - Bounded host resources (`MAX_OPEN_FDS = 64`, `MAX_STDIO_BYTES = 16 MiB`,
//!   `MAX_IOVS = 1024`), zero host environment variables, and zero network imports.
//!
//! ABI marshalling lives in `wasi_abi.rs`; POSIX FD I/O and libc runtime shims
//! live in `wasi_fd.rs`.

use std::collections::BTreeMap;
use std::fs::{File, OpenOptions};
use std::path::{Component, Path, PathBuf};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use wasmi::{Caller, Engine, Linker, Memory, StoreLimits, StoreLimitsBuilder};

use crate::wasi_abi::*;
use crate::wasi_fd::{register_fd_io_ops, register_runtime_ops};

// --- Building Blocks: Per-Sandbox Capability State -------------------------

/// Host-side capability state bound to each `wasmi::Store<HostState>`.
///
/// Tracks the canonical workspace root, memory/instance limits, bounded open
/// file table, capped stdio capture buffers, and Sightglass phase timestamps.
pub struct HostState {
    pub workspace: PathBuf,
    pub limits: StoreLimits,
    pub args: Vec<String>,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub exit_code: Option<i32>,
    pub bench_started: Option<Instant>,
    pub bench_elapsed_us: Option<u128>,
    pub(crate) files: BTreeMap<u32, File>,
    next_fd: u32,
    pub(crate) rng_state: u64,
}

impl HostState {
    /// Creates an isolated host state for a single sandbox invocation.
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
            workspace, limits, args,
            stdout: Vec::new(), stderr: Vec::new(),
            exit_code: None, bench_started: None, bench_elapsed_us: None,
            files: BTreeMap::new(),
            next_fd: 4, // 0=stdin, 1=stdout, 2=stderr, 3=preopened workspace dir
            rng_state: seed ^ 0xA076_1D64_78BD_642F,
        }
    }

    /// Appends guest stdio bytes while enforcing `MAX_STDIO_BYTES`.
    pub(crate) fn push_stdio(dst: &mut Vec<u8>, data: &[u8]) -> Result<(), i32> {
        if dst.len().saturating_add(data.len()) > MAX_STDIO_BYTES {
            return Err(ERRNO_IO);
        }
        dst.extend_from_slice(data);
        Ok(())
    }
}

// --- Assembly: WASI Preview 1 + Sightglass Host Linker ---------------------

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
    register_preopen_and_env_ops(&mut linker)?; // fd=3 root, proc_exit, zero env
    register_path_ops(&mut linker)?;            // workspace-confined path_open / stat
    register_fd_io_ops(&mut linker)?;           // POSIX stream I/O & fd metadata
    register_runtime_ops(&mut linker)?;         // argv, random, clocks, yield
    register_bench_hooks(&mut linker)?;         // Sightglass bench.start / bench.end
    Ok(linker)
}

// --- Capability Enforcement: Path Confinement, Preopen, Zero-Env & Bench ---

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
    // outside the workspace enter this branch and fail `canonicalize` instead
    // of falling through to `O_CREAT` parent resolution.
    if std::fs::symlink_metadata(&joined).is_ok() {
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

/// Registers workspace preopen (`fd = 3`), `proc_exit`, and zero-env hygiene ops.
///
/// Primer for readers new to WASI: WebAssembly guests cannot access host memory
/// or pass Rust `&str` values directly — they pass `(ptr, len)` byte offsets into
/// their flat linear-memory byte array (marshalled via `crate::wasi_abi`). At
/// startup, WASI libc probes `fd = 3, 4, ...` via `fd_prestat_get` to discover
/// preopened directory capabilities; returning `DIR "."` ONLY for `fd = 3` binds
/// the entire guest filesystem strictly to `--workspace`.
fn register_preopen_and_env_ops(linker: &mut Linker<HostState>) -> Result<(), wasmi::Error> {
    linker.func_wrap(WASI_NS, "fd_prestat_get", |mut caller: Caller<'_, HostState>, fd: i32, ptr: i32| -> Result<i32, wasmi::Error> {
        if fd != 3 {
            return Ok(ERRNO_BADF);
        }
        let mem = guest_mem(&caller)?;
        let buf = [0, 0, 0, 0, 1, 0, 0, 0]; // tag=DIR(0), pr_name_len=1 (".")
        Ok(mem.write(&mut caller, guest_ptr(ptr), &buf).map_or(ERRNO_INVAL, |_| ERRNO_SUCCESS))
    })?;

    linker.func_wrap(WASI_NS, "fd_prestat_dir_name", |mut caller: Caller<'_, HostState>, fd: i32, ptr: i32, len: i32| -> Result<i32, wasmi::Error> {
        if fd != 3 {
            return Ok(ERRNO_BADF);
        }
        if len < 1 {
            return Ok(ERRNO_INVAL);
        }
        let mem = guest_mem(&caller)?;
        Ok(mem.write(&mut caller, guest_ptr(ptr), b".").map_or(ERRNO_INVAL, |_| ERRNO_SUCCESS))
    })?;

    linker.func_wrap(WASI_NS, "proc_exit", |mut caller: Caller<'_, HostState>, code: i32| -> Result<(), wasmi::Error> {
        // Why: Wasm host imports have no native "halt cleanly" return; stashing `exit_code`
        // and raising a sentinel error unwinds guest execution back to `runtime.rs:classify_error`.
        caller.data_mut().exit_code = Some(code);
        Err(wasmi::Error::new("wasi:proc_exit"))
    })?;

    // Always expose 0 host environment variables (zero ambient secret leakage).
    linker.func_wrap(WASI_NS, "environ_sizes_get", |mut caller: Caller<'_, HostState>, count_ptr: i32, size_ptr: i32| -> Result<i32, wasmi::Error> {
        let mem = guest_mem(&caller)?;
        if write_u32(&mut caller, &mem, count_ptr, 0).is_err()
            || write_u32(&mut caller, &mem, size_ptr, 0).is_err()
        {
            return Ok(ERRNO_INVAL);
        }
        Ok(ERRNO_SUCCESS)
    })?;
    linker.func_wrap(WASI_NS, "environ_get", |_: Caller<'_, HostState>, _: i32, _: i32| ERRNO_SUCCESS)?;
    Ok(())
}

/// Registers workspace-confined path resolution imports (`path_open`, `path_filestat_get`).
fn register_path_ops(linker: &mut Linker<HostState>) -> Result<(), wasmi::Error> {
    fn resolve_guest(c: &Caller<'_, HostState>, mem: &Memory, ptr: i32, len: i32) -> Result<PathBuf, i32> {
        resolve_workspace_path(&c.data().workspace, &read_guest_path(c, mem, ptr, len)?)
    }

    // Textbook simplification: only preopened workspace root `dirfd == 3` is accepted.
    linker.func_wrap(WASI_NS, "path_open", |mut caller: Caller<'_, HostState>,
        dirfd: i32, _dirflags: i32, path_ptr: i32, path_len: i32,
        oflags: i32, rights_base: i64, _rights_inh: i64, _fdflags: i32, opened_fd_ptr: i32,
    | -> Result<i32, wasmi::Error> {
        if dirfd != 3 {
            return Ok(ERRNO_ACCES);
        }
        if caller.data().files.len() >= MAX_OPEN_FDS {
            return Ok(ERRNO_MFILE);
        }
        let mem = guest_mem(&caller)?;
        let target = match resolve_guest(&caller, &mem, path_ptr, path_len) {
            Ok(p) => p,
            Err(code) => return Ok(code),
        };
        let (create, excl, trunc, want_dir) = (
            oflags & OFLAG_CREAT != 0, oflags & OFLAG_EXCL != 0,
            oflags & OFLAG_TRUNC != 0, oflags & OFLAG_DIRECTORY != 0,
        );
        let want_write = create
            || trunc
            || ((rights_base & RIGHT_FD_WRITE) != 0 && !want_dir && !target.is_dir());

        let file = if want_dir {
            File::open(&target)
        } else {
            let mut opts = OpenOptions::new();
            opts.read(true).write(want_write);
            if create && excl { opts.create_new(true); } else { opts.create(create).truncate(trunc); }
            match opts.open(&target) {
                Ok(f) => Ok(f),
                // Why: WASI libc often passes `RIGHT_FD_WRITE` optimistically on plain opens;
                // falling back to read-only `File::open` only when `!create && !excl && !trunc`
                // keeps RO files readable without masking explicit write/create failures.
                Err(_) if !create && !excl && !trunc => File::open(&target),
                Err(e) => Err(e),
            }
        };
        let f = match file {
            Ok(f) => f,
            Err(e) => return Ok(io_error_to_errno(e.kind())),
        };

        let Some(next_fd) = caller.data().next_fd.checked_add(1) else {
            return Ok(ERRNO_MFILE);
        };
        // Why: Write `fd` into guest memory *before* advancing `next_fd` and inserting
        // into `files` so FD allocation stays atomic — an OOB `opened_fd_ptr` drops `f`
        // and leaks zero host file descriptors.
        let fd = caller.data().next_fd;
        if write_u32(&mut caller, &mem, opened_fd_ptr, fd).is_err() {
            return Ok(ERRNO_INVAL);
        }
        caller.data_mut().next_fd = next_fd;
        caller.data_mut().files.insert(fd, f);
        Ok(ERRNO_SUCCESS)
    })?;

    linker.func_wrap(WASI_NS, "path_filestat_get", |mut caller: Caller<'_, HostState>,
        dirfd: i32, _flags: i32, path_ptr: i32, path_len: i32, buf_ptr: i32,
    | -> Result<i32, wasmi::Error> {
        if dirfd != 3 {
            return Ok(ERRNO_ACCES);
        }
        let mem = guest_mem(&caller)?;
        let target = match resolve_guest(&caller, &mem, path_ptr, path_len) {
            Ok(p) => p,
            Err(code) => return Ok(code),
        };
        let Ok(meta) = std::fs::metadata(&target) else {
            return Ok(ERRNO_NOENT);
        };
        let ft = if meta.is_dir() { FILETYPE_DIRECTORY } else { FILETYPE_REGULAR_FILE };
        Ok(write_filestat(&mut caller, &mem, buf_ptr, ft, Some(&meta)))
    })?;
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
