//! Chapter W1b: POSIX File-Descriptor I/O & Runtime Libc Shims.
//!
//! Low-level `wasi_snapshot_preview1` stream, seek, metadata, argv, clock, and
//! entropy bindings. All file descriptors `fd >= 4` were already capability-
//! checked when inserted into `HostState::files` by `path_open`; every buffer
//! transfer here uses bounded stack scratch space and checked linear-memory
//! arithmetic so a single call cannot OOM the host.

use std::io::{Read, Seek, SeekFrom, Write};
use std::time::{SystemTime, UNIX_EPOCH};

use wasmi::{Caller, Linker};

use crate::wasi::HostState;
use crate::wasi_abi::{
    guest_mem, guest_ptr, read_iovec, splitmix64, write_fdstat, write_filestat, write_u32,
    write_u64, ERRNO_BADF, ERRNO_INVAL, ERRNO_IO, ERRNO_SPIPE, ERRNO_SUCCESS,
    FILETYPE_CHARACTER_DEVICE, FILETYPE_DIRECTORY, FILETYPE_REGULAR_FILE, IO_SCRATCH_BYTES,
    MAX_IOVS, WASI_NS,
};

/// Handles `fd_write` using a bounded 8 KiB stack scratch buffer.
fn handle_fd_write(
    mut caller: Caller<'_, HostState>,
    fd: i32,
    iovs: i32,
    iovs_len: i32,
    nwritten_ptr: i32,
) -> Result<i32, wasmi::Error> {
    if iovs_len < 0 || (iovs_len as usize) > MAX_IOVS {
        return Ok(ERRNO_INVAL);
    }
    let mem = guest_mem(&caller)?;
    let mut total: u32 = 0;
    let mut scratch = [0u8; IO_SCRATCH_BYTES];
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
}

/// Handles `fd_read` using a bounded 8 KiB stack scratch buffer.
fn handle_fd_read(
    mut caller: Caller<'_, HostState>,
    fd: i32,
    iovs: i32,
    iovs_len: i32,
    nread_ptr: i32,
) -> Result<i32, wasmi::Error> {
    if iovs_len < 0 || (iovs_len as usize) > MAX_IOVS {
        return Ok(ERRNO_INVAL);
    }
    let mem = guest_mem(&caller)?;
    let mem_len = mem.data_size(&caller);
    let mut total: u32 = 0;
    let mut buf = [0u8; IO_SCRATCH_BYTES];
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
}

/// Registers file-descriptor stream I/O, seek, metadata, close, and stub ops.
///
/// Covers `fd_write`, `fd_read`, `fd_seek`, `fd_tell`, `fd_fdstat_get`,
/// `fd_filestat_get`, `fd_close`, and four benign sync/advise no-ops required
/// by WASI libc runtimes.
///
/// Args:
///   linker: Target `wasmi::Linker<HostState>` being assembled.
///
/// Errors:
///   Returns `wasmi::Error` if any host binding fails to register.
pub(crate) fn register_fd_io_ops(linker: &mut Linker<HostState>) -> Result<(), wasmi::Error> {
    linker.func_wrap(WASI_NS, "fd_write", handle_fd_write)?;
    linker.func_wrap(WASI_NS, "fd_read", handle_fd_read)?;

    linker.func_wrap(
        WASI_NS,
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
        WASI_NS,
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
        WASI_NS,
        "fd_fdstat_get",
        |mut caller: Caller<'_, HostState>, fd: i32, stat_ptr: i32| -> Result<i32, wasmi::Error> {
            let filetype = match fd {
                0..=2 => FILETYPE_CHARACTER_DEVICE,
                3 => FILETYPE_DIRECTORY,
                n if n >= 4 && caller.data().files.contains_key(&(n as u32)) => FILETYPE_REGULAR_FILE,
                _ => return Ok(ERRNO_BADF),
            };
            let mem = guest_mem(&caller)?;
            Ok(write_fdstat(&mut caller, &mem, stat_ptr, filetype))
        },
    )?;

    linker.func_wrap(
        WASI_NS,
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
        WASI_NS,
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
    linker.func_wrap(WASI_NS, "fd_fdstat_set_flags", |_: Caller<'_, HostState>, _: i32, _: i32| ERRNO_SUCCESS)?;
    linker.func_wrap(WASI_NS, "fd_advise", |_: Caller<'_, HostState>, _: i32, _: i64, _: i64, _: i32| ERRNO_SUCCESS)?;
    linker.func_wrap(WASI_NS, "fd_sync", |_: Caller<'_, HostState>, _: i32| ERRNO_SUCCESS)?;
    linker.func_wrap(WASI_NS, "fd_datasync", |_: Caller<'_, HostState>, _: i32| ERRNO_SUCCESS)?;
    Ok(())
}

/// Registers WASI libc runtime shims: `argv`, entropy, clocks, and `sched_yield`.
///
/// Covers `args_sizes_get`, `args_get`, `random_get`, `clock_time_get`,
/// `clock_res_get`, and `sched_yield`.
///
/// Args:
///   linker: Target `wasmi::Linker<HostState>` being assembled.
///
/// Errors:
///   Returns `wasmi::Error` if any host binding fails to register.
pub(crate) fn register_runtime_ops(linker: &mut Linker<HostState>) -> Result<(), wasmi::Error> {
    linker.func_wrap(
        WASI_NS,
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
        WASI_NS,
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
        WASI_NS,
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
                let word = splitmix64(&mut st.rng_state).to_le_bytes();
                chunk.copy_from_slice(&word[..chunk.len()]);
            }
            Ok(ERRNO_SUCCESS)
        },
    )?;

    linker.func_wrap(
        WASI_NS,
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
        WASI_NS,
        "clock_res_get",
        |mut caller: Caller<'_, HostState>, _clock_id: i32, res_ptr: i32| -> Result<i32, wasmi::Error> {
            let mem = guest_mem(&caller)?;
            Ok(write_u64(&mut caller, &mem, res_ptr, 1_000).err().unwrap_or(ERRNO_SUCCESS))
        },
    )?;

    linker.func_wrap(
        WASI_NS,
        "sched_yield",
        |_: Caller<'_, HostState>| ERRNO_SUCCESS,
    )?;
    Ok(())
}
