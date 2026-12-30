//! Chapter W1a: WASI Preview 1 ABI Constants & Guest Linear-Memory Marshalling.
//!
//! Pure binary-protocol building blocks shared by the capability layer
//! (`wasi.rs`) and POSIX descriptor shims (`wasi_fd.rs`). Every guest pointer
//! is converted without sign extension and bounds-checked against `wasmi`
//! linear memory before any host read or write occurs.

use std::fs::Metadata;
use std::io::ErrorKind;
use std::time::UNIX_EPOCH;

use wasmi::{Caller, Memory};

use crate::wasi::HostState;

// ---------------------------------------------------------------------------
// WASI Preview 1 module namespace & errno constants
// ---------------------------------------------------------------------------

pub(crate) const WASI_NS: &str = "wasi_snapshot_preview1";

pub(crate) const ERRNO_SUCCESS: i32 = 0;
pub(crate) const ERRNO_ACCES: i32 = 2;
pub(crate) const ERRNO_BADF: i32 = 8;
pub(crate) const ERRNO_EXIST: i32 = 20;
pub(crate) const ERRNO_INVAL: i32 = 28;
pub(crate) const ERRNO_IO: i32 = 29;
pub(crate) const ERRNO_MFILE: i32 = 33;
pub(crate) const ERRNO_NOENT: i32 = 44;
pub(crate) const ERRNO_SPIPE: i32 = 70;

// ---------------------------------------------------------------------------
// WASI Preview 1 file types, open flags, rights, and host resource caps
// ---------------------------------------------------------------------------

pub(crate) const FILETYPE_CHARACTER_DEVICE: u8 = 2;
pub(crate) const FILETYPE_DIRECTORY: u8 = 3;
pub(crate) const FILETYPE_REGULAR_FILE: u8 = 4;

pub(crate) const OFLAG_CREAT: i32 = 1 << 0;
pub(crate) const OFLAG_DIRECTORY: i32 = 1 << 1;
pub(crate) const OFLAG_EXCL: i32 = 1 << 2;
pub(crate) const OFLAG_TRUNC: i32 = 1 << 3;

pub(crate) const RIGHT_FD_WRITE: i64 = 1 << 6;
pub(crate) const ALL_FILE_RIGHTS: u64 = 0x1FFF_FFFF;

pub(crate) const MAX_OPEN_FDS: usize = 64;
pub(crate) const MAX_IOVS: usize = 1024;
pub(crate) const MAX_STDIO_BYTES: usize = 16 * 1024 * 1024;
pub(crate) const IO_SCRATCH_BYTES: usize = 8 * 1024;

// ---------------------------------------------------------------------------
// Linear-memory marshalling helpers
// ---------------------------------------------------------------------------

/// Converts a Wasm32 `i32` guest pointer to an unsigned `usize` without sign-extension.
///
/// Args:
///   p: Raw 32-bit guest linear-memory address passed from WebAssembly.
///
/// Returns:
///   Zero-extended `usize` byte offset into guest linear memory.
#[inline]
pub(crate) fn guest_ptr(p: i32) -> usize {
    (p as u32) as usize
}

/// Extracts the guest's exported linear `"memory"` handle.
///
/// Args:
///   caller: Active `wasmi::Caller` frame for the host call.
///
/// Returns:
///   Exported `wasmi::Memory` handle.
///
/// Errors:
///   Returns `wasmi::Error` if the guest module does not export `"memory"`.
pub(crate) fn guest_mem(caller: &Caller<'_, HostState>) -> Result<Memory, wasmi::Error> {
    caller
        .get_export("memory")
        .and_then(|e| e.into_memory())
        .ok_or_else(|| wasmi::Error::new("missing exported linear memory"))
}

/// Writes a little-endian `u32` into guest linear memory at `ptr`.
///
/// Args:
///   caller: Mutable `wasmi::Caller` frame.
///   mem: Guest linear memory handle.
///   ptr: Destination byte offset in guest memory.
///   val: Value to encode in little-endian byte order.
///
/// Returns:
///   `Ok(())` on success, or `Err(ERRNO_INVAL)` if `ptr..ptr+4` is out of bounds.
pub(crate) fn write_u32(
    caller: &mut Caller<'_, HostState>,
    mem: &Memory,
    ptr: i32,
    val: u32,
) -> Result<(), i32> {
    mem.write(caller, guest_ptr(ptr), &val.to_le_bytes())
        .map_err(|_| ERRNO_INVAL)
}

/// Writes a little-endian `u64` into guest linear memory at `ptr`.
///
/// Args:
///   caller: Mutable `wasmi::Caller` frame.
///   mem: Guest linear memory handle.
///   ptr: Destination byte offset in guest memory.
///   val: Value to encode in little-endian byte order.
///
/// Returns:
///   `Ok(())` on success, or `Err(ERRNO_INVAL)` if `ptr..ptr+8` is out of bounds.
pub(crate) fn write_u64(
    caller: &mut Caller<'_, HostState>,
    mem: &Memory,
    ptr: i32,
    val: u64,
) -> Result<(), i32> {
    mem.write(caller, guest_ptr(ptr), &val.to_le_bytes())
        .map_err(|_| ERRNO_INVAL)
}

/// Reads the `idx`-th `(buf_ptr, buf_len)` WASI `ciovec`/`iovec` entry safely.
///
/// WASI `iovec` layout (8 bytes, little-endian):
/// - `0..4`: `buf: u32` (guest pointer to buffer)
/// - `4..8`: `buf_len: u32` (buffer length in bytes)
///
/// Args:
///   caller: Active `wasmi::Caller` frame.
///   mem: Guest linear memory handle.
///   iovs: Base pointer to the guest `iovec` array.
///   idx: Zero-based element index into `iovs`.
///
/// Returns:
///   `Ok((buf_ptr, buf_len))` on success, or `Err(ERRNO_INVAL)` on overflow/OOB.
pub(crate) fn read_iovec(
    caller: &Caller<'_, HostState>,
    mem: &Memory,
    iovs: i32,
    idx: usize,
) -> Result<(usize, usize), i32> {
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
///
/// Args:
///   caller: Active `wasmi::Caller` frame.
///   mem: Guest linear memory handle.
///   ptr: Guest pointer to the path bytes.
///   len: Byte length of the path (must be in `0..=4096`).
///
/// Returns:
///   `Ok(String)` on valid UTF-8, or `Err(ERRNO_INVAL)` on bad length/OOB/UTF-8.
pub(crate) fn read_guest_path(
    caller: &Caller<'_, HostState>,
    mem: &Memory,
    ptr: i32,
    len: i32,
) -> Result<String, i32> {
    if len < 0 || len > 4096 {
        return Err(ERRNO_INVAL);
    }
    let mut raw = vec![0u8; len as usize];
    mem.read(caller, guest_ptr(ptr), &mut raw)
        .map_err(|_| ERRNO_INVAL)?;
    String::from_utf8(raw).map_err(|_| ERRNO_INVAL)
}

/// Serializes a 24-byte WASI Preview 1 `fdstat` struct into guest memory.
///
/// WASI `fdstat` layout (24 bytes, little-endian):
/// - `0`     : `fs_filetype: u8` (`1` byte pad at `1`)
/// - `2..4`  : `fs_flags: u16` (`4` bytes pad at `4..8`)
/// - `8..16` : `fs_rights_base: u64`
/// - `16..24`: `fs_rights_inheriting: u64`
///
/// Args:
///   caller: Mutable `wasmi::Caller` frame.
///   mem: Guest linear memory handle.
///   stat_ptr: Destination pointer in guest linear memory.
///   filetype: WASI `FILETYPE_*` discriminant.
///
/// Returns:
///   `ERRNO_SUCCESS` on write, or `ERRNO_INVAL` if out of bounds.
pub(crate) fn write_fdstat(
    caller: &mut Caller<'_, HostState>,
    mem: &Memory,
    stat_ptr: i32,
    filetype: u8,
) -> i32 {
    let mut buf = [0u8; 24];
    buf[0] = filetype;
    buf[8..16].copy_from_slice(&ALL_FILE_RIGHTS.to_le_bytes());
    buf[16..24].copy_from_slice(&ALL_FILE_RIGHTS.to_le_bytes());
    if mem.write(caller, guest_ptr(stat_ptr), &buf).is_err() {
        return ERRNO_INVAL;
    }
    ERRNO_SUCCESS
}

/// Serializes a 64-byte WASI Preview 1 `filestat` struct into guest memory.
///
/// WASI `filestat` layout (64 bytes, little-endian):
/// - `0..8`  : `dev: u64`
/// - `8..16` : `ino: u64`
/// - `16`    : `filetype: u8` (`7` bytes pad at `17..24`)
/// - `24..32`: `nlink: u64`
/// - `32..40`: `size: u64`
/// - `40..48`: `atim: u64` (nanoseconds since UNIX epoch)
/// - `48..56`: `mtim: u64` (nanoseconds since UNIX epoch)
/// - `56..64`: `ctim: u64` (nanoseconds since UNIX epoch)
///
/// Args:
///   caller: Mutable `wasmi::Caller` frame.
///   mem: Guest linear memory handle.
///   buf_ptr: Destination pointer in guest linear memory.
///   filetype: WASI `FILETYPE_*` discriminant.
///   meta: Optional host filesystem metadata for size and mtime fields.
///
/// Returns:
///   `ERRNO_SUCCESS` on write, or `ERRNO_INVAL` if out of bounds.
pub(crate) fn write_filestat(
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

/// Maps a host `std::io::ErrorKind` from file open/stat into a WASI errno.
///
/// Args:
///   kind: Host OS I/O error classification.
///
/// Returns:
///   Corresponding WASI Preview 1 errno constant.
pub(crate) fn io_error_to_errno(kind: ErrorKind) -> i32 {
    match kind {
        ErrorKind::AlreadyExists => ERRNO_EXIST,
        ErrorKind::PermissionDenied => ERRNO_ACCES,
        ErrorKind::NotFound => ERRNO_NOENT,
        _ => ERRNO_IO,
    }
}

/// Advances a SplitMix64 state word and returns the next 64-bit pseudo-random value.
///
/// Note: Non-cryptographic PRNG intended for `HashMap` seeding and
/// deterministic benchmarks; production hosts should back `random_get` with OS
/// `getrandom(2)`.
///
/// Args:
///   state: Mutable 64-bit SplitMix64 generator state.
///
/// Returns:
///   Next mixed 64-bit pseudo-random integer.
pub(crate) fn splitmix64(state: &mut u64) -> u64 {
    *state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
    let mut z = *state;
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}
