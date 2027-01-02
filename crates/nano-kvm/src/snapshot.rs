//! Chapter K4: Minimal VM Snapshot Save & CoW Warm Restore (`nano-kvm`).
//!
//! Captures a booted Linux PVH guest at a deterministic ready point (COM1 marker
//! `NANO_SNAPSHOT_READY`) into two portable files inside `<snapshot_dir>`:
//! - `mem.bin`   : Raw 128 MiB guest physical RAM image (mapped `MAP_PRIVATE` CoW on restore).
//! - `state.bin` : Fixed-header little-endian snapshot of VM + vCPU + COM1 UART state.
//!
//! On warm restore, `mmap(MAP_PRIVATE)` maps `mem.bin` without copying 128 MiB;
//! KVM faults in only the pages touched by the short-lived task, cutting startup
//! from ~109 ms cold boot down to single-digit milliseconds while keeping every
//! concurrent clone isolated in its own private copy-on-write pages.
//!
//! Security note: Clones restored from the same snapshot initially share kernel
//! PRNG pool bytes; production fleets must reseed guest entropy (e.g. `vmgenid`
//! or hypervisor RNG injection) before generating secrets inside cloned VMs.

#![cfg_attr(not(all(target_os = "linux", target_arch = "x86_64")), allow(dead_code))]

use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::Path;

/// Snapshot binary header magic (`"NKVMSNP1"`).
pub const SNAPSHOT_MAGIC: &[u8; 8] = b"NKVMSNP1";
/// Snapshot format version.
pub const SNAPSHOT_VERSION: u32 = 1;
/// Hard cap on serialized MSR entries to bound snapshot parsing memory.
pub const MAX_SNAPSHOT_MSRS: usize = 512;

/// Exact Linux x86_64 KVM ABI state blob sizes (`<linux/kvm.h>`).
pub const REGS_SIZE: usize = 144;
pub const SREGS_SIZE: usize = 312;
pub const LAPIC_SIZE: usize = 1024;
pub const XSAVE_SIZE: usize = 4096;
pub const XCRS_SIZE: usize = 392;
pub const MP_STATE_SIZE: usize = 4;
pub const VCPU_EVENTS_SIZE: usize = 64;
pub const IRQCHIP_SIZE: usize = 520;
pub const PIT2_SIZE: usize = 112;
pub const CLOCK_SIZE: usize = 48;
pub const UART_STATE_SIZE: usize = 7;

/// Complete serializable VM + vCPU + device snapshot state (`state.bin`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VmSnapshotState {
    pub ram_size: u64,
    pub regs: [u8; REGS_SIZE],
    pub sregs: [u8; SREGS_SIZE],
    pub lapic: [u8; LAPIC_SIZE],
    pub xsave: [u8; XSAVE_SIZE],
    pub xcrs: [u8; XCRS_SIZE],
    pub mp_state: [u8; MP_STATE_SIZE],
    pub vcpu_events: [u8; VCPU_EVENTS_SIZE],
    pub irqchips: [[u8; IRQCHIP_SIZE]; 3],
    pub pit2: [u8; PIT2_SIZE],
    pub clock: [u8; CLOCK_SIZE],
    pub uart_regs: [u8; UART_STATE_SIZE],
    /// Saved `(msr_index, msr_value)` pairs from `KVM_GET_MSR_INDEX_LIST`.
    pub msrs: Vec<(u32, u64)>,
}

impl VmSnapshotState {
    /// Serializes `self` into an explicit little-endian binary payload.
    pub fn encode(&self) -> Result<Vec<u8>, String> {
        if self.msrs.len() > MAX_SNAPSHOT_MSRS {
            return Err(format!("snapshot MSR count {} exceeds cap {}", self.msrs.len(), MAX_SNAPSHOT_MSRS));
        }
        let mut out = Vec::with_capacity(8192 + self.msrs.len() * 12);
        out.extend_from_slice(SNAPSHOT_MAGIC);
        out.extend_from_slice(&SNAPSHOT_VERSION.to_le_bytes());
        out.extend_from_slice(&self.ram_size.to_le_bytes());
        out.extend_from_slice(&self.regs);
        out.extend_from_slice(&self.sregs);
        out.extend_from_slice(&self.lapic);
        out.extend_from_slice(&self.xsave);
        out.extend_from_slice(&self.xcrs);
        out.extend_from_slice(&self.mp_state);
        out.extend_from_slice(&self.vcpu_events);
        for chip in &self.irqchips {
            out.extend_from_slice(chip);
        }
        out.extend_from_slice(&self.pit2);
        out.extend_from_slice(&self.clock);
        out.extend_from_slice(&self.uart_regs);
        out.extend_from_slice(&(self.msrs.len() as u32).to_le_bytes());
        for &(idx, val) in &self.msrs {
            out.extend_from_slice(&idx.to_le_bytes());
            out.extend_from_slice(&val.to_le_bytes());
        }
        Ok(out)
    }

    /// Parses and bounds-checks a `state.bin` byte slice.
    pub fn decode(bytes: &[u8]) -> Result<Self, String> {
        let mut pos = 0usize;
        let magic = take_exact::<8>(bytes, &mut pos, "snapshot magic")?;
        if &magic != SNAPSHOT_MAGIC {
            return Err("invalid snapshot magic (expected NKVMSNP1)".into());
        }
        let ver = u32::from_le_bytes(take_exact::<4>(bytes, &mut pos, "snapshot version")?);
        if ver != SNAPSHOT_VERSION {
            return Err(format!("unsupported snapshot version {ver} (expected {SNAPSHOT_VERSION})"));
        }
        let ram_size = u64::from_le_bytes(take_exact::<8>(bytes, &mut pos, "ram_size")?);
        let regs = take_exact::<REGS_SIZE>(bytes, &mut pos, "regs")?;
        let sregs = take_exact::<SREGS_SIZE>(bytes, &mut pos, "sregs")?;
        let lapic = take_exact::<LAPIC_SIZE>(bytes, &mut pos, "lapic")?;
        let xsave = take_exact::<XSAVE_SIZE>(bytes, &mut pos, "xsave")?;
        let xcrs = take_exact::<XCRS_SIZE>(bytes, &mut pos, "xcrs")?;
        let mp_state = take_exact::<MP_STATE_SIZE>(bytes, &mut pos, "mp_state")?;
        let vcpu_events = take_exact::<VCPU_EVENTS_SIZE>(bytes, &mut pos, "vcpu_events")?;
        let irqchips = [
            take_exact::<IRQCHIP_SIZE>(bytes, &mut pos, "irqchip[0]")?,
            take_exact::<IRQCHIP_SIZE>(bytes, &mut pos, "irqchip[1]")?,
            take_exact::<IRQCHIP_SIZE>(bytes, &mut pos, "irqchip[2]")?,
        ];
        let pit2 = take_exact::<PIT2_SIZE>(bytes, &mut pos, "pit2")?;
        let clock = take_exact::<CLOCK_SIZE>(bytes, &mut pos, "clock")?;
        let uart_regs = take_exact::<UART_STATE_SIZE>(bytes, &mut pos, "uart_regs")?;

        let msr_count = u32::from_le_bytes(take_exact::<4>(bytes, &mut pos, "msr_count")?) as usize;
        if msr_count > MAX_SNAPSHOT_MSRS {
            return Err(format!("snapshot msr_count {msr_count} exceeds cap {MAX_SNAPSHOT_MSRS}"));
        }
        let mut msrs = Vec::with_capacity(msr_count);
        for _ in 0..msr_count {
            let idx = u32::from_le_bytes(take_exact::<4>(bytes, &mut pos, "msr.index")?);
            let val = u64::from_le_bytes(take_exact::<8>(bytes, &mut pos, "msr.data")?);
            msrs.push((idx, val));
        }
        if pos != bytes.len() {
            return Err(format!("trailing {} bytes in snapshot state file", bytes.len() - pos));
        }

        Ok(Self {
            ram_size, regs, sregs, lapic, xsave, xcrs, mp_state, vcpu_events,
            irqchips, pit2, clock, uart_regs, msrs,
        })
    }
}

/// Writes `state.bin` and raw guest `mem.bin` into `dir` (creating it if needed).
pub fn write_snapshot_files(dir: &Path, state: &VmSnapshotState, ram: &[u8]) -> Result<(), String> {
    fs::create_dir_all(dir)
        .map_err(|e| format!("create snapshot dir '{}': {e}", dir.display()))?;
    let encoded = state.encode()?;
    File::create(dir.join("state.bin"))
        .and_then(|mut f| f.write_all(&encoded))
        .map_err(|e| format!("write state.bin: {e}"))?;
    File::create(dir.join("mem.bin"))
        .and_then(|mut f| f.write_all(ram))
        .map_err(|e| format!("write mem.bin: {e}"))?;
    Ok(())
}

/// Reads and decodes `state.bin` from `dir`.
pub fn read_snapshot_state(dir: &Path) -> Result<VmSnapshotState, String> {
    let mut buf = Vec::new();
    File::open(dir.join("state.bin"))
        .and_then(|mut f| f.read_to_end(&mut buf))
        .map_err(|e| format!("read state.bin: {e}"))?;
    VmSnapshotState::decode(&buf)
}

fn take_exact<const N: usize>(bytes: &[u8], pos: &mut usize, label: &str) -> Result<[u8; N], String> {
    let end = pos
        .checked_add(N)
        .filter(|&e| e <= bytes.len())
        .ok_or_else(|| format!("truncated snapshot while reading {label}"))?;
    let mut arr = [0u8; N];
    arr.copy_from_slice(&bytes[*pos..end]);
    *pos = end;
    Ok(arr)
}

// ---------------------------------------------------------------------------
// Linux x86_64 `/dev/kvm` state capture & restore helpers
// ---------------------------------------------------------------------------

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub(crate) mod linux_kvm {
    use std::io;
    use std::os::unix::io::RawFd;

    use super::*;
    use crate::kvm_uapi::{
        AlignedBlob, KvmMsrEntry, KvmMsrListBuf, KvmMsrsBuf, KVM_GET_CLOCK, KVM_GET_IRQCHIP,
        KVM_GET_LAPIC, KVM_GET_MP_STATE, KVM_GET_MSRS, KVM_GET_MSR_INDEX_LIST, KVM_GET_PIT2,
        KVM_GET_REGS, KVM_GET_SREGS, KVM_GET_VCPU_EVENTS, KVM_GET_XCRS, KVM_GET_XSAVE,
        KVM_SET_CLOCK, KVM_SET_IRQCHIP, KVM_SET_LAPIC, KVM_SET_MP_STATE, KVM_SET_MSRS,
        KVM_SET_PIT2, KVM_SET_REGS, KVM_SET_SREGS, KVM_SET_VCPU_EVENTS, KVM_SET_XCRS,
        KVM_SET_XSAVE,
    };

    /// Captures all VM + vCPU + COM1 UART state from a paused KVM Linux MicroVM.
    pub(crate) fn capture_state(
        kvm_fd: RawFd,
        vm_fd: RawFd,
        vcpu_fd: RawFd,
        ram_size: usize,
        uart_regs: [u8; UART_STATE_SIZE],
    ) -> Result<VmSnapshotState, String> {
        let mut irqchips = [[0u8; IRQCHIP_SIZE]; 3];
        for (chip_id, slot) in irqchips.iter_mut().enumerate() {
            let mut buf = AlignedBlob([0u8; IRQCHIP_SIZE]);
            buf.0[0..4].copy_from_slice(&(chip_id as u32).to_le_bytes());
            ioctl_blob(vm_fd, KVM_GET_IRQCHIP, &mut buf, "KVM_GET_IRQCHIP")?;
            *slot = buf.0;
        }
        let pit2 = get_blob::<PIT2_SIZE>(vm_fd, KVM_GET_PIT2, "KVM_GET_PIT2")?;
        let clock = get_blob::<CLOCK_SIZE>(vm_fd, KVM_GET_CLOCK, "KVM_GET_CLOCK")?;

        let regs = get_blob::<REGS_SIZE>(vcpu_fd, KVM_GET_REGS, "KVM_GET_REGS")?;
        let sregs = get_blob::<SREGS_SIZE>(vcpu_fd, KVM_GET_SREGS, "KVM_GET_SREGS")?;
        let lapic = get_blob::<LAPIC_SIZE>(vcpu_fd, KVM_GET_LAPIC, "KVM_GET_LAPIC")?;
        let xsave = get_blob::<XSAVE_SIZE>(vcpu_fd, KVM_GET_XSAVE, "KVM_GET_XSAVE")?;
        let xcrs = get_blob::<XCRS_SIZE>(vcpu_fd, KVM_GET_XCRS, "KVM_GET_XCRS")?;
        let mp_state = get_blob::<MP_STATE_SIZE>(vcpu_fd, KVM_GET_MP_STATE, "KVM_GET_MP_STATE")?;
        let vcpu_events = get_blob::<VCPU_EVENTS_SIZE>(vcpu_fd, KVM_GET_VCPU_EVENTS, "KVM_GET_VCPU_EVENTS")?;
        let msrs = capture_msrs(kvm_fd, vcpu_fd)?;

        Ok(VmSnapshotState {
            ram_size: ram_size as u64,
            regs, sregs, lapic, xsave, xcrs, mp_state, vcpu_events,
            irqchips, pit2, clock, uart_regs, msrs,
        })
    }

    /// Restores VM + vCPU state in the KVM-required architectural dependency order.
    pub(crate) fn apply_state(
        vm_fd: RawFd,
        vcpu_fd: RawFd,
        state: &VmSnapshotState,
    ) -> Result<(), String> {
        // 1. VM-level interrupt controllers, PIT2 timer, and monotonic kvmclock.
        for chip in &state.irqchips {
            set_blob(vm_fd, KVM_SET_IRQCHIP, chip, "KVM_SET_IRQCHIP")?;
        }
        set_blob(vm_fd, KVM_SET_PIT2, &state.pit2, "KVM_SET_PIT2")?;
        // Why: `KVM_GET_CLOCK` may report host-specific stability/realtime flags that
        // `KVM_SET_CLOCK` rejects with EINVAL; clearing `flags` (bytes 8..12) restores
        // guest `clock` cleanly across kernels.
        let mut clock = state.clock;
        clock[8..12].copy_from_slice(&0u32.to_le_bytes());
        set_blob(vm_fd, KVM_SET_CLOCK, &clock, "KVM_SET_CLOCK")?;

        // 2. vCPU core registers, extended state, LAPIC, MSRs (SYSCALL/GS_BASE/TSC_DEADLINE) & events.
        // Why: `KVM_SET_LAPIC` precedes `KVM_SET_MSRS` so LAPIC timer mode is restored before
        // `MSR_IA32_TSC_DEADLINE` and `kvmclock` MSRs are applied (matches Firecracker order).
        set_blob(vcpu_fd, KVM_SET_SREGS, &state.sregs, "KVM_SET_SREGS")?;
        set_blob(vcpu_fd, KVM_SET_REGS, &state.regs, "KVM_SET_REGS")?;
        set_blob(vcpu_fd, KVM_SET_XSAVE, &state.xsave, "KVM_SET_XSAVE")?;
        set_blob(vcpu_fd, KVM_SET_XCRS, &state.xcrs, "KVM_SET_XCRS")?;
        set_blob(vcpu_fd, KVM_SET_LAPIC, &state.lapic, "KVM_SET_LAPIC")?;
        restore_msrs(vcpu_fd, &state.msrs)?;
        set_blob(vcpu_fd, KVM_SET_VCPU_EVENTS, &state.vcpu_events, "KVM_SET_VCPU_EVENTS")?;
        set_blob(vcpu_fd, KVM_SET_MP_STATE, &state.mp_state, "KVM_SET_MP_STATE")?;
        Ok(())
    }

    fn capture_msrs(kvm_fd: RawFd, vcpu_fd: RawFd) -> Result<Vec<(u32, u64)>, String> {
        let mut list = Box::new(KvmMsrListBuf {
            nmsrs: MAX_SNAPSHOT_MSRS as u32,
            indices: [0u32; MAX_SNAPSHOT_MSRS],
        });
        let ret = unsafe { libc::ioctl(kvm_fd, KVM_GET_MSR_INDEX_LIST, list.as_mut()) };
        if ret < 0 {
            let err = io::Error::last_os_error();
            // E2BIG still populates `list.nmsrs` with the host count; clamp to our cap.
            if err.raw_os_error() != Some(libc::E2BIG) {
                return Err(format!("KVM_GET_MSR_INDEX_LIST: {err}"));
            }
        }
        let count = (list.nmsrs as usize).min(MAX_SNAPSHOT_MSRS);
        let mut saved = Vec::with_capacity(count);
        let mut single = Box::new(KvmMsrsBuf {
            nmsrs: 1,
            pad: 0,
            entries: [KvmMsrEntry::default(); MAX_SNAPSHOT_MSRS],
        });
        for &index in &list.indices[..count] {
            single.nmsrs = 1;
            single.entries[0] = KvmMsrEntry { index, reserved: 0, data: 0 };
            if unsafe { libc::ioctl(vcpu_fd, KVM_GET_MSRS, single.as_mut()) } == 1 {
                saved.push((index, single.entries[0].data));
            }
        }
        Ok(saved)
    }

    fn restore_msrs(vcpu_fd: RawFd, msrs: &[(u32, u64)]) -> Result<(), String> {
        // Fast path: batch-write all MSRs in one ioctl; if any single read-only/nested
        // MSR fails, skip that entry and continue batch-writing the remainder.
        let mut offset = 0usize;
        let mut batch = Box::new(KvmMsrsBuf {
            nmsrs: 0,
            pad: 0,
            entries: [KvmMsrEntry::default(); MAX_SNAPSHOT_MSRS],
        });
        while offset < msrs.len() {
            let rem = &msrs[offset..];
            batch.nmsrs = rem.len() as u32;
            for (i, &(index, data)) in rem.iter().enumerate() {
                batch.entries[i] = KvmMsrEntry { index, reserved: 0, data };
            }
            let ret = unsafe { libc::ioctl(vcpu_fd, KVM_SET_MSRS, batch.as_ref()) };
            if ret < 0 {
                offset += 1; // Skip unsupported MSR and continue.
            } else if (ret as usize) >= rem.len() {
                break;
            } else {
                offset += (ret as usize) + 1; // Skip the failing entry at `ret`.
            }
        }
        Ok(())
    }

    fn get_blob<const N: usize>(fd: RawFd, req: libc::c_ulong, name: &str) -> Result<[u8; N], String> {
        let mut buf = AlignedBlob([0u8; N]);
        ioctl_blob(fd, req, &mut buf, name)?;
        Ok(buf.0)
    }

    fn set_blob<const N: usize>(
        fd: RawFd,
        req: libc::c_ulong,
        data: &[u8; N],
        name: &str,
    ) -> Result<(), String> {
        let mut buf = AlignedBlob(*data);
        ioctl_blob(fd, req, &mut buf, name)
    }

    fn ioctl_blob<const N: usize>(
        fd: RawFd,
        req: libc::c_ulong,
        buf: &mut AlignedBlob<N>,
        name: &str,
    ) -> Result<(), String> {
        if unsafe { libc::ioctl(fd, req, buf as *mut AlignedBlob<N>) } < 0 {
            return Err(format!("{name}: {}", io::Error::last_os_error()));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_state() -> VmSnapshotState {
        let mut s = VmSnapshotState {
            ram_size: 128 * 1024 * 1024,
            regs: [0x11; REGS_SIZE],
            sregs: [0x22; SREGS_SIZE],
            lapic: [0x33; LAPIC_SIZE],
            xsave: [0x44; XSAVE_SIZE],
            xcrs: [0x55; XCRS_SIZE],
            mp_state: [0, 0, 0, 0],
            vcpu_events: [0x66; VCPU_EVENTS_SIZE],
            irqchips: [[0x77; IRQCHIP_SIZE], [0x88; IRQCHIP_SIZE], [0x99; IRQCHIP_SIZE]],
            pit2: [0xAA; PIT2_SIZE],
            clock: [0xBB; CLOCK_SIZE],
            uart_regs: [0x02, 0x03, 0x0B, 0x5A, 0x01, 0x00, 1],
            msrs: vec![(0xC000_0082, 0xFFFF_FFFF_8100_0000), (0xC000_0102, 0xFFFF_8880_0000_0000)],
        };
        s.irqchips[0][0..4].copy_from_slice(&0u32.to_le_bytes());
        s.irqchips[1][0..4].copy_from_slice(&1u32.to_le_bytes());
        s.irqchips[2][0..4].copy_from_slice(&2u32.to_le_bytes());
        s
    }

    #[test]
    fn snapshot_codec_roundtrips_and_rejects_corruption() {
        let orig = sample_state();
        let bytes = orig.encode().expect("encode snapshot");
        assert_eq!(VmSnapshotState::decode(&bytes).expect("decode snapshot"), orig);

        // Bad magic must fail closed.
        let mut bad_magic = bytes.clone();
        bad_magic[0] = b'X';
        assert!(VmSnapshotState::decode(&bad_magic).is_err());

        // Truncated payload must fail closed.
        assert!(VmSnapshotState::decode(&bytes[..bytes.len() - 5]).is_err());

        // Trailing garbage must fail closed.
        let mut trailing = bytes.clone();
        trailing.push(0xFF);
        assert!(VmSnapshotState::decode(&trailing).is_err());

        // Disk write/read roundtrip.
        let dir = std::env::temp_dir().join(format!("nano-kvm-snap-test-{}", std::process::id()));
        write_snapshot_files(&dir, &orig, &[0xAB; 4096]).expect("write snapshot files");
        assert_eq!(read_snapshot_state(&dir).expect("read snapshot state"), orig);
        let _ = fs::remove_dir_all(&dir);
    }
}
