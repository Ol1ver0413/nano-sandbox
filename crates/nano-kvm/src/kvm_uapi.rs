//! Chapter K2a: Linux `/dev/kvm` Kernel UAPI ABI & RAII Guards.
//!
//! Defines the raw `<linux/kvm.h>` ioctl numbers, VMExit reason codes,
//! `#[repr(C)]` kernel ABI structs, and RAII wrappers ([`OwnedFd`],
//! [`MmapGuard`]) consumed by [`crate::vcpu`] and [`crate::kvm`].

#![cfg(all(target_os = "linux", target_arch = "x86_64"))]

use std::io;
use std::os::unix::io::RawFd;

pub(crate) const KVM_API_VERSION: i32 = 12;

// Linux x86_64 KVM ioctl request codes (from <linux/kvm.h>).
pub(crate) const KVM_GET_API_VERSION: libc::c_ulong = 0xAE00;
pub(crate) const KVM_CREATE_VM: libc::c_ulong = 0xAE01;
pub(crate) const KVM_GET_VCPU_MMAP_SIZE: libc::c_ulong = 0xAE04;
pub(crate) const KVM_GET_SUPPORTED_CPUID: libc::c_ulong = 0xC008_AE05;
pub(crate) const KVM_CREATE_VCPU: libc::c_ulong = 0xAE41;
pub(crate) const KVM_SET_USER_MEMORY_REGION: libc::c_ulong = 0x4020_AE46;
pub(crate) const KVM_SET_TSS_ADDR: libc::c_ulong = 0xAE47;
pub(crate) const KVM_SET_IDENTITY_MAP_ADDR: libc::c_ulong = 0x4008_AE48;
pub(crate) const KVM_CREATE_IRQCHIP: libc::c_ulong = 0xAE60;
pub(crate) const KVM_IRQ_LINE: libc::c_ulong = 0x4008_AE61;
pub(crate) const KVM_CREATE_PIT2: libc::c_ulong = 0x4040_AE77;
pub(crate) const KVM_RUN: libc::c_ulong = 0xAE80;
pub(crate) const KVM_SET_REGS: libc::c_ulong = 0x4090_AE82;
pub(crate) const KVM_GET_SREGS: libc::c_ulong = 0x8138_AE83;
pub(crate) const KVM_SET_SREGS: libc::c_ulong = 0x4138_AE84;
pub(crate) const KVM_SET_CPUID2: libc::c_ulong = 0x4008_AE90;

// KVM_RUN exit reasons and I/O direction flags (<linux/kvm.h>).
pub(crate) const KVM_EXIT_IO: u32 = 2;
pub(crate) const KVM_EXIT_HLT: u32 = 5;
pub(crate) const KVM_EXIT_MMIO: u32 = 6;
pub(crate) const KVM_EXIT_SHUTDOWN: u32 = 8;
pub(crate) const KVM_EXIT_IO_IN: u8 = 0;
pub(crate) const KVM_EXIT_IO_OUT: u8 = 1;
pub(crate) const KVM_PIT_SPEAKER_DUMMY: u32 = 1;

// Verified byte offsets inside Linux x86_64 `struct kvm_run` (<linux/kvm.h>).
const KVM_RUN_EXIT_REASON_OFF: usize = 8;
const KVM_RUN_UNION_OFF: usize = 32;

#[repr(C)]
#[derive(Clone, Copy)]
pub(crate) struct KvmRunIo {
    pub(crate) direction: u8,
    pub(crate) size: u8,
    pub(crate) port: u16,
    pub(crate) count: u32,
    pub(crate) data_offset: u64,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub(crate) struct KvmRunMmio {
    pub(crate) phys_addr: u64,
    pub(crate) data: [u8; 8],
    pub(crate) len: u32,
    pub(crate) is_write: u8,
}

#[repr(C)]
pub(crate) struct KvmUserspaceMemoryRegion {
    pub(crate) slot: u32,
    pub(crate) flags: u32,
    pub(crate) guest_phys_addr: u64,
    pub(crate) memory_size: u64,
    pub(crate) userspace_addr: u64,
}

#[repr(C)]
pub(crate) struct KvmPitConfig {
    pub(crate) flags: u32,
    pub(crate) pad: [u32; 15],
}

#[repr(C)]
pub(crate) struct KvmIrqLevel {
    pub(crate) irq: u32,
    pub(crate) level: u32,
}

#[repr(C)]
#[derive(Default)]
pub(crate) struct KvmRegs {
    pub(crate) rax: u64, pub(crate) rbx: u64, pub(crate) rcx: u64, pub(crate) rdx: u64,
    pub(crate) rsi: u64, pub(crate) rdi: u64, pub(crate) rsp: u64, pub(crate) rbp: u64,
    pub(crate) r8: u64, pub(crate) r9: u64, pub(crate) r10: u64, pub(crate) r11: u64,
    pub(crate) r12: u64, pub(crate) r13: u64, pub(crate) r14: u64, pub(crate) r15: u64,
    pub(crate) rip: u64, pub(crate) rflags: u64,
}

#[repr(C)]
#[derive(Default, Clone, Copy)]
pub(crate) struct KvmSegment {
    pub(crate) base: u64,
    pub(crate) limit: u32,
    pub(crate) selector: u16,
    pub(crate) type_: u8,
    pub(crate) present: u8,
    pub(crate) dpl: u8,
    pub(crate) db: u8,
    pub(crate) s: u8,
    pub(crate) l: u8,
    pub(crate) g: u8,
    pub(crate) avl: u8,
    pub(crate) unusable: u8,
    pub(crate) padding: u8,
}

#[repr(C)]
#[derive(Default, Clone, Copy)]
pub(crate) struct KvmDtable {
    pub(crate) base: u64,
    pub(crate) limit: u16,
    pub(crate) padding: [u16; 3],
}

#[repr(C)]
#[derive(Default, Clone, Copy)]
pub(crate) struct KvmCpuidEntry2 {
    pub(crate) function: u32,
    pub(crate) index: u32,
    pub(crate) flags: u32,
    pub(crate) eax: u32,
    pub(crate) ebx: u32,
    pub(crate) ecx: u32,
    pub(crate) edx: u32,
    pub(crate) padding: [u32; 3],
}

#[repr(C)]
pub(crate) struct KvmCpuid2Buf {
    pub(crate) nent: u32,
    pub(crate) padding: u32,
    pub(crate) entries: [KvmCpuidEntry2; 256],
}

#[repr(C)]
#[derive(Default)]
pub(crate) struct KvmSregs {
    pub(crate) cs: KvmSegment, pub(crate) ds: KvmSegment,
    pub(crate) es: KvmSegment, pub(crate) fs: KvmSegment,
    pub(crate) gs: KvmSegment, pub(crate) ss: KvmSegment,
    pub(crate) tr: KvmSegment, pub(crate) ldt: KvmSegment,
    pub(crate) gdt: KvmDtable, pub(crate) idt: KvmDtable,
    pub(crate) cr0: u64, pub(crate) cr2: u64, pub(crate) cr3: u64,
    pub(crate) cr4: u64, pub(crate) cr8: u64, pub(crate) efer: u64,
    pub(crate) apic_base: u64,
    pub(crate) interrupt_bitmap: [u64; 4],
}

/// RAII wrapper ensuring `/dev/kvm`, VM, and vCPU descriptors close on drop.
pub(crate) struct OwnedFd(pub(crate) RawFd);
impl Drop for OwnedFd {
    fn drop(&mut self) {
        if self.0 >= 0 {
            // SAFETY: `self.0` is an exclusively owned file descriptor.
            unsafe { libc::close(self.0) };
        }
    }
}

/// RAII wrapper ensuring anonymous guest RAM and `kvm_run` pages unmap on drop.
pub(crate) struct MmapGuard {
    pub(crate) ptr: *mut u8,
    pub(crate) len: usize,
}

impl MmapGuard {
    /// Allocates an anonymous read-write host memory region for guest RAM.
    ///
    /// Args:
    ///   len: Mapping size in bytes.
    ///   hint_hugepage: When `true`, issues best-effort `MADV_HUGEPAGE` to cut
    ///     nested EPT page-fault exits during Linux boot.
    pub(crate) fn alloc_anon(len: usize, hint_hugepage: bool) -> Result<Self, String> {
        // SAFETY: Standard anonymous private mapping; return value checked against MAP_FAILED.
        let p = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                len,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        if p == libc::MAP_FAILED {
            return Err(format!("mmap guest RAM: {}", io::Error::last_os_error()));
        }
        if hint_hugepage {
            // Best-effort transparent hugepages cut nested EPT page-fault exits.
            unsafe { libc::madvise(p, len, libc::MADV_HUGEPAGE) };
        }
        Ok(Self { ptr: p as *mut u8, len })
    }

    /// Maps the shared `struct kvm_run` communication page for a vCPU descriptor.
    pub(crate) fn map_fd(fd: RawFd, len: usize) -> Result<Self, String> {
        // SAFETY: `fd` is a valid KVM vCPU descriptor and `len` is from KVM_GET_VCPU_MMAP_SIZE.
        let p = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                len,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED,
                fd,
                0,
            )
        };
        if p == libc::MAP_FAILED {
            return Err(format!("mmap vcpu kvm_run: {}", io::Error::last_os_error()));
        }
        Ok(Self { ptr: p as *mut u8, len })
    }

    /// Returns a mutable byte view over the mapped guest RAM region.
    pub(crate) fn as_mut_slice(&mut self) -> &mut [u8] {
        // SAFETY: `ptr` is valid for `len` bytes and exclusively owned by `self`.
        unsafe { std::slice::from_raw_parts_mut(self.ptr, self.len) }
    }

    /// Reads `kvm_run.exit_reason` safely from the shared vCPU page.
    pub(crate) fn exit_reason(&self) -> u32 {
        // SAFETY: `len > 64` is verified in `create_vcpu`; offset 8 is 4-byte aligned.
        unsafe { *(self.ptr.add(KVM_RUN_EXIT_REASON_OFF) as *const u32) }
    }

    /// Reads `kvm_run.io` header from offset 32 of the shared vCPU page.
    pub(crate) fn read_io(&self) -> KvmRunIo {
        // SAFETY: `len > 64` and `KVM_RUN_UNION_OFF` (32) is 8-byte aligned.
        unsafe { *(self.ptr.add(KVM_RUN_UNION_OFF) as *const KvmRunIo) }
    }

    /// Reads `kvm_run.mmio` header from offset 32 of the shared vCPU page.
    pub(crate) fn read_mmio(&self) -> KvmRunMmio {
        // SAFETY: `len > 64` and `KVM_RUN_UNION_OFF` (32) is 8-byte aligned.
        unsafe { *(self.ptr.add(KVM_RUN_UNION_OFF) as *const KvmRunMmio) }
    }

    /// Returns a bounds-checked mutable slice into the `kvm_run` I/O data buffer.
    pub(crate) fn io_data_mut(&mut self, io: &KvmRunIo) -> Option<&mut [u8]> {
        let off = usize::try_from(io.data_offset).ok()?;
        let total = (io.size as usize).checked_mul(io.count as usize)?;
        let end = off.checked_add(total)?;
        if end > self.len {
            return None;
        }
        // SAFETY: `off..end` is verified inside `0..self.len`.
        Some(unsafe { std::slice::from_raw_parts_mut(self.ptr.add(off), total) })
    }

    /// Zeroes/fills the 8-byte `kvm_run.mmio.data` read buffer in-place.
    pub(crate) fn fill_mmio_read(&mut self, len: usize, byte: u8) {
        let n = len.min(8);
        // SAFETY: `KVM_RUN_UNION_OFF + 8` (`mmio.data`) is within the 64-byte header.
        let dst = unsafe { std::slice::from_raw_parts_mut(self.ptr.add(KVM_RUN_UNION_OFF + 8), n) };
        dst.fill(byte);
    }
}

impl Drop for MmapGuard {
    fn drop(&mut self) {
        if !self.ptr.is_null() && self.len > 0 {
            // SAFETY: `ptr` and `len` originated from `libc::mmap` above.
            unsafe { libc::munmap(self.ptr as *mut libc::c_void, self.len) };
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kvm_abi_struct_sizes_match_linux_uapi() {
        assert_eq!(std::mem::size_of::<KvmUserspaceMemoryRegion>(), 32);
        assert_eq!(std::mem::size_of::<KvmPitConfig>(), 64);
        assert_eq!(std::mem::size_of::<KvmIrqLevel>(), 8);
        assert_eq!(std::mem::size_of::<KvmRunIo>(), 16);
        assert_eq!(std::mem::size_of::<KvmRunMmio>(), 24);
        assert_eq!(std::mem::size_of::<KvmRegs>(), 144);
        assert_eq!(std::mem::size_of::<KvmSregs>(), 312);
    }
}
