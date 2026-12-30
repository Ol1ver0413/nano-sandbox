//! Chapter K2: Minimal x86_64 `/dev/kvm` VMM — 64-Bit Long Mode & VMExit Loop.
//!
//! Pure `libc` raw `ioctl` calls — zero external VMM crates.
//! Demonstrates hardware virtualization (Intel VT-x / AMD-V) from first principles:
//! 1. Open `/dev/kvm` -> verify `KVM_API_VERSION == 12` -> `KVM_CREATE_VM`.
//! 2. `mmap` isolated 2 MiB guest RAM -> register via `KVM_SET_USER_MEMORY_REGION`.
//! 3. Create vCPU (`KVM_CREATE_VCPU`) -> configure 64-bit Long Mode (`KVM_SET_SREGS` + `KVM_SET_REGS`).
//! 4. Run `KVM_RUN` loop: dispatch ONLY allowlisted serial/bench I/O ports; fail-closed on
//!    unauthorized I/O ports or out-of-bounds `KVM_EXIT_MMIO` accesses.

#![cfg(all(target_os = "linux", target_arch = "x86_64"))]

use std::ffi::CString;
use std::io;
use std::os::unix::io::RawFd;
use std::time::Instant;

use crate::guest::{
    write_long_mode_page_tables, BENCH_PORT, CODE_ADDR, GUEST_RAM_SIZE, PML4_ADDR, SERIAL_PORT,
    STACK_TOP,
};

const KVM_API_VERSION: i32 = 12;

const KVM_GET_API_VERSION: libc::c_ulong = 0xAE00;
const KVM_CREATE_VM: libc::c_ulong = 0xAE01;
const KVM_GET_VCPU_MMAP_SIZE: libc::c_ulong = 0xAE04;
const KVM_GET_SUPPORTED_CPUID: libc::c_ulong = 0xC008_AE05;
const KVM_CREATE_VCPU: libc::c_ulong = 0xAE41;
const KVM_SET_USER_MEMORY_REGION: libc::c_ulong = 0x4020_AE46;
const KVM_RUN: libc::c_ulong = 0xAE80;
const KVM_SET_REGS: libc::c_ulong = 0x4090_AE82;
const KVM_GET_SREGS: libc::c_ulong = 0x8138_AE83;
const KVM_SET_SREGS: libc::c_ulong = 0x4138_AE84;
const KVM_SET_CPUID2: libc::c_ulong = 0x4008_AE90;

const KVM_EXIT_IO: u32 = 2;
const KVM_EXIT_HLT: u32 = 5;
const KVM_EXIT_MMIO: u32 = 6;
const KVM_EXIT_IO_OUT: u8 = 1;

#[repr(C)]
struct KvmUserspaceMemoryRegion {
    slot: u32,
    flags: u32,
    guest_phys_addr: u64,
    memory_size: u64,
    userspace_addr: u64,
}

#[repr(C)]
#[derive(Default)]
struct KvmRegs {
    rax: u64, rbx: u64, rcx: u64, rdx: u64,
    rsi: u64, rdi: u64, rsp: u64, rbp: u64,
    r8: u64, r9: u64, r10: u64, r11: u64,
    r12: u64, r13: u64, r14: u64, r15: u64,
    rip: u64, rflags: u64,
}

#[repr(C)]
#[derive(Default, Clone, Copy)]
struct KvmSegment {
    base: u64,
    limit: u32,
    selector: u16,
    type_: u8,
    present: u8,
    dpl: u8,
    db: u8,
    s: u8,
    l: u8,
    g: u8,
    avl: u8,
    unusable: u8,
    padding: u8,
}

#[repr(C)]
#[derive(Default, Clone, Copy)]
struct KvmDtable {
    base: u64,
    limit: u16,
    padding: [u16; 3],
}

#[repr(C)]
#[derive(Default, Clone, Copy)]
struct KvmCpuidEntry2 {
    function: u32,
    index: u32,
    flags: u32,
    eax: u32,
    ebx: u32,
    ecx: u32,
    edx: u32,
    padding: [u32; 3],
}

#[repr(C)]
struct KvmCpuid2Buf {
    nent: u32,
    padding: u32,
    entries: [KvmCpuidEntry2; 256],
}

#[repr(C)]
#[derive(Default)]
struct KvmSregs {
    cs: KvmSegment, ds: KvmSegment, es: KvmSegment, fs: KvmSegment,
    gs: KvmSegment, ss: KvmSegment, tr: KvmSegment, ldt: KvmSegment,
    gdt: KvmDtable, idt: KvmDtable,
    cr0: u64, cr2: u64, cr3: u64, cr4: u64, cr8: u64, efer: u64,
    apic_base: u64,
    interrupt_bitmap: [u64; 4],
}

struct OwnedFd(RawFd);
impl Drop for OwnedFd {
    fn drop(&mut self) {
        if self.0 >= 0 {
            unsafe { libc::close(self.0) };
        }
    }
}

struct MmapGuard {
    ptr: *mut u8,
    len: usize,
}
impl MmapGuard {
    fn alloc_anon(len: usize) -> Result<Self, String> {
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
        Ok(Self { ptr: p as *mut u8, len })
    }

    fn map_fd(fd: RawFd, len: usize) -> Result<Self, String> {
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

    fn as_mut_slice(&mut self) -> &mut [u8] {
        unsafe { std::slice::from_raw_parts_mut(self.ptr, self.len) }
    }
}
impl Drop for MmapGuard {
    fn drop(&mut self) {
        if !self.ptr.is_null() && self.len > 0 {
            unsafe { libc::munmap(self.ptr as *mut libc::c_void, self.len) };
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum VmStop {
    Halted,
    BlockedMmio(u64),
    BlockedIoPort(u16),
    UnexpectedExit(u32),
}

#[derive(Debug)]
pub struct VmReport {
    pub stop: VmStop,
    pub serial_out: Vec<u8>,
    pub vm_exits: u64,
    pub setup_us: u128,
    pub run_us: u128,
}

/// Boot a fresh 64-bit Long Mode microVM, load `code` at `CODE_ADDR`, and run until halt or trap.
pub fn run_guest(code: &[u8]) -> Result<VmReport, String> {
    let t_setup = Instant::now();
    if (CODE_ADDR as usize) + code.len() > GUEST_RAM_SIZE {
        return Err("guest payload exceeds 2 MiB guest RAM".into());
    }

    let dev_path = CString::new("/dev/kvm").unwrap();
    let kvm_fd = OwnedFd(unsafe { libc::open(dev_path.as_ptr(), libc::O_RDWR | libc::O_CLOEXEC) });
    if kvm_fd.0 < 0 {
        return Err(format!("open /dev/kvm: {} (ensure KVM is enabled and readable)", io::Error::last_os_error()));
    }
    let ver = unsafe { libc::ioctl(kvm_fd.0, KVM_GET_API_VERSION, 0) };
    if ver != KVM_API_VERSION {
        return Err(format!("unexpected KVM API version {ver} (expected {KVM_API_VERSION})"));
    }

    let vm_fd = OwnedFd(unsafe { libc::ioctl(kvm_fd.0, KVM_CREATE_VM, 0) });
    if vm_fd.0 < 0 {
        return Err(format!("KVM_CREATE_VM: {}", io::Error::last_os_error()));
    }

    // Allocate isolated 2 MiB guest physical RAM and write 64-bit page tables + guest code.
    let mut ram = MmapGuard::alloc_anon(GUEST_RAM_SIZE)?;
    {
        let slice = ram.as_mut_slice();
        write_long_mode_page_tables(slice);
        slice[CODE_ADDR as usize..CODE_ADDR as usize + code.len()].copy_from_slice(code);
    }

    let mem_region = KvmUserspaceMemoryRegion {
        slot: 0,
        flags: 0,
        guest_phys_addr: 0,
        memory_size: GUEST_RAM_SIZE as u64,
        userspace_addr: ram.ptr as u64,
    };
    if unsafe { libc::ioctl(vm_fd.0, KVM_SET_USER_MEMORY_REGION, &mem_region) } < 0 {
        return Err(format!("KVM_SET_USER_MEMORY_REGION: {}", io::Error::last_os_error()));
    }

    let vcpu_fd = OwnedFd(unsafe { libc::ioctl(vm_fd.0, KVM_CREATE_VCPU, 0) });
    if vcpu_fd.0 < 0 {
        return Err(format!("KVM_CREATE_VCPU: {}", io::Error::last_os_error()));
    }

    let mmap_size = unsafe { libc::ioctl(kvm_fd.0, KVM_GET_VCPU_MMAP_SIZE, 0) };
    if mmap_size <= 64 {
        return Err(format!("KVM_GET_VCPU_MMAP_SIZE: {}", io::Error::last_os_error()));
    }
    let run_page = MmapGuard::map_fd(vcpu_fd.0, mmap_size as usize)?;

    configure_cpuid(kvm_fd.0, vcpu_fd.0)?;
    configure_long_mode(vcpu_fd.0)?;
    let setup_us = t_setup.elapsed().as_micros();

    // Main hardware VMExit dispatch loop.
    let t_run = Instant::now();
    let mut serial_out = Vec::new();
    let mut vm_exits: u64 = 0;

    let stop = loop {
        if unsafe { libc::ioctl(vcpu_fd.0, KVM_RUN, 0) } < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(format!("KVM_RUN: {err}"));
        }
        vm_exits += 1;

        let exit_reason = unsafe { *(run_page.ptr.add(8) as *const u32) };
        match exit_reason {
            KVM_EXIT_HLT => break VmStop::Halted,
            KVM_EXIT_IO => {
                let direction = unsafe { *run_page.ptr.add(32) };
                let port = unsafe { *(run_page.ptr.add(34) as *const u16) };
                let count = unsafe { *(run_page.ptr.add(36) as *const u32) };
                let data_offset = unsafe { *(run_page.ptr.add(40) as *const u64) } as usize;
                if direction == KVM_EXIT_IO_OUT && port == SERIAL_PORT {
                    if data_offset + (count as usize) <= run_page.len {
                        let bytes = unsafe {
                            std::slice::from_raw_parts(run_page.ptr.add(data_offset), count as usize)
                        };
                        serial_out.extend_from_slice(bytes);
                    }
                } else if direction == KVM_EXIT_IO_OUT && port == BENCH_PORT {
                    // Validated bench exit — counted via `vm_exits`.
                } else {
                    break VmStop::BlockedIoPort(port);
                }
            }
            KVM_EXIT_MMIO => {
                let phys_addr = unsafe { *(run_page.ptr.add(32) as *const u64) };
                break VmStop::BlockedMmio(phys_addr);
            }
            other => break VmStop::UnexpectedExit(other),
        }
    };

    Ok(VmReport {
        stop,
        serial_out,
        vm_exits,
        setup_us,
        run_us: t_run.elapsed().as_micros(),
    })
}

/// Expose host-supported CPUID features (including x86_64 Long Mode `LM` and `PAE`) to the vCPU.
/// Without `KVM_SET_CPUID2`, modern Linux KVM rejects `EFER_LME | EFER_LMA` with `EINVAL`.
fn configure_cpuid(kvm_fd: RawFd, vcpu_fd: RawFd) -> Result<(), String> {
    let mut cpuid = Box::new(KvmCpuid2Buf {
        nent: 256,
        padding: 0,
        entries: [KvmCpuidEntry2::default(); 256],
    });
    if unsafe { libc::ioctl(kvm_fd, KVM_GET_SUPPORTED_CPUID, cpuid.as_mut()) } < 0 {
        return Err(format!("KVM_GET_SUPPORTED_CPUID: {}", io::Error::last_os_error()));
    }
    if unsafe { libc::ioctl(vcpu_fd, KVM_SET_CPUID2, cpuid.as_ref()) } < 0 {
        return Err(format!("KVM_SET_CPUID2: {}", io::Error::last_os_error()));
    }
    Ok(())
}

fn configure_long_mode(vcpu_fd: RawFd) -> Result<(), String> {
    let mut sregs = KvmSregs::default();
    if unsafe { libc::ioctl(vcpu_fd, KVM_GET_SREGS, &mut sregs) } < 0 {
        return Err(format!("KVM_GET_SREGS: {}", io::Error::last_os_error()));
    }

    // Configure 64-bit Long Mode control registers & identity page table root.
    sregs.cr3 = PML4_ADDR;
    sregs.cr4 = 1 << 5; // PAE
    sregs.efer = (1 << 8) | (1 << 10); // LME | LMA
    sregs.cr0 = (1 << 0) | (1 << 1) | (1 << 4) | (1 << 5) | (1 << 31); // PE | MP | ET | NE | PG

    let code_seg = KvmSegment {
        base: 0,
        limit: 0xFFFF_FFFF,
        selector: 0x08,
        type_: 11, // Execute/Read, accessed
        present: 1,
        dpl: 0,
        db: 0, // Must be 0 in 64-bit mode
        s: 1,
        l: 1, // 64-bit Long Mode code segment
        g: 1,
        ..Default::default()
    };
    let data_seg = KvmSegment {
        base: 0,
        limit: 0xFFFF_FFFF,
        selector: 0x10,
        type_: 3, // Read/Write, accessed
        present: 1,
        dpl: 0,
        db: 1,
        s: 1,
        l: 0,
        g: 1,
        ..Default::default()
    };
    sregs.cs = code_seg;
    sregs.ds = data_seg;
    sregs.es = data_seg;
    sregs.fs = data_seg;
    sregs.gs = data_seg;
    sregs.ss = data_seg;
    // Valid 64-bit busy TSS & unusable LDT (required by Intel VMX / AMD SVM guest-state checks).
    sregs.tr = KvmSegment {
        base: 0,
        limit: 0xFFFF,
        selector: 0x18,
        type_: 11,
        present: 1,
        ..Default::default()
    };
    sregs.ldt.unusable = 1;

    if unsafe { libc::ioctl(vcpu_fd, KVM_SET_SREGS, &sregs) } < 0 {
        return Err(format!("KVM_SET_SREGS: {}", io::Error::last_os_error()));
    }

    let regs = KvmRegs {
        rip: CODE_ADDR,
        rsp: STACK_TOP,
        rflags: 0x2, // Bit 1 is always set on x86_64
        ..Default::default()
    };
    if unsafe { libc::ioctl(vcpu_fd, KVM_SET_REGS, &regs) } < 0 {
        return Err(format!("KVM_SET_REGS: {}", io::Error::last_os_error()));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kvm_abi_struct_sizes_match_linux_uapi() {
        assert_eq!(std::mem::size_of::<KvmUserspaceMemoryRegion>(), 32);
        assert_eq!(std::mem::size_of::<KvmRegs>(), 144);
        assert_eq!(std::mem::size_of::<KvmSregs>(), 312);
    }
}
