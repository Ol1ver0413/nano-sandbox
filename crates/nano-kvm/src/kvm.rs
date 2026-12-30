//! Chapter K2: Minimal x86_64 `/dev/kvm` VMM — Bare-Metal & PVH Linux MicroVM.
//!
//! Uses raw `libc::ioctl` calls against `/dev/kvm` with zero external VMM
//! crates so readers can inspect every hardware virtualization primitive:
//! - [`run_guest`]: Boots a 64-bit Long Mode bare-metal guest in 2 MiB RAM for
//!   sub-millisecond `VMExit` benchmarking and fail-closed MMIO/I/O escape traps.
//! - [`run_linux_pvh`]: Boots a real uncompressed Linux `vmlinux` + `initramfs`
//!   in 128 MiB RAM via the PVH direct-boot protocol (`KVM_CREATE_IRQCHIP` +
//!   `KVM_CREATE_PIT2` + 16550A COM1 UART + i8042 reset).

#![cfg(all(target_os = "linux", target_arch = "x86_64"))]

use std::ffi::CString;
use std::io;
use std::os::unix::io::RawFd;
use std::time::{Duration, Instant};

use crate::guest::{
    write_long_mode_page_tables, BENCH_PORT, CODE_ADDR, GUEST_RAM_SIZE, PML4_ADDR, SERIAL_PORT,
    STACK_TOP,
};
use crate::linux_boot::{load_pvh_linux, Uart16550, LINUX_RAM_SIZE};

const KVM_API_VERSION: i32 = 12;

// Linux x86_64 KVM ioctl request codes (from <linux/kvm.h>).
const KVM_GET_API_VERSION: libc::c_ulong = 0xAE00;
const KVM_CREATE_VM: libc::c_ulong = 0xAE01;
const KVM_GET_VCPU_MMAP_SIZE: libc::c_ulong = 0xAE04;
const KVM_GET_SUPPORTED_CPUID: libc::c_ulong = 0xC008_AE05;
const KVM_CREATE_VCPU: libc::c_ulong = 0xAE41;
const KVM_SET_USER_MEMORY_REGION: libc::c_ulong = 0x4020_AE46;
const KVM_SET_TSS_ADDR: libc::c_ulong = 0xAE47;
const KVM_SET_IDENTITY_MAP_ADDR: libc::c_ulong = 0x4008_AE48;
const KVM_CREATE_IRQCHIP: libc::c_ulong = 0xAE60;
const KVM_IRQ_LINE: libc::c_ulong = 0x4008_AE61;
const KVM_CREATE_PIT2: libc::c_ulong = 0x4040_AE77;
const KVM_RUN: libc::c_ulong = 0xAE80;
const KVM_SET_REGS: libc::c_ulong = 0x4090_AE82;
const KVM_GET_SREGS: libc::c_ulong = 0x8138_AE83;
const KVM_SET_SREGS: libc::c_ulong = 0x4138_AE84;
const KVM_SET_CPUID2: libc::c_ulong = 0x4008_AE90;

const KVM_EXIT_IO: u32 = 2;
const KVM_EXIT_HLT: u32 = 5;
const KVM_EXIT_MMIO: u32 = 6;
const KVM_EXIT_SHUTDOWN: u32 = 8;
const KVM_EXIT_IO_IN: u8 = 0;
const KVM_EXIT_IO_OUT: u8 = 1;
const KVM_PIT_SPEAKER_DUMMY: u32 = 1;
const COM1_IRQ: u32 = 4;

#[repr(C)]
struct KvmUserspaceMemoryRegion {
    slot: u32,
    flags: u32,
    guest_phys_addr: u64,
    memory_size: u64,
    userspace_addr: u64,
}

#[repr(C)]
struct KvmPitConfig {
    flags: u32,
    pad: [u32; 15],
}

#[repr(C)]
struct KvmIrqLevel {
    irq: u32,
    level: u32,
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

/// RAII wrapper ensuring `/dev/kvm`, VM, and vCPU descriptors close on drop.
struct OwnedFd(RawFd);
impl Drop for OwnedFd {
    fn drop(&mut self) {
        if self.0 >= 0 {
            unsafe { libc::close(self.0) };
        }
    }
}

/// RAII wrapper ensuring anonymous guest RAM and `kvm_run` pages unmap on drop.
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

/// Terminal stop reason returned by a KVM guest execution.
#[derive(Debug, PartialEq, Eq)]
pub enum VmStop {
    /// Guest executed `HLT` cleanly.
    Halted,
    /// Guest requested clean hardware reset (i8042 `0x64 <- 0xfe`, `0xCF9`, or shutdown).
    Reset,
    /// Guest attempted unmapped physical memory access (`KVM_EXIT_MMIO`).
    BlockedMmio(u64),
    /// Guest attempted unauthorized I/O port access (`KVM_EXIT_IO`).
    BlockedIoPort(u16),
    /// Guest exceeded the VMM wall-clock timeout.
    TimedOut,
    /// Unexpected KVM exit reason code.
    UnexpectedExit(u32),
}

/// Execution telemetry returned by [`run_guest`] and [`run_linux_pvh`].
#[derive(Debug)]
pub struct VmReport {
    pub stop: VmStop,
    pub serial_out: Vec<u8>,
    pub vm_exits: u64,
    pub setup_us: u128,
    pub run_us: u128,
}

/// Opens `/dev/kvm`, verifies API v12, and creates a fresh VM file descriptor.
fn open_kvm_and_create_vm() -> Result<(OwnedFd, OwnedFd), String> {
    let dev_path = CString::new("/dev/kvm").unwrap();
    let kvm_fd = OwnedFd(unsafe { libc::open(dev_path.as_ptr(), libc::O_RDWR | libc::O_CLOEXEC) });
    if kvm_fd.0 < 0 {
        return Err(format!(
            "open /dev/kvm: {} (ensure KVM is enabled and readable)",
            io::Error::last_os_error()
        ));
    }
    let ver = unsafe { libc::ioctl(kvm_fd.0, KVM_GET_API_VERSION, 0) };
    if ver != KVM_API_VERSION {
        return Err(format!("unexpected KVM API version {ver} (expected {KVM_API_VERSION})"));
    }
    let vm_fd = OwnedFd(unsafe { libc::ioctl(kvm_fd.0, KVM_CREATE_VM, 0) });
    if vm_fd.0 < 0 {
        return Err(format!("KVM_CREATE_VM: {}", io::Error::last_os_error()));
    }
    Ok((kvm_fd, vm_fd))
}

/// Registers host-allocated guest RAM at guest physical address `0`.
fn register_guest_ram(vm_fd: RawFd, ram: &MmapGuard) -> Result<(), String> {
    let mem_region = KvmUserspaceMemoryRegion {
        slot: 0,
        flags: 0,
        guest_phys_addr: 0,
        memory_size: ram.len as u64,
        userspace_addr: ram.ptr as u64,
    };
    if unsafe { libc::ioctl(vm_fd, KVM_SET_USER_MEMORY_REGION, &mem_region) } < 0 {
        return Err(format!("KVM_SET_USER_MEMORY_REGION: {}", io::Error::last_os_error()));
    }
    Ok(())
}

/// Creates vCPU 0 and maps its shared `kvm_run` communication page.
fn create_vcpu(kvm_fd: RawFd, vm_fd: RawFd) -> Result<(OwnedFd, MmapGuard), String> {
    let vcpu_fd = OwnedFd(unsafe { libc::ioctl(vm_fd, KVM_CREATE_VCPU, 0) });
    if vcpu_fd.0 < 0 {
        return Err(format!("KVM_CREATE_VCPU: {}", io::Error::last_os_error()));
    }
    let mmap_size = unsafe { libc::ioctl(kvm_fd, KVM_GET_VCPU_MMAP_SIZE, 0) };
    if mmap_size <= 64 {
        return Err(format!("KVM_GET_VCPU_MMAP_SIZE: {}", io::Error::last_os_error()));
    }
    let run_page = MmapGuard::map_fd(vcpu_fd.0, mmap_size as usize)?;
    Ok((vcpu_fd, run_page))
}

/// Boots a fresh 64-bit Long Mode bare-metal guest in 2 MiB RAM.
///
/// Runs with strict fail-closed I/O port and MMIO filtering: only `SERIAL_PORT`
/// (`0x3F8`) and `BENCH_PORT` (`0x3F9`) are permitted; all other I/O or unmapped
/// MMIO accesses halt the VM immediately.
///
/// Args:
///   code: Raw 64-bit x86_64 machine-code bytes loaded at `CODE_ADDR`.
///
/// Returns:
///   `Ok(VmReport)` containing stop reason, serial output, exit count, and timings.
pub fn run_guest(code: &[u8]) -> Result<VmReport, String> {
    let t_setup = Instant::now();
    if (CODE_ADDR as usize) + code.len() > GUEST_RAM_SIZE {
        return Err("guest payload exceeds 2 MiB guest RAM".into());
    }

    let (kvm_fd, vm_fd) = open_kvm_and_create_vm()?;
    let mut ram = MmapGuard::alloc_anon(GUEST_RAM_SIZE)?;
    {
        let slice = ram.as_mut_slice();
        write_long_mode_page_tables(slice);
        slice[CODE_ADDR as usize..CODE_ADDR as usize + code.len()].copy_from_slice(code);
    }
    register_guest_ram(vm_fd.0, &ram)?;

    let (vcpu_fd, run_page) = create_vcpu(kvm_fd.0, vm_fd.0)?;
    configure_cpuid(kvm_fd.0, vcpu_fd.0)?;
    configure_long_mode(vcpu_fd.0)?;
    let setup_us = t_setup.elapsed().as_micros();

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

/// Boots a real uncompressed Linux `vmlinux` ELF64 kernel via PVH in 128 MiB RAM.
///
/// Configures in-kernel IRQCHIP (IOAPIC/PIC/LAPIC) and PIT2, loads the ELF
/// kernel and optional `initramfs` into isolated guest memory, enters 32-bit
/// flat protected mode per the PVH specification (`EBX = &hvm_start_info`),
/// emulates COM1 16550A serial output, and exits cleanly on guest reset.
///
/// Args:
///   kernel_elf: Raw bytes of a PVH-enabled uncompressed Linux `vmlinux`.
///   initrd: Optional raw `initramfs.cpio` bytes mounted as the root filesystem.
///   cmdline: Kernel boot command line (e.g., `"console=ttyS0 reboot=k panic=1"`).
///   timeout_secs: Wall-clock safety cap so a misbehaving kernel cannot hang.
///
/// Returns:
///   `Ok(VmReport)` containing stop reason, captured serial output, and timings.
pub fn run_linux_pvh(
    kernel_elf: &[u8],
    initrd: Option<&[u8]>,
    cmdline: &str,
    timeout_secs: u64,
) -> Result<VmReport, String> {
    let t_setup = Instant::now();
    let (kvm_fd, vm_fd) = open_kvm_and_create_vm()?;

    // Required on Intel VMX before vCPU creation when using in-kernel IRQCHIP.
    if unsafe { libc::ioctl(vm_fd.0, KVM_SET_TSS_ADDR, 0xFFFB_D000usize) } < 0 {
        return Err(format!("KVM_SET_TSS_ADDR: {}", io::Error::last_os_error()));
    }
    let id_map_addr: u64 = 0xFFFB_C000;
    let _ = unsafe { libc::ioctl(vm_fd.0, KVM_SET_IDENTITY_MAP_ADDR, &id_map_addr) };
    if unsafe { libc::ioctl(vm_fd.0, KVM_CREATE_IRQCHIP, 0) } < 0 {
        return Err(format!("KVM_CREATE_IRQCHIP: {}", io::Error::last_os_error()));
    }
    let pit_cfg = KvmPitConfig {
        flags: KVM_PIT_SPEAKER_DUMMY,
        pad: [0; 15],
    };
    if unsafe { libc::ioctl(vm_fd.0, KVM_CREATE_PIT2, &pit_cfg) } < 0 {
        return Err(format!("KVM_CREATE_PIT2: {}", io::Error::last_os_error()));
    }

    let mut ram = MmapGuard::alloc_anon(LINUX_RAM_SIZE)?;
    let loaded = load_pvh_linux(ram.as_mut_slice(), kernel_elf, initrd, cmdline)?;
    register_guest_ram(vm_fd.0, &ram)?;

    let (vcpu_fd, run_page) = create_vcpu(kvm_fd.0, vm_fd.0)?;
    configure_cpuid(kvm_fd.0, vcpu_fd.0)?;
    configure_pvh_protected_mode(vcpu_fd.0, loaded.entry_paddr, loaded.start_info_paddr)?;
    let setup_us = t_setup.elapsed().as_micros();

    let t_run = Instant::now();
    let deadline = Duration::from_secs(timeout_secs.max(1));
    let mut uart = Uart16550::default();
    let mut vm_exits: u64 = 0;

    let stop = loop {
        if t_run.elapsed() > deadline {
            break VmStop::TimedOut;
        }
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
            KVM_EXIT_SHUTDOWN => break VmStop::Reset,
            KVM_EXIT_IO => {
                let direction = unsafe { *run_page.ptr.add(32) };
                let size = unsafe { *run_page.ptr.add(33) } as usize;
                let port = unsafe { *(run_page.ptr.add(34) as *const u16) };
                let count = unsafe { *(run_page.ptr.add(36) as *const u32) } as usize;
                let data_offset = unsafe { *(run_page.ptr.add(40) as *const u64) } as usize;
                let total_bytes = size.saturating_mul(count);
                if data_offset + total_bytes > run_page.len {
                    break VmStop::UnexpectedExit(exit_reason);
                }
                let data = unsafe { std::slice::from_raw_parts_mut(run_page.ptr.add(data_offset), total_bytes) };

                if (0x03F8..=0x03FF).contains(&port) {
                    let reg = port - 0x03F8;
                    if direction == KVM_EXIT_IO_OUT {
                        let mut raise_irq = false;
                        for &b in data.iter() {
                            raise_irq |= uart.write_reg(reg, b);
                        }
                        if raise_irq {
                            pulse_irq(vm_fd.0, COM1_IRQ);
                        }
                    } else if direction == KVM_EXIT_IO_IN {
                        for b in data.iter_mut() {
                            *b = uart.read_reg(reg);
                        }
                    }
                } else if direction == KVM_EXIT_IO_OUT
                    && ((port == 0x0064 && data.first() == Some(&0xFE))
                        || (port == 0x0CF9 && data.first().is_some_and(|v| (v & 0x06) != 0)))
                {
                    break VmStop::Reset;
                } else if direction == KVM_EXIT_IO_IN {
                    // Unmapped legacy x86 ports read as floating high bus (0xFF).
                    data.fill(0xFF);
                }
            }
            KVM_EXIT_MMIO => {
                let len = (unsafe { *(run_page.ptr.add(48) as *const u32) } as usize).min(8);
                let is_write = unsafe { *run_page.ptr.add(52) };
                if is_write == 0 {
                    let data = unsafe { std::slice::from_raw_parts_mut(run_page.ptr.add(40), len) };
                    data.fill(0xFF);
                }
            }
            other => break VmStop::UnexpectedExit(other),
        }
    };

    Ok(VmReport {
        stop,
        serial_out: uart.output,
        vm_exits,
        setup_us,
        run_us: t_run.elapsed().as_micros(),
    })
}

/// Pulses an edge-triggered IRQ line on the in-kernel IOAPIC/PIC.
fn pulse_irq(vm_fd: RawFd, irq: u32) {
    let high = KvmIrqLevel { irq, level: 1 };
    let low = KvmIrqLevel { irq, level: 0 };
    unsafe {
        libc::ioctl(vm_fd, KVM_IRQ_LINE, &high);
        libc::ioctl(vm_fd, KVM_IRQ_LINE, &low);
    }
}

/// Exposes host-supported CPUID features (including `LM`, `PAE`, and KVM leaf)
/// to the vCPU via `KVM_GET_SUPPORTED_CPUID` + `KVM_SET_CPUID2`.
fn configure_cpuid(kvm_fd: RawFd, vcpu_fd: RawFd) -> Result<(), String> {
    let mut cpuid = Box::new(KvmCpuid2Buf {
        nent: 256,
        padding: 0,
        entries: [KvmCpuidEntry2::default(); 256],
    });
    if unsafe { libc::ioctl(kvm_fd, KVM_GET_SUPPORTED_CPUID, cpuid.as_mut()) } < 0 {
        return Err(format!("KVM_GET_SUPPORTED_CPUID: {}", io::Error::last_os_error()));
    }
    for entry in &mut cpuid.entries[..cpuid.nent as usize] {
        if entry.function == 1 {
            entry.ecx |= 1 << 31; // Hypervisor present bit
        }
    }
    if unsafe { libc::ioctl(vcpu_fd, KVM_SET_CPUID2, cpuid.as_ref()) } < 0 {
        return Err(format!("KVM_SET_CPUID2: {}", io::Error::last_os_error()));
    }
    Ok(())
}

/// Configures vCPU registers for 64-bit Long Mode bare-metal entry.
fn configure_long_mode(vcpu_fd: RawFd) -> Result<(), String> {
    let mut sregs = KvmSregs::default();
    if unsafe { libc::ioctl(vcpu_fd, KVM_GET_SREGS, &mut sregs) } < 0 {
        return Err(format!("KVM_GET_SREGS: {}", io::Error::last_os_error()));
    }

    sregs.cr3 = PML4_ADDR;
    sregs.cr4 = 1 << 5; // PAE
    sregs.efer = (1 << 8) | (1 << 10); // LME | LMA
    sregs.cr0 = (1 << 0) | (1 << 1) | (1 << 4) | (1 << 5) | (1 << 31); // PE|MP|ET|NE|PG

    let code_seg = KvmSegment {
        base: 0, limit: 0xFFFF_FFFF, selector: 0x08,
        type_: 11, present: 1, dpl: 0, db: 0, s: 1, l: 1, g: 1,
        ..Default::default()
    };
    let data_seg = KvmSegment {
        base: 0, limit: 0xFFFF_FFFF, selector: 0x10,
        type_: 3, present: 1, dpl: 0, db: 1, s: 1, l: 0, g: 1,
        ..Default::default()
    };
    sregs.cs = code_seg;
    sregs.ds = data_seg;
    sregs.es = data_seg;
    sregs.fs = data_seg;
    sregs.gs = data_seg;
    sregs.ss = data_seg;
    sregs.tr = KvmSegment {
        base: 0, limit: 0xFFFF, selector: 0x18, type_: 11, present: 1,
        ..Default::default()
    };
    sregs.ldt.unusable = 1;

    if unsafe { libc::ioctl(vcpu_fd, KVM_SET_SREGS, &sregs) } < 0 {
        return Err(format!("KVM_SET_SREGS: {}", io::Error::last_os_error()));
    }
    let regs = KvmRegs {
        rip: CODE_ADDR,
        rsp: STACK_TOP,
        rflags: 0x2,
        ..Default::default()
    };
    if unsafe { libc::ioctl(vcpu_fd, KVM_SET_REGS, &regs) } < 0 {
        return Err(format!("KVM_SET_REGS: {}", io::Error::last_os_error()));
    }
    Ok(())
}

/// Configures vCPU registers per the PVH 32-bit flat protected-mode contract:
/// `CR0.PE = 1`, `CR0.PG = 0`, flat 4 GiB code/data segments, `RIP = entry`,
/// and `EBX = start_info_paddr`.
fn configure_pvh_protected_mode(
    vcpu_fd: RawFd,
    entry_paddr: u64,
    start_info_paddr: u64,
) -> Result<(), String> {
    let mut sregs = KvmSregs::default();
    if unsafe { libc::ioctl(vcpu_fd, KVM_GET_SREGS, &mut sregs) } < 0 {
        return Err(format!("KVM_GET_SREGS: {}", io::Error::last_os_error()));
    }

    sregs.cr0 = 0x1; // Protected mode enabled, paging disabled
    sregs.cr3 = 0;
    sregs.cr4 = 0;
    sregs.efer = 0;

    let flat_code = KvmSegment {
        base: 0, limit: 0xFFFF_FFFF, selector: 0x08,
        type_: 11, present: 1, dpl: 0, db: 1, s: 1, l: 0, g: 1,
        ..Default::default()
    };
    let flat_data = KvmSegment {
        base: 0, limit: 0xFFFF_FFFF, selector: 0x10,
        type_: 3, present: 1, dpl: 0, db: 1, s: 1, l: 0, g: 1,
        ..Default::default()
    };
    sregs.cs = flat_code;
    sregs.ds = flat_data;
    sregs.es = flat_data;
    sregs.fs = flat_data;
    sregs.gs = flat_data;
    sregs.ss = flat_data;
    sregs.tr = KvmSegment {
        base: 0, limit: 0xFFFF, selector: 0x18, type_: 11, present: 1,
        ..Default::default()
    };
    sregs.ldt.unusable = 1;

    if unsafe { libc::ioctl(vcpu_fd, KVM_SET_SREGS, &sregs) } < 0 {
        return Err(format!("KVM_SET_SREGS: {}", io::Error::last_os_error()));
    }
    let regs = KvmRegs {
        rip: entry_paddr,
        rbx: start_info_paddr,
        rflags: 0x2,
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
        assert_eq!(std::mem::size_of::<KvmPitConfig>(), 64);
        assert_eq!(std::mem::size_of::<KvmIrqLevel>(), 8);
        assert_eq!(std::mem::size_of::<KvmRegs>(), 144);
        assert_eq!(std::mem::size_of::<KvmSregs>(), 312);
    }
}
