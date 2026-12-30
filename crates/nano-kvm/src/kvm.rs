//! Chapter K2: Minimal x86_64 `/dev/kvm` VMM — Bare-Metal & PVH Linux MicroVM.
//!
//! Uses raw `libc::ioctl` calls against `/dev/kvm` with zero external VMM
//! crates so readers can inspect every hardware virtualization primitive:
//! - [`run_guest`]: Boots a 64-bit Long Mode bare-metal guest in 2 MiB RAM for
//!   sub-millisecond `VMExit` benchmarking and fail-closed MMIO/I/O escape traps.
//! - [`run_linux_pvh`]: Boots a real uncompressed Linux `vmlinux` + `initramfs`
//!   in 128 MiB RAM via PVH (`KVM_CREATE_IRQCHIP` + `KVM_CREATE_PIT2` +
//!   16550A COM1 UART + fast i8042 reset + zero-copy streaming ELF load).

#![cfg(all(target_os = "linux", target_arch = "x86_64"))]

use std::ffi::CString;
use std::io;
use std::os::unix::io::RawFd;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use crate::guest::{
    write_long_mode_page_tables, BENCH_PORT, CODE_ADDR, GUEST_RAM_SIZE, PML4_ADDR, SERIAL_PORT,
    STACK_TOP,
};
use crate::linux_boot::{load_pvh_linux_from_files, Uart16550, LINUX_RAM_SIZE, MAX_SERIAL_BYTES};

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

// Verified offsets inside Linux x86_64 `struct kvm_run` (<linux/kvm.h>).
const KVM_RUN_EXIT_REASON_OFF: usize = 8;
const KVM_RUN_UNION_OFF: usize = 32;

#[repr(C)]
#[derive(Clone, Copy)]
struct KvmRunIo {
    direction: u8,
    size: u8,
    port: u16,
    count: u32,
    data_offset: u64,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct KvmRunMmio {
    phys_addr: u64,
    data: [u8; 8],
    len: u32,
    is_write: u8,
}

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
            // SAFETY: `self.0` is an exclusively owned file descriptor.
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
    fn alloc_anon(len: usize, hint_hugepage: bool) -> Result<Self, String> {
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

    fn map_fd(fd: RawFd, len: usize) -> Result<Self, String> {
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
    fn as_mut_slice(&mut self) -> &mut [u8] {
        // SAFETY: `ptr` is valid for `len` bytes and exclusively owned by `self`.
        unsafe { std::slice::from_raw_parts_mut(self.ptr, self.len) }
    }

    /// Reads `kvm_run.exit_reason` safely from the shared vCPU page.
    fn exit_reason(&self) -> u32 {
        // SAFETY: `len > 64` is verified in `create_vcpu`; offset 8 is 4-byte aligned.
        unsafe { *(self.ptr.add(KVM_RUN_EXIT_REASON_OFF) as *const u32) }
    }

    /// Reads `kvm_run.io` header from offset 32 of the shared vCPU page.
    fn read_io(&self) -> KvmRunIo {
        // SAFETY: `len > 64` and `KVM_RUN_UNION_OFF` (32) is 8-byte aligned.
        unsafe { *(self.ptr.add(KVM_RUN_UNION_OFF) as *const KvmRunIo) }
    }

    /// Reads `kvm_run.mmio` header from offset 32 of the shared vCPU page.
    fn read_mmio(&self) -> KvmRunMmio {
        // SAFETY: `len > 64` and `KVM_RUN_UNION_OFF` (32) is 8-byte aligned.
        unsafe { *(self.ptr.add(KVM_RUN_UNION_OFF) as *const KvmRunMmio) }
    }

    /// Returns a bounds-checked mutable slice into the `kvm_run` I/O data buffer.
    fn io_data_mut(&mut self, io: &KvmRunIo) -> Option<&mut [u8]> {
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
    fn fill_mmio_read(&mut self, len: usize, byte: u8) {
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

/// Interruptible wall-clock watchdog that kicks `KVM_RUN` out via `SIGUSR1`.
///
/// Guarantees a guest executing `cli; hlt` or an infinite CPU loop cannot hang
/// inside `ioctl(KVM_RUN)` past `timeout_secs` while adding zero per-VMExit
/// clock syscalls to the hot path.
struct KvmWatchdog {
    timed_out: Arc<AtomicBool>,
    done: Arc<(Mutex<bool>, Condvar)>,
    handle: Option<thread::JoinHandle<()>>,
}

extern "C" fn noop_sigusr1(_: libc::c_int) {}

impl KvmWatchdog {
    fn start(timeout_secs: u64) -> Self {
        // Install non-restarting SIGUSR1 handler so `ioctl(KVM_RUN)` returns EINTR.
        unsafe {
            let mut sa: libc::sigaction = std::mem::zeroed();
            sa.sa_sigaction = noop_sigusr1 as *const () as usize;
            sa.sa_flags = 0; // No SA_RESTART: interrupt KVM_RUN cleanly
            libc::sigaction(libc::SIGUSR1, &sa, std::ptr::null_mut());
        }
        let target_tid = unsafe { libc::pthread_self() };
        let timed_out = Arc::new(AtomicBool::new(false));
        let done = Arc::new((Mutex::new(false), Condvar::new()));
        let timed_bg = Arc::clone(&timed_out);
        let done_bg = Arc::clone(&done);
        let dur = Duration::from_secs(timeout_secs.max(1));

        let handle = thread::spawn(move || {
            let (lock, cvar) = &*done_bg;
            let guard = lock.lock().unwrap();
            // Guard against lost wakeup if the guest already finished before this thread ran.
            if !*guard {
                let (guard, _) = cvar.wait_timeout(guard, dur).unwrap();
                if !*guard {
                    timed_bg.store(true, Ordering::Release);
                    // SAFETY: `target_tid` stays alive until `KvmWatchdog::drop` joins this thread.
                    unsafe { libc::pthread_kill(target_tid, libc::SIGUSR1) };
                }
            }
        });
        Self {
            timed_out,
            done,
            handle: Some(handle),
        }
    }

    fn is_timed_out(&self) -> bool {
        self.timed_out.load(Ordering::Acquire)
    }
}

impl Drop for KvmWatchdog {
    fn drop(&mut self) {
        let (lock, cvar) = &*self.done;
        *lock.lock().unwrap() = true;
        cvar.notify_all();
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

/// Terminal stop reason returned by a KVM guest execution.
#[derive(Debug, PartialEq, Eq)]
pub enum VmStop {
    /// Guest executed `HLT` cleanly.
    Halted,
    /// Guest triggered hardware reset (i8042 `0x64 <- 0xfe`, `0xCF9`, or shutdown).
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
    /// Terminal stop condition of the guest VM.
    pub stop: VmStop,
    /// Captured COM1 serial console output (capped at `MAX_SERIAL_BYTES`).
    pub serial_out: Vec<u8>,
    /// Total hardware `VMExit` transitions handled by the VMM.
    pub vm_exits: u64,
    /// VM + memory + vCPU setup duration in microseconds.
    pub setup_us: u128,
    /// Active `KVM_RUN` execution duration in microseconds.
    pub run_us: u128,
}

/// Opens `/dev/kvm`, verifies API v12, and creates a fresh VM descriptor.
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
/// Enforces strict fail-closed I/O port and MMIO filtering: only `SERIAL_PORT`
/// (`0x3F8`) and `BENCH_PORT` (`0x3F9`) are permitted; all other I/O or unmapped
/// MMIO accesses halt the VM immediately.
///
/// Args:
///   code: Raw 64-bit x86_64 machine-code bytes loaded at `CODE_ADDR`.
///
/// Returns:
///   `Ok(VmReport)` containing stop reason, serial output, exit count, and timings.
///
/// Errors:
///   Returns `Err(String)` if `/dev/kvm` setup fails or `code` exceeds guest RAM.
pub fn run_guest(code: &[u8]) -> Result<VmReport, String> {
    let t_setup = Instant::now();
    if (CODE_ADDR as usize)
        .checked_add(code.len())
        .is_none_or(|end| end > GUEST_RAM_SIZE)
    {
        return Err("guest payload exceeds 2 MiB guest RAM".into());
    }

    let (kvm_fd, vm_fd) = open_kvm_and_create_vm()?;
    let mut ram = MmapGuard::alloc_anon(GUEST_RAM_SIZE, false)?;
    {
        let slice = ram.as_mut_slice();
        write_long_mode_page_tables(slice);
        slice[CODE_ADDR as usize..CODE_ADDR as usize + code.len()].copy_from_slice(code);
    }
    register_guest_ram(vm_fd.0, &ram)?;

    let (vcpu_fd, mut run_page) = create_vcpu(kvm_fd.0, vm_fd.0)?;
    configure_cpuid(kvm_fd.0, vcpu_fd.0)?;
    configure_long_mode(vcpu_fd.0)?;
    let setup_us = t_setup.elapsed().as_micros();

    let watchdog = KvmWatchdog::start(10);
    let t_run = Instant::now();
    let mut serial_out = Vec::new();
    let mut vm_exits: u64 = 0;

    let stop = loop {
        if watchdog.is_timed_out() {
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

        match run_page.exit_reason() {
            KVM_EXIT_HLT => break VmStop::Halted,
            KVM_EXIT_IO => {
                let io_ev = run_page.read_io();
                if io_ev.direction == KVM_EXIT_IO_OUT && io_ev.port == SERIAL_PORT {
                    if let Some(bytes) = run_page.io_data_mut(&io_ev) {
                        let room = MAX_SERIAL_BYTES.saturating_sub(serial_out.len());
                        serial_out.extend_from_slice(&bytes[..bytes.len().min(room)]);
                    }
                } else if io_ev.direction == KVM_EXIT_IO_OUT && io_ev.port == BENCH_PORT {
                    // Validated bench exit — counted via `vm_exits`.
                } else {
                    break VmStop::BlockedIoPort(io_ev.port);
                }
            }
            KVM_EXIT_MMIO => break VmStop::BlockedMmio(run_page.read_mmio().phys_addr),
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
/// Configures in-kernel IRQCHIP (IOAPIC/PIC/LAPIC) and PIT2, streams the kernel
/// and optional `initramfs` directly into isolated guest memory, enters 32-bit
/// flat protected mode (`EBX = &hvm_start_info`), emulates COM1 16550A serial
/// output + fast i8042 reset (`IN 0x64 -> 0x00`, `OUT 0x64 0xFE -> Reset`), and
/// exits cleanly when the guest reboots or halts.
///
/// Note: Unlike bare-metal `run_guest` (fail-closed on every unknown port),
/// Linux probes legacy ISA/PCI ports during boot; standard MicroVMs silence
/// unemulated legacy probes (`0xFF` floating bus, `0x00` for i8042/RTC status).
///
/// Args:
///   kernel_path: Host path to a PVH-enabled uncompressed Linux `vmlinux`.
///   initrd_path: Optional host path to `initramfs.cpio`.
///   cmdline: Kernel command line (e.g., `"console=ttyS0 reboot=k panic=1"`).
///   timeout_secs: Hard wall-clock timeout enforced via `SIGUSR1` watchdog.
///
/// Returns:
///   `Ok(VmReport)` containing stop reason, captured serial output, and timings.
pub fn run_linux_pvh(
    kernel_path: &Path,
    initrd_path: Option<&Path>,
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

    let mut ram = MmapGuard::alloc_anon(LINUX_RAM_SIZE, true)?;
    let loaded = load_pvh_linux_from_files(ram.as_mut_slice(), kernel_path, initrd_path, cmdline)?;
    register_guest_ram(vm_fd.0, &ram)?;

    let (vcpu_fd, mut run_page) = create_vcpu(kvm_fd.0, vm_fd.0)?;
    configure_cpuid(kvm_fd.0, vcpu_fd.0)?;
    configure_pvh_protected_mode(vcpu_fd.0, loaded.entry_paddr, loaded.start_info_paddr)?;
    let setup_us = t_setup.elapsed().as_micros();

    let watchdog = KvmWatchdog::start(timeout_secs);
    let t_run = Instant::now();
    let mut uart = Uart16550::default();
    let mut vm_exits: u64 = 0;

    let stop = loop {
        if watchdog.is_timed_out() {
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

        match run_page.exit_reason() {
            KVM_EXIT_HLT => break VmStop::Halted,
            KVM_EXIT_SHUTDOWN => break VmStop::Reset,
            KVM_EXIT_IO => {
                let io_ev = run_page.read_io();
                let Some(data) = run_page.io_data_mut(&io_ev) else {
                    break VmStop::UnexpectedExit(KVM_EXIT_IO);
                };
                if (0x03F8..=0x03FF).contains(&io_ev.port) {
                    let reg = io_ev.port - 0x03F8;
                    if io_ev.direction == KVM_EXIT_IO_OUT {
                        let mut raise_irq = false;
                        for &b in data.iter() {
                            raise_irq |= uart.write_reg(reg, b);
                        }
                        if raise_irq {
                            pulse_irq(vm_fd.0, COM1_IRQ);
                        }
                    } else if io_ev.direction == KVM_EXIT_IO_IN {
                        for b in data.iter_mut() {
                            *b = uart.read_reg(reg);
                        }
                    }
                } else if io_ev.port == 0x0064 {
                    // i8042 keyboard controller: status IN -> 0x00 (input buffer empty so
                    // Linux `kb_wait()` exits in 1 read instead of spinning 65,536×),
                    // OUT 0xFE -> clean CPU reset.
                    if io_ev.direction == KVM_EXIT_IO_IN {
                        data.fill(0x00);
                    } else if data.first() == Some(&0xFE) {
                        break VmStop::Reset;
                    }
                } else if io_ev.port == 0x0CF9
                    && io_ev.direction == KVM_EXIT_IO_OUT
                    && data.first().is_some_and(|v| (v & 0x06) != 0)
                {
                    break VmStop::Reset;
                } else if io_ev.port == 0x0071 && io_ev.direction == KVM_EXIT_IO_IN {
                    // CMOS RTC: returning 0x00 clears RTC_VRT & RTC_UIP so Linux skips slow RTC polling.
                    data.fill(0x00);
                } else if io_ev.direction == KVM_EXIT_IO_IN {
                    data.fill(0xFF); // Unmapped legacy x86 floating bus.
                }
            }
            KVM_EXIT_MMIO => {
                let mmio = run_page.read_mmio();
                if mmio.is_write == 0 {
                    run_page.fill_mmio_read(mmio.len as usize, 0xFF);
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

/// Exposes host-supported CPUID features clamped to a single vCPU topology.
fn configure_cpuid(kvm_fd: RawFd, vcpu_fd: RawFd) -> Result<(), String> {
    let mut cpuid = Box::new(KvmCpuid2Buf {
        nent: 256,
        padding: 0,
        entries: [KvmCpuidEntry2::default(); 256],
    });
    if unsafe { libc::ioctl(kvm_fd, KVM_GET_SUPPORTED_CPUID, cpuid.as_mut()) } < 0 {
        return Err(format!("KVM_GET_SUPPORTED_CPUID: {}", io::Error::last_os_error()));
    }
    let count = (cpuid.nent as usize).min(cpuid.entries.len());
    for entry in &mut cpuid.entries[..count] {
        if entry.function == 1 {
            entry.ecx |= 1 << 31;                   // Hypervisor present
            entry.edx &= !(1 << 28);                // Clear HTT (1 logical vCPU)
            entry.ebx = (entry.ebx & 0x0000_FFFF) | (1 << 16); // APIC ID=0, 1 logical CPU
        }
    }
    if unsafe { libc::ioctl(vcpu_fd, KVM_SET_CPUID2, cpuid.as_ref()) } < 0 {
        return Err(format!("KVM_SET_CPUID2: {}", io::Error::last_os_error()));
    }
    Ok(())
}

/// Constructs a flat 4 GiB x86 segment descriptor (shared by Long Mode and PVH).
fn flat_segment(selector: u16, type_: u8, db: u8, l: u8) -> KvmSegment {
    KvmSegment {
        base: 0,
        limit: 0xFFFF_FFFF,
        selector,
        type_,
        present: 1,
        dpl: 0,
        db,
        s: 1,
        l,
        g: 1,
        ..Default::default()
    }
}

/// Writes flat segment selectors, TSS/LDT, `sregs`, and `regs` onto a vCPU.
fn apply_vcpu_regs(
    vcpu_fd: RawFd,
    sregs: &mut KvmSregs,
    code_seg: KvmSegment,
    data_seg: KvmSegment,
    regs: &KvmRegs,
) -> Result<(), String> {
    sregs.cs = code_seg;
    sregs.ds = data_seg;
    sregs.es = data_seg;
    sregs.fs = data_seg;
    sregs.gs = data_seg;
    sregs.ss = data_seg;
    sregs.tr = KvmSegment {
        base: 0,
        limit: 0xFFFF,
        selector: 0x18,
        type_: 11,
        present: 1,
        ..Default::default()
    };
    sregs.ldt.unusable = 1;
    if unsafe { libc::ioctl(vcpu_fd, KVM_SET_SREGS, sregs) } < 0 {
        return Err(format!("KVM_SET_SREGS: {}", io::Error::last_os_error()));
    }
    if unsafe { libc::ioctl(vcpu_fd, KVM_SET_REGS, regs) } < 0 {
        return Err(format!("KVM_SET_REGS: {}", io::Error::last_os_error()));
    }
    Ok(())
}

/// Configures vCPU registers for 64-bit Long Mode bare-metal entry (`CR0.PG=1, CS.L=1`).
fn configure_long_mode(vcpu_fd: RawFd) -> Result<(), String> {
    let mut sregs = KvmSregs::default();
    if unsafe { libc::ioctl(vcpu_fd, KVM_GET_SREGS, &mut sregs) } < 0 {
        return Err(format!("KVM_GET_SREGS: {}", io::Error::last_os_error()));
    }
    sregs.cr3 = PML4_ADDR;
    sregs.cr4 = 1 << 5; // PAE
    sregs.efer = (1 << 8) | (1 << 10); // LME | LMA
    sregs.cr0 = (1 << 0) | (1 << 1) | (1 << 4) | (1 << 5) | (1 << 31); // PE|MP|ET|NE|PG

    let regs = KvmRegs {
        rip: CODE_ADDR,
        rsp: STACK_TOP,
        rflags: 0x2,
        ..Default::default()
    };
    apply_vcpu_regs(
        vcpu_fd,
        &mut sregs,
        flat_segment(0x08, 11, 0, 1), // 64-bit code segment
        flat_segment(0x10, 3, 1, 0),  // flat data segment
        &regs,
    )
}

/// Configures vCPU registers per the PVH 32-bit flat protected-mode contract
/// (`CR0.PE=1, CR0.PG=0, RIP=entry_paddr, EBX=start_info_paddr`).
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

    let regs = KvmRegs {
        rip: entry_paddr,
        rbx: start_info_paddr,
        rflags: 0x2,
        ..Default::default()
    };
    apply_vcpu_regs(
        vcpu_fd,
        &mut sregs,
        flat_segment(0x08, 11, 1, 0), // 32-bit flat code segment
        flat_segment(0x10, 3, 1, 0),  // 32-bit flat data segment
        &regs,
    )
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
