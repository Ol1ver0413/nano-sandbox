//! Chapter K2: Hypervisor Assembly & `KVM_RUN` VMExit Arbitration.
//!
//! Assembles an x86_64 MicroVM directly on `/dev/kvm` from the UAPI building
//! blocks ([`crate::kvm_uapi`]) and vCPU state helpers ([`crate::vcpu`]):
//!
//! ```text
//! open("/dev/kvm") ─▶ KVM_CREATE_VM ─▶ mmap + KVM_SET_USER_MEMORY_REGION
//!                                                     │
//!                  KVM_CREATE_VCPU + CPUID/sregs/regs ◀─┘
//!                              │
//!                     loop { ioctl(KVM_RUN); dispatch VMExit }
//! ```
//!
//! - [`run_guest`]: 64-bit Long Mode bare-metal guest in 2 MiB RAM with
//!   fail-closed MMIO/I/O-port traps.
//! - [`run_linux_pvh`]: Uncompressed Linux `vmlinux` + `initramfs` in 128 MiB
//!   RAM via PVH (`IRQCHIP` + `PIT2` + 16550A COM1 UART + fast i8042 reset).

#![cfg(all(target_os = "linux", target_arch = "x86_64"))]

use std::ffi::CString;
use std::io;
use std::os::unix::io::RawFd;
use std::path::Path;
use std::time::Instant;

use crate::guest::{
    write_long_mode_page_tables, BENCH_PORT, CODE_ADDR, GUEST_RAM_SIZE, SERIAL_PORT,
};
use crate::kvm_uapi::{
    KvmPitConfig, KvmUserspaceMemoryRegion, MmapGuard, OwnedFd, KVM_API_VERSION,
    KVM_CREATE_IRQCHIP, KVM_CREATE_PIT2, KVM_CREATE_VCPU, KVM_CREATE_VM, KVM_EXIT_HLT, KVM_EXIT_IO,
    KVM_EXIT_IO_IN, KVM_EXIT_IO_OUT, KVM_EXIT_MMIO, KVM_EXIT_SHUTDOWN, KVM_GET_API_VERSION,
    KVM_GET_VCPU_MMAP_SIZE, KVM_PIT_SPEAKER_DUMMY, KVM_RUN, KVM_SET_IDENTITY_MAP_ADDR,
    KVM_SET_TSS_ADDR, KVM_SET_USER_MEMORY_REGION,
};
use crate::linux_boot::{load_pvh_linux_from_files, LINUX_RAM_SIZE};
use crate::snapshot::{
    linux_kvm as snap_kvm, read_snapshot_state, write_snapshot_files,
};
use crate::uart::{Uart16550, MAX_SERIAL_BYTES};
use crate::vcpu::{
    configure_cpuid, configure_long_mode, configure_pvh_protected_mode, pulse_irq, KvmWatchdog,
};

const COM1_IRQ: u32 = 4;
const BARE_METAL_TIMEOUT_SECS: u64 = 10;
/// Serial console marker printed by a booted guest to request snapshot capture.
///
/// Works from any guest language (`echo NANO_SNAPSHOT_READY` or `write(1, ...)`)
/// without requiring `CONFIG_X86_IOPL_IOPERM` or inline x86 `outb` assembly.
pub const SNAPSHOT_MARKER: &[u8] = b"NANO_SNAPSHOT_READY";

/// Terminal stop reason returned by a KVM guest execution.
#[derive(Debug, PartialEq, Eq)]
pub enum VmStop {
    /// Guest executed `HLT` cleanly.
    Halted,
    /// Guest triggered hardware reset (i8042 `0x64 <- 0xfe`, `0xCF9`, or shutdown).
    Reset,
    /// Guest emitted `SNAPSHOT_MARKER` on COM1 and VM state was saved.
    SnapshotSaved,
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

/// Boots a fresh 64-bit Long Mode bare-metal guest in 2 MiB RAM.
///
/// Enforces fail-closed I/O port and MMIO filtering: only `SERIAL_PORT`
/// (`0x3F8`) and `BENCH_PORT` (`0x3F9`) are permitted; all other I/O or
/// unmapped MMIO accesses halt the VM immediately.
///
/// Args:
///   code: Raw 64-bit x86_64 machine-code bytes loaded at `CODE_ADDR`.
///
/// Returns:
///   `Ok(VmReport)` with stop reason, serial output, exit count, and timings.
pub fn run_guest(code: &[u8]) -> Result<VmReport, String> {
    let t_setup = Instant::now();
    if (CODE_ADDR as usize).checked_add(code.len()).is_none_or(|end| end > GUEST_RAM_SIZE) {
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

    let watchdog = KvmWatchdog::start(BARE_METAL_TIMEOUT_SECS);
    let t_run = Instant::now();
    let mut serial_out = Vec::new();
    let mut vm_exits: u64 = 0;

    let stop = loop {
        if watchdog.is_timed_out() {
            break VmStop::TimedOut;
        }
        if unsafe { libc::ioctl(vcpu_fd.0, KVM_RUN, 0) } < 0 {
            let err = io::Error::last_os_error();
            // Why: `KvmWatchdog` sends `SIGUSR1` to break out of a wedged `KVM_RUN` with
            // `EINTR`; continuing rechecks `watchdog.is_timed_out()` at the top of the loop.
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

    Ok(VmReport { stop, serial_out, vm_exits, setup_us, run_us: t_run.elapsed().as_micros() })
}

/// Boots a real uncompressed Linux `vmlinux` ELF64 kernel via PVH in 128 MiB RAM.
///
/// When `snapshot_save_dir` is `Some(dir)`, pauses when the guest emits
/// `SNAPSHOT_MARKER` (`NANO_SNAPSHOT_READY`) on COM1 and writes `mem.bin` +
/// `state.bin` into `dir` for sub-10 ms CoW warm restores.
pub fn run_linux_pvh(
    kernel_path: &Path,
    initrd_path: Option<&Path>,
    cmdline: &str,
    timeout_secs: u64,
    snapshot_save_dir: Option<&Path>,
) -> Result<VmReport, String> {
    let t_setup = Instant::now();
    let (kvm_fd, vm_fd) = create_linux_vm()?;

    let mut ram = MmapGuard::alloc_anon(LINUX_RAM_SIZE, true)?;
    let loaded = load_pvh_linux_from_files(ram.as_mut_slice(), kernel_path, initrd_path, cmdline)?;
    register_guest_ram(vm_fd.0, &ram)?;

    let (vcpu_fd, mut run_page) = create_vcpu(kvm_fd.0, vm_fd.0)?;
    configure_cpuid(kvm_fd.0, vcpu_fd.0)?;
    configure_pvh_protected_mode(vcpu_fd.0, loaded.entry_paddr, loaded.start_info_paddr)?;
    let setup_us = t_setup.elapsed().as_micros();

    let mut uart = Uart16550::default();
    let (stop, vm_exits, run_us) = run_linux_loop(
        vm_fd.0,
        vcpu_fd.0,
        &mut run_page,
        &mut uart,
        timeout_secs,
        snapshot_save_dir.is_some(),
    )?;

    if let Some(dir) = snapshot_save_dir {
        if stop != VmStop::SnapshotSaved {
            return Err(format!("guest stopped ({stop:?}) before emitting snapshot marker on COM1"));
        }
        let state = snap_kvm::capture_state(kvm_fd.0, vm_fd.0, vcpu_fd.0, ram.len, uart.snapshot_regs())?;
        write_snapshot_files(dir, &state, ram.as_mut_slice())?;
    }

    Ok(VmReport { stop, serial_out: uart.output, vm_exits, setup_us, run_us })
}

/// Restores a booted Linux PVH MicroVM snapshot via CoW `MAP_PRIVATE` and runs it to exit.
///
/// Shares unmodified RAM pages directly from `<snapshot_dir>/mem.bin` without
/// copying 128 MiB, restores VM/vCPU/UART state from `state.bin`, and resumes
/// immediately after the guest's `NANO_SNAPSHOT_READY` checkpoint.
pub fn restore_linux_snapshot(
    snapshot_dir: &Path,
    timeout_secs: u64,
) -> Result<VmReport, String> {
    let t_setup = Instant::now();
    let state = read_snapshot_state(snapshot_dir)?;
    let ram_size = usize::try_from(state.ram_size).map_err(|_| "snapshot ram_size overflow")?;

    let (kvm_fd, vm_fd) = create_linux_vm()?;
    let ram = MmapGuard::map_file_cow(&snapshot_dir.join("mem.bin"), ram_size)?;
    register_guest_ram(vm_fd.0, &ram)?;

    let (vcpu_fd, mut run_page) = create_vcpu(kvm_fd.0, vm_fd.0)?;
    configure_cpuid(kvm_fd.0, vcpu_fd.0)?;
    snap_kvm::apply_state(vm_fd.0, vcpu_fd.0, &state)?;
    let mut uart = Uart16550::from_snapshot_regs(state.uart_regs);
    let setup_us = t_setup.elapsed().as_micros();

    let (stop, vm_exits, run_us) =
        run_linux_loop(vm_fd.0, vcpu_fd.0, &mut run_page, &mut uart, timeout_secs, false)?;
    Ok(VmReport { stop, serial_out: uart.output, vm_exits, setup_us, run_us })
}

/// Creates a KVM VM preconfigured with TSS/identity-map pages, IRQCHIP, and PIT2.
fn create_linux_vm() -> Result<(OwnedFd, OwnedFd), String> {
    let (kvm_fd, vm_fd) = open_kvm_and_create_vm()?;
    // Why: Intel VMX reserves 3 TSS pages (`0xFFFB_D000`) + 1 identity-map page (`0xFFFB_C000`)
    // just below 4 GiB (clear of 128 MiB RAM and LAPIC/IOAPIC windows) for real-mode emulation.
    // `KVM_CREATE_IRQCHIP` must precede `KVM_CREATE_VCPU` so each vCPU gets an in-kernel LAPIC.
    if unsafe { libc::ioctl(vm_fd.0, KVM_SET_TSS_ADDR, 0xFFFB_D000usize) } < 0 {
        return Err(format!("KVM_SET_TSS_ADDR: {}", io::Error::last_os_error()));
    }
    let id_map_addr: u64 = 0xFFFB_C000;
    let _ = unsafe { libc::ioctl(vm_fd.0, KVM_SET_IDENTITY_MAP_ADDR, &id_map_addr) };
    if unsafe { libc::ioctl(vm_fd.0, KVM_CREATE_IRQCHIP, 0) } < 0 {
        return Err(format!("KVM_CREATE_IRQCHIP: {}", io::Error::last_os_error()));
    }
    let pit_cfg = KvmPitConfig { flags: KVM_PIT_SPEAKER_DUMMY, pad: [0; 15] };
    if unsafe { libc::ioctl(vm_fd.0, KVM_CREATE_PIT2, &pit_cfg) } < 0 {
        return Err(format!("KVM_CREATE_PIT2: {}", io::Error::last_os_error()));
    }
    Ok((kvm_fd, vm_fd))
}

/// Shared Linux `KVM_RUN` VMExit arbitration loop used by cold boot, snapshot save, and restore.
fn run_linux_loop(
    vm_fd: RawFd,
    vcpu_fd: RawFd,
    run_page: &mut MmapGuard,
    uart: &mut Uart16550,
    timeout_secs: u64,
    stop_on_snapshot: bool,
) -> Result<(VmStop, u64, u128), String> {
    let watchdog = KvmWatchdog::start(timeout_secs);
    let t_run = Instant::now();
    let mut vm_exits: u64 = 0;

    let stop = loop {
        if watchdog.is_timed_out() {
            break VmStop::TimedOut;
        }
        if unsafe { libc::ioctl(vcpu_fd, KVM_RUN, 0) } < 0 {
            let err = io::Error::last_os_error();
            // Why: `KvmWatchdog` sends `SIGUSR1` to break out of `KVM_RUN` with `EINTR`;
            // continuing lets the loop header observe `watchdog.is_timed_out()`.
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
                            pulse_irq(vm_fd, COM1_IRQ);
                        }
                        if stop_on_snapshot && reg == 0 && uart.output.ends_with(SNAPSHOT_MARKER) {
                            break VmStop::SnapshotSaved;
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
                // Why: Returning floating-bus `0xFF` for Linux PCI/ACPI MMIO probes is safe:
                // hardware EPT still isolates all host memory, and no host devices live here.
                let mmio = run_page.read_mmio();
                if mmio.is_write == 0 {
                    run_page.fill_mmio_read(mmio.len as usize, 0xFF);
                }
            }
            other => break VmStop::UnexpectedExit(other),
        }
    };

    Ok((stop, vm_exits, t_run.elapsed().as_micros()))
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
