//! Chapter K2b: x86_64 vCPU State, CPUID & Interruptible `KVM_RUN` Watchdog.
//!
//! Encapsulates architectural vCPU setup and timeout plumbing:
//! - [`KvmWatchdog`]: Off-thread `SIGUSR1` + `Condvar` deadline guard.
//! - [`configure_cpuid`]: Host CPUID clamped to 1 logical vCPU.
//! - [`configure_long_mode`] / [`configure_pvh_protected_mode`]: x86_64 entry states.
//! - [`pulse_irq`]: Edge-triggered IRQ injection into the in-kernel IOAPIC/PIC.

#![cfg(all(target_os = "linux", target_arch = "x86_64"))]

use std::io;
use std::os::unix::io::RawFd;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::Duration;

use crate::guest::{CODE_ADDR, PML4_ADDR, STACK_TOP};
use crate::kvm_uapi::{
    KvmCpuid2Buf, KvmCpuidEntry2, KvmIrqLevel, KvmRegs, KvmSegment, KvmSregs, KVM_GET_SREGS,
    KVM_GET_SUPPORTED_CPUID, KVM_IRQ_LINE, KVM_SET_CPUID2, KVM_SET_REGS, KVM_SET_SREGS,
};

/// Interruptible wall-clock watchdog that kicks `KVM_RUN` out via `SIGUSR1`.
///
/// Guarantees a guest executing `cli; hlt` or an infinite loop cannot hang
/// inside `ioctl(KVM_RUN)` past `timeout_secs` with zero hot-path clock syscalls.
pub(crate) struct KvmWatchdog {
    timed_out: Arc<AtomicBool>,
    done: Arc<(Mutex<bool>, Condvar)>,
    handle: Option<thread::JoinHandle<()>>,
}

extern "C" fn noop_sigusr1(_: libc::c_int) {}

impl KvmWatchdog {
    /// Arms a background timer that interrupts the calling thread after `timeout_secs`.
    pub(crate) fn start(timeout_secs: u64) -> Self {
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
        let (timed_bg, done_bg) = (Arc::clone(&timed_out), Arc::clone(&done));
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
        Self { timed_out, done, handle: Some(handle) }
    }

    /// Returns `true` once the watchdog deadline has expired.
    pub(crate) fn is_timed_out(&self) -> bool {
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

/// Pulses an edge-triggered IRQ line on the in-kernel IOAPIC/PIC.
pub(crate) fn pulse_irq(vm_fd: RawFd, irq: u32) {
    let high = KvmIrqLevel { irq, level: 1 };
    let low = KvmIrqLevel { irq, level: 0 };
    unsafe {
        libc::ioctl(vm_fd, KVM_IRQ_LINE, &high);
        libc::ioctl(vm_fd, KVM_IRQ_LINE, &low);
    }
}

/// Exposes host-supported CPUID features clamped to a single vCPU topology.
pub(crate) fn configure_cpuid(kvm_fd: RawFd, vcpu_fd: RawFd) -> Result<(), String> {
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
            entry.ecx |= 1 << 31; // Hypervisor present
            entry.edx &= !(1 << 28); // Clear HTT (1 logical vCPU)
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
        base: 0, limit: 0xFFFF_FFFF, selector, type_,
        present: 1, dpl: 0, db, s: 1, l, g: 1,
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
        base: 0, limit: 0xFFFF, selector: 0x18, type_: 11, present: 1,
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
pub(crate) fn configure_long_mode(vcpu_fd: RawFd) -> Result<(), String> {
    let mut sregs = KvmSregs::default();
    if unsafe { libc::ioctl(vcpu_fd, KVM_GET_SREGS, &mut sregs) } < 0 {
        return Err(format!("KVM_GET_SREGS: {}", io::Error::last_os_error()));
    }
    sregs.cr3 = PML4_ADDR;
    sregs.cr4 = 1 << 5; // PAE
    sregs.efer = (1 << 8) | (1 << 10); // LME | LMA
    sregs.cr0 = (1 << 0) | (1 << 1) | (1 << 4) | (1 << 5) | (1 << 31); // PE|MP|ET|NE|PG

    // Why: x86 reserves `RFLAGS` bit 1 as always-1 (VMX rejects `0` with `KVM_EXIT_FAIL_ENTRY`),
    // and 64-bit Long Mode requires the `CS.L=1, CS.DB=0` pair (otherwise VM-entry fails).
    let regs = KvmRegs { rip: CODE_ADDR, rsp: STACK_TOP, rflags: 0x2, ..Default::default() };
    apply_vcpu_regs(
        vcpu_fd,
        &mut sregs,
        flat_segment(0x08, 11, 0, 1), // 64-bit code segment (DB=0, L=1)
        flat_segment(0x10, 3, 1, 0),  // flat data segment
        &regs,
    )
}

/// Configures vCPU registers per the PVH 32-bit flat protected-mode contract
/// (`CR0.PE=1, CR0.PG=0, RIP=entry_paddr, EBX=start_info_paddr`).
pub(crate) fn configure_pvh_protected_mode(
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

    let regs = KvmRegs { rip: entry_paddr, rbx: start_info_paddr, rflags: 0x2, ..Default::default() };
    apply_vcpu_regs(
        vcpu_fd,
        &mut sregs,
        flat_segment(0x08, 11, 1, 0), // 32-bit flat code segment
        flat_segment(0x10, 3, 1, 0),  // 32-bit flat data segment
        &regs,
    )
}
