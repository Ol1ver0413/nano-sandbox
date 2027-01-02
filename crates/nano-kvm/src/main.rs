//! Chapter K0: CLI Entry Point (`nano-kvm`).
//!
//! Paradigm 4 — Hardware-Virtualized MicroVM VMM via Linux `/dev/kvm`.
//! Pure Rust + `libc` (zero external VMM crates). Supports both:
//! - Bare-metal 64-bit Long Mode teaching modes (`hello`, `bench-vmexit`,
//!   `escape-probe`, `self-test`) verifying VT-x/AMD-V setup, `VMExit` cost,
//!   and fail-closed MMIO/I/O-port isolation.
//! - Direct PVH Linux MicroVM boot (`linux`) launching any standard PVH-enabled
//!   uncompressed `vmlinux` + `initramfs` head-to-head against Firecracker,
//!   Cloud Hypervisor, and QEMU-KVM.

mod guest;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
mod kvm;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
mod kvm_uapi;
mod linux_boot;
mod snapshot;
mod uart;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
mod vcpu;

use std::process::ExitCode;

const USAGE: &str = "\
nano-kvm v0.0.2 — Minimal x86_64 KVM MicroVM VMM (Bare-Metal + PVH Linux Boot + Snapshot)

USAGE:
  nano-kvm --mode <MODE> [OPTIONS]

MODES:
  hello          Boot 64-bit bare-metal guest, print serial (0x3F8), and halt
  bench-vmexit   Measure real CPU VMExit latency over N traps (default N=10000)
  escape-probe   Verify VMM traps unmapped MMIO (0x400000) & forbidden IO (0x64)
  self-test      Run all 3 bare-metal modes and assert fail-closed isolation
  linux          Boot a real PVH Linux vmlinux + optional initramfs in 128 MiB RAM
  restore        Warm-restore a saved Linux VM snapshot via CoW MAP_PRIVATE

LINUX / SNAPSHOT OPTIONS:
  --kernel <PATH>        Path to uncompressed PVH-enabled ELF64 vmlinux (required for linux)
  --initrd <PATH>        Optional path to initramfs.cpio
  --cmdline <STR>        Kernel cmdline (default: \"console=ttyS0 reboot=k panic=1 pci=off quiet rdinit=/init\")
  --snapshot-save <DIR>  In linux mode, save VM snapshot on COM1 `NANO_SNAPSHOT_READY` into <DIR>
  --snapshot <DIR>       In restore mode, load mem.bin + state.bin from <DIR>
  --timeout <SECS>       Wall-clock timeout in seconds (default: 15)
";

const DEFAULT_CMDLINE: &str = "console=ttyS0 reboot=k panic=1 pci=off quiet rdinit=/init";

fn main() -> ExitCode {
    match run_cli() {
        Ok(code) => ExitCode::from(code),
        Err(msg) => {
            eprintln!("nano-kvm: error: {msg}");
            ExitCode::from(2)
        }
    }
}

/// Parses CLI options and dispatches to the requested KVM VMM mode.
///
/// Returns:
///   Process exit code (`0` on clean halt/reset, `2` on configuration or runtime error).
fn run_cli() -> Result<u8, String> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() || args[0] == "-h" || args[0] == "--help" {
        print!("{USAGE}");
        return Ok(0);
    }

    let mut mode = "self-test".to_string();
    let mut iters: u32 = 10_000;
    let mut kernel_path: Option<String> = None;
    let mut initrd_path: Option<String> = None;
    let mut snapshot_save_dir: Option<String> = None;
    let mut snapshot_dir: Option<String> = None;
    let mut cmdline = DEFAULT_CMDLINE.to_string();
    let mut timeout_secs: u64 = 15;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => {
                print!("{USAGE}");
                return Ok(0);
            }
            "--mode" => {
                i += 1;
                mode = args.get(i).ok_or("--mode requires a value")?.clone();
            }
            "--iters" => {
                i += 1;
                iters = args
                    .get(i)
                    .ok_or("--iters requires a u32")?
                    .parse()
                    .map_err(|_| "invalid --iters")?;
            }
            "--kernel" => {
                i += 1;
                kernel_path = Some(args.get(i).ok_or("--kernel requires a path")?.clone());
            }
            "--initrd" => {
                i += 1;
                initrd_path = Some(args.get(i).ok_or("--initrd requires a path")?.clone());
            }
            "--cmdline" => {
                i += 1;
                cmdline = args.get(i).ok_or("--cmdline requires a string")?.clone();
            }
            "--snapshot-save" => {
                i += 1;
                snapshot_save_dir =
                    Some(args.get(i).ok_or("--snapshot-save requires a directory")?.clone());
            }
            "--snapshot" => {
                i += 1;
                snapshot_dir =
                    Some(args.get(i).ok_or("--snapshot requires a directory")?.clone());
            }
            "--timeout" => {
                i += 1;
                timeout_secs = args
                    .get(i)
                    .ok_or("--timeout requires seconds")?
                    .parse()
                    .map_err(|_| "invalid --timeout")?;
            }
            other => return Err(format!("unknown flag '{other}'")),
        }
        i += 1;
    }

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    {
        run_linux_x86_64(
            &mode,
            iters,
            kernel_path.as_deref(),
            initrd_path.as_deref(),
            &cmdline,
            timeout_secs,
            snapshot_save_dir.as_deref(),
            snapshot_dir.as_deref(),
        )
    }

    #[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
    {
        let _ = (
            mode,
            iters,
            kernel_path,
            initrd_path,
            cmdline,
            timeout_secs,
            snapshot_save_dir,
            snapshot_dir,
        );
        Err("nano-kvm requires Linux x86_64 with `/dev/kvm` (Intel VT-x / AMD-V). On macOS/Windows, use `nano-sandbox` or `nano-wasm`.".into())
    }
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[allow(clippy::too_many_arguments)]
fn run_linux_x86_64(
    mode: &str,
    iters: u32,
    kernel_path: Option<&str>,
    initrd_path: Option<&str>,
    cmdline: &str,
    timeout_secs: u64,
    snapshot_save_dir: Option<&str>,
    snapshot_dir: Option<&str>,
) -> Result<u8, String> {
    use std::io::Write;
    use guest::{
        payload_bench_vmexit, payload_escape_ioport, payload_escape_mmio, payload_hello,
        UNMAPPED_MMIO_ADDR,
    };
    use kvm::{restore_linux_snapshot, run_guest, run_linux_pvh, VmStop};

    let run_hello = || -> Result<(), String> {
        let msg = b"hello from 64-bit KVM ring-0 guest\n";
        let r = run_guest(&payload_hello(msg))?;
        let text = String::from_utf8_lossy(&r.serial_out);
        println!(
            "hello        : stop={:?} setup={}us run={}us exits={} out={:?}",
            r.stop, r.setup_us, r.run_us, r.vm_exits, text.trim()
        );
        if r.stop != VmStop::Halted || r.serial_out != msg {
            return Err("hello guest verification failed".into());
        }
        Ok(())
    };

    let run_bench = || -> Result<(), String> {
        let r = run_guest(&payload_bench_vmexit(iters))?;
        let ns_per_exit = if r.vm_exits > 0 {
            (r.run_us as f64 * 1000.0) / (r.vm_exits as f64)
        } else {
            0.0
        };
        println!(
            "bench-vmexit : stop={:?} setup={}us run={}us exits={} avg={:.1} ns/exit",
            r.stop, r.setup_us, r.run_us, r.vm_exits, ns_per_exit
        );
        if r.stop != VmStop::Halted || r.vm_exits != (iters as u64) + 1 {
            return Err(format!("expected {} exits, got {}", iters + 1, r.vm_exits));
        }
        Ok(())
    };

    let run_escape = || -> Result<(), String> {
        let r_mmio = run_guest(&payload_escape_mmio())?;
        let r_io = run_guest(&payload_escape_ioport())?;
        println!("escape-mmio  : stop={:?} (expected BlockedMmio(0x{:x}))", r_mmio.stop, UNMAPPED_MMIO_ADDR);
        println!("escape-ioport: stop={:?} (expected BlockedIoPort(0x64))", r_io.stop);
        if r_mmio.stop != VmStop::BlockedMmio(UNMAPPED_MMIO_ADDR) {
            return Err(format!("MMIO escape probe not trapped: {:?}", r_mmio.stop));
        }
        if r_io.stop != VmStop::BlockedIoPort(0x0064) {
            return Err(format!("IO port escape probe not trapped: {:?}", r_io.stop));
        }
        Ok(())
    };

    match mode {
        "hello" => run_hello()?,
        "bench-vmexit" => run_bench()?,
        "escape-probe" => run_escape()?,
        "self-test" => {
            run_hello()?;
            run_bench()?;
            run_escape()?;
        }
        "linux" => {
            use std::path::Path;
            let kpath = kernel_path.ok_or("--mode linux requires --kernel <vmlinux>")?;
            let r = run_linux_pvh(
                Path::new(kpath),
                initrd_path.map(Path::new),
                cmdline,
                timeout_secs,
                snapshot_save_dir.map(Path::new),
            )?;
            let _ = std::io::stdout().write_all(&r.serial_out);
            eprintln!(
                "nano-kvm: linux stop={:?} setup={}us run={}us exits={}",
                r.stop, r.setup_us, r.run_us, r.vm_exits
            );
            let ok = if snapshot_save_dir.is_some() {
                r.stop == VmStop::SnapshotSaved
            } else {
                r.stop == VmStop::Reset || r.stop == VmStop::Halted
            };
            if !ok {
                return Err(format!("Linux guest stopped abnormally: {:?}", r.stop));
            }
        }
        "restore" => {
            use std::path::Path;
            let sdir = snapshot_dir.ok_or("--mode restore requires --snapshot <DIR>")?;
            let r = restore_linux_snapshot(Path::new(sdir), timeout_secs)?;
            let _ = std::io::stdout().write_all(&r.serial_out);
            eprintln!(
                "nano-kvm: restore stop={:?} setup={}us run={}us exits={}",
                r.stop, r.setup_us, r.run_us, r.vm_exits
            );
            if r.stop != VmStop::Reset && r.stop != VmStop::Halted {
                return Err(format!("Restored Linux guest stopped abnormally: {:?}", r.stop));
            }
        }
        other => return Err(format!("unknown mode '{other}'")),
    }
    Ok(0)
}
