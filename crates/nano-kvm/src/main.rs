//! Chapter K0: CLI Entry Point (`nano-kvm`).
//!
//! Paradigm 4 — Hardware-Virtualized MicroVM VMM via Linux `/dev/kvm` (~420 LOC pure Rust).
//! Boots a real 64-bit Long Mode x86_64 guest inside Intel VT-x / AMD-V hardware isolation,
//! benchmarks real `VMExit` cost, and verifies fail-closed MMIO & I/O-port escape trapping.

mod guest;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
mod kvm;

use std::process::ExitCode;

const USAGE: &str = "\
nano-kvm v0.0.0 — Minimal x86_64 64-bit Long Mode KVM microVM VMM

USAGE:
  nano-kvm --mode <MODE> [--iters <N>]

MODES:
  hello          Boot 64-bit guest, print virtual serial output (0x3F8), and halt
  bench-vmexit   Measure real CPU VMExit latency over N hardware traps (default N=10000)
  escape-probe   Verify VMM traps out-of-bounds MMIO (0x400000) & unauthorized IO port (0x64)
  self-test      Run all 3 modes and assert fail-closed isolation
";

fn main() -> ExitCode {
    match run_cli() {
        Ok(code) => ExitCode::from(code),
        Err(msg) => {
            eprintln!("nano-kvm: error: {msg}");
            ExitCode::from(2)
        }
    }
}

fn run_cli() -> Result<u8, String> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() || args[0] == "-h" || args[0] == "--help" {
        print!("{USAGE}");
        return Ok(0);
    }

    let mut mode = "self-test".to_string();
    let mut iters: u32 = 10_000;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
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
            other => return Err(format!("unknown flag '{other}'")),
        }
        i += 1;
    }

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    {
        run_linux_x86_64(&mode, iters)
    }

    #[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
    {
        let _ = (mode, iters);
        Err("nano-kvm requires Linux x86_64 with `/dev/kvm` (Intel VT-x / AMD-V). On macOS/Windows, use `nano-sandbox` or `nano-wasm`.".into())
    }
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn run_linux_x86_64(mode: &str, iters: u32) -> Result<u8, String> {
    use guest::{
        payload_bench_vmexit, payload_escape_ioport, payload_escape_mmio, payload_hello,
        UNMAPPED_MMIO_ADDR,
    };
    use kvm::{run_guest, VmStop};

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
        other => return Err(format!("unknown mode '{other}'")),
    }
    Ok(0)
}
