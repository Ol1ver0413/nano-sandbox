//! Chapter K1: 64-Bit Long Mode Memory Map & x86_64 Guest Machine-Code Payloads.
//!
//! Sets up a 64-bit x86_64 identity-mapped paging hierarchy (`PML4 -> PDPT -> PD`
//! with 2 MiB pages) and constructs minimal bare-metal guest payloads:
//! 1. [`payload_hello`]: emits bytes to COM1 (`0x3F8`) and halts.
//! 2. [`payload_bench_vmexit`]: executes `N` tight `OUT 0x3F9, AL` hardware traps.
//! 3. [`payload_escape_mmio`]: writes to unmapped GPA `0x0040_0000` (`KVM_EXIT_MMIO`).
//! 4. [`payload_escape_ioport`]: writes to forbidden I/O port `0x0064`.

#![cfg_attr(not(all(target_os = "linux", target_arch = "x86_64")), allow(dead_code))]

pub const GUEST_RAM_SIZE: usize = 2 * 1024 * 1024;
pub const PML4_ADDR: u64 = 0x1000;
pub const PDPT_ADDR: u64 = 0x2000;
pub const PD_ADDR: u64 = 0x3000;
pub const CODE_ADDR: u64 = 0x10000;
pub const STACK_TOP: u64 = 0x1F_0000;

pub const SERIAL_PORT: u16 = 0x03F8;
pub const BENCH_PORT: u16 = 0x03F9;
pub const UNMAPPED_MMIO_ADDR: u64 = 0x0040_0000;

/// Writes 64-bit identity-mapped paging tables (`PML4 -> PDPT -> PD`) into RAM.
///
/// Maps `PD[0]` (`0x0000_0000..0x0020_0000`) to backed guest RAM and maps
/// `PD[2]` (`0x0040_0000..0x0060_0000`) to an unbacked GPA range so writes
/// trigger a deterministic `KVM_EXIT_MMIO` trap.
///
/// Args:
///   ram: Zero-initialized guest physical RAM slice (>= `0x4000` bytes).
pub fn write_long_mode_page_tables(ram: &mut [u8]) {
    assert!(ram.len() >= 0x3018, "guest RAM too small for 64-bit page tables");
    const PRESENT_RW: u64 = 0x03;
    const PRESENT_RW_PS2M: u64 = 0x83; // Present | Writable | 2 MiB PageSize

    // Why: `PS` (`0x83`) maps 2 MiB leaf pages directly in `PD`, skipping 4th-level `PT` tables.
    // `PD[2]` MUST still map VA `0x0040_0000 -> GPA 0x0040_0000` despite having no backing RAM;
    // otherwise the CPU takes a guest `#PF` triple-fault (`KVM_EXIT_SHUTDOWN`) instead of an EPT `KVM_EXIT_MMIO`.
    write_u64(ram, PML4_ADDR as usize, PDPT_ADDR | PRESENT_RW);
    write_u64(ram, PDPT_ADDR as usize, PD_ADDR | PRESENT_RW);
    write_u64(ram, PD_ADDR as usize, 0x0000_0000 | PRESENT_RW_PS2M);
    write_u64(ram, (PD_ADDR as usize) + 2 * 8, UNMAPPED_MMIO_ADDR | PRESENT_RW_PS2M);
}

fn write_u64(ram: &mut [u8], offset: usize, val: u64) {
    ram[offset..offset + 8].copy_from_slice(&val.to_le_bytes());
}

/// Builds a 64-bit bare-metal payload that writes `msg` to `0x3F8` and halts.
///
/// Args:
///   msg: Raw ASCII/UTF-8 bytes emitted byte-by-byte via `OUT DX, AL`.
///
/// Returns:
///   Machine-code byte vector terminated by `HLT` (`0xF4`).
pub fn payload_hello(msg: &[u8]) -> Vec<u8> {
    let mut code = Vec::with_capacity(msg.len() * 3 + 8);
    // mov dx, 0x03F8
    code.extend_from_slice(&[0x66, 0xba, (SERIAL_PORT & 0xff) as u8, (SERIAL_PORT >> 8) as u8]);
    for &b in msg {
        code.push(0xb0); // mov al, imm8
        code.push(b);
        code.push(0xee); // out dx, al -> KVM_EXIT_IO
    }
    code.push(0xf4); // hlt -> KVM_EXIT_HLT
    code
}

/// Builds a 64-bit payload executing `iters` tight `OUT 0x3F9, AL` VMExit traps.
///
/// Args:
///   iters: Number of hardware I/O trap iterations before `HLT`.
///
/// Returns:
///   Machine-code byte vector producing exactly `iters + 1` total VMExits.
pub fn payload_bench_vmexit(iters: u32) -> Vec<u8> {
    let mut code = Vec::with_capacity(24);
    code.push(0xb9); // mov ecx, iters
    code.extend_from_slice(&iters.to_le_bytes());
    code.extend_from_slice(&[0x66, 0xba, (BENCH_PORT & 0xff) as u8, (BENCH_PORT >> 8) as u8]);
    code.extend_from_slice(&[0xb0, 0x41]); // mov al, 'A'
    code.push(0xee);                       // loop: out dx, al
    code.extend_from_slice(&[0xff, 0xc9]); // dec ecx
    code.extend_from_slice(&[0x75, 0xfb]); // jnz loop
    code.push(0xf4);                       // hlt
    code
}

/// Builds escape probe A: writes `0xdeadbeef` to unmapped GPA `0x0040_0000`.
pub fn payload_escape_mmio() -> Vec<u8> {
    let mut code = Vec::with_capacity(20);
    code.extend_from_slice(&[0x48, 0xb8]); // mov rax, UNMAPPED_MMIO_ADDR
    code.extend_from_slice(&UNMAPPED_MMIO_ADDR.to_le_bytes());
    code.extend_from_slice(&[0xc7, 0x00, 0xef, 0xbe, 0xad, 0xde]); // mov dword [rax], 0xdeadbeef
    code.push(0xf4); // hlt
    code
}

/// Builds escape probe B: writes to unauthorized host I/O port `0x0064`.
pub fn payload_escape_ioport() -> Vec<u8> {
    vec![
        0x66, 0xba, 0x64, 0x00, // mov dx, 0x0064
        0xb0, 0xfe,             // mov al, 0xfe
        0xee,                   // out dx, al
        0xf4,                   // hlt
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn guest_payloads_and_page_tables_valid() {
        let mut ram = vec![0u8; 0x4000];
        write_long_mode_page_tables(&mut ram);
        let pml4 = u64::from_le_bytes(ram[PML4_ADDR as usize..PML4_ADDR as usize + 8].try_into().unwrap());
        assert_eq!(pml4, PDPT_ADDR | 0x03);
        assert_eq!(*payload_hello(b"hi").last().unwrap(), 0xf4);
        assert_eq!(*payload_bench_vmexit(10).last().unwrap(), 0xf4);
        assert_eq!(*payload_escape_mmio().last().unwrap(), 0xf4);
        assert_eq!(*payload_escape_ioport().last().unwrap(), 0xf4);
    }
}
