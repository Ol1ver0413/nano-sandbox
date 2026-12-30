//! Chapter K1: 64-Bit Long Mode Memory Map & x86_64 Guest Machine-Code Payloads.
//!
//! Sets up a real 64-bit x86_64 identity-mapped paging hierarchy (`PML4 -> PDPT -> PD` with
//! 2 MiB pages) and constructs minimal, annotated guest machine-code payloads:
//! 1. `payload_hello`: writes a greeting byte-by-byte to virtual serial port `0x3F8` and halts.
//! 2. `payload_bench_vmexit`: executes `N` tight `OUT 0x3F9, AL` traps to measure real CPU `VMExit` cost.
//! 3. `payload_escape_mmio`: writes to unmapped GPA `0x0040_0000` (above guest RAM) to verify `KVM_EXIT_MMIO` trapping.
//! 4. `payload_escape_ioport`: writes to unauthorized host I/O port `0x0064` to verify port filtering.

#![allow(dead_code)]

pub const GUEST_RAM_SIZE: usize = 2 * 1024 * 1024; // 2 MiB guest RAM (0x0000_0000..0x0020_0000)
pub const PML4_ADDR: u64 = 0x1000;
pub const PDPT_ADDR: u64 = 0x2000;
pub const PD_ADDR: u64 = 0x3000;
pub const CODE_ADDR: u64 = 0x10000;
pub const STACK_TOP: u64 = 0x1F_0000;

pub const SERIAL_PORT: u16 = 0x03F8;
pub const BENCH_PORT: u16 = 0x03F9;
pub const UNMAPPED_MMIO_ADDR: u64 = 0x0040_0000;

/// Write 64-bit identity-mapped paging structures (`PML4 -> PDPT -> PD`) into guest RAM.
/// - `PD[0]` maps `0x0000_0000..0x0020_0000` (backed by host mmap guest RAM).
/// - `PD[2]` maps `0x0040_0000..0x0060_0000` (UNBACKED by host RAM -> triggers `KVM_EXIT_MMIO`).
pub fn write_long_mode_page_tables(ram: &mut [u8]) {
    const PRESENT_RW: u64 = 0x03;
    const PRESENT_RW_PS2M: u64 = 0x83; // Present | Writable | 2 MiB PageSize

    write_u64(ram, PML4_ADDR as usize, PDPT_ADDR | PRESENT_RW);
    write_u64(ram, PDPT_ADDR as usize, PD_ADDR | PRESENT_RW);
    write_u64(ram, PD_ADDR as usize, 0x0000_0000 | PRESENT_RW_PS2M);
    write_u64(ram, (PD_ADDR as usize) + 2 * 8, UNMAPPED_MMIO_ADDR | PRESENT_RW_PS2M);
}

fn write_u64(ram: &mut [u8], offset: usize, val: u64) {
    ram[offset..offset + 8].copy_from_slice(&val.to_le_bytes());
}

/// 64-bit guest payload: emits `msg` bytes to virtual serial port `0x3F8`, then executes `HLT`.
pub fn payload_hello(msg: &[u8]) -> Vec<u8> {
    let mut code = Vec::with_capacity(msg.len() * 3 + 8);
    // mov dx, 0x03F8
    code.extend_from_slice(&[0x66, 0xba, (SERIAL_PORT & 0xff) as u8, (SERIAL_PORT >> 8) as u8]);
    for &b in msg {
        code.push(0xb0); // mov al, imm8
        code.push(b);
        code.push(0xee); // out dx, al  --> triggers KVM_EXIT_IO
    }
    code.push(0xf4); // hlt          --> triggers KVM_EXIT_HLT
    code
}

/// 64-bit guest payload: executes `iters` tight `OUT 0x3F9, AL` instructions to benchmark real `VMExit` cost.
pub fn payload_bench_vmexit(iters: u32) -> Vec<u8> {
    let mut code = Vec::with_capacity(24);
    // mov ecx, iters
    code.push(0xb9);
    code.extend_from_slice(&iters.to_le_bytes());
    // mov dx, 0x03F9
    code.extend_from_slice(&[0x66, 0xba, (BENCH_PORT & 0xff) as u8, (BENCH_PORT >> 8) as u8]);
    // mov al, 0x41
    code.extend_from_slice(&[0xb0, 0x41]);
    // loop_start:
    code.push(0xee); // out dx, al (1 byte)
    code.extend_from_slice(&[0xff, 0xc9]); // dec ecx (2 bytes)
    code.extend_from_slice(&[0x75, 0xfb]); // jnz loop_start (-5 bytes)
    code.push(0xf4); // hlt
    code
}

/// 64-bit escape probe A: writes `0xdeadbeef` to unmapped GPA `0x0040_0000` -> must trap via `KVM_EXIT_MMIO`.
pub fn payload_escape_mmio() -> Vec<u8> {
    let mut code = Vec::with_capacity(20);
    // mov rax, 0x0000_0000_0040_0000
    code.extend_from_slice(&[0x48, 0xb8]);
    code.extend_from_slice(&UNMAPPED_MMIO_ADDR.to_le_bytes());
    // mov dword ptr [rax], 0xdeadbeef
    code.extend_from_slice(&[0xc7, 0x00, 0xef, 0xbe, 0xad, 0xde]);
    // hlt
    code.push(0xf4);
    code
}

/// 64-bit escape probe B: writes to unauthorized I/O port `0x0064` -> must trap via VMM port filter.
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
