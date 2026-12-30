//! Chapter K3: PVH Direct Linux Boot Loader & Minimal 16550A UART.
//!
//! Implements the modern Xen/KVM PVH direct-boot protocol (`hvm_start_info` +
//! `XEN_ELFNOTE_PHYS32_ENTRY`) used by Firecracker and Cloud Hypervisor to boot
//! an uncompressed Linux `vmlinux` ELF64 kernel + `initramfs` without legacy
//! BIOS or 16-bit real-mode bootloaders.

#![allow(dead_code)]

use std::mem::size_of;

/// Default guest physical RAM size for Linux MicroVM boots (128 MiB).
pub const LINUX_RAM_SIZE: usize = 128 * 1024 * 1024;

/// Guest physical layout for PVH boot structures (all in low RAM < 1 MiB).
pub const PVH_START_INFO_ADDR: u64 = 0x0000_7000;
pub const PVH_MEMMAP_ADDR: u64 = 0x0000_8000;
pub const PVH_MODLIST_ADDR: u64 = 0x0000_9000;
pub const PVH_CMDLINE_ADDR: u64 = 0x0002_0000;
const LOW_RAM_END: u64 = 0x0009_FC00;
const HIGH_RAM_START: u64 = 0x0010_0000;
const MIN_INITRD_ADDR: u64 = 0x0400_0000; // 64 MiB floor avoids kernel BSS

/// Linux/Xen `XEN_HVM_START_MAGIC_VALUE` (`"xEn3"` with high bit set on `'E'`).
const XEN_HVM_START_MAGIC_VALUE: u32 = 0x336E_C578;
const XEN_HVM_MEMMAP_TYPE_RAM: u32 = 1;
const XEN_ELFNOTE_PHYS32_ENTRY: u32 = 18;
const PT_LOAD: u32 = 1;
const PT_NOTE: u32 = 4;

/// Linux/Xen PVH `struct hvm_start_info` passed in `EBX` at kernel entry.
#[repr(C)]
#[derive(Default, Clone, Copy)]
struct HvmStartInfo {
    magic: u32,
    version: u32,
    flags: u32,
    nr_modules: u32,
    modlist_paddr: u64,
    cmdline_paddr: u64,
    rsdp_paddr: u64,
    memmap_paddr: u64,
    memmap_entries: u32,
    reserved: u32,
}

/// Linux/Xen PVH `struct hvm_modlist_entry` describing `initramfs`.
#[repr(C)]
#[derive(Default, Clone, Copy)]
struct HvmModlistEntry {
    paddr: u64,
    size: u64,
    cmdline_paddr: u64,
    reserved: u64,
}

/// Linux/Xen PVH `struct hvm_memmap_table_entry` describing usable guest RAM.
#[repr(C)]
#[derive(Default, Clone, Copy)]
struct HvmMemmapEntry {
    addr: u64,
    size: u64,
    type_: u32,
    reserved: u32,
}

/// Metadata produced by loading an uncompressed PVH `vmlinux` ELF into RAM.
#[derive(Debug, Clone, Copy)]
pub struct LoadedKernel {
    /// 32-bit physical entry address from `XEN_ELFNOTE_PHYS32_ENTRY`.
    pub entry_paddr: u64,
    /// Guest physical address of `HvmStartInfo` (passed in `EBX`).
    pub start_info_paddr: u64,
}

/// Copies a `#[repr(C)]` struct into guest physical RAM at `addr`.
fn write_struct<T: Copy>(ram: &mut [u8], addr: u64, value: &T) -> Result<(), String> {
    let off = addr as usize;
    let len = size_of::<T>();
    if off.checked_add(len).is_none_or(|end| end > ram.len()) {
        return Err(format!("boot struct at 0x{addr:x} exceeds guest RAM"));
    }
    let bytes = unsafe { std::slice::from_raw_parts(value as *const T as *const u8, len) };
    ram[off..off + len].copy_from_slice(bytes);
    Ok(())
}

fn read_u16(b: &[u8], off: usize) -> Result<u16, String> {
    let s = b.get(off..off + 2).ok_or("truncated ELF u16")?;
    Ok(u16::from_le_bytes([s[0], s[1]]))
}

fn read_u32(b: &[u8], off: usize) -> Result<u32, String> {
    let s = b.get(off..off + 4).ok_or("truncated ELF u32")?;
    Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn read_u64(b: &[u8], off: usize) -> Result<u64, String> {
    let s = b.get(off..off + 8).ok_or("truncated ELF u64")?;
    Ok(u64::from_le_bytes([s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]]))
}

/// Scans an ELF `PT_NOTE` payload for `XEN_ELFNOTE_PHYS32_ENTRY` (`n_type = 18`).
fn find_pvh_entry_in_notes(note_bytes: &[u8]) -> Option<u64> {
    let mut off = 0usize;
    while off + 12 <= note_bytes.len() {
        let namesz = read_u32(note_bytes, off).ok()? as usize;
        let descsz = read_u32(note_bytes, off + 4).ok()? as usize;
        let ntype = read_u32(note_bytes, off + 8).ok()?;
        let name_off = off + 12;
        let desc_off = name_off + ((namesz + 3) & !3);
        let next_off = desc_off + ((descsz + 3) & !3);
        if next_off > note_bytes.len() {
            break;
        }
        let name = &note_bytes[name_off..name_off + namesz];
        if ntype == XEN_ELFNOTE_PHYS32_ENTRY && name.starts_with(b"Xen") && descsz >= 4 {
            let entry = read_u32(note_bytes, desc_off).ok()? as u64;
            return Some(entry);
        }
        off = next_off;
    }
    None
}

/// Loads an uncompressed PVH Linux `vmlinux` ELF64 kernel, optional `initramfs`,
/// command line, and E820 memory map into guest physical RAM.
///
/// Args:
///   ram: Zero-initialized guest physical RAM slice (typically 128 MiB).
///   kernel_elf: Raw bytes of an uncompressed `vmlinux` compiled with `CONFIG_PVH=y`.
///   initrd: Optional raw `initramfs.cpio` bytes passed as PVH module 0.
///   cmdline: Linux kernel command line (e.g., `"console=ttyS0 reboot=k panic=1"`).
///
/// Returns:
///   `Ok(LoadedKernel)` giving the 32-bit physical entry address and `HvmStartInfo` GPA.
///
/// Errors:
///   Returns `Err(String)` if `kernel_elf` is not a valid 64-bit little-endian ELF,
///   lacks `XEN_ELFNOTE_PHYS32_ENTRY`, or does not fit inside `ram`.
pub fn load_pvh_linux(
    ram: &mut [u8],
    kernel_elf: &[u8],
    initrd: Option<&[u8]>,
    cmdline: &str,
) -> Result<LoadedKernel, String> {
    if kernel_elf.len() < 64 || &kernel_elf[0..4] != b"\x7fELF" {
        return Err("kernel is not a valid ELF binary".into());
    }
    if kernel_elf[4] != 2 || kernel_elf[5] != 1 {
        return Err("kernel must be 64-bit little-endian ELF64".into());
    }

    let phoff = read_u64(kernel_elf, 32)? as usize;
    let phentsize = read_u16(kernel_elf, 54)? as usize;
    let phnum = read_u16(kernel_elf, 56)? as usize;

    let mut pvh_entry: Option<u64> = None;
    let mut kernel_end: u64 = HIGH_RAM_START;

    for idx in 0..phnum {
        let base = phoff + idx * phentsize;
        let p_type = read_u32(kernel_elf, base)?;
        let p_offset = read_u64(kernel_elf, base + 8)? as usize;
        let p_paddr = read_u64(kernel_elf, base + 24)?;
        let p_filesz = read_u64(kernel_elf, base + 32)? as usize;
        let p_memsz = read_u64(kernel_elf, base + 40)? as usize;

        if p_type == PT_LOAD && p_memsz > 0 {
            let dst = p_paddr as usize;
            if dst.checked_add(p_memsz).is_none_or(|end| end > ram.len()) {
                return Err(format!("PT_LOAD at 0x{p_paddr:x} (+0x{p_memsz:x}) exceeds guest RAM"));
            }
            if p_offset.checked_add(p_filesz).is_none_or(|end| end > kernel_elf.len()) {
                return Err("PT_LOAD file range out of bounds".into());
            }
            ram[dst..dst + p_filesz].copy_from_slice(&kernel_elf[p_offset..p_offset + p_filesz]);
            kernel_end = kernel_end.max(p_paddr + p_memsz as u64);
        } else if p_type == PT_NOTE && p_filesz > 0 {
            if let Some(slice) = kernel_elf.get(p_offset..p_offset + p_filesz) {
                if let Some(entry) = find_pvh_entry_in_notes(slice) {
                    pvh_entry = Some(entry);
                }
            }
        }
    }

    let entry_paddr = pvh_entry.ok_or("vmlinux missing XEN_ELFNOTE_PHYS32_ENTRY (CONFIG_PVH=y)")?;

    // Write NUL-terminated kernel command line.
    let cmd_bytes = cmdline.as_bytes();
    let cmd_off = PVH_CMDLINE_ADDR as usize;
    if cmd_off + cmd_bytes.len() + 1 > ram.len() {
        return Err("kernel cmdline exceeds guest RAM".into());
    }
    ram[cmd_off..cmd_off + cmd_bytes.len()].copy_from_slice(cmd_bytes);
    ram[cmd_off + cmd_bytes.len()] = 0;

    // Place optional initramfs cleanly above kernel BSS on a 4 KiB page boundary.
    let mut nr_modules = 0u32;
    let mut modlist_paddr = 0u64;
    if let Some(rd) = initrd {
        let initrd_addr = ((kernel_end + 0x0010_0000) & !0xFFF).max(MIN_INITRD_ADDR);
        let dst = initrd_addr as usize;
        if dst.checked_add(rd.len()).is_none_or(|end| end > ram.len()) {
            return Err("initramfs does not fit inside guest RAM".into());
        }
        ram[dst..dst + rd.len()].copy_from_slice(rd);
        let mod_entry = HvmModlistEntry {
            paddr: initrd_addr,
            size: rd.len() as u64,
            cmdline_paddr: 0,
            reserved: 0,
        };
        write_struct(ram, PVH_MODLIST_ADDR, &mod_entry)?;
        nr_modules = 1;
        modlist_paddr = PVH_MODLIST_ADDR;
    }

    // Write standard 2-region E820 RAM map: [0..639 KiB] and [1 MiB..RAM_SIZE].
    let memmap = [
        HvmMemmapEntry {
            addr: 0,
            size: LOW_RAM_END,
            type_: XEN_HVM_MEMMAP_TYPE_RAM,
            reserved: 0,
        },
        HvmMemmapEntry {
            addr: HIGH_RAM_START,
            size: (ram.len() as u64).saturating_sub(HIGH_RAM_START),
            type_: XEN_HVM_MEMMAP_TYPE_RAM,
            reserved: 0,
        },
    ];
    for (idx, entry) in memmap.iter().enumerate() {
        let addr = PVH_MEMMAP_ADDR + (idx * size_of::<HvmMemmapEntry>()) as u64;
        write_struct(ram, addr, entry)?;
    }

    let start_info = HvmStartInfo {
        magic: XEN_HVM_START_MAGIC_VALUE,
        version: 1,
        flags: 0,
        nr_modules,
        modlist_paddr,
        cmdline_paddr: PVH_CMDLINE_ADDR,
        rsdp_paddr: 0,
        memmap_paddr: PVH_MEMMAP_ADDR,
        memmap_entries: memmap.len() as u32,
        reserved: 0,
    };
    write_struct(ram, PVH_START_INFO_ADDR, &start_info)?;

    Ok(LoadedKernel {
        entry_paddr,
        start_info_paddr: PVH_START_INFO_ADDR,
    })
}

/// Minimal 16550A COM1 UART (`0x3F8..=0x3FF`) emulator for Linux `console=ttyS0`.
///
/// Tracks divisor-latch (`DLAB`), interrupt-enable (`IER`), line/modem control,
/// scratch register, and `THRE` interrupt delivery so Linux's standard 8250
/// serial driver streams output reliably without stalling.
#[derive(Default)]
pub struct Uart16550 {
    ier: u8,
    lcr: u8,
    mcr: u8,
    scr: u8,
    dll: u8,
    dlm: u8,
    thre_irq: bool,
    pub output: Vec<u8>,
}

impl Uart16550 {
    /// Handles a guest `OUT` write to UART register `offset` (`0..=7`).
    ///
    /// Returns:
    ///   `true` if the VMM should pulse COM1 `IRQ 4` via `KVM_IRQ_LINE`.
    pub fn write_reg(&mut self, offset: u16, val: u8) -> bool {
        let dlab = (self.lcr & 0x80) != 0;
        match offset {
            0 if dlab => {
                self.dll = val;
                false
            }
            0 => {
                self.output.push(val);
                self.thre_irq = true;
                (self.ier & 0x02) != 0
            }
            1 if dlab => {
                self.dlm = val;
                false
            }
            1 => {
                let prev = self.ier;
                self.ier = val & 0x0F;
                if (prev & 0x02) == 0 && (self.ier & 0x02) != 0 {
                    self.thre_irq = true;
                    return true;
                }
                false
            }
            2 => false, // FCR (FIFO control)
            3 => {
                self.lcr = val;
                false
            }
            4 => {
                self.mcr = val;
                false
            }
            7 => {
                self.scr = val;
                false
            }
            _ => false,
        }
    }

    /// Handles a guest `IN` read from UART register `offset` (`0..=7`).
    pub fn read_reg(&mut self, offset: u16) -> u8 {
        let dlab = (self.lcr & 0x80) != 0;
        match offset {
            0 if dlab => self.dll,
            0 => 0,
            1 if dlab => self.dlm,
            1 => self.ier,
            2 => {
                if self.thre_irq && (self.ier & 0x02) != 0 {
                    self.thre_irq = false;
                    0xC2 // FIFO enabled + THRE interrupt pending
                } else {
                    0xC1 // FIFO enabled + no interrupt pending
                }
            }
            3 => self.lcr,
            4 => self.mcr,
            5 => 0x60, // LSR: THRE | TEMT (transmitter empty & ready)
            6 => 0xB0, // MSR: DCD | DSR | CTS
            7 => self.scr,
            _ => 0,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pvh_abi_struct_sizes_and_uart_registers_valid() {
        assert_eq!(size_of::<HvmStartInfo>(), 56);
        assert_eq!(size_of::<HvmModlistEntry>(), 32);
        assert_eq!(size_of::<HvmMemmapEntry>(), 24);

        let mut uart = Uart16550::default();
        assert_eq!(uart.read_reg(5), 0x60);
        assert!(!uart.write_reg(0, b'A'));
        assert!(uart.write_reg(1, 0x02)); // enables THRE IRQ
        assert_eq!(uart.read_reg(2), 0xC2);
        assert_eq!(uart.read_reg(2), 0xC1);
        assert_eq!(uart.output, b"A");
    }
}
