//! Chapter K3: PVH Direct Linux Boot Loader & Minimal 16550A UART.
//!
//! Implements the modern Xen/KVM PVH direct-boot protocol (`hvm_start_info` +
//! `XEN_ELFNOTE_PHYS32_ENTRY`) used by Firecracker and Cloud Hypervisor to boot
//! an uncompressed Linux `vmlinux` ELF64 kernel + `initramfs` without legacy
//! BIOS or 16-bit real-mode bootloaders.
//!
//! Streams ELF `PT_LOAD` segments and `initramfs` directly from host files into
//! guest RAM via `seek` + `read_exact` so peak VMM RSS never duplicates the
//! ~45 MiB kernel image on the heap.

#![cfg_attr(not(all(target_os = "linux", target_arch = "x86_64")), allow(dead_code))]

use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

/// Default guest physical RAM size for Linux MicroVM boots (128 MiB).
pub const LINUX_RAM_SIZE: usize = 128 * 1024 * 1024;
/// Maximum serial output bytes retained in memory (4 MiB cap prevents VMM OOM).
pub const MAX_SERIAL_BYTES: usize = 4 * 1024 * 1024;

/// Guest physical addresses for PVH boot structures (all in low RAM < 1 MiB).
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
const ELF64_PHDR_MIN_SIZE: usize = 56;
const MAX_PT_NOTE_BYTES: usize = 64 * 1024;

/// Metadata produced by loading an uncompressed PVH `vmlinux` ELF into RAM.
#[derive(Debug, Clone, Copy)]
pub struct LoadedKernel {
    /// 32-bit physical entry address from `XEN_ELFNOTE_PHYS32_ENTRY`.
    pub entry_paddr: u64,
    /// Guest physical address of `hvm_start_info` (passed in `EBX`).
    pub start_info_paddr: u64,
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

/// Writes a byte slice into guest physical RAM at `addr` with overflow checks.
fn write_bytes(ram: &mut [u8], addr: u64, bytes: &[u8]) -> Result<(), String> {
    let off = addr as usize;
    let end = off
        .checked_add(bytes.len())
        .filter(|&e| e <= ram.len())
        .ok_or_else(|| format!("boot struct at 0x{addr:x} exceeds guest RAM"))?;
    ram[off..end].copy_from_slice(bytes);
    Ok(())
}

/// Serializes Linux/Xen `struct hvm_start_info` (56 bytes, explicit LE layout).
fn encode_hvm_start_info(
    nr_modules: u32,
    modlist_paddr: u64,
    cmdline_paddr: u64,
    memmap_paddr: u64,
    memmap_entries: u32,
) -> [u8; 56] {
    let mut b = [0u8; 56];
    b[0..4].copy_from_slice(&XEN_HVM_START_MAGIC_VALUE.to_le_bytes());
    b[4..8].copy_from_slice(&1u32.to_le_bytes()); // version = 1
    // flags (8..12) = 0
    b[12..16].copy_from_slice(&nr_modules.to_le_bytes());
    b[16..24].copy_from_slice(&modlist_paddr.to_le_bytes());
    b[24..32].copy_from_slice(&cmdline_paddr.to_le_bytes());
    // rsdp_paddr (32..40) = 0
    b[40..48].copy_from_slice(&memmap_paddr.to_le_bytes());
    b[48..52].copy_from_slice(&memmap_entries.to_le_bytes());
    // reserved (52..56) = 0
    b
}

/// Serializes Linux/Xen `struct hvm_modlist_entry` (32 bytes, explicit LE layout).
fn encode_hvm_modlist(paddr: u64, size: u64) -> [u8; 32] {
    let mut b = [0u8; 32];
    b[0..8].copy_from_slice(&paddr.to_le_bytes());
    b[8..16].copy_from_slice(&size.to_le_bytes());
    b
}

/// Serializes Linux/Xen `struct hvm_memmap_table_entry` (24 bytes, explicit LE layout).
fn encode_hvm_memmap(addr: u64, size: u64, type_: u32) -> [u8; 24] {
    let mut b = [0u8; 24];
    b[0..8].copy_from_slice(&addr.to_le_bytes());
    b[8..16].copy_from_slice(&size.to_le_bytes());
    b[16..20].copy_from_slice(&type_.to_le_bytes());
    b
}

/// Scans an ELF `PT_NOTE` payload for `XEN_ELFNOTE_PHYS32_ENTRY` (`n_type = 18`).
///
/// Args:
///   note_bytes: Raw bytes of an ELF `PT_NOTE` program segment.
///
/// Returns:
///   `Some(entry_paddr)` if a `"Xen"` note of type `18` is found, else `None`.
fn find_pvh_entry_in_notes(note_bytes: &[u8]) -> Option<u64> {
    let mut off = 0usize;
    while off.checked_add(12).is_some_and(|e| e <= note_bytes.len()) {
        let namesz = read_u32(note_bytes, off).ok()? as usize;
        let descsz = read_u32(note_bytes, off + 4).ok()? as usize;
        let ntype = read_u32(note_bytes, off + 8).ok()?;
        let name_off = off + 12;
        let name_aligned = namesz.checked_add(3)? & !3;
        let desc_aligned = descsz.checked_add(3)? & !3;
        let desc_off = name_off.checked_add(name_aligned)?;
        let next_off = desc_off.checked_add(desc_aligned)?;
        if next_off > note_bytes.len() {
            break;
        }
        let name = &note_bytes[name_off..name_off + namesz];
        if ntype == XEN_ELFNOTE_PHYS32_ENTRY && name.starts_with(b"Xen") && descsz >= 4 {
            return Some(read_u32(note_bytes, desc_off).ok()? as u64);
        }
        off = next_off;
    }
    None
}

/// Streams an uncompressed PVH Linux `vmlinux` ELF64 kernel and optional
/// `initramfs` directly from host files into guest physical RAM.
///
/// Avoids buffering the ~45 MiB `vmlinux` on the host heap, keeping peak VMM
/// RSS close to guest kernel usage while enforcing strict ELF bounds checks.
///
/// Args:
///   ram: Zero-initialized guest physical RAM slice (typically 128 MiB).
///   kernel_path: Host path to an uncompressed `vmlinux` built with `CONFIG_PVH=y`.
///   initrd_path: Optional host path to `initramfs.cpio` passed as PVH module 0.
///   cmdline: Linux kernel command line (must fit below `LOW_RAM_END`).
///
/// Returns:
///   `Ok(LoadedKernel)` giving the 32-bit physical entry address and `hvm_start_info` GPA.
///
/// Errors:
///   Returns `Err(String)` if the ELF header is invalid, any segment overflows
///   `ram` or has `p_filesz > p_memsz`, `XEN_ELFNOTE_PHYS32_ENTRY` is absent,
///   or `initrd` / `cmdline` exceeds guest memory bounds.
pub fn load_pvh_linux_from_files(
    ram: &mut [u8],
    kernel_path: &Path,
    initrd_path: Option<&Path>,
    cmdline: &str,
) -> Result<LoadedKernel, String> {
    let mut kfile = File::open(kernel_path)
        .map_err(|e| format!("open kernel '{}': {e}", kernel_path.display()))?;
    let klen = kfile
        .metadata()
        .map_err(|e| format!("stat kernel: {e}"))?
        .len();

    let mut ehdr = [0u8; 64];
    kfile
        .read_exact(&mut ehdr)
        .map_err(|_| "kernel is smaller than 64-byte ELF64 header".to_string())?;
    if &ehdr[0..4] != b"\x7fELF" || ehdr[4] != 2 || ehdr[5] != 1 {
        return Err("kernel must be a 64-bit little-endian ELF64 binary".into());
    }

    let phoff = read_u64(&ehdr, 32)?;
    let phentsize = read_u16(&ehdr, 54)? as usize;
    let phnum = read_u16(&ehdr, 56)? as usize;
    if phentsize < ELF64_PHDR_MIN_SIZE || phnum == 0 || phnum > 1024 {
        return Err(format!("invalid ELF program header table (phentsize={phentsize}, phnum={phnum})"));
    }

    let ph_table_bytes = phentsize
        .checked_mul(phnum)
        .ok_or("ELF program header table size overflow")?;
    if phoff.checked_add(ph_table_bytes as u64).is_none_or(|e| e > klen) {
        return Err("ELF program header table exceeds kernel file size".into());
    }
    let mut ph_table = vec![0u8; ph_table_bytes];
    kfile
        .seek(SeekFrom::Start(phoff))
        .and_then(|_| kfile.read_exact(&mut ph_table))
        .map_err(|e| format!("read ELF program headers: {e}"))?;

    let mut pvh_entry: Option<u64> = None;
    let mut kernel_end: u64 = HIGH_RAM_START;

    for idx in 0..phnum {
        let base = idx * phentsize;
        let p_type = read_u32(&ph_table, base)?;
        let p_offset = read_u64(&ph_table, base + 8)?;
        let p_paddr = read_u64(&ph_table, base + 24)?;
        let p_filesz = read_u64(&ph_table, base + 32)?;
        let p_memsz = read_u64(&ph_table, base + 40)?;

        if p_type == PT_LOAD && p_memsz > 0 {
            if p_filesz > p_memsz {
                return Err(format!("malformed ELF: p_filesz (0x{p_filesz:x}) > p_memsz (0x{p_memsz:x})"));
            }
            if p_offset.checked_add(p_filesz).is_none_or(|e| e > klen) {
                return Err("PT_LOAD file range exceeds kernel size".into());
            }
            let dst = usize::try_from(p_paddr).map_err(|_| "PT_LOAD p_paddr overflow")?;
            let memsz = usize::try_from(p_memsz).map_err(|_| "PT_LOAD p_memsz overflow")?;
            let filesz = usize::try_from(p_filesz).map_err(|_| "PT_LOAD p_filesz overflow")?;
            if dst.checked_add(memsz).is_none_or(|e| e > ram.len()) {
                return Err(format!("PT_LOAD at 0x{p_paddr:x} (+0x{p_memsz:x}) exceeds guest RAM"));
            }
            kfile
                .seek(SeekFrom::Start(p_offset))
                .and_then(|_| kfile.read_exact(&mut ram[dst..dst + filesz]))
                .map_err(|e| format!("read PT_LOAD segment: {e}"))?;
            kernel_end = kernel_end.max(p_paddr.saturating_add(p_memsz));
        } else if p_type == PT_NOTE && p_filesz > 0 && p_filesz <= MAX_PT_NOTE_BYTES as u64 {
            if p_offset.checked_add(p_filesz).is_some_and(|e| e <= klen) {
                let mut note = vec![0u8; p_filesz as usize];
                if kfile.seek(SeekFrom::Start(p_offset)).and_then(|_| kfile.read_exact(&mut note)).is_ok() {
                    if let Some(entry) = find_pvh_entry_in_notes(&note) {
                        pvh_entry = Some(entry);
                    }
                }
            }
        }
    }

    let entry_paddr = pvh_entry.ok_or("vmlinux missing XEN_ELFNOTE_PHYS32_ENTRY (CONFIG_PVH=y)")?;
    if entry_paddr >= ram.len() as u64 {
        return Err(format!("PVH entry 0x{entry_paddr:x} lies outside guest RAM"));
    }

    // Write NUL-terminated kernel command line strictly inside low RAM.
    let cmd_bytes = cmdline.as_bytes();
    let max_cmd = (LOW_RAM_END - PVH_CMDLINE_ADDR) as usize;
    if cmd_bytes.len() + 1 > max_cmd {
        return Err("kernel cmdline exceeds low-RAM command-line region".into());
    }
    let cmd_off = PVH_CMDLINE_ADDR as usize;
    ram[cmd_off..cmd_off + cmd_bytes.len()].copy_from_slice(cmd_bytes);
    ram[cmd_off + cmd_bytes.len()] = 0;

    // Stream optional initramfs directly into guest RAM above kernel BSS.
    let mut nr_modules = 0u32;
    let mut modlist_paddr = 0u64;
    if let Some(rd_path) = initrd_path {
        let mut rfile = File::open(rd_path)
            .map_err(|e| format!("open initrd '{}': {e}", rd_path.display()))?;
        let rd_len = usize::try_from(
            rfile.metadata().map_err(|e| format!("stat initrd: {e}"))?.len(),
        )
        .map_err(|_| "initrd size overflow")?;
        let initrd_addr = (kernel_end.saturating_add(0x0010_0000) & !0xFFF).max(MIN_INITRD_ADDR);
        let dst = initrd_addr as usize;
        if dst.checked_add(rd_len).is_none_or(|e| e > ram.len()) {
            return Err("initramfs does not fit inside guest RAM".into());
        }
        rfile
            .read_exact(&mut ram[dst..dst + rd_len])
            .map_err(|e| format!("read initrd: {e}"))?;
        write_bytes(ram, PVH_MODLIST_ADDR, &encode_hvm_modlist(initrd_addr, rd_len as u64))?;
        nr_modules = 1;
        modlist_paddr = PVH_MODLIST_ADDR;
    }

    // Write standard 2-region E820 RAM map: [0..639 KiB] and [1 MiB..RAM_SIZE].
    let e0 = encode_hvm_memmap(0, LOW_RAM_END, XEN_HVM_MEMMAP_TYPE_RAM);
    let e1 = encode_hvm_memmap(
        HIGH_RAM_START,
        (ram.len() as u64).saturating_sub(HIGH_RAM_START),
        XEN_HVM_MEMMAP_TYPE_RAM,
    );
    write_bytes(ram, PVH_MEMMAP_ADDR, &e0)?;
    write_bytes(ram, PVH_MEMMAP_ADDR + 24, &e1)?;

    let start_info = encode_hvm_start_info(
        nr_modules,
        modlist_paddr,
        PVH_CMDLINE_ADDR,
        PVH_MEMMAP_ADDR,
        2,
    );
    write_bytes(ram, PVH_START_INFO_ADDR, &start_info)?;

    Ok(LoadedKernel {
        entry_paddr,
        start_info_paddr: PVH_START_INFO_ADDR,
    })
}

/// Minimal 16550A COM1 UART (`0x3F8..=0x3FF`) emulator for Linux `console=ttyS0`.
///
/// Tracks divisor-latch (`DLAB`), interrupt-enable (`IER`), loopback (`MCR`),
/// scratch register, and `THRE` interrupt delivery so Linux's standard 8250
/// serial driver streams console output reliably without stalling.
#[derive(Default)]
pub struct Uart16550 {
    ier: u8,
    lcr: u8,
    mcr: u8,
    scr: u8,
    dll: u8,
    dlm: u8,
    thre_irq: bool,
    /// Captured serial bytes (capped at `MAX_SERIAL_BYTES`).
    pub output: Vec<u8>,
}

impl Uart16550 {
    /// Handles a guest `OUT` write to UART register `offset` (`0..=7`).
    ///
    /// Args:
    ///   offset: Register index relative to COM1 base `0x3F8`.
    ///   val: Byte written by the guest.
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
                if self.output.len() < MAX_SERIAL_BYTES {
                    self.output.push(val);
                }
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
    ///
    /// Args:
    ///   offset: Register index relative to COM1 base `0x3F8`.
    ///
    /// Returns:
    ///   Register byte visible to the guest CPU.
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
            6 => {
                // Reflect MCR loopback bits into MSR so Linux 8250 autoconfig passes fast.
                if (self.mcr & 0x10) != 0 {
                    ((self.mcr & 0x02) << 3)
                        | ((self.mcr & 0x01) << 5)
                        | ((self.mcr & 0x04) << 4)
                        | ((self.mcr & 0x08) << 4)
                } else {
                    0xB0 // DCD | DSR | CTS
                }
            }
            7 => self.scr,
            _ => 0,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pvh_encodings_and_uart_registers_valid() {
        let si = encode_hvm_start_info(1, PVH_MODLIST_ADDR, PVH_CMDLINE_ADDR, PVH_MEMMAP_ADDR, 2);
        assert_eq!(si.len(), 56);
        assert_eq!(u32::from_le_bytes(si[0..4].try_into().unwrap()), XEN_HVM_START_MAGIC_VALUE);
        assert_eq!(encode_hvm_modlist(0x400_0000, 4096).len(), 32);
        assert_eq!(encode_hvm_memmap(0, LOW_RAM_END, XEN_HVM_MEMMAP_TYPE_RAM).len(), 24);

        let mut uart = Uart16550::default();
        assert_eq!(uart.read_reg(5), 0x60);
        assert!(!uart.write_reg(0, b'A'));
        assert!(uart.write_reg(1, 0x02));
        assert_eq!(uart.read_reg(2), 0xC2);
        assert_eq!(uart.read_reg(2), 0xC1);
        assert_eq!(uart.output, b"A");
    }
}
