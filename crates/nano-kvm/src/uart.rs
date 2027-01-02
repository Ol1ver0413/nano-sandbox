//! Chapter K3a: Minimal 16550A COM1 UART (`0x3F8..=0x3FF`).
//!
//! Emulates just enough of the PC 16550A serial controller for Linux's `8250`
//! driver (`console=ttyS0`) to program its divisor latch, pass loopback
//! autoconfig, and stream console output via `THRE` interrupts on `IRQ 4`.

#![cfg_attr(not(all(target_os = "linux", target_arch = "x86_64")), allow(dead_code))]

/// Maximum serial output bytes retained in memory (4 MiB cap prevents VMM OOM).
pub const MAX_SERIAL_BYTES: usize = 4 * 1024 * 1024;

// 16550A register offsets relative to COM1 base `0x3F8`.
const REG_THR_RBR_DLL: u16 = 0; // Transmit Holding / Receive Buffer / Divisor Latch Low
const REG_IER_DLM: u16 = 1;     // Interrupt Enable / Divisor Latch High
const REG_IIR_FCR: u16 = 2;     // Interrupt Identification (R) / FIFO Control (W)
const REG_LCR: u16 = 3;         // Line Control Register
const REG_MCR: u16 = 4;         // Modem Control Register
const REG_LSR: u16 = 5;         // Line Status Register
const REG_MSR: u16 = 6;         // Modem Status Register
const REG_SCR: u16 = 7;         // Scratch Register

// Key 16550A register bit masks.
const LCR_DLAB: u8 = 0x80;      // Divisor Latch Access Bit
const IER_THRE: u8 = 0x02;      // Transmitter Holding Register Empty interrupt enable
const IIR_FIFO_THRE: u8 = 0xC2; // FIFO enabled + THRE interrupt pending
const IIR_FIFO_NONE: u8 = 0xC1; // FIFO enabled + no interrupt pending
const LSR_TX_EMPTY: u8 = 0x60;  // THRE | TEMT (transmitter empty & ready)
const MCR_LOOPBACK: u8 = 0x10;  // Local loopback test mode
const MSR_READY: u8 = 0xB0;     // DCD | DSR | CTS asserted

/// Minimal 16550A COM1 UART (`0x3F8..=0x3FF`) emulator for Linux `console=ttyS0`.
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
    /// Exports the 7 internal UART register bytes for VM snapshot serialization.
    pub fn snapshot_regs(&self) -> [u8; 7] {
        [self.ier, self.lcr, self.mcr, self.scr, self.dll, self.dlm, u8::from(self.thre_irq)]
    }

    /// Reconstructs a `Uart16550` with restored register state and a fresh output buffer.
    pub fn from_snapshot_regs(r: [u8; 7]) -> Self {
        Self {
            ier: r[0],
            lcr: r[1],
            mcr: r[2],
            scr: r[3],
            dll: r[4],
            dlm: r[5],
            thre_irq: r[6] != 0,
            output: Vec::new(),
        }
    }

    /// Handles a guest `OUT` write to UART register `offset` (`0..=7`).
    ///
    /// Returns `true` if the VMM should pulse COM1 `IRQ 4` via `KVM_IRQ_LINE`.
    pub fn write_reg(&mut self, offset: u16, val: u8) -> bool {
        let dlab = (self.lcr & LCR_DLAB) != 0;
        match offset {
            REG_THR_RBR_DLL if dlab => { self.dll = val; false }
            REG_THR_RBR_DLL => {
                if self.output.len() < MAX_SERIAL_BYTES {
                    self.output.push(val);
                }
                self.thre_irq = true;
                (self.ier & IER_THRE) != 0
            }
            REG_IER_DLM if dlab => { self.dlm = val; false }
            REG_IER_DLM => {
                let prev = self.ier;
                self.ier = val & 0x0F;
                if (prev & IER_THRE) == 0 && (self.ier & IER_THRE) != 0 {
                    self.thre_irq = true;
                    return true;
                }
                false
            }
            REG_IIR_FCR => false, // FCR (FIFO control)
            REG_LCR => { self.lcr = val; false }
            REG_MCR => { self.mcr = val; false }
            REG_SCR => { self.scr = val; false }
            _ => false,
        }
    }

    /// Handles a guest `IN` read from UART register `offset` (`0..=7`).
    pub fn read_reg(&mut self, offset: u16) -> u8 {
        let dlab = (self.lcr & LCR_DLAB) != 0;
        match offset {
            REG_THR_RBR_DLL if dlab => self.dll,
            REG_THR_RBR_DLL => 0,
            REG_IER_DLM if dlab => self.dlm,
            REG_IER_DLM => self.ier,
            REG_IIR_FCR => {
                if self.thre_irq && (self.ier & IER_THRE) != 0 {
                    self.thre_irq = false;
                    IIR_FIFO_THRE
                } else {
                    IIR_FIFO_NONE
                }
            }
            REG_LCR => self.lcr,
            REG_MCR => self.mcr,
            REG_LSR => LSR_TX_EMPTY,
            REG_MSR => {
                // Reflect MCR loopback bits into MSR so Linux 8250 autoconfig passes fast.
                if (self.mcr & MCR_LOOPBACK) != 0 {
                    ((self.mcr & 0x02) << 3)
                        | ((self.mcr & 0x01) << 5)
                        | ((self.mcr & 0x04) << 4)
                        | ((self.mcr & 0x08) << 4)
                } else {
                    MSR_READY
                }
            }
            REG_SCR => self.scr,
            _ => 0,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uart_tx_and_thre_interrupt_lifecycle() {
        let mut uart = Uart16550::default();
        assert_eq!(uart.read_reg(REG_LSR), LSR_TX_EMPTY);
        assert!(!uart.write_reg(REG_THR_RBR_DLL, b'A'));
        assert!(uart.write_reg(REG_IER_DLM, IER_THRE));
        assert_eq!(uart.read_reg(REG_IIR_FCR), IIR_FIFO_THRE);
        assert_eq!(uart.read_reg(REG_IIR_FCR), IIR_FIFO_NONE);
        assert_eq!(uart.output, b"A");
    }

    #[test]
    fn uart_dlab_scratch_and_loopback_registers() {
        let mut uart = Uart16550::default();
        uart.write_reg(REG_LCR, LCR_DLAB | 0x03);
        assert!(!uart.write_reg(REG_THR_RBR_DLL, 0x01));
        assert!(!uart.write_reg(REG_IER_DLM, 0x00));
        assert_eq!(uart.read_reg(REG_THR_RBR_DLL), 0x01);
        assert_eq!(uart.read_reg(REG_IER_DLM), 0x00);
        assert!(uart.output.is_empty());

        uart.write_reg(REG_SCR, 0x5A);
        assert_eq!(uart.read_reg(REG_SCR), 0x5A);
        assert_eq!(uart.read_reg(REG_MSR), MSR_READY);
        uart.write_reg(REG_MCR, MCR_LOOPBACK | 0x0F);
        assert_eq!(uart.read_reg(REG_MSR), 0xF0);

        let snap = uart.snapshot_regs();
        let mut restored = Uart16550::from_snapshot_regs(snap);
        assert_eq!(restored.snapshot_regs(), snap);
        assert!(restored.output.is_empty());
        assert_eq!(restored.read_reg(REG_SCR), 0x5A);
    }
}
