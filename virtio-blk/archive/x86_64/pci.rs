// Archived from src/hw.rs: the virtio-pci modern transport and the x86
// bus-0 discovery (0xCF8/0xCFC config access, BAR assignment). Last built
// and tested in commit 9def814 (QEMU q35 and pc). Not compiled.

/// Register layout of one transport.
pub enum Regs {
    /// virtio-mmio v2: one register block.
    Mmio { base: u64 },
    /// virtio-pci modern: the common, notify and device-config structures
    /// that the device's vendor capabilities point at (virtio 1.2 §4.1.4).
    /// `notify` holds the resolved notify address of queues 0 and 1.
    Pci { common: u64, notify_base: u64, notify_mult: u64, notify: [u64; 2], device: u64 },
}

impl Regs {
    fn status(&self, bus: &mut Bus) -> u32 {
        match *self {
            Regs::Mmio { base } => bus.r32(base + 0x70),
            Regs::Pci { common, .. } => bus.r8(common + 0x14) as u32,
        }
    }

    fn set_status(&self, bus: &mut Bus, v: u32) {
        match *self {
            Regs::Mmio { base } => bus.w32(base + 0x70, v),
            Regs::Pci { common, .. } => bus.w8(common + 0x14, v as u8),
        }
    }

    fn device_features(&self, bus: &mut Bus, sel: u32) -> u32 {
        match *self {
            Regs::Mmio { base } => {
                bus.w32(base + 0x14, sel);
                bus.r32(base + 0x10)
            }
            Regs::Pci { common, .. } => {
                bus.w32(common, sel);
                bus.r32(common + 0x04)
            }
        }
    }

    fn driver_features(&self, bus: &mut Bus, sel: u32, v: u32) {
        match *self {
            Regs::Mmio { base } => {
                bus.w32(base + 0x24, sel);
                bus.w32(base + 0x20, v);
            }
            Regs::Pci { common, .. } => {
                bus.w32(common + 0x08, sel);
                bus.w32(common + 0x0c, v);
            }
        }
    }

    fn queue_max(&self, bus: &mut Bus, q: u16) -> u32 {
        match *self {
            Regs::Mmio { base } => {
                bus.w32(base + 0x30, q as u32);
                bus.r32(base + 0x34)
            }
            Regs::Pci { common, .. } => {
                bus.w16(common + 0x16, q);
                bus.r16(common + 0x18) as u32
            }
        }
    }

    fn setup_queue(&mut self, bus: &mut Bus, q: u16, size: u16, desc: u64, avail: u64, used: u64) {
        let w64 = |bus: &mut Bus, a: u64, v: u64| {
            bus.w32(a, v as u32);
            bus.w32(a + 4, (v >> 32) as u32);
        };
        match self {
            Regs::Mmio { base } => {
                let base = *base;
                bus.w32(base + 0x30, q as u32);
                bus.w32(base + 0x38, size as u32);
                w64(bus, base + 0x80, desc);
                w64(bus, base + 0x90, avail);
                w64(bus, base + 0xa0, used);
                bus.w32(base + 0x44, 1);
            }
            Regs::Pci { common, notify_base, notify_mult, notify, .. } => {
                let common = *common;
                bus.w16(common + 0x16, q);
                bus.w16(common + 0x18, size);
                w64(bus, common + 0x20, desc);
                w64(bus, common + 0x28, avail);
                w64(bus, common + 0x30, used);
                // This queue's notify address: base + queue_notify_off * multiplier.
                let off = bus.r16(common + 0x1e) as u64;
                notify[q as usize] = *notify_base + off * *notify_mult;
                bus.w16(common + 0x1c, 1);
            }
        }
    }

    fn notify(&self, bus: &mut Bus, q: u16) {
        match *self {
            Regs::Mmio { base } => bus.w32(base + 0x50, q as u32),
            Regs::Pci { notify, .. } => bus.w16(notify[q as usize], q),
        }
    }

    fn config8(&self, bus: &mut Bus, off: u64) -> u8 {
        match *self {
            Regs::Mmio { base } => bus.r8(base + 0x100 + off),
            Regs::Pci { device, .. } => bus.r8(device + off),
        }
    }

    fn config32(&self, bus: &mut Bus, off: u64) -> u32 {
        match *self {
            Regs::Mmio { base } => bus.r32(base + 0x100 + off),
            Regs::Pci { device, .. } => bus.r32(device + off),
        }
    }
}

/// virtio-pci discovery on x86 (legacy 0xCF8/0xCFC configuration access, which
/// both `pc` and `q35` provide). BARs firmware left unassigned are placed by
/// `assign_bars`.
#[cfg(all(target_arch = "x86_64", target_os = "none"))]
mod pci {
    use super::{Bus, Regs};

    fn cfg_addr(dev: u32, off: u32) -> u32 {
        0x8000_0000 | (dev << 11) | (off & 0xfc)
    }

    fn read32(dev: u32, off: u32) -> u32 {
        unsafe {
            core::arch::asm!("out dx, eax", in("dx") 0xcf8u16, in("eax") cfg_addr(dev, off), options(nomem, nostack));
            let v: u32;
            core::arch::asm!("in eax, dx", out("eax") v, in("dx") 0xcfcu16, options(nomem, nostack));
            v
        }
    }

    fn write32(dev: u32, off: u32, v: u32) {
        unsafe {
            core::arch::asm!("out dx, eax", in("dx") 0xcf8u16, in("eax") cfg_addr(dev, off), options(nomem, nostack));
            core::arch::asm!("out dx, eax", in("dx") 0xcfcu16, in("eax") v, options(nomem, nostack));
        }
    }

    fn bar(dev: u32, i: u32) -> u64 {
        let lo = read32(dev, 0x10 + 4 * i);
        assert!(lo & 1 == 0, "virtio-pci capability points at an I/O BAR");
        let mut a = (lo & !0xf) as u64;
        if (lo >> 1) & 3 == 2 {
            a |= (read32(dev, 0x14 + 4 * i) as u64) << 32;
        }
        a
    }

    /// Window for BARs that firmware left unassigned (QEMU's PVH boot path
    /// does not run PCI enumeration). Inside the 32-bit PCI hole of both `pc`
    /// and `q35`.
    const BAR_WINDOW: (u64, u64) = (0xe000_0000, 0xf000_0000);

    /// Size every unassigned memory BAR of `dev` and place it in the window.
    fn assign_bars(dev: u32) {
        let mut next = BAR_WINDOW.0;
        let mut i = 0;
        while i < 6 {
            let off = 0x10 + 4 * i;
            let lo = read32(dev, off);
            let is64 = lo & 1 == 0 && (lo >> 1) & 3 == 2;
            if lo & 1 == 0 && bar(dev, i) == 0 {
                write32(dev, off, 0xffff_ffff);
                let mut mask = (read32(dev, off) & !0xf) as u64;
                if is64 {
                    write32(dev, off + 4, 0xffff_ffff);
                    mask |= (read32(dev, off + 4) as u64) << 32;
                } else if mask != 0 {
                    mask |= 0xffff_ffff_0000_0000;
                }
                // A BAR that reads back all zero is not implemented.
                let size = (!mask).wrapping_add(1);
                if mask != 0 {
                    let a = (next + size - 1) & !(size - 1);
                    assert!(a + size <= BAR_WINDOW.1, "virtio-pci BARs do not fit the window");
                    write32(dev, off, a as u32 | (lo & 0xf));
                    if is64 {
                        write32(dev, off + 4, (a >> 32) as u32);
                    }
                    next = a + size;
                } else {
                    write32(dev, off, lo);
                }
            }
            i += if is64 { 2 } else { 1 };
        }
    }

    /// Bus 0 only: enough for QEMU's `pc` and `q35` machines.
    /// `device_id` is the virtio device type (1 = net, 2 = block).
    pub fn find(_bus: &mut Bus, device_id: u32) -> Option<Regs> {
        for dev in 0..32 {
            let id = read32(dev, 0);
            // 0x1af4:(0x1040 + type) is a modern (non-transitional) virtio device.
            if id != ((0x1040 + device_id) << 16) | 0x1af4 {
                continue;
            }
            // Decoding off while BARs are sized, then memory decoding and bus
            // mastering (DMA) on.
            let cmd = read32(dev, 0x04);
            write32(dev, 0x04, cmd & !0x7);
            assign_bars(dev);
            write32(dev, 0x04, cmd | 0x6);
            let (mut common, mut notify, mut device) = (None, None, None);
            let mut cap = read32(dev, 0x34) & 0xfc;
            while cap != 0 {
                let w0 = read32(dev, cap);
                if w0 & 0xff == 0x09 {
                    // virtio_pci_cap: cfg_type, bar, offset
                    let cfg_type = (w0 >> 24) & 0xff;
                    let b = read32(dev, cap + 4) & 0xff;
                    let addr = bar(dev, b) + read32(dev, cap + 8) as u64;
                    match cfg_type {
                        1 => common = Some(addr),
                        2 => notify = Some((addr, read32(dev, cap + 16))),
                        4 => device = Some(addr),
                        _ => {}
                    }
                }
                cap = (w0 >> 8) & 0xfc;
            }
            let (common, (notify_base, mult), device) = (common?, notify?, device?);
            // Per-queue notify addresses are resolved in `setup_queue`.
            return Some(Regs::Pci { common, notify_base, notify_mult: mult as u64, notify: [0; 2], device });
        }
        None
    }
}

