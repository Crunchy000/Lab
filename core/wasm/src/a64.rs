//! A small A64 (AArch64) interpreter for EL0 integer code. TRUSTED,
//! unverified: in the browser it plays the part of the CPU, so it stands
//! where the hardware stands in the aarch64 guest.
//!
//! Every instruction fetch, load and store goes through `Mem`, which the
//! machine implements by walking the level-3 descriptors the verified page
//! map (`mmu.rs`) built: the same descriptors the hardware MMU walks on the
//! Pi or under QEMU. A system call (`svc`) or a fault returns to the core,
//! like an exception to EL1.
//!
//! Covered: the base integer instruction set that compiled Rust and C use
//! (data processing, loads and stores of every addressing form, pairs,
//! branches, conditional select and compare, multiply and divide, bitfield
//! and logical immediates, exclusives as plain accesses on one CPU),
//! `mrs`/`msr` of TPIDR_EL0, NZCV, FPCR, FPSR and CNTVCT_EL0. Not covered:
//! floating point and AdvSIMD (the app is built soft-float), LSE atomics,
//! crypto, SVE. Anything else is `Exit::Illegal`.

pub struct Cpu {
    pub x: [u64; 31],
    pub sp: u64,
    pub pc: u64,
    /// N, Z, C, V in bits 31..28, as `mrs nzcv` reads them.
    pub nzcv: u32,
    pub tpidr: u64,
    pub fpcr: u64,
    pub fpsr: u64,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Exit {
    /// The instruction budget is used up (a timer tick).
    Budget,
    /// `svc`: number in x8, arguments in x0..x5, pc already past it.
    Syscall,
    /// A fetch, load or store the page tables refuse; pc at the instruction.
    Fault { addr: u64, write: bool, exec: bool },
    /// An encoding this interpreter does not run; pc at it.
    Illegal(u32),
    /// `brk`; pc at it.
    Breakpoint,
    /// pc not 4-byte aligned.
    Misaligned,
}

/// The CPU's view of memory: a translated access, or `None` for a fault.
pub trait Mem {
    fn fetch(&mut self, va: u64) -> Option<u32>;
    fn load(&mut self, va: u64, size: usize) -> Option<u64>;
    fn store(&mut self, va: u64, size: usize, v: u64) -> Option<()>;
    /// The virtual counter (CNTVCT_EL0), in ticks of `CNTFRQ`.
    fn counter(&mut self) -> u64;
}

pub const CNTFRQ: u64 = 1_000_000;

impl Cpu {
    pub fn new(pc: u64, sp: u64) -> Cpu {
        Cpu { x: [0; 31], sp, pc, nzcv: 0, tpidr: 0, fpcr: 0, fpsr: 0 }
    }

    /// Register `r` as an operand, with 31 = XZR.
    #[inline]
    fn r(&self, r: u32) -> u64 {
        if r == 31 { 0 } else { self.x[r as usize] }
    }
    /// Register `r` as an operand, with 31 = SP.
    #[inline]
    fn rsp(&self, r: u32) -> u64 {
        if r == 31 { self.sp } else { self.x[r as usize] }
    }
    #[inline]
    fn w(&mut self, r: u32, v: u64) {
        if r != 31 {
            self.x[r as usize] = v;
        }
    }
    #[inline]
    fn wsp(&mut self, r: u32, v: u64) {
        if r == 31 { self.sp = v } else { self.x[r as usize] = v }
    }

    fn cond(&self, c: u32) -> bool {
        let n = self.nzcv >> 31 & 1 == 1;
        let z = self.nzcv >> 30 & 1 == 1;
        let cf = self.nzcv >> 29 & 1 == 1;
        let v = self.nzcv >> 28 & 1 == 1;
        let r = match c >> 1 {
            0 => z,
            1 => cf,
            2 => n,
            3 => v,
            4 => cf && !z,
            5 => n == v,
            6 => n == v && !z,
            _ => true,
        };
        if c & 1 == 1 && c != 15 { !r } else { r }
    }

    /// `a + b + carry` at 32 or 64 bits, with the flags it would set.
    fn add_with_carry(a: u64, b: u64, carry: u64, sf: bool) -> (u64, u32) {
        if sf {
            let (s1, c1) = a.overflowing_add(b);
            let (s, c2) = s1.overflowing_add(carry);
            let c = c1 || c2;
            let v = ((a ^ s) & (b ^ s)) >> 63 & 1 == 1;
            (s, flags(s >> 63 & 1 == 1, s == 0, c, v))
        } else {
            let (a, b) = (a & 0xffff_ffff, b & 0xffff_ffff);
            let full = a + b + carry;
            let s = full & 0xffff_ffff;
            let c = full >> 32 != 0;
            let v = ((a ^ s) & (b ^ s)) >> 31 & 1 == 1;
            (s, flags(s >> 31 & 1 == 1, s == 0, c, v))
        }
    }

    /// Run up to `budget` instructions.
    pub fn run(&mut self, m: &mut dyn Mem, budget: u64) -> Exit {
        for _ in 0..budget {
            if self.pc & 3 != 0 {
                return Exit::Misaligned;
            }
            let Some(insn) = m.fetch(self.pc) else {
                return Exit::Fault { addr: self.pc, write: false, exec: true };
            };
            match self.step(m, insn) {
                Ok(()) => {}
                Err(e) => return e,
            }
        }
        Exit::Budget
    }

    fn step(&mut self, m: &mut dyn Mem, i: u32) -> Result<(), Exit> {
        let pc = self.pc;
        let mut next = pc.wrapping_add(4);
        let op0 = i >> 25 & 0xf;
        match op0 {
            0b1000 | 0b1001 => self.dp_imm(i, pc)?,
            0b1010 | 0b1011 => {
                if let Some(t) = self.branch(m, i, pc)? {
                    next = t;
                }
            }
            0b0100 | 0b0110 | 0b1100 | 0b1110 => self.ldst(m, i, pc)?,
            0b0101 | 0b1101 => self.dp_reg(i)?,
            _ => return Err(Exit::Illegal(i)),
        }
        self.pc = next;
        Ok(())
    }

    // ------------------------------------------------ data processing (imm)

    fn dp_imm(&mut self, i: u32, pc: u64) -> Result<(), Exit> {
        let sf = i >> 31 == 1;
        let rd = i & 31;
        let rn = i >> 5 & 31;
        match i >> 23 & 7 {
            0b000 | 0b001 => {
                // adr / adrp
                let lo = (i >> 29 & 3) as u64;
                let hi = sext((i >> 5 & 0x7ffff) as u64, 19);
                let imm = (hi << 2) | lo;
                let v = if i >> 31 == 1 {
                    (pc & !0xfff).wrapping_add(sext(imm, 21) << 12)
                } else {
                    pc.wrapping_add(sext(imm, 21))
                };
                self.w(rd, v);
            }
            0b010 => {
                // add/sub immediate
                let sh = i >> 22 & 1;
                let imm = ((i >> 10 & 0xfff) as u64) << (12 * sh);
                let sub = i >> 30 & 1 == 1;
                let s = i >> 29 & 1 == 1;
                let a = self.rsp(rn);
                let b = if sub { !imm } else { imm };
                let (r, f) = Cpu::add_with_carry(a, b, sub as u64, sf);
                let r = trunc(r, sf);
                if s {
                    self.nzcv = f;
                    self.w(rd, r);
                } else {
                    self.wsp(rd, r);
                }
            }
            0b100 => {
                // logical immediate
                let n = i >> 22 & 1;
                let Some(imm) = decode_bitmask(n, i >> 16 & 63, i >> 10 & 63, sf) else {
                    return Err(Exit::Illegal(i));
                };
                let a = self.r(rn);
                let opc = i >> 29 & 3;
                let r = trunc(match opc {
                    0 | 3 => a & imm,
                    1 => a | imm,
                    _ => a ^ imm,
                }, sf);
                if opc == 3 {
                    self.nzcv = nz(r, sf);
                    self.w(rd, r);
                } else {
                    self.wsp(rd, r);
                }
            }
            0b101 => {
                // move wide
                let hw = i >> 21 & 3;
                let imm = ((i >> 5 & 0xffff) as u64) << (16 * hw);
                let v = match i >> 29 & 3 {
                    0 => !imm,
                    2 => imm,
                    3 => (self.r(rd) & !(0xffffu64 << (16 * hw))) | imm,
                    _ => return Err(Exit::Illegal(i)),
                };
                self.w(rd, trunc(v, sf));
            }
            0b110 => {
                // bitfield: sbfm, bfm, ubfm
                let opc = i >> 29 & 3;
                let immr = i >> 16 & 63;
                let imms = i >> 10 & 63;
                let size = if sf { 64 } else { 32 };
                let src = self.r(rn);
                let dst = self.r(rd);
                let (wmask, tmask) = bitfield_masks(immr, imms, size);
                let rot = ror(src, immr, size);
                let bot = (dst & !wmask) | (rot & wmask);
                let r = match opc {
                    0 => {
                        // sbfm: sign bit of the field is src<imms>
                        let top = if src >> imms & 1 == 1 { ones(size) } else { 0 };
                        (top & !tmask) | ((rot & wmask) & tmask)
                    }
                    1 => (dst & !tmask) | (bot & tmask),
                    2 => (rot & wmask) & tmask,
                    _ => return Err(Exit::Illegal(i)),
                };
                self.w(rd, trunc(r, sf));
            }
            0b111 => {
                // extr
                let rm = i >> 16 & 31;
                let lsb = i >> 10 & 63;
                let size = if sf { 64 } else { 32 };
                let hi = self.r(rn);
                let lo = self.r(rm);
                let r = if lsb == 0 {
                    lo
                } else if sf {
                    (lo >> lsb) | (hi << (64 - lsb))
                } else {
                    ((lo & 0xffff_ffff) >> lsb) | (hi << (size - lsb))
                };
                self.w(rd, trunc(r, sf));
            }
            _ => return Err(Exit::Illegal(i)),
        }
        Ok(())
    }

    // -------------------------------------------------------------- branch

    fn branch(&mut self, m: &mut dyn Mem, i: u32, pc: u64) -> Result<Option<u64>, Exit> {
        if i >> 26 & 0x1f == 0b00101 {
            // b / bl
            let t = pc.wrapping_add(sext((i & 0x3ff_ffff) as u64, 26) << 2);
            if i >> 31 == 1 {
                self.x[30] = pc + 4;
            }
            return Ok(Some(t));
        }
        if i >> 25 == 0b0101010 {
            // b.cond
            let t = pc.wrapping_add(sext((i >> 5 & 0x7ffff) as u64, 19) << 2);
            return Ok(if self.cond(i & 15) { Some(t) } else { None });
        }
        if i >> 25 & 0x3f == 0b011010 {
            // cbz / cbnz
            let sf = i >> 31 == 1;
            let v = trunc(self.r(i & 31), sf);
            let t = pc.wrapping_add(sext((i >> 5 & 0x7ffff) as u64, 19) << 2);
            let nz = i >> 24 & 1 == 1;
            return Ok(if (v != 0) == nz { Some(t) } else { None });
        }
        if i >> 25 & 0x3f == 0b011011 {
            // tbz / tbnz
            let bit = (i >> 31) << 5 | (i >> 19 & 31);
            let v = self.r(i & 31) >> bit & 1;
            let t = pc.wrapping_add(sext((i >> 5 & 0x3fff) as u64, 14) << 2);
            let nz = i >> 24 & 1 == 1;
            return Ok(if (v != 0) == nz { Some(t) } else { None });
        }
        if i & 0xffe0_001f == 0xd400_0001 {
            self.pc = pc + 4;
            return Err(Exit::Syscall);
        }
        if i & 0xffe0_001f == 0xd420_0000 {
            return Err(Exit::Breakpoint);
        }
        if i & 0xffff_f01f == 0xd503_201f {
            return Ok(None); // hint space: nop, yield, bti, pac*
        }
        if matches!(i & 0xffff_f0ff, 0xd503_305f | 0xd503_309f | 0xd503_30bf | 0xd503_30df) {
            return Ok(None); // clrex, dsb, dmb, isb
        }
        if i & 0xfff0_0000 == 0xd530_0000 || i & 0xfff0_0000 == 0xd510_0000 {
            // mrs / msr (register)
            let read = i >> 21 & 1 == 1;
            let sysreg = i >> 5 & 0x7fff;
            let rt = i & 31;
            const NZCV: u32 = 0x5a10; // op0=3 op1=3 CRn=4 CRm=2 op2=0
            const FPCR: u32 = 0x5a20;
            const FPSR: u32 = 0x5a21;
            const TPIDR_EL0: u32 = 0x5e82;
            const CNTVCT_EL0: u32 = 0x5f02;
            const CNTFRQ_EL0: u32 = 0x5f00;
            const CTR_EL0: u32 = 0x5801;
            const DCZID_EL0: u32 = 0x5807;
            if read {
                let v = match sysreg {
                    NZCV => self.nzcv as u64,
                    FPCR => self.fpcr,
                    FPSR => self.fpsr,
                    TPIDR_EL0 => self.tpidr,
                    CNTVCT_EL0 => m.counter(),
                    CNTFRQ_EL0 => CNTFRQ,
                    CTR_EL0 => 0x8444_c004,
                    DCZID_EL0 => 0x10, // DC ZVA prohibited
                    _ => return Err(Exit::Illegal(i)),
                };
                self.w(rt, v);
            } else {
                let v = self.r(rt);
                match sysreg {
                    NZCV => self.nzcv = (v as u32) & 0xf000_0000,
                    FPCR => self.fpcr = v,
                    FPSR => self.fpsr = v,
                    TPIDR_EL0 => self.tpidr = v,
                    _ => return Err(Exit::Illegal(i)),
                }
            }
            return Ok(None);
        }
        if i & 0xfe1f_fc1f == 0xd61f_0000 && i >> 21 & 0xf <= 2 {
            // br, blr, ret
            let t = self.r(i >> 5 & 31);
            match i >> 21 & 3 {
                0 | 2 => {}
                1 => self.x[30] = pc + 4,
                _ => return Err(Exit::Illegal(i)),
            }
            return Ok(Some(t));
        }
        Err(Exit::Illegal(i))
    }

    // ------------------------------------------------------ loads, stores

    fn ldst(&mut self, m: &mut dyn Mem, i: u32, pc: u64) -> Result<(), Exit> {
        let rt = i & 31;
        let rn = i >> 5 & 31;
        // Vector (FP/SIMD) loads and stores are not supported.
        if i >> 26 & 1 == 1 {
            return Err(Exit::Illegal(i));
        }
        let fault = |addr: u64, write: bool| Exit::Fault { addr, write, exec: false };
        // Load register (literal).
        if i & 0x3b00_0000 == 0x1800_0000 {
            let addr = pc.wrapping_add(sext((i >> 5 & 0x7ffff) as u64, 19) << 2);
            let opc = i >> 30;
            let (size, signed) = match opc {
                0 => (4, false),
                1 => (8, false),
                2 => (4, true),
                _ => return Ok(()), // prfm
            };
            let v = m.load(addr, size).ok_or(fault(addr, false))?;
            self.w(rt, if signed { sext(v, 32) } else { v });
            return Ok(());
        }
        // Load/store exclusive and ordered (one CPU: plain accesses).
        if i & 0x3f00_0000 == 0x0800_0000 {
            let size = 1usize << (i >> 30);
            let load = i >> 22 & 1 == 1;
            let pair = i >> 21 & 1 == 1;
            let o2 = i >> 23 & 1 == 1; // ordered (ldar/stlr) when set
            let rs = i >> 16 & 31;
            let rt2 = i >> 10 & 31;
            let addr = self.rsp(rn);
            if load {
                let v = m.load(addr, size).ok_or(fault(addr, false))?;
                self.w(rt, v);
                if pair {
                    let v2 = m.load(addr + size as u64, size).ok_or(fault(addr, false))?;
                    self.w(rt2, v2);
                }
            } else {
                m.store(addr, size, self.r(rt)).ok_or(fault(addr, true))?;
                if pair {
                    m.store(addr + size as u64, size, self.r(rt2)).ok_or(fault(addr, true))?;
                }
                if !o2 {
                    self.w(rs, 0); // stxr: always succeeds
                }
            }
            return Ok(());
        }
        // Load/store pair.
        if i & 0x3a00_0000 == 0x2800_0000 {
            let opc = i >> 30;
            let load = i >> 22 & 1 == 1;
            let mode = i >> 23 & 3; // 0 no-alloc, 1 post, 2 offset, 3 pre
            let (size, signed) = match opc {
                0 => (4usize, false),
                1 => (4, true),
                2 => (8, false),
                _ => return Err(Exit::Illegal(i)),
            };
            let rt2 = i >> 10 & 31;
            let off = sext((i >> 15 & 0x7f) as u64, 7).wrapping_mul(size as u64);
            let base = self.rsp(rn);
            let addr = if mode == 1 { base } else { base.wrapping_add(off) };
            let a2 = addr.wrapping_add(size as u64);
            if load {
                let v1 = m.load(addr, size).ok_or(fault(addr, false))?;
                let v2 = m.load(a2, size).ok_or(fault(a2, false))?;
                let fix = |v: u64| if signed { sext(v, 32) } else { v };
                self.w(rt, fix(v1));
                self.w(rt2, fix(v2));
            } else {
                let (v1, v2) = (self.r(rt), self.r(rt2));
                m.store(addr, size, v1).ok_or(fault(addr, true))?;
                m.store(a2, size, v2).ok_or(fault(a2, true))?;
            }
            if mode == 1 || mode == 3 {
                self.wsp(rn, base.wrapping_add(off));
            }
            return Ok(());
        }
        // Load/store register: unsigned offset, unscaled, pre/post-index,
        // register offset.
        if i & 0x3a00_0000 == 0x3800_0000 {
            let size_log = i >> 30;
            let size = 1usize << size_log;
            let opc = i >> 22 & 3;
            let base = self.rsp(rn);
            let (addr, wb) = if i >> 24 & 1 == 1 {
                // unsigned offset
                (base.wrapping_add(((i >> 10 & 0xfff) as u64) << size_log), None)
            } else if i >> 21 & 1 == 0 {
                let imm9 = sext((i >> 12 & 0x1ff) as u64, 9);
                match i >> 10 & 3 {
                    0 => (base.wrapping_add(imm9), None),             // unscaled
                    1 => (base, Some(base.wrapping_add(imm9))),       // post-index
                    3 => {
                        let a = base.wrapping_add(imm9);              // pre-index
                        (a, Some(a))
                    }
                    _ => return Err(Exit::Illegal(i)),                // unprivileged
                }
            } else if i >> 10 & 3 == 2 {
                // register offset
                let rm = i >> 16 & 31;
                let option = i >> 13 & 7;
                let s = i >> 12 & 1;
                let off = extend(self.r(rm), option) << (if s == 1 { size_log } else { 0 });
                (base.wrapping_add(off), None)
            } else {
                return Err(Exit::Illegal(i)); // atomic memory ops (LSE)
            };
            match opc {
                0 => {
                    m.store(addr, size, self.r(rt)).ok_or(fault(addr, true))?;
                }
                1 => {
                    let v = m.load(addr, size).ok_or(fault(addr, false))?;
                    self.w(rt, v);
                }
                _ => {
                    if size_log == 3 {
                        return Ok(()); // prfm
                    }
                    if size_log == 2 && opc == 3 {
                        return Err(Exit::Illegal(i));
                    }
                    let v = m.load(addr, size).ok_or(fault(addr, false))?;
                    let v = sext(v, 8 * size as u32);
                    self.w(rt, if opc == 3 { v & 0xffff_ffff } else { v });
                }
            }
            if let Some(a) = wb {
                self.wsp(rn, a);
            }
            return Ok(());
        }
        Err(Exit::Illegal(i))
    }

    // ------------------------------------------------ data processing (reg)

    fn dp_reg(&mut self, i: u32) -> Result<(), Exit> {
        let sf = i >> 31 == 1;
        let rd = i & 31;
        let rn = i >> 5 & 31;
        let rm = i >> 16 & 31;
        let size = if sf { 64 } else { 32 };
        if i >> 24 & 0x1f == 0b01010 {
            // logical (shifted register)
            let sh = i >> 22 & 3;
            let amt = i >> 10 & 63;
            let mut b = shift(self.r(rm), sh, amt, size);
            if i >> 21 & 1 == 1 {
                b = !b;
            }
            let a = self.r(rn);
            let opc = i >> 29 & 3;
            let r = trunc(match opc {
                0 | 3 => a & b,
                1 => a | b,
                _ => a ^ b,
            }, sf);
            if opc == 3 {
                self.nzcv = nz(r, sf);
            }
            self.w(rd, r);
            return Ok(());
        }
        if i >> 24 & 0x1f == 0b01011 {
            // add/sub (shifted or extended register)
            let sub = i >> 30 & 1 == 1;
            let s = i >> 29 & 1 == 1;
            let (a, b, to_sp) = if i >> 21 & 1 == 0 {
                let sh = i >> 22 & 3;
                (self.r(rn), shift(self.r(rm), sh, i >> 10 & 63, size), false)
            } else {
                let option = i >> 13 & 7;
                let amt = i >> 10 & 7;
                (self.rsp(rn), extend(self.r(rm), option) << amt, !s)
            };
            let b = if sub { !b } else { b };
            let (r, f) = Cpu::add_with_carry(a, b, sub as u64, sf);
            let r = trunc(r, sf);
            if s {
                self.nzcv = f;
            }
            if to_sp { self.wsp(rd, r) } else { self.w(rd, r) }
            return Ok(());
        }
        match i >> 21 & 0xff {
            0b1101_0000 => {
                // adc, adcs, sbc, sbcs
                let sub = i >> 30 & 1 == 1;
                let s = i >> 29 & 1 == 1;
                let b = if sub { !self.r(rm) } else { self.r(rm) };
                let c = (self.nzcv >> 29 & 1) as u64;
                let (r, f) = Cpu::add_with_carry(self.r(rn), b, c, sf);
                if s {
                    self.nzcv = f;
                }
                self.w(rd, trunc(r, sf));
            }
            0b1101_0010 => {
                // ccmn, ccmp (register or immediate)
                let sub = i >> 30 & 1 == 1;
                let b = if i >> 11 & 1 == 1 { rm as u64 } else { self.r(rm) };
                if self.cond(i >> 12 & 15) {
                    let b = if sub { !b } else { b };
                    let (_, f) = Cpu::add_with_carry(self.r(rn), b, sub as u64, sf);
                    self.nzcv = f;
                } else {
                    self.nzcv = (i & 15) << 28;
                }
            }
            0b1101_0100 => {
                // csel, csinc, csinv, csneg
                let op = i >> 30 & 1;
                let o2 = i >> 10 & 3;
                let r = if self.cond(i >> 12 & 15) {
                    self.r(rn)
                } else {
                    let b = self.r(rm);
                    match (op, o2) {
                        (0, 0) => b,
                        (0, 1) => b.wrapping_add(1),
                        (1, 0) => !b,
                        (1, 1) => b.wrapping_neg(),
                        _ => return Err(Exit::Illegal(i)),
                    }
                };
                self.w(rd, trunc(r, sf));
            }
            0b1101_0110 => {
                let a = self.r(rn);
                if i >> 30 & 1 == 1 {
                    // one source
                    let r = match i >> 10 & 63 {
                        0 => {
                            if sf { a.reverse_bits() } else { ((a as u32).reverse_bits()) as u64 }
                        }
                        1 => {
                            // rev16
                            let mut r = 0u64;
                            for k in 0..(size / 16) {
                                let h = (a >> (16 * k)) as u16;
                                r |= (h.swap_bytes() as u64) << (16 * k);
                            }
                            r
                        }
                        2 => {
                            if sf {
                                (a as u32).swap_bytes() as u64 | (((a >> 32) as u32).swap_bytes() as u64) << 32
                            } else {
                                (a as u32).swap_bytes() as u64
                            }
                        }
                        3 if sf => a.swap_bytes(),
                        4 => if sf { a.leading_zeros() as u64 } else { (a as u32).leading_zeros() as u64 },
                        5 => {
                            if sf {
                                ((a as i64) ^ ((a as i64) >> 1)).leading_zeros() as u64 - 1
                            } else {
                                (((a as i32) ^ ((a as i32) >> 1)).leading_zeros() as u64) - 1
                            }
                        }
                        _ => return Err(Exit::Illegal(i)),
                    };
                    self.w(rd, trunc(r, sf));
                } else {
                    // two source
                    let b = self.r(rm);
                    let r = match i >> 10 & 63 {
                        2 => {
                            // udiv
                            let (a, b) = (trunc(a, sf), trunc(b, sf));
                            if b == 0 { 0 } else { a / b }
                        }
                        3 => {
                            // sdiv
                            if sf {
                                let (a, b) = (a as i64, b as i64);
                                if b == 0 { 0 } else { a.wrapping_div(b) as u64 }
                            } else {
                                let (a, b) = (a as i32, b as i32);
                                if b == 0 { 0 } else { a.wrapping_div(b) as u32 as u64 }
                            }
                        }
                        8 => shift(a, 0, (b % size as u64) as u32, size),
                        9 => shift(a, 1, (b % size as u64) as u32, size),
                        10 => shift(a, 2, (b % size as u64) as u32, size),
                        11 => shift(a, 3, (b % size as u64) as u32, size),
                        _ => return Err(Exit::Illegal(i)),
                    };
                    self.w(rd, trunc(r, sf));
                }
            }
            0b1101_1000..=0b1101_1111 => {
                // three source: madd, msub, smaddl, smsubl, smulh, umaddl, umsubl, umulh
                let op31 = i >> 21 & 7;
                let o0 = i >> 15 & 1;
                let ra = i >> 10 & 31;
                let (a, b, c) = (self.r(rn), self.r(rm), self.r(ra));
                let r = match (op31, o0) {
                    (0, 0) => c.wrapping_add(a.wrapping_mul(b)),
                    (0, 1) => c.wrapping_sub(a.wrapping_mul(b)),
                    (1, 0) => c.wrapping_add((a as i32 as i64 as u64).wrapping_mul(b as i32 as i64 as u64)),
                    (1, 1) => c.wrapping_sub((a as i32 as i64 as u64).wrapping_mul(b as i32 as i64 as u64)),
                    (2, 0) => ((a as i64 as i128 * b as i64 as i128) >> 64) as u64,
                    (5, 0) => c.wrapping_add((a & 0xffff_ffff) * (b & 0xffff_ffff)),
                    (5, 1) => c.wrapping_sub((a & 0xffff_ffff) * (b & 0xffff_ffff)),
                    (6, 0) => ((a as u128 * b as u128) >> 64) as u64,
                    _ => return Err(Exit::Illegal(i)),
                };
                self.w(rd, trunc(r, sf));
            }
            _ => return Err(Exit::Illegal(i)),
        }
        Ok(())
    }
}

// ---------------------------------------------------------------- helpers

fn flags(n: bool, z: bool, c: bool, v: bool) -> u32 {
    (n as u32) << 31 | (z as u32) << 30 | (c as u32) << 29 | (v as u32) << 28
}

fn nz(r: u64, sf: bool) -> u32 {
    let n = if sf { r >> 63 } else { r >> 31 & 1 } == 1;
    flags(n, r == 0, false, false)
}

fn trunc(v: u64, sf: bool) -> u64 {
    if sf { v } else { v & 0xffff_ffff }
}

fn ones(n: u32) -> u64 {
    if n >= 64 { u64::MAX } else { (1u64 << n) - 1 }
}

/// Sign-extend the low `bits` bits of `v`.
pub fn sext(v: u64, bits: u32) -> u64 {
    if bits >= 64 {
        return v;
    }
    let s = 64 - bits;
    (((v << s) as i64) >> s) as u64
}

fn ror(v: u64, r: u32, size: u32) -> u64 {
    let v = v & ones(size);
    let r = r % size;
    if r == 0 { v } else { ((v >> r) | (v << (size - r))) & ones(size) }
}

fn shift(v: u64, kind: u32, amt: u32, size: u32) -> u64 {
    let v = v & ones(size);
    let amt = amt % size;
    match kind {
        0 => (v << amt) & ones(size),
        1 => v >> amt,
        2 => {
            let s = sext(v, size) as i64 >> amt;
            (s as u64) & ones(size)
        }
        _ => ror(v, amt, size),
    }
}

fn extend(v: u64, option: u32) -> u64 {
    match option {
        0 => v & 0xff,
        1 => v & 0xffff,
        2 => v & 0xffff_ffff,
        3 => v,
        4 => sext(v & 0xff, 8),
        5 => sext(v & 0xffff, 16),
        6 => sext(v & 0xffff_ffff, 32),
        _ => v,
    }
}

fn highest_set(v: u32) -> Option<u32> {
    if v == 0 { None } else { Some(31 - v.leading_zeros()) }
}

/// DecodeBitMasks for the logical-immediate form (Arm ARM, shared pseudocode).
fn decode_bitmask(n: u32, immr: u32, imms: u32, sf: bool) -> Option<u64> {
    let len = highest_set((n << 6) | (!imms & 63))?;
    if len < 1 || (!sf && n == 1) {
        return None;
    }
    let esize = 1u32 << len;
    let levels = esize - 1;
    let s = imms & levels;
    let r = immr & levels;
    if s == levels {
        return None;
    }
    let welem = ones(s + 1);
    let elem = ror(welem, r, esize);
    let size = if sf { 64 } else { 32 };
    let mut v = 0u64;
    let mut k = 0;
    while k < size {
        v |= elem << k;
        k += esize;
    }
    Some(v)
}

/// The wmask and tmask DecodeBitMasks returns for the bitfield instructions.
fn bitfield_masks(immr: u32, imms: u32, size: u32) -> (u64, u64) {
    let s = imms;
    let r = immr;
    let d = s.wrapping_sub(r) & (size - 1);
    let welem = ones(s + 1);
    let telem = ones(d + 1);
    let wmask = ror(welem & ones(size), r, size);
    let tmask = telem & ones(size);
    (wmask, tmask)
}
