#!/usr/bin/env python3
"""Do the unit tests catch real bugs?

../tests/mutants.py lists realistic bugs, each a one-line change to the
core's sources, that the proofs must reject. This plants the same bugs, one
at a time, in a copy of the sources and runs the unit tests on it: some test
must fail. A bug the tests let through is a line the tests execute without
checking what it does, which coverage cannot show.

Code the proofs take at its word (`external_body`) has no bugs in that list,
because Verus could not reject them: its bugs are listed here, in TRUSTED,
and only these tests stand between them and the core. So are bugs in
verified code that break a promise no spec states (UNSTATED): the proofs
pass with them.

usage: unit/mutants.py [-j N] [--all] [--list] [--places] [FILE.rs ...]
       PART=2/4 unit/mutants.py   (every fourth bug, from the second)

  FILE.rs   only the bugs planted in these files (default: every module that
            has unit tests, unit/src/tests/<module>.rs)
  --all     also the modules that have no unit tests yet (their bugs survive)
  --list    show how many bugs each file has and whether it has unit tests
  --places  only check that the text each bug replaces is in the source
            exactly once (no build, no tests: it runs on every pull request,
            so a change that moves a bug's line updates the bug with it)
  -j N      plant N bugs at a time (default: half the processors)

A bug is `killed` when a test fails (or never ends, or takes memory without
end), `SURVIVED` when every test passes, and `expected` when it survives
and is listed in EXPECTED below with the reason no unit test can see it.
The exit status is 1 when a bug survives that is not expected. A survivor
is first given to the slow tests of its module (`#[ignore]`), which the
default run leaves out.
"""
import argparse, os, pathlib, queue, shutil, signal, subprocess, sys, threading, time

UNIT = pathlib.Path(__file__).resolve().parent
CORE = UNIT.parent
# The guest's glue that src/lib.rs builds here.
GLUE_FILES = ["entropy.rs", "phy.rs", "vfs.rs", "vol.rs"]

# Bugs no unit test can catch, and why. Keyed by (file, description) as in
# ../tests/mutants.py; an entry that no longer matches a planted bug is
# reported, so this list cannot go stale unnoticed.
SPEC_ONLY = "changes only what the proof states (ghost code, erased before the code is compiled): the compiled core is the same"
EXPECTED = {
    ("envelope.rs", "the gate's spec forgets the tenant"): SPEC_ONLY,
    ("envelope.rs", "LOGS: the gate's spec forgets the tenant"): SPEC_ONLY,
    ("mmu.rs", "region base only 2 MiB aligned: a window can straddle another process's region"): SPEC_ONLY,
    ("virtq.rs", "descriptors recycled without unlocking (device may still be reading them)"):
        "removes a call to `VqMem::reclaim`, which has no code (it moves the proof's record of what the device may read): the compiled core is the same",
    ("ena.rs", "slot recycled without unlocking it (the card may still read the descriptor)"):
        "removes a call to `EnaQ::reclaim`, which has no code (it moves the proof's record of what the card may read): the compiled core is the same",
    ("nvme.rs", "slot recycled without unlocking it (the controller may still read the entry)"):
        "removes a call to `NvmeQ::reclaim`, which has no code (it moves the proof's record of what the controller may read): the compiled core is the same",
    ("guest/vol.rs", "glue: a save writes its header before its payload"):
        "a save goes to the half not holding the newest copy, and a copy whose payload does not match its header's digest is passed over, so a save cut short leaves the copy before as the newest good one whatever the order of its writes",
}


# Bugs in trusted code, in the form of ../tests/mutants.py: (file,
# description, old, new), `old` in the source exactly once. The proofs
# assume these lines do what their specs say, so a bug here verifies; some
# unit test must fail instead.
TRUSTED = [
    # ---- hw.rs: the SPCR console and the UEFI memory map (Acpi::console, EfiMap)
    ("hw.rs", "trusted: runtime services' memory taken as the core's",
     "    matches!(ty, 1 | 2 | 3 | 4 | 7)", "    matches!(ty, 1 | 2 | 3 | 4 | 5 | 7)"),
    ("hw.rs", "trusted: the run of usable memory steps over a descriptor the firmware keeps",
     "                if efi_usable(ty) && s <= end && end < e {", "                if s <= end && end < e {"),
    ("hw.rs", "trusted: a UART above the device gigabyte taken for the console",
     "        if space != 0 || base == 0 || base.checked_add(0x1000)? > PCI_LIMIT {", "        if space != 0 || base == 0 {"),
    ("hw.rs", "trusted: a 16550's 32-bit registers taken for bytes",
     "            0 => width == 32,\n            a => a == 3,", "            0 => width == 32,\n            a => a == 4,"),
    ("hw.rs", "trusted: a local APIC that can only be brought online later counted as a core",
     "                if flags & 1 != 0 {\n                    f(id);", "                if flags & 3 != 0 {\n                    f(id);"),
    # ---- hw.rs: the ENA's host information page (ena_host_info)
    ("hw.rs", "trusted: the host information page without its driver version (firmware reads behaviour into it)",
     "    put(&mut p, 172, &2u32.to_le_bytes()); // driver_version\n", ""),
    # ---- hw.rs: the host bridge's _CRS as AWS Graviton writes it (crs_at)
    ("hw.rs", "trusted: a _CRS method that takes arguments read as if it returned its template",
     "    (method && flags & 7 == 0 && ret == 0xa4 && buf == 0x11)", "    (method && ret == 0xa4 && buf == 0x11)"),
    ("hw.rs", "trusted: a _CRS method not read (AWS Graviton's host bridge, so no PCI)",
     "    (method && flags & 7 == 0 && ret == 0xa4 && buf == 0x11)", "    (false && method && flags & 7 == 0 && ret == 0xa4 && buf == 0x11)"),
    # ---- hw.rs: NVMe registers and queue memory (NvmeRegs, NvmeQ)
    ("hw.rs", "trusted: NVMe tail doorbell written before the entry is visible",
     "        // The entry must be visible before the doorbell (NVMe §4.1).\n        bus.wmb();\n", ""),
    ("hw.rs", "trusted: NVMe completion phase tag not flipped when the queue wraps",
     "        let (dw0, dw2, dw3) = (w(0), w(8), w(12));\n        let h = self.head.wrapping_add(1);\n        if h >= self.size {\n            self.head = 0;\n            self.phase = !self.phase;",
     "        let (dw0, dw2, dw3) = (w(0), w(8), w(12));\n        let h = self.head.wrapping_add(1);\n        if h >= self.size {\n            self.head = 0;"),
    ("hw.rs", "trusted: NVMe completion queue head doorbell never written",
     "        bus.w32(self.cq_db, self.head as u32);\n", ""),
    ("hw.rs", "trusted: NVMe command identifier not set to the entry's slot",
     "let dw0 = e.opcode as u32 | (slot as u32) << 16;", "let dw0 = e.opcode as u32;"),
    ("hw.rs", "trusted: NVMe completion read before its phase tag is ordered",
     "        // The rest of the entry only after its phase tag.\n        bus.rmb();\n", ""),
    ("hw.rs", "trusted: NVMe controller enabled without waiting until it is ready",
     "        bus.w32(self.reg(nvme_reg::CC), 4 << 20 | 6 << 16 | 1);\n        self.wait_ready(bus, true)", "        bus.w32(self.reg(nvme_reg::CC), 4 << 20 | 6 << 16 | 1);\n        true"),
    # ---- hw.rs: ENA registers and queue memory (EnaRegs, EnaQ)
    ("hw.rs", "trusted: ENA doorbell written before the descriptor is visible",
     "        // The entry must be visible before the doorbell.\n        bus.wmb();\n", ""),
    ("hw.rs", "trusted: ENA completion phase not flipped when the ring wraps",
     "            self.head = 0;\n            self.phase = !self.phase;\n        } else {\n            self.head = h;\n        }\n        Some(c)",
     "            self.head = 0;\n        } else {\n            self.head = h;\n        }\n        Some(c)"),
    ("hw.rs", "trusted: ENA submission phase not flipped when the ring wraps",
     "            self.tail = 0;\n            self.sq_phase = !self.sq_phase;", "            self.tail = 0;"),
    ("hw.rs", "trusted: ENA entry written with a fixed phase",
     "let phase = (self.sq_phase == (slot >= self.tail)) as u8;", "let phase = 1u8;"),
    ("hw.rs", "trusted: ENA doorbell rung with the slot, not the count of entries",
     "bus.w32(self.db, self.count as u32);", "bus.w32(self.db, self.tail as u32);"),
    ("hw.rs", "trusted: ENA transmit request id not set to the slot",
     "                let id = slot as u32;\n", "                let id = 0u32;\n"),
    ("hw.rs", "trusted: ENA receive request id not set to the slot",
     "                b[4..6].copy_from_slice(&slot.to_le_bytes());\n", ""),
    ("hw.rs", "trusted: ENA transmit descriptor asks for no completion",
     "| 1 << 26 | 1 << 27 | 1 << 28;", "| 1 << 26 | 1 << 27;"),
    ("hw.rs", "trusted: ENA receive descriptor without its must-be-one bit",
     "b[3] = phase | 1 << 2 | 1 << 3 | 1 << 4 | 1 << 5;", "b[3] = phase | 1 << 2 | 1 << 3 | 1 << 4;"),
    ("hw.rs", "trusted: ENA submission queue created for the device's memory (low-latency placement)",
     "                        b[6] = 1; // host placement, a completion for each descriptor\n", "                        b[6] = 3;\n"),
    ("hw.rs", "trusted: ENA completion read before its phase bit is ordered",
     "        // The rest of the entry only after its phase bit.\n        bus.rmb();\n", ""),
    ("hw.rs", "trusted: ENA readless answer for another register taken",
     "if u16::from_le_bytes([at(2), at(3)]) as u64 != off {", "if false {"),
    ("hw.rs", "trusted: ENA register answers' address not given again after a reset",
     "        bus.w32(self.reg(ena_reg::DEV_CTL), 1);\n        self.set_resp(bus);\n", "        bus.w32(self.reg(ena_reg::DEV_CTL), 1);\n"),
    ("hw.rs", "trusted: ENA reset not waited out",
     "        bus.w32(self.reg(ena_reg::DEV_CTL), 0);\n        self.wait_reset(bus, false, limit)", "        bus.w32(self.reg(ena_reg::DEV_CTL), 0);\n        true"),
    ("hw.rs", "trusted: ENA doorbell the device names not checked",
     "if self.kind == EnaKind::Admin || off % 4 != 0 || off.wrapping_add(4) > regs.len || off < ena_reg::FIRST_DB {", "if self.kind == EnaKind::Admin {"),
    ("hw.rs", "trusted: ENA event entries never given back",
     "        if n != 0 {\n            bus.w32(self.reg(ena_reg::AENQ_HEAD_DB), self.aenq_head as u32);\n        }\n", ""),
    # ---- pages.rs: the copy inside one piece (read_piece, write_piece and
    # what they call), under the verified loops of `read` and `write`
    ("pages.rs", "trusted: a read starts at the start of its piece, not at its offset",
     "        let j = at % PIECE;\n        let len = out.len();", "        let j = at % PIECE - at % PIECE;\n        let len = out.len();"),
    ("pages.rs", "trusted: a read of a hole gives no bytes",
     "            None => out.resize(len.saturating_add(n), 0),\n        }\n    }", "            None => {}\n        }\n    }"),
    ("pages.rs", "trusted: a read looks in the piece after",
     "match piece_at(&self.p, at / PIECE) {\n            Some(Piece::Heap(v)) => match", "match piece_at(&self.p, at / PIECE + 1) {\n            Some(Piece::Heap(v)) => match"),
    ("pages.rs", "trusted: a read of a heap piece starts at its first byte",
     "match v.get(j..j.saturating_add(n)) {", "match v.get(0..n) {"),
    ("pages.rs", "trusted: a read of a block starts at its first byte",
     "copy_nonoverlapping(at.add(j) as *const u8, out.as_mut_ptr(), out.len())", "copy_nonoverlapping(at.add(0) as *const u8, out.as_mut_ptr(), out.len())"),
    ("pages.rs", "trusted: a block is read while another process runs",
     "                if end <= PIECE && backing().is_some_and(|b| (b.live)(*owner)) {\n                    // SAFETY: the block is", "                if end <= PIECE {\n                    // SAFETY: the block is"),
    ("pages.rs", "trusted: zeros written to a hole take a piece",
     "if piece_at(&self.p, i).is_none() && src.iter().all(|&b| b == 0) {", "if false {"),
    ("pages.rs", "trusted: bytes written to a hole are dropped",
     "if piece_at(&self.p, i).is_none() && src.iter().all(|&b| b == 0) {", "if piece_at(&self.p, i).is_none() {"),
    ("pages.rs", "trusted: a write lands at the start of its piece, not at its offset",
     "c.write_from(at % PIECE, src);", "c.write_from(0, src);"),
    ("pages.rs", "trusted: a write takes the start of the data, not the part for this piece",
     "data.get(from..from.saturating_add(n))", "data.get(0..n)"),
    ("pages.rs", "trusted: a write goes to the piece after",
     "        let i = at / PIECE;\n        // Zeros into a hole leave the hole.", "        let i = at / PIECE + 1;\n        // Zeros into a hole leave the hole."),
    ("pages.rs", "trusted: a write to a heap piece starts at its first byte",
     "if let Some(d) = v.get_mut(j..end) {", "if let Some(d) = v.get_mut(0..end - j) {"),
    ("pages.rs", "trusted: a write to a block starts at its first byte",
     "copy_nonoverlapping(data.as_ptr(), at.add(j), data.len())", "copy_nonoverlapping(data.as_ptr(), at.add(0), data.len())"),
    ("pages.rs", "trusted: a block is written while another process runs",
     "                if end <= PIECE && backing().is_some_and(|b| (b.live)(*owner)) {\n                    // SAFETY: as in `read_into`; `data`", "                if end <= PIECE {\n                    // SAFETY: as in `read_into`; `data`"),
    ("pages.rs", "trusted: a heap piece cut short keeps the bytes that were cut off",
     "                if let Some(d) = v.get_mut(from..) {\n                    d.fill(0);\n                }", "                let _ = (&v, from);"),
    ("pages.rs", "trusted: a block cut short keeps the bytes that were cut off",
     "unsafe { core::ptr::write_bytes(at.add(from), 0, PIECE - from) }", "{ let _ = at; }"),
    ("pages.rs", "trusted: a block is zeroed while another process runs",
     "if from < PIECE && backing().is_some_and(|b| (b.live)(*owner)) {", "if from < PIECE {"),
    ("pages.rs", "trusted: a file made from bytes holds them one byte late",
     "v.write_from(0, c);", "v.write_from(1, c);"),
    # ---- hw.rs: the DMA allocator, the queue's memory and the virtio
    # registers, which every proof of the drivers takes at its word
    ("hw.rs", "trusted: DMA rounding wraps past 2^64 (an absurd alignment gives address 0)",
     "let a = match self.next.checked_add(align - 1) {", "let a = match Some(self.next.wrapping_add(align - 1)) {"),
    ("hw.rs", "trusted: DMA rounding goes down, onto the last buffer",
     "Some(x) => x / align * align,", "Some(x) => (x - (align - 1)) / align * align,"),
    ("hw.rs", "trusted: a DMA buffer may end one byte past the window",
     "map_or(true, |e| e > self.end)", "map_or(true, |e| e > self.end + 1)"),
    ("hw.rs", "trusted: the next DMA buffer starts inside the last",
     "self.next = a + len as u64;", "self.next = a + len as u64 / 2;"),
    ("hw.rs", "trusted: write_le32 writes past the buffer's end",
     "if (off as u64).saturating_add(4) > self.len as u64 {", "if (off as u64).saturating_add(4) > self.len as u64 + 4 {"),
    ("hw.rs", "trusted: write_le64 writes past the buffer's end",
     "if (off as u64).saturating_add(8) > self.len as u64 {", "if off as u64 > self.len as u64 {"),
    ("hw.rs", "trusted: write_at writes past the buffer's end",
     "if (off as u64).saturating_add(src.len() as u64) > self.len as u64 {", "if off as u64 > self.len as u64 {"),
    ("hw.rs", "trusted: read_range reads past the buffer's end",
     "if (off as u64).saturating_add(n as u64) > self.len as u64 {", "if off as u64 > self.len as u64 {"),
    ("hw.rs", "trusted: fill writes a source of any length",
     "if src.len() != self.len as usize {", "if src.is_empty() {"),
    ("hw.rs", "trusted: a descriptor's NEXT and WRITE flags swapped",
     "let flags: u16 = (d.has_next as u16) | ((d.write as u16) << 1);", "let flags: u16 = (d.write as u16) | ((d.has_next as u16) << 1);"),
    ("hw.rs", "trusted: descriptor i written over descriptor i + 1",
     "bus.write(self.desc.wrapping_add(16 * i as u64), &b);", "bus.write(self.desc.wrapping_add(16 * (i as u64 + 1)), &b);"),
    ("hw.rs", "trusted: an available ring entry written one slot along",
     "bus.w16(self.avail.wrapping_add(4 + 2 * slot as u64), head);", "bus.w16(self.avail.wrapping_add(6 + 2 * slot as u64), head);"),
    ("hw.rs", "trusted: avail.idx stored with no write barrier before it",
     "        bus.wmb();\n        let idx = bus.r16(self.avail.wrapping_add(2));", "        let idx = bus.r16(self.avail.wrapping_add(2));"),
    ("hw.rs", "trusted: avail.idx moved on by two",
     "bus.w16(self.avail.wrapping_add(2), idx.wrapping_add(1));", "bus.w16(self.avail.wrapping_add(2), idx.wrapping_add(2));"),
    ("hw.rs", "trusted: used.idx read from the used ring's flags",
     "bus.r16(self.used.wrapping_add(2))", "bus.r16(self.used)"),
    ("hw.rs", "trusted: a used element read with no read barrier after used.idx",
     "        bus.rmb();\n        let b = bus.read(self.used.wrapping_add(4 + 8 * slot as u64), 8);", "        let b = bus.read(self.used.wrapping_add(4 + 8 * slot as u64), 8);"),
    ("hw.rs", "trusted: a used element read without skipping flags and idx",
     "let b = bus.read(self.used.wrapping_add(4 + 8 * slot as u64), 8);", "let b = bus.read(self.used.wrapping_add(8 * slot as u64), 8);"),
    ("hw.rs", "trusted: a queue's memory is not zeroed",
     "            bus.write(b.addr, &vec![0u8; b.len as usize]);", "            let _ = b;"),
    ("hw.rs", "trusted: the used ring aligned to 2, not 4",
     "let u = alloc.alloc(6 + 8 * n, 4)?;", "let u = alloc.alloc(6 + 8 * n, 2)?;"),
    ("hw.rs", "trusted: the descriptor table aligned to 8, not 16",
     "let d = alloc.alloc(16 * n, 16)?;", "let d = alloc.alloc(16 * n, 8)?;"),
    ("hw.rs", "trusted: the available ring asks for interrupts",
     "        bus.w16(a.addr, 1); // VIRTQ_AVAIL_F_NO_INTERRUPT", "        let _ = a.addr;"),
    ("hw.rs", "trusted: reset does not wait for the device",
     "            if self.regs.status(bus) == 0 {\n                self.stuck = false;", "            if true || self.regs.status(bus) == 0 {\n                self.stuck = false;"),
    ("hw.rs", "trusted: a device whose reset never finishes is still driven",
     "        self.stuck = true;\n", ""),
    ("hw.rs", "trusted: a status bit replaces the ones before it",
     "self.status |= bit;", "self.status = bit;"),
    ("hw.rs", "trusted: FEATURES_OK taken as kept without reading it back",
     "self.regs.status(bus) & FEATURES_OK != 0", "true"),
    ("hw.rs", "trusted: only the low half of the offered features is read",
     "let hi = self.regs.device_features(bus, 1) as u64;", "let hi = 0u64;"),
    ("hw.rs", "trusted: the high half of the accepted features written to word 0",
     "self.regs.driver_features(bus, 1, (f >> 32) as u32);", "self.regs.driver_features(bus, 0, (f >> 32) as u32);"),
    ("hw.rs", "trusted: the queue's size is not written",
     "        bus.w16(c.wrapping_add(common::Q_SIZE), size);\n", ""),
    ("hw.rs", "trusted: a queue is never made live",
     "bus.w16(c.wrapping_add(common::Q_ENABLE), 1);", "bus.w16(c.wrapping_add(common::Q_ENABLE), 0);"),
    ("hw.rs", "trusted: the MAC address read one byte along",
     "core::array::from_fn(|i| self.regs.config8(bus, i as u64))", "core::array::from_fn(|i| self.regs.config8(bus, i as u64 + 1))"),
    ("hw.rs", "trusted: the capacity's high half read from its low half",
     "((self.regs.config32(bus, 4) as u64) << 32)", "((self.regs.config32(bus, 0) as u64) << 32)"),
    ("hw.rs", "trusted: a device of any type is taken",
     "            if Self::virtio_type(bus, d) != Some(device_id) {", "            if false {"),
    ("hw.rs", "trusted: the nth device of a type is always the first",
     "            seen > nth\n", "            seen > 0\n"),
    ("hw.rs", "trusted: MSI-X numbers do not count the devices before",
     "before = before.wrapping_add(k.min(PCI_VECTORS) as u32);", "before = before.wrapping_add(0);"),
    ("hw.rs", "trusted: a device whose numbers run past the frame's still gets them",
     "before.saturating_add(nvec as u32) <= count", "before <= count"),
    ("hw.rs", "trusted: an ACPI table is used whatever its checksum",
     "if t.get(..4)? == sig && t.iter().fold(0u8, |a, &x| a.wrapping_add(x)) == 0 {", "if t.get(..4)? == sig {"),
    ("hw.rs", "trusted: a disabled core in the MADT is counted",
     "                    if flags & 1 != 0 {\n                        f(mpidr & 0xff_00ff_ffff);", "                    if flags & 1 != 2 {\n                        f(mpidr & 0xff_00ff_ffff);"),
    ("hw.rs", "trusted: an IORT mapping that leaves out some of bus 0 is taken",
     "if flags & 1 == 0 && id >= inp && (id - inp) as u64 + span as u64 - 1 <= num as u64 {", "if flags & 1 == 0 && id >= inp {"),
    ("hw.rs", "trusted: an IORT mapping into an SMMU is taken as the ITS's",
     "            if *t.get(to)? == 0 {\n                return Some(out); // an ITS group", "            if *t.get(to)? != 255 {\n                return Some(out); // an ITS group"),
    ("hw.rs", "trusted: the ITS device id offset is dropped",
     "Some(PciHost { ecam, mem, mem_end, msi, its, its_ids: ids.unwrap_or(0), buses", "Some(PciHost { ecam, mem, mem_end, msi, its, its_ids: 0, buses"),
    ("hw.rs", "trusted: through an ITS every vector sends event 0",
     "bus.w32(e.wrapping_add(8), v as u32); // the event id", "bus.w32(e.wrapping_add(8), 0); // the event id"),
    ("hw.rs", "trusted: through an ITS the vectors are written to the ITS's first frame",
     "let at = its.wrapping_add(GITS_TRANSLATER);", "let at = its.wrapping_add(0x40);"),
    ("hw.rs", "trusted: through an ITS the reported LPI is the next device's",
     "return (its_lpi(self.slot, 0), nvec);", "return (its_lpi(self.slot.wrapping_add(1), 0), nvec);"),
    ("hw.rs", "trusted: an LPI maps back to the device number, not its requester id",
     "Some((pci_rid((i / PCI_VECTORS as u32) as u8), i % PCI_VECTORS as u32))", "Some((i / PCI_VECTORS as u32, i % PCI_VECTORS as u32))"),
    ("hw.rs", "trusted: the ITS in the device tree is not looked for",
     "if compatible(c, b\"arm,gic-v3-its\") && its.is_none() {\n                        its = be64(reg, 0);", "if false {\n                        its = be64(reg, 0);"),
    ("hw.rs", "trusted: asking for an interrupt stores the flag that declines one",
     "bus.w16(self.avail, if on { 0 } else { 1 });", "bus.w16(self.avail, if on { 1 } else { 0 });"),
    ("hw.rs", "trusted: the interrupt flag is not ordered before the next look at the used ring",
     "        bus.w16(self.avail, if on { 0 } else { 1 });\n        bus.mb();\n", "        bus.w16(self.avail, if on { 0 } else { 1 });\n        bus.wmb();\n"),
    ("hw.rs", "trusted: the interrupt is acknowledged at the device configuration, not the ISR",
     "        bus.r8(self.isr);", "        bus.r8(self.device);"),
    # ---- hw.rs: virtio-mmio
    ("hw.rs", "trusted: a virtio-mmio queue's size is not written",
     "        bus.w32(base.wrapping_add(0x38), size as u32);\n", ""),
    ("hw.rs", "trusted: a virtio-mmio queue is never made live",
     "bus.w32(base.wrapping_add(0x44), 1);", "bus.w32(base.wrapping_add(0x44), 0);"),
    ("hw.rs", "trusted: virtio-mmio notify names queue 0 whatever the queue",
     "bus.w32(self.base.wrapping_add(0x50), q as u32)", "bus.w32(self.base.wrapping_add(0x50), 0)"),
    ("hw.rs", "trusted: a virtio-mmio device of any version is taken",
     "bus.r32(b + 4) == 2", "bus.r32(b + 4) != 0"),
    ("hw.rs", "trusted: a virtio-mmio device with the wrong magic is taken",
     "bus.r32(b) == 0x7472_6976", "bus.r32(b) != 0"),
    ("hw.rs", "trusted: the virtio-mmio interrupt is acknowledged at InterruptStatus",
     "bus.w32(self.base.wrapping_add(0x64), bits)", "bus.w32(self.base.wrapping_add(0x60), bits)"),
    ("hw.rs", "trusted: the nth virtio-mmio device is always the first",
     "(seen > nth).then_some(", "(seen > 0).then_some("),
    ("hw.rs", "trusted: the slots' devices are numbered as if the bus had none",
     "Self::find_mmio(bus, device_id, nth.checked_sub(on_pci)?)", "Self::find_mmio(bus, device_id, nth)"),
    ("hw.rs", "trusted: the slots are looked at before the PCI bus",
     "            if let Some(p) = Pci::find(bus, &host, device_id, nth) {", "            if let Some(p) = Pci::find(bus, &host, device_id, nth).filter(|_| Self::find_mmio(bus, device_id, 0).is_none()) {"),
    ("hw.rs", "trusted: a virtio-mmio slot's interrupt is the next slot's",
     "(platform::IRQ_BASE.wrapping_add((self.base", "(platform::IRQ_BASE.wrapping_add(1).wrapping_add((self.base"),
    # ---- hw.rs: PCI and virtio-pci
    ("hw.rs", "trusted: a PCI region may run past the device's part of the window",
     "(self.win < self.win_end && at >= self.win && at.checked_add(len)? <= self.win_end)", "(self.win < self.win_end && at >= self.win)"),
    ("hw.rs", "trusted: an MSI-X vector raises the next vector's interrupt",
     "bus.w32(e.wrapping_add(8), first.wrapping_add(v as u32));", "bus.w32(e.wrapping_add(8), first.wrapping_add(v as u32 + 1));"),
    ("hw.rs", "trusted: every queue gets MSI-X vector 0",
     "bus.w16(c.wrapping_add(common::Q_MSIX), q % self.msi.1);", "bus.w16(c.wrapping_add(common::Q_MSIX), 0);"),
    ("hw.rs", "trusted: virtio-pci's device status written 32 bits wide",
     "        bus.w8(self.c(common::STATUS), v as u8)", "        bus.w32(self.c(common::STATUS), v)"),
    ("hw.rs", "trusted: a notification address past the notify structure is used",
     "*at = if off.checked_add(2).is_some_and(|e| e <= self.notify_len) {", "*at = if true {"),
    ("hw.rs", "trusted: a virtio-pci queue is notified with index 0",
     "            bus.w16(at, q);", "            bus.w16(at, 0);"),
]


# Bugs in verified code that verify: what each breaks is a promise the
# documentation makes (README.md, "What nobody stated") and no `ensures`
# states, so the proofs pass with it. Same form as TRUSTED.
UNSTATED = [
    # ---- abi_x86.rs: Linux's numbers, argument orders and layouts on x86-64
    ("abi_x86.rs", "unstated: x86-64's futex served as aarch64's set_robust_list",
     "        202 => 98, // futex", "        202 => 99, // futex"),
    ("abi_x86.rs", "unstated: x86-64's read served as aarch64's write",
     "        0 => 63, // read", "        0 => 64, // read"),
    ("abi_x86.rs", "unstated: x86-64's clone with its last two arguments in x86-64's order",
     "        56 => (220, [a[0], a[1], a[2], a[4], a[3], a[5]]),", "        56 => (220, [a[0], a[1], a[2], a[3], a[4], a[5]]),"),
    ("abi_x86.rs", "unstated: x86-64's open is relative to descriptor 0, not the current directory",
     "        2 => (56, [AT_FDCWD, a[0], a[1], a[2], 0, 0]),", "        2 => (56, [0, a[0], a[1], a[2], 0, 0]),"),
    ("abi_x86.rs", "unstated: x86-64's lstat follows a symbolic link",
     "        6 => (79, [AT_FDCWD, a[0], a[1], AT_SYMLINK_NOFOLLOW, 0, 0]),", "        6 => (79, [AT_FDCWD, a[0], a[1], 0, 0, 0]),"),
    ("abi_x86.rs", "unstated: x86-64's rmdir removes a file",
     "        84 => (35, [AT_FDCWD, a[0], AT_REMOVEDIR, 0, 0, 0]),", "        84 => (35, [AT_FDCWD, a[0], 0, 0, 0, 0]),"),
    ("abi_x86.rs", "unstated: x86-64's epoll_wait passes on two registers it does not use as a signal mask",
     "        232 => (22, [a[0], a[1], a[2], a[3], 0, 0]),", "        232 => (22, [a[0], a[1], a[2], a[3], a[4], a[5]]),"),
    ("abi_x86.rs", "unstated: a call only x86-64 has served as the aarch64 call of the same number",
     "            None => (X86_ONLY + n, a),", "            None => (n, a),"),
    ("abi_x86.rs", "unstated: x86-64's stat has the mode where aarch64 has it",
     "    put64(&mut b, 24, mode as u64); // st_mode, then st_uid 0", "    put64(&mut b, 16, mode as u64); // st_mode, then st_uid 0"),
    ("abi_x86.rs", "unstated: x86-64's stat counts whole blocks only",
     "    put64(&mut b, 64, size / 512 + if size % 512 != 0 { 1u64 } else { 0u64 });", "    put64(&mut b, 64, size / 512);"),
    ("abi_x86.rs", "unstated: x86-64's stat says no link",
     "    put64(&mut b, 16, 1);\n", ""),
    ("virtq.rs", "unstated: the length the device wrote is not passed on",
     "Poll::Done { head: h, token: slot.token, len }", "Poll::Done { head: h, token: slot.token, len: 0 }"),
    ("blk.rs", "unstated: IOERR is reported as UNSUPP",
     "} else if st[0] == 1 {\n                    Status::IoErr", "} else if st[0] == 1 {\n                    Status::Unsupported"),
    ("blk.rs", "unstated: a status byte the specification does not define is reported as OK",
     "} else if st[0] == 0 {", "} else if st[0] == 0 || st[0] > 2 {"),
    ("blk.rs", "unstated: the device is not told of a request",
     "                self.transport.notify(bus, 0);\n                assert(request_ok(t, self.device_view(h as nat), self.capacity as nat, self.flush)) by {\n                    assert(self.device_view(h as nat) == bufs@);\n                }\n                Ok(h)\n            },\n            Err(t) => Err(t.req),\n        }\n    }\n\n    /// A flush",
     "                assert(request_ok(t, self.device_view(h as nat), self.capacity as nat, self.flush)) by {\n                    assert(self.device_view(h as nat) == bufs@);\n                }\n                Ok(h)\n            },\n            Err(t) => Err(t.req),\n        }\n    }\n\n    /// A flush"),
    ("blk.rs", "unstated: the capacity is not read from the device",
     "let capacity = transport.blk_capacity(bus);", "let capacity = 0u64;"),
    ("net.rs", "unstated: the device is not told of a receive buffer",
     "            self.transport.notify(bus, RXQ);\n", ""),
    ("net.rs", "unstated: the device is told of frames only when it said it needs no telling",
     "if self.tx.notify_wanted(bus) {", "if !self.tx.notify_wanted(bus) {"),
    ("net.rs", "unstated: the receive queue is told whatever the device said",
     "if self.rx.notify_wanted(bus) {", "if true || self.rx.notify_wanted(bus) {"),
    ("net.rs", "unstated: a frame to send is announced on the receive queue",
     "self.transport.notify(bus, TXQ);", "self.transport.notify(bus, RXQ);"),
    ("net.rs", "unstated: the MAC address is not read from the device",
     "let mac = transport.net_mac(bus);", "let mac = [0u8; 6];"),
    ("ena.rs", "unstated: the MAC address is read from the wrong words",
     "let (features, m0, m1, max_mtu) = (w[2], w[6], w[7], w[8]);", "let (features, m0, m1, max_mtu) = (w[2], w[5], w[6], w[8]);"),
    ("ena.rs", "unstated: the MTU is never set",
     "        if features & FEATURE_MTU_BIT != 0 {", "        if false {"),
    ("ena.rs", "unstated: a frame spread over several buffers is returned as a frame",
     "|| !cqe.first || !cqe.last {", "{"),
    ("rng.rs", "unstated: the device is not told of a request",
     "                self.transport.notify(bus, REQUESTQ);\n", ""),
]

# Bugs in the guest's glue that builds here (`../guest`, see src/lib.rs):
# unverified code, which nothing but these tests and the guest tests in QEMU
# checks. Same form as TRUSTED, with the file named from `core/`.
GLUE = [
    ("guest/vfs.rs", "glue: O_DIRECTORY has x86-64's value on aarch64 (where that bit is O_DIRECT)",
     "pub const O_DIRECTORY: u64 = 0x4000;", "pub const O_DIRECTORY: u64 = 0x10000;"),
    # ---- guest/phy.rs: the frame interface on an ENA
    ("guest/phy.rs", "glue: an ENA's frames are read and written after a virtio-net header",
     "            Card::Virtio(_) => NET_HDR,\n            Card::Ena(_) => 0,", "            Card::Virtio(_) => NET_HDR,\n            Card::Ena(_) => NET_HDR,"),
    ("guest/phy.rs", "glue: an ENA's events are never drained",
     "        if let Card::Ena(d) = &mut self.dev {\n            d.events(&mut self.bus);\n        }\n", ""),
    ("guest/phy.rs", "glue: an ENA's receive buffers are not posted at the start",
     "                for _ in 0..ENA_RX_BUFS {", "                for _ in 0..0 {"),
    # ---- guest/vol.rs: persistent volumes
    ("guest/vol.rs", "glue: a save writes its header before its payload",
     "    let mut sector = s.checked_add(volume::HDR_SECTORS).ok_or(-5i64)?;\n    for c in payload.chunks(CHUNK as usize) {\n        v.io(Kind::Write, sector, c).ok_or(-5i64)?; // EIO\n        sector = sector.checked_add(CHUNK as u64 / 512).ok_or(-5i64)?;\n    }\n    // The payload is stable before the header that vouches for it is\n    // written, and the header before the sync returns.\n    v.flush().ok_or(-5i64)?;\n    let mut d = crate::sha256::Sha256::new();\n    let _ = d.update(payload);\n    let hdr = volume::encode(seq, payload.len() as u64, &d.finish());\n    v.io(Kind::Write, s, &hdr).ok_or(-5i64)?;\n",
     "    let mut d = crate::sha256::Sha256::new();\n    let _ = d.update(payload);\n    let hdr = volume::encode(seq, payload.len() as u64, &d.finish());\n    v.io(Kind::Write, s, &hdr).ok_or(-5i64)?;\n    let mut sector = s.checked_add(volume::HDR_SECTORS).ok_or(-5i64)?;\n    for c in payload.chunks(CHUNK as usize) {\n        v.io(Kind::Write, sector, c).ok_or(-5i64)?; // EIO\n        sector = sector.checked_add(CHUNK as u64 / 512).ok_or(-5i64)?;\n    }\n"),
    ("guest/vol.rs", "glue: a save goes to the half holding the newest copy",
     "Some((h, seq)) => (1 - h.min(1), seq.saturating_add(1)),", "Some((h, seq)) => (h.min(1), seq.saturating_add(1)),"),
    ("guest/vol.rs", "glue: a save does not advance the sequence number",
     "Some((h, seq)) => (1 - h.min(1), seq.saturating_add(1)),", "Some((h, seq)) => (1 - h.min(1), seq),"),
    ("guest/vol.rs", "glue: a save does not remember where the newest copy now is",
     "        *x = Some((h, seq));\n", ""),
    ("guest/vol.rs", "glue: both halves are the same sectors",
     "Some([volume::half(s, n, 0)?, volume::half(s, n, 1)?])", "Some([volume::half(s, n, 0)?, volume::half(s, n, 0)?])"),
    ("guest/vol.rs", "glue: every process has the first volume",
     "let i = self.slot_of.get(k).copied().flatten()?;", "let i = self.slot_of.get(k).copied().flatten()?.min(0);"),
    ("guest/vol.rs", "glue: a volume has no room for its header",
     "div_ceil(CHUNK as u64).saturating_add(1).saturating_mul", "div_ceil(CHUNK as u64).saturating_mul"),
    ("guest/vol.rs", "glue: room says one sector more than a save takes",
     "    volume::room(n)\n}", "    volume::room(n) + 512\n}"),
    ("guest/vol.rs", "glue: a payload over the room is not refused",
     "if payload.len() as u64 > volume::room(n.min(volume::MAX_SECTORS)) {", "if false {"),
    ("guest/vol.rs", "glue: a payload is believed without its digest",
     "Ok((h.finish() == *digest).then_some(payload))", "Ok(Some(payload))"),
    ("guest/vol.rs", "glue: the payload is read from the header's sector",
     "let at = s.checked_add(volume::HDR_SECTORS).ok_or(())?;", "let at = s;"),
    ("guest/vol.rs", "glue: a read keeps the padding of its last request",
     "    out.truncate(n as usize);\n", ""),
    ("guest/vol.rs", "glue: the half claiming the older copy is tried first",
     "if seq_of(&found[1]) > seq_of(&found[0]) { [1, 0] } else { [0, 1] }", "if seq_of(&found[1]) > seq_of(&found[0]) { [0, 1] } else { [1, 0] }"),
    ("guest/vol.rs", "glue: a request the disk failed counts as done",
     "return ok.then_some(out);", "return Some(out);"),
    ("guest/vol.rs", "glue: a request not finished at once is given up",
     "                    if arch::now_us().saturating_sub(start) > TIMEOUT_US {\n                        return None; // the buffers stay with the device; the volume is gone",
     "                    if true {\n                        return None; // the buffers stay with the device; the volume is gone"),
    ("guest/vol.rs", "glue: a volume that cannot be read loads as a new one",
     "    let slot = v.newest.get_mut(k)?;\n    if failed {", "    let slot = v.newest.get_mut(k)?;\n    if false {"),
    ("guest/vol.rs", "glue: a start that cannot read the volume does not keep it down",
     "        if let Some(d) = v.down.get_mut(k) {\n            *d = true;\n        }", "        if let Some(d) = v.down.get_mut(k) {\n            *d = false;\n        }"),
    ("guest/vol.rs", "glue: a start that can read the volume leaves it down",
     "    if let Some(d) = v.down.get_mut(k) {\n        *d = false;\n    }\n    let halves", "    let halves"),
    ("guest/vol.rs", "glue: a save goes over a volume that could not be read",
     "    if v.down.get(k).copied().unwrap_or(false) {\n        return Err(-5); // EIO\n    }\n", ""),
    ("guest/vol.rs", "glue: a copy the core will not use is not refused",
     "vol().and_then(|v| v.down.get_mut(k)) {\n        *d = true;", "vol().and_then(|v| v.down.get_mut(k)) {\n        *d = false;"),
    ("guest/vol.rs", "glue: refusing one process's copy refuses the next process's",
     "vol().and_then(|v| v.down.get_mut(k))", "vol().and_then(|v| v.down.get_mut(k + 1))"),
    # ---- guest/entropy.rs: getrandom's bytes
    ("guest/entropy.rs", "glue: bytes given stay in the pool",
     "            r.take(out);\n", "            out.copy_from_slice(&r.pool[..out.len()]);\n"),
    ("guest/entropy.rs", "glue: a call is done with fewer bytes than it asked for",
     "        if r.have >= out.len() {\n            r.take(out);", "        if r.have > 0 {\n            r.take(out);"),
    ("guest/entropy.rs", "glue: an answer's bytes are not copied into the pool",
     "                        *p = *b;", "                        *p = 0;"),
    ("guest/entropy.rs", "glue: a made-up length is not a failure",
     "                self.buf = Some(buf);\n                false", "                self.buf = Some(buf);\n                true"),
    ("guest/entropy.rs", "glue: a broken queue is not remembered",
     "            Entropy::DeviceBug | Entropy::Broken => {\n                self.broken = true;", "            Entropy::DeviceBug | Entropy::Broken => {\n                self.broken = false;"),
    ("guest/entropy.rs", "glue: a call for more than MAX_FILL is taken",
     "    if out.len() > MAX_FILL {\n        return Fill::Failed;\n    }\n", ""),
    ("guest/entropy.rs", "glue: a caller waits on a request that is already old",
     "if now.saturating_sub(start) >= wait_us || silent_for >= wait_us {", "if now.saturating_sub(start) >= wait_us {"),
    ("guest/entropy.rs", "glue: a long silence is reported at every call",
     "                r.said_silent = true;\n", ""),
    ("guest/entropy.rs", "glue: a caller is told to retry soon however old the request",
     "arch::now_us().saturating_sub(r.asked_at) < FRESH_US", "true"),
    ("guest/entropy.rs", "glue: the device is not asked ahead of need",
     "            r.ask(); // ahead of the next call\n", ""),
    ("guest/entropy.rs", "glue: the CPU's generator is used before the device",
     "    if init_device(alloc) {\n        return Source::Device;\n    }\n    match arch::cpu_rng() {",
     "    match arch::cpu_rng() {"),
    ("guest/entropy.rs", "glue: a generator that never gives is taken as a source",
     "Some(name) if (0..CPU_TRIES).any(|_| arch::cpu_random().is_some()) =>", "Some(name) =>"),
    ("guest/entropy.rs", "glue: a CPU number is given twice",
     "            Some(v) => got.extend_from_slice(&v.to_le_bytes()),", "            Some(v) => got.extend_from_slice(&[v.to_le_bytes(), v.to_le_bytes()].concat()),"),
    ("guest/entropy.rs", "glue: a dry generator writes what it has",
     "                if misses >= CPU_TRIES {\n                    return Fill::NotYet;", "                if misses >= CPU_TRIES {\n                    break;"),
    # ---- guest/phy.rs: frames in and out
    ("guest/phy.rs", "glue: half the receive buffers are posted",
     "for _ in 0..NET_QSIZE {", "for _ in 0..NET_QSIZE / 2 {"),
    ("guest/phy.rs", "glue: a receive buffer is not given back",
     "                    self.rx_post(buf);\n                    self.stats.rx_frames", "                    self.stats.rx_frames"),
    ("guest/phy.rs", "glue: a frame is read with the header before it",
     "buf.read_range(&mut self.bus, hdr, len)", "buf.read_range(&mut self.bus, 0, len)"),
    ("guest/phy.rs", "glue: a buffer with a made-up length is not posted again",
     "                    self.stats.device_faults = self.stats.device_faults.wrapping_add(1);\n                    self.rx_post(buf);", "                    self.stats.device_faults = self.stats.device_faults.wrapping_add(1);"),
    ("guest/phy.rs", "glue: a made-up length is not counted",
     "                    self.stats.device_faults = self.stats.device_faults.wrapping_add(1);\n                    self.rx_post(buf);", "                    self.rx_post(buf);"),
    ("guest/phy.rs", "glue: a fenced-off receive queue is not said",
     "                    crate::println!(\"net: device misbehaved, receive queue fenced off\");\n", ""),
    ("guest/phy.rs", "glue: frames received are not counted",
     "                    self.stats.rx_frames = self.stats.rx_frames.wrapping_add(1);\n", ""),
    ("guest/phy.rs", "glue: frames sent are not counted",
     "                self.stats.tx_frames = self.stats.tx_frames.wrapping_add(1);\n", ""),
    ("guest/phy.rs", "glue: a sent buffer is never taken back",
     "            let Some(b) = b else { break };\n            self.tx_free.push(b);", "            let Some(_b) = b else { break };"),
    ("guest/phy.rs", "glue: a refused frame's buffer is lost",
     "            Err(b) => {\n                self.tx_free.push(b);\n                false", "            Err(_b) => {\n                false"),
    ("guest/phy.rs", "glue: a frame is written over the header",
     "buf.write_at(&mut self.bus, hdr, frame);", "buf.write_at(&mut self.bus, 0, frame);"),
    ("guest/phy.rs", "glue: the device is told the longest frame, not this one",
     "Card::Virtio(d) => d.tx_send(&mut self.bus, buf, frame.len() as u32),", "Card::Virtio(d) => d.tx_send(&mut self.bus, buf, FRAME_MAX),"),
    ("guest/phy.rs", "glue: interrupts are asked for on a fenced-off receive queue",
     "if !self.broken || !on {", "if true {"),
    ("guest/phy.rs", "glue: a fenced-off receive queue cannot stop asking for interrupts",
     "if !self.broken || !on {", "if !self.broken {"),
    ("guest/phy.rs", "glue: an interrupt is never acknowledged",
     "            d.ack_interrupts(&mut self.bus);\n", ""),
    ("guest/phy.rs", "glue: the interrupt line is the next slot's",
     "            Card::Virtio(d) => d.interrupt_id(),\n", "            Card::Virtio(d) => d.interrupt_id() + 1,\n"),
    # ---- guest/vfs.rs: the file system view
    ("guest/vfs.rs", "glue: every tenant sees every secret",
     "if !crate::policy::visible(path.as_bytes(), own.as_bytes()) {", "if false {"),
    ("guest/vfs.rs", "glue: secrets are told apart by the name as the archive spells it",
     "if !crate::policy::visible(path.as_bytes(), own.as_bytes()) {", "if !crate::policy::visible(full.as_bytes(), own.as_bytes()) {"),
    ("guest/vfs.rs", "glue: the archive stops at the first hidden entry",
     "                continue; // another tenant's secret: not in this view", "                break; // another tenant's secret: not in this view"),
    ("guest/vfs.rs", "glue: a hidden entry's bytes are read as the next header",
     "                off = data + (size + 511) / 512 * 512;\n                continue;", "                off = data;\n                continue;"),
    ("guest/vfs.rs", "glue: the prefix field is ignored",
     "let full = if prefix.is_empty() { n } else { alloc::format!(\"{prefix}/{n}\") };", "let full = n;"),
    ("guest/vfs.rs", "glue: the size is read from the mode field",
     "let size = octal(&h[124..136]);", "let size = octal(&h[100..112]);"),
    ("guest/vfs.rs", "glue: a file's directories are not made",
     "                    base.files.insert(path.clone(), (data, size));\n                    base.add_parents(&path);", "                    base.files.insert(path.clone(), (data, size));"),
    ("guest/vfs.rs", "glue: removing a base file leaves no whiteout",
     "        if self.base.files.contains_key(path) || self.base.dirs.contains(path) {\n            self.gone.insert(String::from(path));", "        if false {\n            self.gone.insert(String::from(path));"),
    ("guest/vfs.rs", "glue: a base file renamed away is still under its old name",
     "        if self.base.files.contains_key(from) {\n            self.gone.insert(String::from(from));\n        }\n", ""),
    ("guest/vfs.rs", "glue: a directory with entries is removed",
     "if dir && !self.list(path).is_empty() {", "if false {"),
    ("guest/vfs.rs", "glue: a copy-up takes no bytes from the base",
     "        let id = self.store.create(data)?;\n        self.over.insert(String::from(path), id);\n        Ok(())", "        let id = self.store.create(&[])?;\n        self.over.insert(String::from(path), id);\n        Ok(())"),
    ("guest/vfs.rs", "glue: a descriptor brings a deleted base file back",
     "        match self.stat(path) {\n            Some(Stat { dir: false, .. }) => {}\n            Some(_) => return Err(EISDIR),\n            None => return Err(ENOENT),\n        }\n        let data", "        let data"),
    ("guest/vfs.rs", "glue: a descriptor reads a deleted base file under a new directory",
     "if self.is_gone(path) || self.odirs.contains(path) {", "if self.is_gone(path) {"),
    ("guest/vfs.rs", "glue: O_EXCL is ignored",
     "if flags & O_CREAT != 0 && flags & O_EXCL != 0 {", "if false {"),
    ("guest/vfs.rs", "glue: O_TRUNC is ignored",
     "                    if flags & O_TRUNC != 0 {\n                        self.truncate(path, 0)?;", "                    if false {\n                        self.truncate(path, 0)?;"),
    ("guest/vfs.rs", "glue: a directory is opened for writing",
     "return if write { Err(EISDIR) } else { Ok(true) };", "return Ok(true);"),
    ("guest/vfs.rs", "glue: a file is made where its directory is not",
     "                match self.stat(parent(path)) {\n                    Some(Stat { dir: true, .. }) => {}\n                    Some(_) => return Err(ENOTDIR),\n                    None => return Err(ENOENT),\n                }\n                let id", "                let id"),
    ("guest/vfs.rs", "glue: a directory is renamed",
     "        if s.dir {\n            return Err(EXDEV);\n        }\n", ""),
    ("guest/vfs.rs", "glue: a rename replaces a directory",
     "            if t.dir {\n                return Err(EISDIR);\n            }", "            if false {\n                return Err(EISDIR);\n            }"),
    ("guest/vfs.rs", "glue: a snapshot leaves out directories",
     "            entries.insert(d.as_str(), None);\n", ""),
    ("guest/vfs.rs", "glue: a snapshot is longer than its length says",
     "n.saturating_add(1 + 2 + 4)", "n.saturating_add(1 + 2)"),
    ("guest/vfs.rs", "glue: a snapshot names a path outside /data",
     "if !name.starts_with(prefix.as_str()) || normalize(name) != name {", "if normalize(name) != name {"),
    ("guest/vfs.rs", "glue: a snapshot names a path that is not normal",
     "if !name.starts_with(prefix.as_str()) || normalize(name) != name {", "if !name.starts_with(prefix.as_str()) {"),
]

def planted():
    """The MUTANTS list of ../tests/mutants.py, then TRUSTED, UNSTATED and
    GLUE above: (file, description, old, new). The first is read as text,
    because that script runs Verus when it is imported."""
    src = (CORE / "tests" / "mutants.py").read_text()
    start = src.index("MUTANTS = [")
    end = src.index("\n]\n", start) + 2
    scope = {}
    exec(src[start:end], scope)
    return scope["MUTANTS"] + TRUSTED + UNSTATED + GLUE


def has_tests(fname):
    return (UNIT / "src" / "tests" / pathlib.Path(fname).name).exists()


# What a run of the tests may hold at most, at least: twice what the tests
# hold with no bug planted, and never less than this. A planted bug that
# makes a test take memory without end would otherwise stall the machine
# (with swap) long before the time limit: the first nightly run in CI lost
# its runner that way, part way through the list.
MEMORY = 4 << 30
PAGE = os.sysconf("SC_PAGE_SIZE") if hasattr(os, "sysconf") else 4096


def held(group):
    """Bytes the processes of process group `group` hold in memory, from
    /proc (Linux; 0 where there is none)."""
    total = 0
    for d in os.listdir("/proc") if os.path.isdir("/proc") else []:
        if d.isdigit():
            try:
                with open(f"/proc/{d}/stat") as f:
                    s = f.read()
            except OSError:
                continue
            fields = s[s.rindex(")") + 2:].split()  # from field 3, the state
            if int(fields[2]) == group:  # field 5, the process group
                total += int(fields[21]) * PAGE  # field 24, pages resident
    return total


def source(root, fname):
    """Where a bug's file is: `../src/<file>`, or `../guest/...` for the glue."""
    return root / fname if fname.startswith("guest/") else root / "src" / fname


class Worker:
    """A private copy of the sources and its own build directory."""

    def __init__(self, n, work, built=None):
        self.tree = work / f"tree{n}"
        self.target = work / f"target{n}"
        if self.tree.exists():
            shutil.rmtree(self.tree)
        (self.tree / "core").mkdir(parents=True)
        # Copies dated now, not as the originals: cargo decides what to rebuild
        # by date, and a build directory left by an earlier run holds the last
        # bug that run planted, built after the originals were last changed.
        shutil.copytree(CORE / "src", self.tree / "core" / "src", copy_function=shutil.copy)
        shutil.copytree(UNIT, self.tree / "core" / "unit", copy_function=shutil.copy, ignore=shutil.ignore_patterns("target"))
        (self.tree / "core" / "guest").mkdir()
        for f in GLUE_FILES:
            shutil.copy(CORE / "guest" / f, self.tree / "core" / "guest" / f)
        if built and not self.target.exists():
            # Start from a finished build, so the dependencies are compiled once.
            shutil.copytree(built, self.target)
        self.env = dict(os.environ, CARGO_TARGET_DIR=str(self.target))
        self.limit, self.memory = 3600, None
        for first in (True, False):
            # The first run may build everything, dependencies included; the
            # second is timed, a run as a planted bug makes it: the crate
            # built again (its sources are newer), then the tests.
            if not first:
                lib = self.tree / "core" / "unit" / "src" / "lib.rs"
                lib.write_text(lib.read_text())
            t0 = time.time()
            code, out, _ = self.test()
            if code != 0:
                raise RuntimeError(f"the unit tests must pass before any bug is planted:\n{out[-4000:]}")
        # A planted bug can make a loop endless, or make a test take memory
        # without end: a run that takes far longer than this one did, or
        # holds far more memory, is a run in which a test noticed.
        self.limit = max(120, 20 * (time.time() - t0))
        self.memory = max(MEMORY, 2 * self.peak)

    def test(self, *args):
        """Build and run the tests. Returns (exit code, output, why they
        were stopped); the exit code is None if they were stopped."""
        p = subprocess.Popen(["cargo", "test", "-q", "--lib", "--", *args], cwd=self.tree / "core" / "unit", env=self.env,
                             stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, start_new_session=True)
        out = []
        reader = threading.Thread(target=lambda: out.append(p.stdout.read()))
        reader.start()
        end, why, self.peak = time.time() + self.limit, None, 0
        while p.poll() is None:
            self.peak = max(self.peak, held(p.pid))
            if time.time() > end:
                why = "a test never ended"
            elif self.memory and self.peak > self.memory:
                why = f"a test took more than {self.memory / 2**30:.1f} GiB of memory"
            if why:
                os.killpg(p.pid, signal.SIGKILL)
                break
            time.sleep(0.1)
        p.wait()
        reader.join()
        return (None if why else p.returncode), "".join(out), why

    def plant(self, fname, what, old, new):
        f = source(self.tree / "core", fname)
        text = f.read_text()
        if text.count(old) != 1:
            return "STALE", "its anchor is not in the source exactly once"
        f.write_text(text.replace(old, new))
        try:
            code, out, why = self.test()
            if code == 0:
                # The slow tests of this module, which the default run skips.
                code, out, why = self.test("--ignored", f"tests::{pathlib.Path(fname).stem}::")
                if code == 0:
                    return "SURVIVED", ""
            if code is None:
                return "killed", why
            if "error: could not compile" in out:
                return "NOBUILD", "does not compile without Verus, so it tests nothing here"
            failed = [l.split()[1] for l in out.splitlines() if l.startswith("test ") and l.rstrip().endswith("FAILED")]
            failed = failed or [l.strip() for l in out.splitlines() if l.strip().startswith("tests::")]
            names = sorted({t.split()[0].split("::")[-1] for t in failed})
            return "killed", f"{len(names)} tests, e.g. {names[0]}" if names else "the test program died"
        finally:
            f.write_text(text)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("files", nargs="*")
    ap.add_argument("-j", type=int, default=max(1, (os.cpu_count() or 2) // 2))
    ap.add_argument("--all", action="store_true")
    ap.add_argument("--list", action="store_true")
    ap.add_argument("--places", action="store_true")
    a = ap.parse_args()

    mutants = planted()
    if a.places:
        bad = 0
        for fname, what, old, _ in mutants:
            n = source(CORE, fname).read_text().count(old)
            if n != 1:
                bad += 1
                print(f"FAIL  {fname}: the text this bug replaces is there {n} times, not once; update the bug: {what}")
        print(f"{len(mutants)} planted bugs, {f'{bad} without their place in the source' if bad else 'each with its place in the source'}")
        return 1 if bad else 0
    files = sorted({m[0] for m in mutants})
    if a.list:
        for f in files:
            print(f"{sum(m[0] == f for m in mutants):4}  {f:14} {'unit tests' if has_tests(f) else 'no unit tests yet'}")
        print(f"{len(mutants):4}  in all")
        return 0
    unknown = [f for f in a.files if f not in files]
    if unknown:
        sys.exit(f"no planted bugs in: {', '.join(unknown)}")
    chosen = [m for m in mutants if (m[0] in a.files if a.files else a.all or has_tests(m[0]))]
    left_out = sorted({m[0] for m in mutants} - {m[0] for m in chosen})
    # PART=i/n: only every n-th bug, from the i-th (i from 1). One after
    # another they no longer fit in one nightly job: it runs the parts side
    # by side.
    if os.environ.get("PART"):
        i, n = (int(x) for x in os.environ["PART"].split("/"))
        if not 1 <= i <= n:
            sys.exit(f"PART={i}/{n}: the part is from 1 to {n}")
        chosen = chosen[i - 1::n]
    for key in EXPECTED:
        if not any((m[0], m[1]) == key for m in mutants):
            print(f"note: EXPECTED lists a bug that ../tests/mutants.py no longer plants: {key[0]}: {key[1]}")

    work = pathlib.Path(os.environ.get("CARGO_TARGET_DIR", UNIT / "target")) / "mutants"
    work.mkdir(parents=True, exist_ok=True)
    todo = queue.Queue()
    for i, m in enumerate(chosen):
        todo.put((i, m))
    results = [None] * len(chosen)
    lock = threading.Lock()
    stopped = []

    def run(w, n):
        try:
            w = w or Worker(n, work, built=first.target)
            while True:
                try:
                    i, (fname, what, old, new) = todo.get_nowait()
                except queue.Empty:
                    return
                verdict, detail = w.plant(fname, what, old, new)
                if verdict == "SURVIVED" and (fname, what) in EXPECTED:
                    verdict, detail = "expected", EXPECTED[(fname, what)]
                results[i] = verdict
                with lock:
                    print(f"{verdict:9} {fname}: {what}" + (f"   [{detail}]" if detail else ""), flush=True)
        except Exception as e:  # shown below; the other workers finish the list
            stopped.append(e)

    try:
        first = Worker(0, work)
    except RuntimeError as e:
        sys.exit(str(e))
    workers = min(a.j, max(1, len(chosen)))
    print(f"{len(chosen)} planted bugs, {workers} at a time; a run of the tests is stopped after "
          f"{first.limit:.0f} s or {first.memory / 2**30:.1f} GiB", flush=True)
    threads = [threading.Thread(target=run, args=(first if n == 0 else None, n)) for n in range(workers)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    if any(r is None for r in results):
        sys.exit("stopped early: " + "; ".join(str(e) for e in stopped))

    count = {v: results.count(v) for v in ("killed", "expected", "SURVIVED", "NOBUILD", "STALE")}
    print(f"\n{len(chosen)} planted bugs: {count['killed']} killed, {count['SURVIVED']} survived, "
          f"{count['expected']} expected to survive, {count['NOBUILD']} did not build, {count['STALE']} stale")
    if left_out and not a.files:
        n = sum(m[0] in left_out for m in mutants)
        print(f"not run: {n} planted bugs in modules with no unit tests yet ({', '.join(f.removesuffix('.rs') for f in left_out)})")
    return 1 if count["SURVIVED"] or count["STALE"] else 0


if __name__ == "__main__":
    sys.exit(main())
