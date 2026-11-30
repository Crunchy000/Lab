#!/usr/bin/env python3
"""Proof sanity check: each mutant plants a real driver bug. Verus must REJECT
every one with a verification error (not a compile error). If a mutant
verifies, the proofs are not saying what we claim.

usage: python3 tests/mutants.py /path/to/verus
"""
import json, shutil, subprocess, sys, tempfile, pathlib

MUTANTS = [
    # ---- virtqueue: shared-memory ring protocol
    ("virtq.rs", "avail.idx published before the ring slot is written (device sees a stale head)",
     "        self.mem.write_avail_slot(bus, slot, h);\n        self.mem.publish(bus);\n",
     "        self.mem.publish(bus);\n        self.mem.write_avail_slot(bus, slot, h);\n"),
    ("virtq.rs", "last descriptor keeps the NEXT flag (device walks off the chain)",
     "has_next: !last,", "has_next: true,"),
    ("virtq.rs", "descriptor links to itself (device loops forever)",
     "let next = if last { 0 } else { descs[i + 1] };", "let next = if last { 0 } else { descs[i] };"),
    ("virtq.rs", "free stack not shrunk: in-flight descriptors stay allocatable",
     "        self.free.truncate(k);\n", ""),
    ("virtq.rs", "no free-descriptor check: chain bigger than what is free",
     "if self.broken || n == 0 || n > self.free.len() {", "if self.broken || n == 0 {"),
    ("virtq.rs", "used-ring id trusted without a range check",
     "if id >= self.size as u32 {", "if false {"),
    ("virtq.rs", "descriptors recycled without unlocking (device may still be reading them)",
     "                self.mem.reclaim(Ghost(h as nat));\n", ""),
    ("virtq.rs", "descriptor double-free on completion",
     "                assert(self.free@ =~= mid_free + s);\n",
     "                self.free.push(slot.descs[0]);\n"),
    # ---- virtio-blk: request format (virtio 1.2 §5.2.6)
    ("blk.rs", "read request marks its data buffer device-readable",
     "let device_writes_data = match kind {\n            Kind::Read => true,",
     "let device_writes_data = match kind {\n            Kind::Read => false,"),
    ("blk.rs", "read request sent with the write opcode",
     "req.hdr.write_le32(bus, 0, match kind {\n            Kind::Read => VIRTIO_BLK_T_IN,",
     "req.hdr.write_le32(bus, 0, match kind {\n            Kind::Read => VIRTIO_BLK_T_OUT,"),
    ("blk.rs", "sector written at the wrong header offset",
     "req.hdr.write_le64(bus, 8, sector);", "req.hdr.write_le64(bus, 4, sector);"),
    ("blk.rs", "no end-of-disk check",
     "if sector > self.capacity || nsec > self.capacity - sector {", "if sector > self.capacity {"),
    # ---- virtio-blk: device initialization (virtio 1.2 §3.1.1)
    ("blk.rs", "DRIVER_OK set instead of FEATURES_OK",
     "        transport.add_status(bus, FEATURES_OK);\n", "        transport.add_status(bus, DRIVER_OK);\n"),
    ("blk.rs", "FEATURES_OK not re-read: queue set up although the device may have refused",
     "if !transport.confirm_features(bus) {", "if false {"),
    ("blk.rs", "driver accepts a feature the device did not offer",
     "transport.set_features(bus, want);", "transport.set_features(bus, want | 0x1000_0000);"),
    # ---- virtio-net: buffer format (virtio 1.2 §5.1.6)
    ("net.rs", "receive buffer posted device-readable (device cannot write the frame)",
     "bufs.push(Buf { addr: buf.get_addr(), len, write: true });",
     "bufs.push(Buf { addr: buf.get_addr(), len, write: false });"),
    ("net.rs", "receive buffer smaller than a full frame accepted",
     "if len < RX_MIN {", "if len < NET_HDR {"),
    ("net.rs", "transmit header left uninitialized (stale offload flags)",
     "        buf.write_le32(bus, 4, 0);\n", ""),
    ("net.rs", "transmit length not checked against the buffer (device reads past it)",
     "|| n > len - NET_HDR {", "{"),
    ("net.rs", "transmit descriptor omits the virtio-net header",
     "len: NET_HDR + n, write: false", "len: n, write: false"),
    ("net.rs", "received length trusted without checking it fits the buffer",
     "if len < NET_HDR || len > token.get_len() {", "if len < NET_HDR {"),
    ("net.rs", "DRIVER_OK before the transmit queue is set up",
     "        transport.setup_queue(bus, TXQ, &tmem);\n", ""),
    # ---- virtio-rng: the entropy source (rng.rs)
    ("rng.rs", "entropy buffer posted device-readable: the device cannot fill it",
     "bufs.push(Buf { addr: buf.get_addr(), len, write: true });", "bufs.push(Buf { addr: buf.get_addr(), len, write: false });"),
    ("rng.rs", "returned length trusted without checking it fits the buffer",
     "if len > token.get_len() {", "if false {"),
    ("rng.rs", "DRIVER_OK before the queue is set up",
     "        transport.setup_queue(bus, REQUESTQ, &mem);\n", ""),
    # ---- isolation core: page tables (mmu.rs)
    ("mmu.rs", "app region starts one 2 MiB block early: the core's last block opened to the app",
     "pub const APP_FIRST: u64 = 64;", "pub const APP_FIRST: u64 = 63;"),
    ("mmu.rs", "core memory mapped with EL0 access",
     "pub const CORE_FLAGS: u64 = 0x0040_0000_0000_0705;", "pub const CORE_FLAGS: u64 = 0x0040_0000_0000_0745;"),
    ("mmu.rs", "core memory executable by the app (UXN clear)",
     "pub const CORE_FLAGS: u64 = 0x0040_0000_0000_0705;", "pub const CORE_FLAGS: u64 = 0x0000_0000_0000_0705;"),
    ("mmu.rs", "app memory executable by the core (PXN clear, ret2user)",
     "pub const APP_FLAGS: u64 = 0x0020_0000_0000_0745;", "pub const APP_FLAGS: u64 = 0x0000_0000_0000_0745;"),
    ("mmu.rs", "device memory (virtio, GIC, UART) open to the app",
     "pub const DEV_BLOCK: u64 = 0x0060_0000_0000_0401;", "pub const DEV_BLOCK: u64 = 0x0060_0000_0000_0441;"),
    ("mmu.rs", "unused level-1 entry points at a table nobody built",
     "    l1.push(0);\n    l1.push(0);\n", "    l1.push(0x4000_0003);\n    l1.push(0);\n"),
    ("mmu.rs", "builder's app range off by one",
     "if APP_FIRST <= j && j < APP_LAST {", "if APP_FIRST <= j && j <= APP_LAST {"),
    ("mmu.rs", "half of the core region left unmapped",
     "pub const CORE_BLOCKS: u64 = 64;", "pub const CORE_BLOCKS: u64 = 32;"),
    ("mmu.rs", "process window ignores its own region: identity-mapped, so every process shares process 0's memory",
     "            (pb | (base & 0x3ff_ffffu64)) | APP_FLAGS\n", "            base | APP_FLAGS\n"),
    ("mmu.rs", "process regions overlap: region size halved, so one window runs past its region",
     "pub const APP_SIZE: u64 = 0x0400_0000;", "pub const APP_SIZE: u64 = 0x0200_0000;"),
    ("mmu.rs", "region base only 2 MiB aligned: a window can straddle another process's region",
     "    &&& pb & 0x3ff_ffff == 0\n", "    &&& pb & 0x1f_ffff == 0\n"),
    # ---- isolation core: syscall boundary (sys.rs)
    ("sys.rs", "user pointer checked but not its length",
     "addr >= APP_START && len <= APP_END - APP_START && addr <= APP_END - len",
     "addr >= APP_START && addr < APP_END"),
    ("sys.rs", "write_user ignores the app's buffer capacity",
     "if n > cap || !user_range(addr, n) {", "if !user_range(addr, n) {"),
    ("sys.rs", "ELF segment placed without a range check",
     "if n > memsz || !user_range(vaddr, memsz) {", "if n > memsz {"),
    ("sys.rs", "clear_user (mmap/brk zeroing) without a range check",
     "    if !user_range(addr, len) {\n        return false;\n    }\n    zero_user(addr, len);",
     "    zero_user(addr, len);"),
    # ---- resource policy: budgets, ports, fds, paths (policy.rs)
    ("policy.rs", "budget grants a reservation larger than what is left",
     "if self.used <= self.cap && n <= self.cap - self.used {", "if self.used <= self.cap && n <= self.cap {"),
    ("policy.rs", "budget give-back can underflow (frees more than was taken)",
     "self.used = if n <= self.used { self.used - n } else { 0 };", "self.used = self.used - n;"),
    ("policy.rs", "a growing file is checked against the cap alone, not the total in use",
     "if rest <= self.cap && new_n <= self.cap - rest {", "if new_n <= self.cap {"),
    ("policy.rs", "descriptor number one past the table is accepted",
     "if fd >= 0 && (fd as u64) < len as u64 {", "if fd >= 0 && (fd as u64) <= len as u64 {"),
    ("policy.rs", "descriptor allocation hands out a slot that is already in use",
     "        if !used[i] {\n            return Some(i);", "        if used[i] {\n            return Some(i);"),
    ("policy.rs", "a port outside the process's allow-list is granted",
     "if restricted && !contains(allowed, port) {", "if false && restricted && !contains(allowed, port) {"),
    ("policy.rs", "a port already owned by another process is granted again",
     "        if self.owner_of(port).is_some() {\n            return Grant::InUse;", "        if false {\n            return Grant::InUse;"),
    ("policy.rs", "releasing a port removes any process's claim on it, not only the caller's",
     "if c.port == port && c.owner == owner {", "if c.port == port {"),
    ("policy.rs", "a restarted process keeps some of its ports",
     "if c.owner == owner {\n                    self.e.set(i, None);", "if c.owner == owner && c.port == 0 {\n                    self.e.set(i, None);"),
    ("policy.rs", "a `..` component is kept in the path instead of resolved",
     "} else if len == 2 && p[i] == 46 && p[i + 1] == 46 {", "} else if false {"),
    ("policy.rs", "a `.` component is kept in the path",
     "if len == 1 && p[i] == 46 {", "if false {"),
    ("policy.rs", "empty path components (`//`) are kept",
     "        if p[i] == 47 {\n            i += 1;\n            continue;", "        if false {\n            i += 1;\n            continue;"),
]


def run(verus, src):
    p = subprocess.run([verus, str(src / "main.rs"), "--output-json"],
                       capture_output=True, text=True)
    try:
        return json.loads(p.stdout)["verification-results"]
    except Exception:
        return {"success": False, "errors": 0, "compile_error": p.stderr[-2000:]}


def main():
    verus = sys.argv[1]
    root = pathlib.Path(__file__).resolve().parent.parent / "src"
    base = run(verus, root)
    assert base["success"], f"unmutated code must verify: {base}"
    failed = False
    for fname, what, old, new in MUTANTS:
        with tempfile.TemporaryDirectory() as d:
            d = pathlib.Path(d) / "src"
            shutil.copytree(root, d)
            f = d / fname
            text = f.read_text()
            assert text.count(old) == 1, f"mutant anchor not found exactly once: {what}"
            f.write_text(text.replace(old, new))
            r = run(verus, d)
            if r.get("success"):
                print(f"FAIL  mutant VERIFIED (proofs too weak): {what}"); failed = True
            elif r.get("errors", 0) > 0:
                print(f"ok    rejected ({r['errors']} verification errors): {what}")
            else:
                print(f"FAIL  mutant did not compile, so it tests nothing: {what}\n{r.get('compile_error','')}")
                failed = True
    print(f"{len(MUTANTS)} mutants, {'some survived' if failed else 'all rejected'}")
    sys.exit(1 if failed else 0)


main()
