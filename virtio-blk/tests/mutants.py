#!/usr/bin/env python3
"""Proof sanity check: each mutant plants a real driver bug. Verus must REJECT
every one with a verification error (not a compile error). If a mutant
verifies, the proofs are not saying what we claim.

usage: python3 tests/mutants.py /path/to/verus
"""
import json, os, shutil, subprocess, sys, tempfile, pathlib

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
     "pub const PG_RW: u64 = 0x0060_0000_0000_0747;", "pub const PG_RW: u64 = 0x0040_0000_0000_0747;"),
    ("mmu.rs", "device memory (virtio, GIC, UART) open to the app",
     "pub const DEV_BLOCK: u64 = 0x0060_0000_0000_0401;", "pub const DEV_BLOCK: u64 = 0x0060_0000_0000_0441;"),
    ("mmu.rs", "unused level-1 entry points at a table nobody built",
     "    l1.push(0);\n    l1.push(0);\n", "    l1.push(0x4000_0003);\n    l1.push(0);\n"),
    ("mmu.rs", "builder's app range off by one",
     "if APP_FIRST <= j && j < APP_LAST {", "if APP_FIRST <= j && j <= APP_LAST {"),
    ("mmu.rs", "half of the core region left unmapped",
     "pub const CORE_BLOCKS: u64 = 64;", "pub const CORE_BLOCKS: u64 = 32;"),
    ("mmu.rs", "process window ignores its own region: identity-mapped, so every process shares process 0's memory",
     "            pb | (i << 12u64) | PG_RW\n", "            0x4800_0000 | (i << 12u64) | PG_RW\n"),
    ("mmu.rs", "process regions overlap: region size halved, so one window runs past its region",
     "pub const APP_SIZE: u64 = 0x0400_0000;", "pub const APP_SIZE: u64 = 0x0200_0000;"),
    ("mmu.rs", "region base only 2 MiB aligned: a window can straddle another process's region",
     "    &&& pb & 0x3ff_ffff == 0\n", "    &&& pb & 0x1f_ffff == 0\n"),
    # ---- isolation core: syscall boundary (sys.rs)
    ("sys.rs", "user pointer checked but not its length",
     "addr >= APP_START && len <= APP_END - APP_START && addr <= APP_END - len",
     "addr >= APP_START && addr < APP_END"),
    ("sys.rs", "write_user ignores the app's buffer capacity",
     "if n > cap || !pm.range_ok(addr, n, true) {", "if !pm.range_ok(addr, n, true) {"),
    ("sys.rs", "ELF segment placed without a range check",
     "if n > memsz || !pm.range_ok(vaddr, memsz, true) {", "if n > memsz {"),
    ("sys.rs", "clear_user (mmap/brk zeroing) without a range check",
     "    if !pm.range_ok(addr, len, true) {\n        return false;\n    }\n    zero_user(pm, addr, len);",
     "    zero_user(pm, addr, len);"),
    # ---- page map: 4 KiB pages, W^X (mmu.rs)
    ("mmu.rs", "read-write pages also executable by the app (W^X broken)",
     "pub const PG_RW: u64 = 0x0060_0000_0000_0747;", "pub const PG_RW: u64 = 0x0020_0000_0000_0747;"),
    ("mmu.rs", "read-only pages writable by the app",
     "pub const PG_R: u64 = 0x0060_0000_0000_07c7;", "pub const PG_R: u64 = 0x0060_0000_0000_0747;"),
    ("mmu.rs", "buffer check looks only at the first page (a buffer may run into an unmapped page)",
     "let last = ((addr + len - 1) >> 12u64) - 0x48000;", "let last = (addr >> 12u64) - 0x48000;"),
    ("mmu.rs", "buffer check lets the core write into a read-only or executable page",
     "let ok = if write { p == P_RW } else", "let ok = if write { p != P_NONE } else"),
    ("mmu.rs", "unmapping changes the permission but leaves the old descriptor in the table",
     "            self.l3.set(i as usize, e);\n", ""),
    ("mmu.rs", "a level-2 entry points at the wrong level-3 table",
     "(l3_addr + (j - APP_FIRST) * 4096) | 3", "(l3_addr + (j - APP_FIRST + 1) * 4096) | 3"),
    ("mmu.rs", "an executable page is also writable",
     "pub const PG_RX: u64 = 0x0020_0000_0000_07c7;", "pub const PG_RX: u64 = 0x0020_0000_0000_0747;"),
    # ---- verified slot tables: descriptors, TCP and UDP sockets (slots.rs)
    ("slots.rs", "a table grows past its cap",
     "        } else if n < self.cap {\n            self.v.push(Some(x));", "        } else if true {\n            self.v.push(Some(x));"),
    ("slots.rs", "insert overwrites a live entry instead of finding a vacant slot",
     "            if self.v[i].is_none() {\n                break;", "            if i + 1 == n || self.v[i].is_none() {\n                break;"),
    ("slots.rs", "insert skips a vacant slot and appends (not the lowest free slot)",
     "        if i < n {\n            self.v.set(i, Some(x));", "        if i + 1 < n {\n            self.v.set(i, Some(x));"),
    ("slots.rs", "remove leaves the entry in place",
     "            self.v.set_and_swap(i, &mut out);\n            out", "            None"),
    ("slots.rs", "clear leaves the entries",
     "        self.v.clear();", ""),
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
    # ---- UDP/IP in the core: parser and builder (udp.rs)
    ("udp.rs", "UDP parser trusts the IP total length (payload can run past the frame)",
     "if total < ihl + UDP_HDR || ETH_HDR + total > f.len() {", "if total < ihl + UDP_HDR {"),
    ("udp.rs", "UDP parser accepts an IP header length below the minimum",
     "if ihl < IP_MIN || ETH_HDR + ihl + UDP_HDR > f.len() {", "if ETH_HDR + ihl + UDP_HDR > f.len() {"),
    ("udp.rs", "UDP parser trusts the UDP length (payload can run past the IP packet)",
     "if ulen < UDP_HDR || u + ulen > ETH_HDR + total {", "if ulen < UDP_HDR {"),
    ("udp.rs", "UDP parser skips the IPv4 header checksum",
     "if !valid(sum_words(f, ETH_HDR, u)) {", "if false {"),
    ("udp.rs", "UDP parser accepts datagrams for another address",
     "if f[ETH_HDR + 16] != our_ip[0] ||", "if false && f[ETH_HDR + 16] != our_ip[0] ||"),
    ("udp.rs", "UDP parser accepts any IP protocol",
     "if f[ETH_HDR + 9] != 17 {", "if false {"),
    ("udp.rs", "UDP parser accepts fragments (a piece taken for a whole datagram)",
     "if rd16(f, ETH_HDR + 6) & 0x3fff != 0 {", "if false {"),
    ("udp.rs", "UDP parser swaps source and destination port",
     "src_port: rd16(f, u),\n        dst_port: rd16(f, u + 2),", "src_port: rd16(f, u + 2),\n        dst_port: rd16(f, u),"),
    ("udp.rs", "a checksum total of zero is accepted as valid",
     "{\n    sum > 0 && sum % 65535 == 0\n}\n\n#[derive(Clone, Copy)]", "{\n    sum % 65535 == 0\n}\n\n#[derive(Clone, Copy)]"),
    ("udp.rs", "an odd trailing byte is summed without its padding shift",
     "acc = acc + (b[i] as u64) * 256;", "acc = acc + (b[i] as u64);"),
    ("udp.rs", "16-bit words read in the wrong byte order",
     "(b[i] as u16) * 256 + (b[i + 1] as u16)", "(b[i + 1] as u16) * 256 + (b[i] as u16)"),
    ("udp.rs", "built frame carries the wrong IP total length",
     "put16(&mut v, 16, (IP_MIN + UDP_HDR + plen) as u16);", "put16(&mut v, 16, (UDP_HDR + plen) as u16);"),
    ("udp.rs", "built frame has source and destination port swapped",
     "put16(&mut v, 34, src_port);\n    put16(&mut v, 36, dst_port);", "put16(&mut v, 34, dst_port);\n    put16(&mut v, 36, src_port);"),
    ("udp.rs", "built frame copies the payload to the wrong offset",
     "put8(&mut v, 42 + k, payload[k]);", "put8(&mut v, 41 + k, payload[k]);"),
    # ---- ICMP, fragment reassembly and fragmentation (ip.rs)
    ("ip.rs", "IP parser trusts the total length (payload can run past the frame)",
     "if total < ihl || ETH_HDR + total > f.len() {", "if total < ihl {"),
    ("ip.rs", "IP parser accepts a header length below the minimum",
     "if ihl < IP_MIN || ETH_HDR + ihl > f.len() {", "if ETH_HDR + ihl > f.len() {"),
    ("ip.rs", "IP parser skips the header checksum",
     "if !valid(sum_words(f, ETH_HDR, ETH_HDR + ihl)) {", "if false {"),
    ("ip.rs", "echo reply sent for an oversize request",
     "i.payload_len < 8 || i.payload_len > FRAG_PAYLOAD {", "i.payload_len < 8 {"),
    ("ip.rs", "echo reply sent for any ICMP type, not only a request",
     "if f[off] != 8 || f[off + 1] != 0 {", "if f[off + 1] != 0 {"),
    ("ip.rs", "port unreachable quotes more than the header and 8 bytes",
     "let quote = ETH_HDR + i.ihl + 8;", "let quote = ETH_HDR + i.ihl + 16;"),
    ("ip.rs", "a fragment may overwrite a block that already arrived",
     "if !self.have[b] {", "if true {"),
    ("ip.rs", "a fragment at an offset that is not a multiple of 8 is accepted",
     "if len == 0 || off % 8 != 0 || off > MAX_IP_PAYLOAD", "if len == 0 || off > MAX_IP_PAYLOAD"),
    ("ip.rs", "a fragment may write past the end of the reassembly buffer",
     "off > MAX_IP_PAYLOAD || len > MAX_IP_PAYLOAD - off {", "off > MAX_IP_PAYLOAD {"),
    ("ip.rs", "a datagram is called complete with blocks still missing",
     "            if !self.have[c] {\n                return Add::Pending;", "            if false {\n                return Add::Pending;"),
    ("ip.rs", "fragmentation marks a full-size last piece as having more to come",
     "    if rest > FRAG_PAYLOAD {", "    if rest >= FRAG_PAYLOAD {"),
    ("ip.rs", "fragment size is not a multiple of 8",
     "pub const FRAG_PAYLOAD: usize = 1480;", "pub const FRAG_PAYLOAD: usize = 1481;"),
    ("ip.rs", "ARP parser accepts a frame too short to hold an ARP packet",
     "if f.len() < 42 || f.len() > 65535 {", "if f.len() > 65535 {"),
    ("ip.rs", "ARP parser accepts a request for someone else's address",
     "if f[38] != our_ip[0] || f[39] != our_ip[1]", "if false && f[38] != our_ip[0] || f[39] != our_ip[1]"),
    ("ip.rs", "ARP answer is built as a request, not a reply",
     "    put16(&mut v, 20, 2);\n    v\n}", "    put16(&mut v, 20, 1);\n    v\n}"),
    ("ip.rs", "TCP router routes any IP protocol as TCP",
     "if i.proto != 6 || i.flags_off & 0x3fff != 0 || i.payload_len < 20 {", "if i.flags_off & 0x3fff != 0 || i.payload_len < 20 {"),
    ("ip.rs", "TCP router reads ports from a packet too short to hold a TCP header",
     "i.flags_off & 0x3fff != 0 || i.payload_len < 20 {", "i.flags_off & 0x3fff != 0 {"),
    ("ip.rs", "TCP router accepts a TCP header length below 5 words",
     "if doff < 20 || doff > i.payload_len {", "if doff > i.payload_len {"),
    ("ip.rs", "TCP router accepts a TCP header longer than the packet",
     "if doff < 20 || doff > i.payload_len {", "if doff < 20 {"),
    # ---- core ownership (SMP)
    ("cores.rs", "claim takes a core another container already owns",
     "if core >= self.e.len() || self.e[core].is_some() {", "if core >= self.e.len() {"),
    ("cores.rs", "claim_any hands out a core that is already owned",
     "            if self.e[i].is_none() {\n                self.e.set(i, Some(owner));\n                return Some(i);",
     "            if true {\n                self.e.set(i, Some(owner));\n                return Some(i);"),
    ("cores.rs", "release_owner frees every container's cores, not just the owner's",
     "            if self.e[i] == Some(owner) {\n                self.e.set(i, None);",
     "            if self.e[i].is_some() {\n                self.e.set(i, None);"),
    ("cores.rs", "may_run says yes to any container once the core is owned",
     "core < self.e.len() && self.e[core] == Some(owner)", "core < self.e.len() && self.e[core].is_some()"),
    ("cores.rs", "claim_in hands out a started core that is already owned",
     "            if self.e[i].is_none() {\n                let c = i;",
     "            if true {\n                let c = i;"),
    ("cores.rs", "claim_in places a container on a core that was never started",
     "while i < hi && i < self.e.len()", "while i < self.e.len()"),
    ("cores.rs", "owner reports the neighbouring core's container",
     "if core < self.e.len() { self.e[core] } else { None }",
     "if core + 1 < self.e.len() { self.e[core + 1] } else { None }"),
    ("cores.rs", "holds_none says a container with a core holds none (it would also run on the boot core)",
     "            if self.e[i] == Some(owner) {\n                assert(self.held(i as int, owner));\n                return false;",
     "            if self.e[i] == Some(owner) && i > 0 {\n                assert(self.held(i as int, owner));\n                return false;"),
    # ---- memory chunk ownership
    ("chunks.rs", "claim takes a memory chunk another container already owns",
     "if chunk >= self.e.len() || self.e[chunk].is_some() {", "if chunk >= self.e.len() {"),
    ("chunks.rs", "claim_any hands out a memory chunk that is already owned",
     "            if self.e[i].is_none() {\n                self.grant(i, owner);",
     "            if true {\n                self.grant(i, owner);"),
    ("chunks.rs", "release_owner frees every container's memory chunks, not just the owner's",
     "            if self.e[i] == Some(owner) {\n                self.e.set(i, None);",
     "            if self.e[i].is_some() {\n                self.e.set(i, None);"),
    ("chunks.rs", "may_map says yes to any container once the memory chunk is owned",
     "chunk < self.e.len() && self.e[chunk] == Some(owner)", "chunk < self.e.len() && self.e[chunk].is_some()"),
    ("chunks.rs", "a chunk not known clean is handed over without being wiped (the last owner's data leaks)",
     "        if !self.clean[c] {\n            self.ram.zero(c);\n        }\n", ""),
    ("chunks.rs", "the wipe hits chunk 0 instead of the chunk being handed over",
     "            self.ram.zero(c);", "            self.ram.zero(0);"),
    ("chunks.rs", "a granted chunk stays marked clean, so after release it is handed on unwiped",
     "        self.clean.set(c, false);", "        self.clean.set(c, true);"),
    ("chunks.rs", "a wipe is skipped when the chunk was clean once, even though it was owned since",
     "        if !self.clean[c] {", "        if false && !self.clean[c] {"),
    # ---- untrusted TCP server (netd) gate
    ("netd_msg.rs", "netd may send frames with any source MAC",
     "        if !mac_eq(m, 7, our_mac) {\n            return NetdMsg::Ignore;\n        }\n", ""),
    ("netd_msg.rs", "netd may send IPv4 from any source address",
     "if m.len() >= 35 && ip_eq(m, 27, our_ip) {", "if m.len() >= 35 {"),
    ("netd_msg.rs", "netd may send ARP claiming another host's address",
     "if m.len() >= 43 && mac_eq(m, 23, our_mac) && ip_eq(m, 29, our_ip) {", "if m.len() >= 43 && mac_eq(m, 23, our_mac) {"),
    ("netd_msg.rs", "netd may send ARP with another host's MAC",
     "if m.len() >= 43 && mac_eq(m, 23, our_mac) && ip_eq(m, 29, our_ip) {", "if m.len() >= 43 && ip_eq(m, 29, our_ip) {"),
    ("netd_msg.rs", "netd frame longer than one Ethernet frame is accepted",
     "if m.len() < 15 || m.len() > 1 + MAX_FRAME {", "if m.len() < 15 {"),
    ("netd_msg.rs", "state message read from a message too short to hold it",
     "} else if kind == 2 && m.len() >= 14 {", "} else if kind == 2 && m.len() >= 8 {"),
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
        if os.environ.get("ONLY") and os.environ["ONLY"] not in what:
            continue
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
