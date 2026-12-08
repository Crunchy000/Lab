//! Boots the core from UEFI firmware (AWS Graviton; QEMU with edk2), as an
//! EFI application. The core itself expects what QEMU's direct boot gives
//! it: its image at its link address, a description of the machine at the
//! start of RAM (0x4000_0000), the MMU and caches off, at EL2 or EL1. This
//! gives it that:
//!
//! 1. checks that nothing in the core's memory, 0x4000_0000..0x4c00_0000
//!    (its image, DMA, heap and the app window), is the firmware's after
//!    boot services end: only free memory, boot services' own (code and
//!    data, free once they end) and this loader's; and claims the parts it
//!    writes before then (the blob, the core's image);
//! 2. copies the ACPI tables (the XSDT's, and the DSDT the FADT names) into
//!    a blob at 0x4000_0000 (`hw::ACPI_MAGIC`), where the core reads them
//!    in place of a device tree;
//! 3. copies the core's ELF segments to where they are linked;
//! 4. leaves boot services (ExitBootServices), cleans the data caches over
//!    the core's memory to the point of coherency, turns the MMU and
//!    caches off and jumps to the core's entry, at the exception level the
//!    firmware ran at.
//!
//! The firmware's other secondary cores stay off until the core starts
//! them with PSCI, as on a direct boot. Everything is checked before boot
//! services are left; until then a failure is printed on the firmware's
//! console and returned to it.

#![no_std]
#![no_main]

use core::ffi::c_void;

/// The core's memory: what it maps for itself (`guest/link-aarch64.ld`,
/// `src/mmu.rs`).
const CORE_RAM: u64 = 0x4000_0000;
const CORE_RAM_END: u64 = 0x4c00_0000;
/// Where the core looks for the machine's description, and how much of it
/// (the device tree's MiB on a direct boot).
const BLOB_AT: u64 = 0x4000_0000;
const BLOB_MAX: usize = 0x10_0000;
/// The core's image, with its stack: what `guest/link-aarch64.ld` allows.
const IMAGE: u64 = 0x4010_0000;
const IMAGE_END: u64 = 0x4100_0000;
const ACPI_MAGIC: [u8; 8] = *b"LABACPI1";

static CORE_ELF: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/core.elf"));

type Status = usize;
const SUCCESS: Status = 0;
const ERROR: Status = 1 << 63 | 1; // EFI_LOAD_ERROR

#[repr(C)]
struct TableHeader {
    _signature: u64,
    _revision: u32,
    _size: u32,
    _crc: u32,
    _reserved: u32,
}

#[repr(C)]
struct SystemTable {
    _hdr: TableHeader,
    _vendor: *const u16,
    _revision: u32,
    _con_in_handle: *const c_void,
    _con_in: *const c_void,
    _con_out_handle: *const c_void,
    con_out: *const TextOut,
    _err_handle: *const c_void,
    _err: *const c_void,
    _runtime: *const c_void,
    boot: *const BootServices,
    n_tables: usize,
    tables: *const ConfigTable,
}

#[repr(C)]
struct TextOut {
    _reset: usize,
    output_string: extern "efiapi" fn(*const TextOut, *const u16) -> Status,
}

#[repr(C)]
struct ConfigTable {
    guid: [u8; 16],
    table: *const u8,
}

#[repr(C)]
struct BootServices {
    _hdr: TableHeader,
    _raise_tpl: usize,
    _restore_tpl: usize,
    allocate_pages: extern "efiapi" fn(u32, u32, usize, *mut u64) -> Status,
    _free_pages: usize,
    get_memory_map: extern "efiapi" fn(*mut usize, *mut u8, *mut usize, *mut usize, *mut u32) -> Status,
    _rest1: [usize; 21],
    exit_boot_services: extern "efiapi" fn(*const c_void, usize) -> Status,
}

/// EFI_ACPI_20_TABLE_GUID, 8868e871-e4f1-11d3-bc22-0080c73c8881, as stored.
const ACPI_20: [u8; 16] = [0x71, 0xe8, 0x68, 0x88, 0xf1, 0xe4, 0xd3, 0x11, 0xbc, 0x22, 0x00, 0x80, 0xc7, 0x3c, 0x88, 0x81];

struct Uefi {
    st: &'static SystemTable,
}

impl Uefi {
    fn print(&self, s: &str) {
        let mut buf = [0u16; 160];
        let mut n = 0;
        for c in s.chars().chain("\r\n".chars()) {
            if n + 1 >= buf.len() {
                break;
            }
            buf[n] = c as u16;
            n += 1;
        }
        let out = self.st.con_out;
        if !out.is_null() {
            unsafe { ((*out).output_string)(out, buf.as_ptr()) };
        }
    }

    fn boot(&self) -> &BootServices {
        unsafe { &*self.st.boot }
    }

    /// Print the firmware's memory that lies in the core's range: all of
    /// it (`all`), or only what stays the firmware's after boot services
    /// end. True if there is none of the latter.
    fn check_range(&self, all: bool) -> bool {
        let mut ok = true;
        static mut MAP: [u8; 64 * 1024] = [0; 64 * 1024];
        let (mut size, mut key, mut dsize, mut ver) = (64 * 1024usize, 0usize, 0usize, 0u32);
        let map = &raw mut MAP as *mut u8;
        if (self.boot().get_memory_map)(&mut size, map, &mut key, &mut dsize, &mut ver) != SUCCESS || dsize < 40 {
            return false;
        }
        let m = unsafe { core::slice::from_raw_parts(map, size) };
        for d in m.chunks_exact(dsize) {
            let (ty, start, pages) = (rd32(d, 0).unwrap_or(0), rd64(d, 8).unwrap_or(0), rd64(d, 24).unwrap_or(0));
            let end = start.saturating_add(pages.saturating_mul(4096));
            // LoaderCode, LoaderData, BootServicesCode, BootServicesData,
            // ConventionalMemory: the core's once boot services end.
            let ours = matches!(ty, 1 | 2 | 3 | 4 | 7);
            if start < CORE_RAM_END && end > CORE_RAM && (all && ty != 7 || !ours) {
                ok &= ours;
                let mut line = *b"  type ?? at 0x???????????????? .. 0x????????????????";
                hex(&mut line[7..9], ty as u64);
                hex(&mut line[15..31], start);
                hex(&mut line[37..53], end);
                self.print(core::str::from_utf8(&line).unwrap_or(""));
            }
        }
        ok
    }

    /// Claim `[at, at + len)` from the firmware, so it puts nothing there
    /// while boot services run.
    fn claim(&self, at: u64, len: u64) -> bool {
        let mut a = at & !0xfff;
        let pages = ((at + len + 0xfff) / 4096 - a / 4096) as usize;
        // AllocateAddress (2), EfiLoaderData (2).
        (self.boot().allocate_pages)(2, 2, pages, &mut a) == SUCCESS
    }

    fn fail(&self, why: &str) -> Status {
        self.print("core-uefi: cannot start the core:");
        self.print(why);
        ERROR
    }
}

/// `v` in hex, right-aligned into `out`.
fn hex(out: &mut [u8], mut v: u64) {
    for c in out.iter_mut().rev() {
        *c = b"0123456789abcdef"[(v & 0xf) as usize];
        v >>= 4;
    }
}

fn rd32(b: &[u8], o: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(o..o.checked_add(4)?)?.try_into().ok()?))
}
fn rd64(b: &[u8], o: usize) -> Option<u64> {
    Some(u64::from_le_bytes(b.get(o..o.checked_add(8)?)?.try_into().ok()?))
}
fn rd16(b: &[u8], o: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(o..o.checked_add(2)?)?.try_into().ok()?))
}

/// An ACPI table the firmware put at `addr`, whole.
unsafe fn sdt(addr: u64) -> Option<&'static [u8]> {
    if addr == 0 {
        return None;
    }
    let len = core::ptr::read_unaligned((addr + 4) as *const u32) as usize;
    (len >= 36).then(|| core::slice::from_raw_parts(addr as *const u8, len))
}

/// Copy the ACPI tables into the blob at `BLOB_AT`: every table the XSDT
/// names but the FACS, and the DSDT the FADT names. Returns how many.
unsafe fn acpi_blob(u: &Uefi) -> Result<(usize, usize), &'static str> {
    let cfg = core::slice::from_raw_parts(u.st.tables, u.st.n_tables);
    let rsdp = cfg.iter().find(|c| c.guid == ACPI_20).ok_or("the firmware has no ACPI 2.0 tables")?.table;
    let rsdp = core::slice::from_raw_parts(rsdp, 36);
    if rsdp.get(..8) != Some(b"RSD PTR ") || rsdp[15] < 2 {
        return Err("the ACPI RSDP is not an ACPI 2.0 one");
    }
    let xsdt = sdt(rd64(rsdp, 24).unwrap_or(0)).ok_or("the RSDP names no XSDT")?;
    let blob = core::slice::from_raw_parts_mut(BLOB_AT as *mut u8, BLOB_MAX);
    let mut at = 16usize;
    let mut n = 0;
    let mut put = |t: &[u8]| -> Result<(), &'static str> {
        let dst = blob.get_mut(at..at + t.len()).ok_or("the ACPI tables are more than 1 MiB")?;
        dst.copy_from_slice(t);
        at += t.len();
        n += 1;
        Ok(())
    };
    let mut o = 36;
    while let Some(a) = rd64(xsdt, o) {
        o += 8;
        let Some(t) = sdt(a) else { continue };
        if &t[..4] == b"FACS" {
            continue;
        }
        put(t)?;
        if &t[..4] == b"FACP" {
            let x = if t.len() >= 148 { rd64(t, 140).unwrap_or(0) } else { 0 };
            let d = if x != 0 { x } else { rd32(t, 40).unwrap_or(0) as u64 };
            if let Some(dsdt) = sdt(d) {
                put(dsdt)?;
            }
        }
    }
    blob[..8].copy_from_slice(&ACPI_MAGIC);
    blob[8..12].copy_from_slice(&(at as u32).to_le_bytes());
    blob[12..16].fill(0);
    Ok((n, at))
}

/// The console the SPCR in the blob names, as the core reads it
/// (`hw::Acpi::console`): (base, 16550, 32-bit registers). For the one line
/// this loader prints after boot services end, when the firmware's console
/// is gone.
fn spcr(blob: &[u8]) -> Option<(u64, bool, bool)> {
    let mut o = 16usize;
    let end = rd32(blob, 8)? as usize;
    while o + 36 <= end {
        let len = rd32(blob, o + 4)? as usize;
        let t = blob.get(o..o.checked_add(len)?)?;
        if len >= 52 && &t[..4] == b"SPCR" {
            let (ty, space, width, access, base) = (t[36], t[40], t[41], t[43], rd64(t, 44)?);
            let wide = if access == 0 { width == 32 } else { access == 3 };
            if space != 0 || base == 0 || base >= 0x4000_0000 {
                return None;
            }
            return match ty {
                0x3 | 0xd | 0xe => Some((base, false, true)),
                0x0 | 0x1 | 0x12 => Some((base, true, wide)),
                _ => None,
            };
        }
        o += len.max(36);
    }
    None
}

/// Print `s` on the SPCR's UART with plain register writes, bounded waits.
unsafe fn uart_puts(u: (u64, bool, bool), s: &str) {
    let (base, ns16550, wide) = u;
    for b in s.bytes().chain(*b"\r\n") {
        for _ in 0..1_000_000 {
            let room = if !ns16550 {
                core::ptr::read_volatile((base + 0x18) as *const u32) & (1 << 5) == 0
            } else if wide {
                core::ptr::read_volatile((base + 20) as *const u32) & (1 << 5) != 0
            } else {
                core::ptr::read_volatile((base + 5) as *const u8) & (1 << 5) != 0
            };
            if room {
                break;
            }
        }
        if ns16550 && !wide {
            core::ptr::write_volatile(base as *mut u8, b);
        } else {
            core::ptr::write_volatile(base as *mut u32, b as u32);
        }
    }
}

/// The memory map section after the tables (`hw::EFI_MAP_MAGIC`): where
/// it starts in the blob, 8-aligned after the tables.
fn map_at(tables_end: usize) -> usize {
    (tables_end + 7) & !7
}

/// Print the firmware's memory map, one line per descriptor: for the first
/// boot on a new machine, where it is the only record of the layout.
fn print_map(u: &Uefi, m: &[u8], dsize: usize) {
    u.print("core-uefi: the firmware's memory map (type, start, end):");
    for d in m.chunks_exact(dsize) {
        let (ty, start, pages) = (rd32(d, 0).unwrap_or(0), rd64(d, 8).unwrap_or(0), rd64(d, 24).unwrap_or(0));
        let mut line = *b"  type ?? 0x???????????????? .. 0x????????????????";
        hex(&mut line[7..9], ty as u64);
        hex(&mut line[12..28], start);
        hex(&mut line[34..50], start.saturating_add(pages.saturating_mul(4096)));
        u.print(core::str::from_utf8(&line).unwrap_or(""));
    }
}

/// Print each ACPI table in the blob: signature, length, OEM table id.
fn print_tables(u: &Uefi, blob: &[u8]) {
    let end = rd32(blob, 8).unwrap_or(0) as usize;
    let mut o = 16usize;
    while o + 36 <= end {
        let len = rd32(blob, o + 4).unwrap_or(0) as usize;
        if len < 36 {
            break;
        }
        let mut line = *b"  ACPI ????  0x???????? bytes  ????????";
        line[7..11].copy_from_slice(&blob[o..o + 4]);
        hex(&mut line[15..23], len as u64);
        line[31..39].copy_from_slice(&blob[o + 16..o + 24]);
        for c in line.iter_mut() {
            if !(0x20..0x7f).contains(c) {
                *c = b'.';
            }
        }
        u.print(core::str::from_utf8(&line).unwrap_or(""));
        o += len;
    }
}

/// Copy the core's loadable segments to their physical addresses, each
/// inside the core's memory; returns its entry.
unsafe fn load_core(u: &Uefi) -> Result<u64, &'static str> {
    let e = CORE_ELF;
    if !u.claim(IMAGE, IMAGE_END - IMAGE) {
        return Err("the firmware uses 0x4010_0000..0x4100_0000, where the core's image goes");
    }
    if e.get(..4) != Some(b"\x7fELF") || e.get(4) != Some(&2) || rd16(e, 18) != Some(183) {
        return Err("the core built in is not a 64-bit Arm ELF");
    }
    let (phoff, phsz, phn) = (rd64(e, 32).ok_or("ELF")? as usize, rd16(e, 54).ok_or("ELF")? as usize, rd16(e, 56).ok_or("ELF")?);
    for i in 0..phn as usize {
        let p = phoff + i * phsz;
        if rd32(e, p) != Some(1) {
            continue; // not PT_LOAD
        }
        let (off, pa, filesz, memsz) = (rd64(e, p + 8).ok_or("ELF")?, rd64(e, p + 24).ok_or("ELF")?, rd64(e, p + 32).ok_or("ELF")?, rd64(e, p + 40).ok_or("ELF")?);
        if memsz < filesz || pa < IMAGE || pa.checked_add(memsz).is_none_or(|end| end > IMAGE_END) {
            return Err("a segment of the core lies outside its memory");
        }
        let src = e.get(off as usize..(off + filesz) as usize).ok_or("a segment of the core is cut short")?;
        core::ptr::copy_nonoverlapping(src.as_ptr(), pa as *mut u8, src.len());
        core::ptr::write_bytes((pa + filesz) as *mut u8, 0, (memsz - filesz) as usize);
    }
    rd64(e, 24).ok_or("ELF")
}

#[no_mangle]
extern "efiapi" fn efi_main(image: *const c_void, st: *const SystemTable) -> Status {
    let u = Uefi { st: unsafe { &*st } };
    u.print("core-uefi: the firmware's memory in the core's range, 0x4000_0000..0x4c00_0000:");
    if !u.check_range(true) {
        return u.fail("some of it stays the firmware's after boot services end (or is not RAM)");
    }
    if !u.claim(BLOB_AT, BLOB_MAX as u64) {
        return u.fail("the firmware uses 0x4000_0000..0x4010_0000");
    }
    let (n, tables_end) = match unsafe { acpi_blob(&u) } {
        Ok(n) => n,
        Err(why) => return u.fail(why),
    };
    u.print(if n > 0 { "core-uefi: ACPI tables copied to 0x4000_0000" } else { "core-uefi: no ACPI tables" });
    let blob = unsafe { core::slice::from_raw_parts_mut(BLOB_AT as *mut u8, BLOB_MAX) };
    print_tables(&u, blob);
    let uart = spcr(blob);
    if uart.is_none() {
        u.print("core-uefi: no SPCR console the core can use; it keeps QEMU's PL011 at 0x0900_0000");
    }
    let entry = match unsafe { load_core(&u) } {
        Ok(e) => e,
        Err(why) => return u.fail(why),
    };
    // The memory map goes into the blob after the tables
    // (`hw::EFI_MAP_MAGIC`): the one fetched last, whose key
    // ExitBootServices takes, is the map as boot services leave it.
    let at = map_at(tables_end);
    let room = BLOB_MAX.saturating_sub(at + 16);
    if room < 4096 {
        return u.fail("no room for the memory map after the ACPI tables");
    }
    {
        let (mut size, mut key, mut dsize, mut ver) = (room, 0usize, 0usize, 0u32);
        let map = unsafe { blob.as_mut_ptr().add(at + 16) };
        if (u.boot().get_memory_map)(&mut size, map, &mut key, &mut dsize, &mut ver) == SUCCESS && dsize >= 40 {
            print_map(&u, &blob[at + 16..at + 16 + size], dsize);
        }
    }
    u.print("core-uefi: core loaded; leaving boot services");
    // The memory map's key, then ExitBootServices with it; a map that
    // changed in between (the print above, or an event) gets a retry.
    for _ in 0..4 {
        let (mut size, mut key, mut dsize, mut ver) = (room, 0usize, 0usize, 0u32);
        let map = unsafe { blob.as_mut_ptr().add(at + 16) };
        if (u.boot().get_memory_map)(&mut size, map, &mut key, &mut dsize, &mut ver) != SUCCESS {
            return u.fail("GetMemoryMap failed (or the map is more than the blob has room for)");
        }
        if (u.boot().exit_boot_services)(image, key) == SUCCESS {
            // Boot services are gone: no firmware console, no allocations.
            // The map's header, then the blob's pointer to it.
            blob[at..at + 8].copy_from_slice(b"LABEMAP1");
            blob[at + 8..at + 12].copy_from_slice(&(dsize as u32).to_le_bytes());
            blob[at + 12..at + 16].copy_from_slice(&((size / dsize.max(1)) as u32).to_le_bytes());
            blob[12..16].copy_from_slice(&(at as u32).to_le_bytes());
            if let Some(c) = uart {
                unsafe { uart_puts(c, "core-uefi: boot services left; jumping to the core") };
            }
            unsafe { start(entry) }
        }
    }
    u.print("core-uefi: ExitBootServices kept failing");
    ERROR
}

/// Clean the data caches over the core's memory to the point of coherency,
/// turn the MMU and caches off at this exception level, and jump to the
/// core's entry. Only registers from here: once the MMU is off, memory is
/// Device memory and the stack the firmware's.
unsafe fn start(entry: u64) -> ! {
    core::arch::asm!(
        // Clean and invalidate [x1, x2) by line (64 bytes: the smallest
        // CTR_EL0.DminLine on the cores this runs on is larger or equal).
        "mrs x4, ctr_el0",
        "ubfx x4, x4, #16, #4",
        "mov x5, #4",
        "lsl x4, x5, x4",          // the D-cache line size in bytes
        "1: dc civac, x1",
        "add x1, x1, x4",
        "cmp x1, x2",
        "b.lo 1b",
        "dsb sy",
        // SCTLR at the current level: M (0), C (2), I (12) off.
        "mrs x4, CurrentEL",
        "cmp x4, #(2 << 2)",
        "b.eq 2f",
        "mrs x4, sctlr_el1",
        "bic x4, x4, #1",
        "bic x4, x4, #(1 << 2)",
        "bic x4, x4, #(1 << 12)",
        "msr sctlr_el1, x4",
        "b 3f",
        "2: mrs x4, sctlr_el2",
        "bic x4, x4, #1",
        "bic x4, x4, #(1 << 2)",
        "bic x4, x4, #(1 << 12)",
        "msr sctlr_el2, x4",
        "3: isb",
        "ic iallu",
        "tlbi vmalle1",
        "dsb sy",
        "isb",
        "mov x0, xzr",
        "br x3",
        in("x1") CORE_RAM,
        in("x2") CORE_RAM_END,
        in("x3") entry,
        options(noreturn)
    )
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    loop {
        core::hint::spin_loop();
    }
}
