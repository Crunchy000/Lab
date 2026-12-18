//! Boots the core from UEFI firmware (AWS Graviton; QEMU with edk2), as an
//! EFI application. The core itself expects what QEMU's direct boot gives
//! it: its image at its link address, a description of the machine at the
//! start of RAM (0x4000_0000), the MMU and caches off, at EL1. This gives
//! it that:
//!
//! 1. checks that nothing in the core's memory, 0x4000_0000..0x4c00_0000
//!    (its image, DMA, heap and the app window), is the firmware's after
//!    boot services end: only free memory, boot services' own (code and
//!    data, free once they end) and this loader's; and claims the parts it
//!    writes before then (the blob, the core's image);
//! 2. copies the ACPI tables (the XSDT's, and the DSDT the FADT names) into
//!    a blob at 0x4000_0000 (`hw::ACPI_MAGIC`), where the core reads them
//!    in place of a device tree and, after them, the firmware's clock
//!    (GetTime, `hw::EFI_TIME_MAGIC`: an instance has no real-time clock
//!    the core can read) and its memory map;
//! 3. copies the core's ELF segments to where they are linked;
//! 4. leaves boot services (ExitBootServices), cleans the data caches over
//!    the core's memory to the point of coherency, turns the MMU and
//!    caches off and jumps to the core's entry, at EL1.
//!
//! The core runs at EL1 only, as a guest (KVM, an AWS instance, QEMU). On
//! firmware that runs at EL2 (bare metal, or QEMU with virtualization=on)
//! the loader says so and powers the machine off.
//!
//! The firmware's other secondary cores stay off until the core starts
//! them with PSCI, as on a direct boot. Everything is checked before boot
//! services are left; until then a failure is printed on the firmware's
//! console, and the machine is powered off (ResetSystem): on an instance
//! that is paid for by the second, going back to the firmware's boot menu
//! would leave it running for nothing.
//!
//! Built for a disk image (`images/graviton.sh`), it also carries:
//!
//! * the programs the core runs, as a stage image (`STAGE_IMG` at build,
//!   `images/mkstage.py`), which QEMU's loader devices put at 0x4600_0000 in
//!   the tests: it is copied there once boot services have ended, over
//!   zeros, since firmware memory there is only free from then on;
//! * a limit on boots (`BOOT_LIMIT`): a count kept in a UEFI variable, so
//!   that an instance that resets (a crash, a watchdog) cannot boot the
//!   core again and again; past it, the loader powers the machine off;
//! * with the feature `dump`, every ACPI table in hex on the console
//!   (`uefi/tables-from-log.py` turns a log back into tables, for the unit
//!   tests).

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
/// The stage image (`STAGE_IMG` at build; empty: none, QEMU's loaders
/// stage the programs) and where it goes, with how much room there is:
/// up to the end of the core's staging area, 0x4800_0000.
static STAGE: &[u8] = &STAGE_ALIGNED.0;
#[repr(C, align(8))]
struct Aligned<T: ?Sized>(T);
static STAGE_ALIGNED: &Aligned<[u8]> = &Aligned(*include_bytes!(concat!(env!("OUT_DIR"), "/stage.img")));
const STAGE_AT: u64 = 0x4600_0000;
const STAGE_END: u64 = 0x4800_0000;
/// The most boots this loader starts the core on one machine (0: no
/// limit), from `BOOT_LIMIT` at build.
const BOOT_LIMIT: u32 = match u32::from_str_radix(env!("BOOT_LIMIT"), 10) {
    Ok(n) => n,
    Err(_) => 0,
};

type Status = usize;
const SUCCESS: Status = 0;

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
    runtime: *const RuntimeServices,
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
    _get_next_monotonic_count: usize,
    stall: extern "efiapi" fn(usize) -> Status,
}

#[repr(C)]
struct RuntimeServices {
    _hdr: TableHeader,
    get_time: extern "efiapi" fn(*mut EfiTime, *mut c_void) -> Status,
    _time: [usize; 3],
    _set_virtual_address_map: usize,
    _convert_pointer: usize,
    get_variable: extern "efiapi" fn(*const u16, *const [u8; 16], *mut u32, *mut usize, *mut u8) -> Status,
    _get_next_variable_name: usize,
    set_variable: extern "efiapi" fn(*const u16, *const [u8; 16], u32, usize, *const u8) -> Status,
    _get_next_high_monotonic_count: usize,
    reset_system: extern "efiapi" fn(u32, Status, usize, *const u8) -> !,
}

/// EFI_TIME (UEFI 2.10 §8.3.1).
#[repr(C)]
#[derive(Default)]
struct EfiTime {
    year: u16,
    month: u8,
    day: u8,
    hour: u8,
    minute: u8,
    second: u8,
    _pad1: u8,
    nanosecond: u32,
    /// Minutes: local time is UTC less this; 2047, unspecified (UTC here).
    time_zone: i16,
    _daylight: u8,
    _pad2: u8,
}

/// The firmware's clock (`hw::EFI_TIME_MAGIC`), for a machine with no
/// real-time clock the core can read itself (an AWS Graviton instance):
/// `LABTIME1`, the seconds since the Unix epoch it read (u64), its
/// nanoseconds (u64), and CNTVCT_EL0 just after (u64), in the 32 bytes
/// before the memory map.
const TIME_MAGIC: [u8; 8] = *b"LABTIME1";

/// `t` as seconds since the Unix epoch, if it is a time from 2000 on.
fn epoch_of(t: &EfiTime) -> Option<u64> {
    let (y, m, d) = (t.year as i64, t.month as i64, t.day as i64);
    if !(2000..10000).contains(&y) || !(1..=12).contains(&m) || !(1..=31).contains(&d) || t.hour > 23 || t.minute > 59 || t.second > 59 {
        return None;
    }
    // Days from civil (Howard Hinnant's), from 1970-01-01.
    let (y, m) = if m <= 2 { (y - 1, m + 9) } else { (y, m - 3) };
    let era = y / 400;
    let yoe = y - era * 400;
    let doy = (153 * m + 2) / 5 + d - 1;
    let days = era * 146097 + yoe * 365 + yoe / 4 - yoe / 100 + doy - 719468;
    let mut s = days * 86400 + t.hour as i64 * 3600 + t.minute as i64 * 60 + t.second as i64;
    if (-1440..=1440).contains(&t.time_zone) {
        s += t.time_zone as i64 * 60;
    }
    u64::try_from(s).ok()
}

/// The boot count's variable: `LabCoreBoots`, under this loader's own
/// vendor GUID (6c61622d-636f-7265-2d62-6f6f74730001).
const BOOTS_NAME: [u16; 13] = {
    let s = *b"LabCoreBoots\0";
    let mut w = [0u16; 13];
    let mut i = 0;
    while i < 13 {
        w[i] = s[i] as u16;
        i += 1;
    }
    w
};
const BOOTS_GUID: [u8; 16] = [0x2d, 0x62, 0x61, 0x6c, 0x6f, 0x63, 0x65, 0x72, 0x2d, 0x62, 0x6f, 0x6f, 0x74, 0x73, 0x00, 0x01];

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
        self.power_off()
    }

    /// Give the console a moment to drain, then power the machine off.
    fn power_off(&self) -> ! {
        self.print("core-uefi: powering off");
        (self.boot().stall)(2_000_000);
        // EfiResetShutdown.
        unsafe { ((*self.st.runtime).reset_system)(2, 0, 0, core::ptr::null()) }
    }

    /// Count this boot in the `LabCoreBoots` variable, kept across resets
    /// (non-volatile); false if it is over `BOOT_LIMIT`.
    fn count_boot(&self) -> bool {
        if BOOT_LIMIT == 0 {
            return true;
        }
        let rt = unsafe { &*self.st.runtime };
        let (mut attrs, mut size, mut buf) = (0u32, 4usize, [0u8; 4]);
        let n = if (rt.get_variable)(BOOTS_NAME.as_ptr(), &BOOTS_GUID, &mut attrs, &mut size, buf.as_mut_ptr()) == SUCCESS && size == 4 {
            u32::from_le_bytes(buf)
        } else {
            0
        };
        let n = n.saturating_add(1);
        // NON_VOLATILE | BOOTSERVICE_ACCESS | RUNTIME_ACCESS.
        let saved = (rt.set_variable)(BOOTS_NAME.as_ptr(), &BOOTS_GUID, 7, 4, n.to_le_bytes().as_ptr()) == SUCCESS;
        let mut line = *b"core-uefi: boot ???????? of at most ???????? on this machine";
        hex(&mut line[16..24], n as u64);
        hex(&mut line[36..44], BOOT_LIMIT as u64);
        self.print(core::str::from_utf8(&line).unwrap_or(""));
        if !saved {
            self.print("core-uefi: the boot count could not be saved (SetVariable failed): counting this boot only");
        }
        n <= BOOT_LIMIT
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

/// With the feature `dump`: every table in the blob in hex, 32 bytes a
/// line, `ACPI-HEX SIG OFFSET BYTES` (`tables-from-log.py` reads them back).
fn dump_tables(u: &Uefi, blob: &[u8]) {
    if !cfg!(feature = "dump") {
        return;
    }
    let end = rd32(blob, 8).unwrap_or(0) as usize;
    let mut o = 16usize;
    while o + 36 <= end {
        let len = rd32(blob, o + 4).unwrap_or(0) as usize;
        if len < 36 || o + len > end {
            break;
        }
        let mut at = 0;
        while at < len {
            let n = (len - at).min(32);
            let mut line = [b' '; 24 + 64];
            line[..9].copy_from_slice(b"ACPI-HEX ");
            line[9..13].copy_from_slice(&blob[o..o + 4]);
            hex(&mut line[14..22], at as u64);
            for i in 0..n {
                hex(&mut line[23 + 2 * i..25 + 2 * i], blob[o + at + i] as u64);
            }
            u.print(core::str::from_utf8(&line[..23 + 2 * n]).unwrap_or(""));
            at += n;
        }
        o += len;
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
    unsafe { RUNTIME = u.st.runtime };
    u.print("core-uefi: the lab core's EFI loader");
    let el: u64;
    unsafe { core::arch::asm!("mrs {}, CurrentEL", out(reg) el, options(nomem, nostack)) };
    if el >> 2 & 3 != 1 {
        return u.fail("the firmware runs at EL2; the core runs at EL1 only, as a guest");
    }
    if !u.count_boot() {
        u.print("core-uefi: this machine has booted the core more times than BOOT_LIMIT: it keeps resetting, so not again");
        u.power_off();
    }
    if !STAGE.is_empty() {
        let (a, e) = (STAGE.as_ptr() as u64, STAGE.as_ptr() as u64 + STAGE.len() as u64);
        if STAGE.len() as u64 > STAGE_END - STAGE_AT {
            return u.fail("the stage image is bigger than 0x4600_0000..0x4800_0000");
        }
        if a < STAGE_END && e > STAGE_AT {
            return u.fail("the firmware loaded this loader where the stage image goes (0x4600_0000..0x4800_0000)");
        }
        u.print("core-uefi: the programs are built in (a stage image), for 0x4600_0000");
    }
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
    // On an AWS instance (tables made by "AMAZON"), wait before the rest:
    // the EC2 serial console attaches only once the instance runs, a few
    // seconds in, and a run that fails early is over before then, its
    // output lost (EC2's console snapshot lags, and is gone once the
    // instance terminates).
    if blob.get(16 + 10..16 + 16) == Some(&b"AMAZON"[..]) {
        u.print("core-uefi: on AWS: waiting 15 s, so the serial console can attach before the tables and the core");
        (u.boot().stall)(15_000_000);
    }
    print_tables(&u, blob);
    dump_tables(&u, blob);
    let uart = spcr(blob);
    if uart.is_none() {
        u.print("core-uefi: no SPCR console the core can use; it keeps QEMU's PL011 at 0x0900_0000");
    }
    let entry = match unsafe { load_core(&u) } {
        Ok(e) => e,
        Err(why) => return u.fail(why),
    };
    // The stage image goes in now, with the caches on, as the core did, if
    // the firmware gives up its place. Copied once the MMU is off instead
    // (`start`), every store is to Device memory: a c7g.medium took 75 s
    // over the 32 MiB. QEMU's edk2 keeps its own code there until boot
    // services end, so it takes that slower way, which costs nothing under
    // emulation.
    let stage: &[u8] = if STAGE.is_empty() {
        STAGE
    } else if u.claim(STAGE_AT, STAGE_END - STAGE_AT) {
        unsafe {
            core::ptr::write_bytes(STAGE_AT as *mut u8, 0, (STAGE_END - STAGE_AT) as usize);
            core::ptr::copy_nonoverlapping(STAGE.as_ptr(), STAGE_AT as *mut u8, STAGE.len());
        }
        u.print("core-uefi: stage image copied to 0x4600_0000 (caches on)");
        &[]
    } else {
        u.print("core-uefi: 0x4600_0000 is the firmware's until boot services end: the stage image is copied after, with the MMU off");
        STAGE
    };
    // The memory map goes into the blob after the tables
    // (`hw::EFI_MAP_MAGIC`): the one fetched last, whose key
    // ExitBootServices takes, is the map as boot services leave it.
    // The firmware's clock, then the memory map after it.
    let at = map_at(tables_end) + 32;
    {
        let mut t = EfiTime::default();
        let ok = (unsafe { &*u.st.runtime }.get_time)(&mut t, core::ptr::null_mut()) == SUCCESS;
        let cnt: u64;
        unsafe { core::arch::asm!("isb; mrs {}, cntvct_el0", out(reg) cnt, options(nomem, nostack)) };
        match epoch_of(&t).filter(|_| ok) {
            Some(secs) => {
                let r = &mut blob[at - 32..at];
                r[..8].copy_from_slice(&TIME_MAGIC);
                r[8..16].copy_from_slice(&secs.to_le_bytes());
                r[16..24].copy_from_slice(&(t.nanosecond.min(999_999_999) as u64).to_le_bytes());
                r[24..32].copy_from_slice(&cnt.to_le_bytes());
                let mut line = *b"core-uefi: the firmware's clock: 0x0000000000000000 s since the epoch";
                hex(&mut line[35..51], secs);
                u.print(core::str::from_utf8(&line).unwrap_or(""));
            }
            None => {
                blob[at - 32..at].fill(0);
                u.print("core-uefi: the firmware has no clock (GetTime failed)");
            }
        }
    }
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
            unsafe { start(entry, stage) }
        }
    }
    // Only GetMemoryMap and ExitBootServices may be called after a failed
    // ExitBootServices; ResetSystem is a runtime service.
    unsafe { ((*u.st.runtime).reset_system)(2, 0, 0, core::ptr::null()) }
}

/// Clean the data caches over the core's memory to the point of coherency
/// (and over the stage image, the source of a copy below), turn the MMU
/// and caches off (at EL1: `efi_main` refuses any other level), and jump
/// to the core's entry.
/// Only registers from here: once the MMU is off, memory is Device memory
/// and the stack the firmware's. With a stage image, first zero the
/// staging area and copy the image in, 8 bytes at a time with the MMU off:
/// with it on, the firmware's tables may still map its own code there
/// read-only, though boot services are over and the memory is free.
unsafe fn start(entry: u64, stage: &[u8]) -> ! {
    core::arch::asm!(
        // The D-cache line size in bytes (CTR_EL0.DminLine, in words).
        "mrs x4, ctr_el0",
        "ubfx x4, x4, #16, #4",
        "mov x5, #4",
        "lsl x4, x5, x4",
        // Clean and invalidate [x1, x2) by line.
        "1: dc civac, x1",
        "add x1, x1, x4",
        "cmp x1, x2",
        "b.lo 1b",
        // Clean the stage image [x6, x6 + x7) by line.
        "mov x5, x6",
        "add x8, x6, x7",
        "bic x5, x5, #63",
        "4: cmp x5, x8",
        "b.hs 5f",
        "dc cvac, x5",
        "add x5, x5, x4",
        "b 4b",
        "5: dsb sy",
        // SCTLR_EL1: M (0), C (2), I (12) off.
        "mrs x4, sctlr_el1",
        "bic x4, x4, #1",
        "bic x4, x4, #(1 << 2)",
        "bic x4, x4, #(1 << 12)",
        "msr sctlr_el1, x4",
        "isb",
        "ic iallu",
        "tlbi vmalle1",
        "dsb sy",
        "isb",
        // A stage image: zero [x9, x10), then copy x7 bytes from x6 to x9
        // (both 8-aligned, x7 a multiple of 8: build.rs pads it).
        "cbz x7, 8f",
        "mov x5, x9",
        "6: str xzr, [x5], #8",
        "cmp x5, x10",
        "b.lo 6b",
        "mov x5, x9",
        "7: ldr x4, [x6], #8",
        "str x4, [x5], #8",
        "subs x7, x7, #8",
        "b.hi 7b",
        "dsb sy",
        "8: mov x0, xzr",
        "br x3",
        in("x1") CORE_RAM,
        in("x2") CORE_RAM_END,
        in("x3") entry,
        in("x6") stage.as_ptr() as u64,
        in("x7") stage.len() as u64,
        in("x9") STAGE_AT,
        in("x10") STAGE_END,
        options(noreturn)
    )
}

/// The runtime services, for the panic handler: set first thing.
static mut RUNTIME: *const RuntimeServices = core::ptr::null();

/// A bug in this loader: power the machine off rather than spin, so that
/// an instance does not run on for nothing.
#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    unsafe {
        let rt = RUNTIME;
        if !rt.is_null() {
            ((*rt).reset_system)(2, 0, 0, core::ptr::null());
        }
    }
    loop {
        core::hint::spin_loop();
    }
}
