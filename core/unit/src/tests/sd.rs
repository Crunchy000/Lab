//! The core's log onto a Raspberry Pi 5's SD card: the verified gate
//! (`src/sdlog.rs`) and the driver that goes through it (`guest/sd.rs`), on
//! a model controller and card (`device/sdhci.rs`).
//!
//! What they promise (`pi5/README.md`): the core writes only inside the
//! file `pi5/install.sh` set aside, and only after reading its first sector
//! back from the card and finding this run's header there; then the log,
//! newest bytes kept, and last the header saying DONE, with the exit code
//! and the log's length, in the layout `pi5/sdlog.py` reads. A card or
//! controller that does not answer costs bounded time and writes nothing.

use crate::arch;
use crate::device::sdhci::{self, Card};
use crate::sd;
use crate::sdlog::{self, MAGIC};
use crate::support::Rng;

/// The header `pi5/sdlog.py prepare` writes: MAGIC, the run, ARMED.
fn armed(run: u64) -> [u8; 512] {
    let mut h = [0u8; 512];
    h[..16].copy_from_slice(&MAGIC);
    h[16..24].copy_from_slice(&run.to_le_bytes());
    h
}

/// The header's fields as `pi5/sdlog.py read` takes them.
fn fields(h: &[u8; 512]) -> (u64, u32, u32, u64, u64) {
    let u64_at = |a: usize| u64::from_le_bytes(h[a..a + 8].try_into().unwrap());
    let u32_at = |a: usize| u32::from_le_bytes(h[a..a + 4].try_into().unwrap());
    assert_eq!(&h[..16], &MAGIC);
    assert!(h[48..].iter().all(|&b| b == 0), "the rest of the header is zero");
    (u64_at(16), u32_at(24), u32_at(28), u64_at(32), u64_at(40))
}

fn card_with(base: u64, h: [u8; 512]) -> Card {
    let mut c = Card::default();
    c.sectors.insert(base, h);
    c
}

/// Run the exit path's write with `log` in the console log.
fn run(card: Card, log: &[u8], dropped: u64, base: u64, count: u64, run: u64, code: u64) -> (Result<u64, sd::Err>, Card) {
    arch::reset();
    arch::conlog::set(log, dropped);
    sdhci::plug(card);
    let r = sd::write_log(base, count, run, code);
    (r, sdhci::unplug())
}

fn text(n: usize) -> Vec<u8> {
    (0..n).map(|i| if i % 64 == 63 { b'\n' } else { b"core log "[i % 9] }).collect()
}

#[test]
fn writes_the_log_then_the_header_after_finding_this_runs_header() {
    let (base, count, r) = (532_480, 2048, 0x0123_4567_89ab_cdef);
    let log = text(1800);
    let (res, card) = run(card_with(base, armed(r)), &log, 0, base, count, r, 3);
    assert!(card.faults.is_empty(), "{:?}", card.faults);
    assert_eq!(res.ok(), Some(5));
    assert_eq!(card.writes, vec![base + 1, base + 2, base + 3, base + 4, base], "the log, then the header last");
    let mut back = Vec::new();
    for s in base + 1..base + 5 {
        back.extend_from_slice(&card.sectors[&s]);
    }
    assert_eq!(&back[..1800], &log[..]);
    assert!(back[1800..].iter().all(|&b| b == 0));
    assert_eq!(fields(&card.sectors[&base]), (r, sdlog::DONE, 3, 1800, 0));
    // CMD0, CMD8, then ACMD41 until ready, CMD2, CMD3, CMD7, CMD16, then the data.
    let idx: Vec<u32> = card.cmds.iter().map(|c| c.0).collect();
    assert_eq!(&idx[..4], &[0, 8, 55, 41]);
    let after: Vec<u32> = idx.iter().copied().skip_while(|&i| i != 2).collect();
    assert_eq!(&after[..6], &[2, 3, 7, 16, 17, 24], "identify, select, read the header, then write");
    assert_eq!(card.cmds.iter().find(|c| c.0 == 17).unwrap().1 as u64, base, "the header read from BASE, as a block number");
}

#[test]
fn writes_nothing_unless_the_first_sector_is_this_runs_header() {
    let base = 100_000;
    let mut other_magic = armed(7);
    other_magic[3] ^= 1;
    let mut done_other_run = armed(6);
    done_other_run[24] = 1;
    for (what, h) in [("an earlier run's", armed(6)), ("a finished earlier run's", done_other_run), ("zeroes", [0; 512]), ("another magic", other_magic)] {
        let (res, card) = run(card_with(base, h), &text(900), 0, base, 2048, 7, 0);
        assert!(card.faults.is_empty(), "{what}: {:?}", card.faults);
        assert!(res.is_err(), "{what}: armed");
        assert!(card.writes.is_empty(), "{what}: wrote {:?}", card.writes);
        assert_eq!(card.sectors[&base], h, "{what}: the header changed");
    }
    // The command line names sectors where nothing was set aside.
    let (res, card) = run(card_with(base, armed(7)), &text(900), 0, base + 1, 2048, 7, 0);
    assert!(res.is_err() && card.writes.is_empty());
}

#[test]
fn a_region_too_small_or_past_the_sector_numbers_is_refused_before_the_card() {
    for (base, count) in [(0, 0), (0, 1), (u64::MAX - 1, 2), (u64::MAX, 2)] {
        let (res, card) = run(Card::default(), b"x", 0, base, count, 1, 0);
        assert!(res.is_err() && card.cmds.is_empty(), "{base} {count}");
    }
}

#[test]
fn an_sdsc_card_takes_byte_addresses() {
    let (base, r) = (8192, 99);
    let mut c = card_with(base, armed(r));
    c.sdsc = true;
    let (res, card) = run(c, &text(600), 0, base, 64, r, 0);
    assert!(card.faults.is_empty(), "{:?}", card.faults);
    assert_eq!(res.ok(), Some(3));
    assert_eq!(card.writes, vec![base + 1, base + 2, base]);
    assert_eq!(fields(&card.sectors[&base]), (r, sdlog::DONE, 0, 600, 0));
    for &(i, a) in &card.cmds {
        if i == 17 || i == 24 {
            assert_eq!(a % 512, 0, "CMD{i} {a}");
        }
    }
    // A sector whose byte address does not fit in 32 bits would wrap to
    // another one: refused, nothing written.
    let far = (1u64 << 32) / 512 + 10;
    let mut c = card_with(far, armed(r));
    c.sdsc = true;
    let (res, card) = run(c, &text(600), 0, far, 64, r, 0);
    assert!(res.is_err() && card.writes.is_empty(), "{:?}", card.writes);
}

#[test]
fn a_long_log_keeps_its_newest_bytes_and_counts_the_rest() {
    let (base, count, r) = (4096, 4, 5);
    let log = text(5000);
    let (res, card) = run(card_with(base, armed(r)), &log, 100, base, count, r, 1);
    assert!(card.faults.is_empty(), "{:?}", card.faults);
    assert_eq!(res.ok(), Some(4));
    let mut back = Vec::new();
    for s in base + 1..base + 4 {
        back.extend_from_slice(&card.sectors[&s]);
    }
    assert_eq!(&back[..], &log[5000 - 1536..]);
    assert_eq!(fields(&card.sectors[&base]), (r, sdlog::DONE, 1, 1536, 100 + 5000 - 1536));
    assert!(card.writes.iter().all(|&s| (base..base + count).contains(&s)));
}

#[test]
fn an_empty_log_still_writes_the_header() {
    let (res, card) = run(card_with(50, armed(1)), b"", 0, 50, 2, 1, 0);
    assert_eq!(res.ok(), Some(1));
    assert_eq!(card.writes, vec![50]);
    assert_eq!(fields(&card.sectors[&50]), (1, sdlog::DONE, 0, 0, 0));
}

#[test]
fn a_card_that_stays_busy_or_a_controller_that_never_answers_costs_bounded_time() {
    let mut busy = card_with(10, armed(1));
    busy.busy_for = u32::MAX;
    let mut hang = card_with(10, armed(1));
    hang.hang = true;
    let mut slow = card_with(10, armed(1));
    slow.busy_for = 20;
    for (what, c, ok) in [("busy", busy, false), ("hung", hang, false), ("slow to power up", slow, true)] {
        let (res, card) = run(c, &text(100), 0, 10, 8, 1, 0);
        assert_eq!(res.is_ok(), ok, "{what}");
        assert!(ok || card.writes.is_empty(), "{what}");
        let t = arch::peek();
        assert!(t < 3_000_000, "{what}: {t} µs");
    }
}

#[test]
fn writes_only_inside_the_region_whatever_the_command_line_and_the_card_say() {
    let mut rng = Rng::new(0x5d10);
    for _ in 0..300 {
        let base = rng.below(1 << 24);
        let count = rng.below(40);
        let r = rng.u64();
        let at = if rng.below(4) == 0 { base + rng.below(8) } else { base };
        let h = match rng.below(4) {
            0 => armed(r ^ (1 << rng.below(64))),
            1 => [rng.u64() as u8; 512],
            _ => armed(r),
        };
        let mut c = card_with(at, h);
        c.sdsc = rng.below(3) == 0;
        let log = text(rng.below(30_000) as usize);
        let (res, card) = run(c, &log, 0, base, count, r, 0);
        assert!(card.faults.is_empty(), "{:?}", card.faults);
        let should = count >= 2 && at == base && h == armed(r) && (!card.sdsc || (base + count) * 512 <= u32::MAX as u64);
        assert_eq!(res.is_ok(), should, "base {base} count {count} header at {at}");
        assert!(card.writes.iter().all(|&s| s >= base && s < base + count), "{:?} outside {base}+{count}", card.writes);
        if !should {
            assert!(card.writes.is_empty());
        }
    }
}

#[test]
fn the_exit_hook_writes_once_and_says_so() {
    arch::reset();
    arch::printed();
    arch::conlog::set(b"ok    machine: Raspberry Pi 5\n=== exit 0\n", 0);
    sdhci::plug(card_with(77, armed(12)));
    sd::configure(77, 16, 12);
    arch::run_exit_hook(0);
    arch::run_exit_hook(0);
    let card = sdhci::unplug();
    assert_eq!(card.writes, vec![78, 77]);
    assert_eq!(arch::printed(), "sdlog: the log is on the SD card (2 sectors)\n");
}
