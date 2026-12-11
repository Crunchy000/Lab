//! `guest/entropy.rs`: the core's entropy source, the unverified glue that
//! hands the bytes of the verified virtio-rng driver (`rng.rs`) to
//! `getrandom`, run against the entropy device of `device.rs`, which can
//! answer at once or when the test says, a whole buffer or a few bytes, or
//! lie.
//!
//! Proven (`rng.rs`): a buffer comes back only from the device, once, and
//! with a length that fits it. Tested in QEMU (`guest/entropy.sh`):
//! `getrandom` works, and waits rather than gives anything else.
//!
//! Added here: every byte `fill` gives is a byte the device gave, and no
//! byte is given twice, whatever the sizes asked for and however the device
//! answers; a call that does not finish writes nothing (all or nothing);
//! more than `MAX_FILL` is refused whole; a device that has not answered
//! costs a caller one wait of at most the time it allows, and then none
//! while it stays silent, and a long silence is reported once; a device
//! that breaks its queue gives nothing more, ever; a length the device made
//! up costs only that answer.
//!
//! What it trusts: the host's entropy pool, behind the device (`ASSURANCE.md`,
//! "Entropy").
//!
//! Not pinned down: in what order the bytes are given (they leave the pool
//! last in, first out today); whether the bytes a device gave before it
//! broke its queue are still handed out (they are today); how soon a caller
//! is told to try again (only that it is told while the request is fresh,
//! and not once it is old).
//!
//! Also here, a machine with no device: with no CPU generator `fill` answers
//! `NoDevice` (and the core says so at boot); with one (RNDR, RDRAND; `arch.rs`
//! models it) `fill` gives the generator's numbers, drawn for that call; one
//! that runs dry for a while makes a call `NotYet`, with nothing written; one
//! that never gives a number is no source; a device comes before the CPU.

use crate::arch;
use crate::device::{self, When};
use crate::entropy::{self, Fill, Source, CALL_WAIT_US, CPU_TRIES, MAX_FILL, START_WAIT_US};
use crate::hw::DmaAlloc;
use crate::support::{cases, Rng};
use std::sync::{Mutex, MutexGuard};

/// `entropy.rs` keeps its source in one static, as the core does, so the
/// tests here take turns.
static TURN: Mutex<()> = Mutex::new(());

fn turn() -> MutexGuard<'static, ()> {
    TURN.lock().unwrap_or_else(|e| e.into_inner())
}

const SLOT: usize = 9;

/// A machine with an entropy device that looks at its queue as `when` says
/// and gives at most `most` bytes an answer, and the core's source brought
/// up on it. What `init` says.
fn source(when: When, most: Option<u32>) -> bool {
    device::fresh();
    arch::reset();
    let mut d = device::rng();
    d.when = when;
    d.rng().most = most;
    device::plug(SLOT, d);
    let up = matches!(entropy::init(&mut DmaAlloc::guest_ram()), Source::Device);
    device::clean();
    up
}

/// What `init` found, as a word.
fn found(s: Source) -> &'static str {
    match s {
        Source::Device => "Device",
        Source::Cpu(_) => "Cpu",
        Source::None => "None",
    }
}

/// Every byte the device has given, in order.
fn given() -> Vec<u8> {
    device::with(SLOT, |d| d.rng().given.clone())
}

fn shown(f: &Fill) -> &'static str {
    match f {
        Fill::Done => "Done",
        Fill::NotYet => "NotYet",
        Fill::Failed => "Failed",
        Fill::NoDevice => "NoDevice",
    }
}

/// `fill` into a buffer of `n` bytes that holds a pattern no device gives
/// in one piece; what it answered, and the buffer if it answered `Done`.
/// Any other answer must leave the buffer as it was.
#[track_caller]
fn fill(n: usize, wait_us: u64) -> (&'static str, Vec<u8>) {
    let pattern: Vec<u8> = (0..n).map(|i| (i as u8).wrapping_mul(37) ^ 0x5a).collect();
    let mut out = pattern.clone();
    let f = entropy::fill(&mut out, wait_us);
    if !matches!(f, Fill::Done) {
        assert_eq!(out, pattern, "{}: nothing is written unless the call is Done", shown(&f));
        out.clear();
    }
    (shown(&f), out)
}

/// How many of each byte value.
fn counts(b: &[u8]) -> [usize; 256] {
    let mut c = [0; 256];
    for &x in b {
        c[x as usize] += 1;
    }
    c
}

/// No byte value has been handed out more often than the device gave it.
#[track_caller]
fn from_the_device(handed: &[u8]) {
    let (h, g) = (counts(handed), counts(&given()));
    for v in 0..256 {
        assert!(h[v] <= g[v], "byte {v:#04x} handed out {} times; the device gave it {} times", h[v], g[v]);
    }
}

/// One-byte calls with no wait, once the device has stopped answering,
/// until one is `NotYet`: the bytes they were given. No more of them can be
/// `Done` than the device has given bytes, so a pool that hands a byte out
/// twice fails here, not in a loop that never ends.
#[track_caller]
fn drain() -> Vec<u8> {
    let mut out = Vec::new();
    for _ in 0..=given().len() {
        match fill(1, 0) {
            ("Done", b) => out.extend(b),
            (f, _) => {
                assert_eq!(f, "NotYet");
                return out;
            }
        }
    }
    panic!("more bytes handed out than the device gave ({})", given().len());
}

/// The device writes a used element no honest device would (an id past the
/// queue) and publishes it.
fn lie() {
    let (num, _, _, used) = device::with(SLOT, |d| d.queue(0));
    let idx = u16::from_le_bytes(device::peek(used + 2, 2).try_into().unwrap());
    device::poke(used + 4 + 8 * (idx as u64 % num as u64), &[num.to_le_bytes(), 0u32.to_le_bytes()].concat());
    device::poke(used + 2, &idx.wrapping_add(1).to_le_bytes());
}

// ------------------------------------------------------------ examples --

/// The source comes up on an entropy device in any slot and has the
/// device's first answer by the first call; a machine with none, or with
/// one that turns initialisation down, has no source (`init` is false).
#[test]
fn a_source_comes_up_on_an_entropy_device_and_only_on_one() {
    let _t = turn();
    assert!(source(When::Notified, None));
    let (f, out) = fill(MAX_FILL, CALL_WAIT_US);
    assert_eq!((f, out.len()), ("Done", MAX_FILL));
    from_the_device(&out);

    device::fresh();
    device::plug(SLOT, device::blk(8));
    assert_eq!(found(entropy::init(&mut DmaAlloc::guest_ram())), "None", "a disk is no entropy device");
    device::fresh();
    let mut d = device::rng();
    d.refuse_features = true;
    device::plug(SLOT, d);
    assert_eq!(found(entropy::init(&mut DmaAlloc::guest_ram())), "None", "the device turns its features down");
    for leave in [0, 64] {
        device::fresh();
        device::plug(SLOT, device::rng());
        let mut alloc = DmaAlloc::guest_ram();
        let window = (device::DMA.end - device::DMA.start) as u32;
        let _all_but = alloc.alloc(window - leave, 1).unwrap();
        assert_eq!(found(entropy::init(&mut alloc)), "None", "{leave} bytes of DMA memory left");
    }
}

/// Up to `MAX_FILL` bytes are given in one call; one more is refused whole
/// (`Failed`) with nothing written, and the bytes stay for the next caller.
/// A call for no bytes is `Done`.
#[test]
fn a_call_for_more_than_max_fill_is_refused_whole() {
    let _t = turn();
    assert!(source(When::Notified, None));
    assert_eq!(fill(MAX_FILL + 1, CALL_WAIT_US).0, "Failed");
    assert_eq!(fill(1 << 20, CALL_WAIT_US).0, "Failed");
    assert_eq!(fill(0, CALL_WAIT_US), ("Done", vec![]));
    let (f, out) = fill(MAX_FILL, CALL_WAIT_US);
    assert_eq!((f, out.len()), ("Done", MAX_FILL));
    from_the_device(&out);
    device::clean();
}

/// The device is asked for more as soon as its answer is taken in (when a
/// call finds too few bytes waiting), before the next caller needs it, so
/// usually the bytes are there already.
#[test]
fn the_device_is_asked_ahead_of_need() {
    let _t = turn();
    assert!(source(When::Asked, None));
    let asked = || device::with(SLOT, |d| d.holds(0).len());
    assert_eq!(asked(), 1, "asked at the start");
    for n in [16, MAX_FILL, MAX_FILL] {
        device::serve(SLOT, 0);
        assert_eq!(fill(n, CALL_WAIT_US).0, "Done");
        assert_eq!(asked(), 1, "asked again as the answer came in");
    }
    device::clean();
}

/// A device that has not answered: the first caller waits no longer than it
/// allows (`wait_us`) and gets `NotYet`, with nothing written; while the
/// request stays unanswered past that, callers get `NotYet` without waiting.
/// The core is told to try a caller again soon while the request is fresh,
/// and not once it is old. Once the device answers, the next caller gets
/// its bytes. Bytes that are there but too few for a call stay for a call
/// that asks for fewer, or for the next answer to make up.
#[test]
fn a_silent_device_costs_one_short_wait_and_then_none() {
    let _t = turn();
    assert!(source(When::Asked, Some(10)));
    assert!(entropy::retry_us().is_some(), "a fresh request");
    for wait in [CALL_WAIT_US, START_WAIT_US] {
        let t = arch::peek();
        assert_eq!(fill(16, wait).0, "NotYet");
        let took = arch::peek() - t;
        assert!(took <= wait + 100, "waited {took} µs of the {wait} allowed");
    }
    let t = arch::peek();
    assert_eq!(fill(16, CALL_WAIT_US).0, "NotYet");
    assert!(arch::peek() - t < CALL_WAIT_US / 2, "the request is older than the wait: no wait");
    arch::pass(1_000_000);
    assert_eq!(entropy::retry_us(), None, "an old request");

    device::serve(SLOT, 0);
    assert_eq!(fill(16, CALL_WAIT_US).0, "NotYet", "10 bytes are not 16");
    let (f, six) = fill(6, CALL_WAIT_US);
    assert_eq!(f, "Done");
    device::serve(SLOT, 0);
    let (f, fourteen) = fill(14, CALL_WAIT_US);
    assert_eq!(f, "Done", "4 left and 10 more");
    from_the_device(&[six, fourteen].concat());
    assert_eq!(given().len(), 20);
    device::clean();
}

/// A device that answers every request with no bytes costs a caller one
/// wait of no longer than it allows, then `NotYet` with nothing written.
#[test]
fn a_device_that_answers_with_nothing_costs_one_wait() {
    let _t = turn();
    assert!(source(When::Notified, Some(0)));
    for _ in 0..3 {
        let t = arch::peek();
        assert_eq!(fill(1, CALL_WAIT_US).0, "NotYet");
        assert!(arch::peek() - t <= CALL_WAIT_US + 100);
    }
    assert!(given().is_empty());
    device::clean();
}

/// A device silent for a long time (seconds) is reported on the console
/// once, however many callers find it silent; they still get `NotYet`,
/// never bytes from anywhere else.
#[test]
fn a_long_silence_is_reported_once() {
    let _t = turn();
    assert!(source(When::Asked, None));
    assert_eq!(fill(8, CALL_WAIT_US).0, "NotYet");
    assert!(arch::said().is_empty(), "a moment's silence is not reported");
    arch::pass(60_000_000);
    for _ in 0..5 {
        assert_eq!(fill(8, CALL_WAIT_US).0, "NotYet");
    }
    let said = arch::said();
    assert_eq!(said.len(), 1, "{said:?}");
    assert!(given().is_empty());
    device::clean();
}

/// A device that breaks the queue's protocol (a used element no honest
/// device writes): the call that finds it is `Failed` with nothing written,
/// and so is every call after, whatever the device does then; nothing more
/// is asked of it.
#[test]
fn a_device_that_breaks_its_queue_gives_nothing_more() {
    let _t = turn();
    assert!(source(When::Asked, None));
    lie();
    assert_eq!(fill(8, CALL_WAIT_US).0, "Failed");
    let asked = device::with(SLOT, |d| d.notified.len());
    device::with(SLOT, |d| d.when = When::Notified);
    device::serve(SLOT, 0);
    for n in [1, 8, MAX_FILL] {
        assert_eq!(fill(n, START_WAIT_US).0, "Failed");
    }
    assert_eq!(device::with(SLOT, |d| d.notified.len()), asked, "nothing more asked of it");
    assert_eq!(entropy::retry_us(), None);
    device::faults();
}

/// A device that makes up the length of an answer (longer than the buffer):
/// that call is `Failed` with nothing written, none of that answer's bytes
/// is ever handed out, and the buffer is asked again; the next answer is
/// given.
#[test]
fn a_made_up_length_costs_only_that_answer() {
    let _t = turn();
    assert!(source(When::Asked, None));
    device::with(SLOT, |d| d.used_len = Some(u32::MAX));
    device::serve(SLOT, 0);
    assert_eq!(fill(8, CALL_WAIT_US).0, "Failed");
    let bad = given();
    device::with(SLOT, |d| {
        d.used_len = None;
        d.when = When::Notified;
    });
    let (f, mut handed) = fill(MAX_FILL, CALL_WAIT_US);
    assert_eq!(f, "Done");
    device::with(SLOT, |d| d.when = When::Asked);
    handed.extend(drain());
    assert_eq!(counts(&handed), counts(&given()[bad.len()..]), "every byte of the answers after, and none of the one before");
    device::clean();
}

// --------------------------------------------------------------- random --

/// Any mix of calls of any size and wait, with the device answering at once
/// or when it gets to it, a whole buffer or a few bytes at a time: every
/// byte given is a byte the device gave, none twice, and a call that is not
/// `Done` writes nothing. When the device stops answering, callers that keep
/// asking get every byte it gave, then `NotYet`.
#[test]
fn every_byte_given_is_the_devices_and_goes_to_one_caller() {
    let _t = turn();
    cases(120, |r: &mut Rng| {
        let when = r.pick(&[When::Notified, When::Published, When::Asked]);
        let most = r.chance(1, 2).then(|| r.below(300) as u32);
        assert!(source(when, most));
        arch::step(1 + r.below(200));
        let mut handed: Vec<u8> = Vec::new();
        for _ in 0..r.below(40) {
            if r.chance(1, 3) {
                device::serve(SLOT, 0);
            }
            if r.chance(1, 4) {
                arch::pass(r.below(20_000));
            }
            let n = r.near(&[0, 1, 2, 16, 255, 256, MAX_FILL as u64]).min(MAX_FILL as u64 + 1) as usize;
            let wait = r.pick(&[0, 1, CALL_WAIT_US, START_WAIT_US]);
            let (f, out) = fill(n, wait);
            match f {
                "Done" => handed.extend(&out),
                "NotYet" => {}
                _ => assert!(f == "Failed" && n > MAX_FILL, "{f} for {n} bytes from an honest device"),
            }
            from_the_device(&handed);
        }
        device::with(SLOT, |d| d.when = When::Asked);
        handed.extend(drain());
        assert_eq!(counts(&handed), counts(&given()), "every byte the device gave, once");
        device::clean();
    });
}

/// The bytes of the CPU generator's numbers `from..`, in order.
fn cpu_bytes(from: u64, n: usize) -> Vec<u8> {
    (from..).flat_map(|k| arch::cpu_number(k).to_le_bytes()).take(n).collect()
}

/// A machine with no entropy device and no CPU generator: `fill` says so,
/// and writes nothing.
#[test]
fn with_neither_a_device_nor_a_cpu_generator_there_is_no_source() {
    let _t = turn();
    device::fresh();
    arch::reset();
    assert_eq!(found(entropy::init(&mut DmaAlloc::guest_ram())), "None");
    assert_eq!(fill(16, CALL_WAIT_US).0, "NoDevice");
}

/// No device, but the CPU has a generator (an AWS instance): every call's
/// bytes are numbers the generator gave for that call, in order, none
/// given twice; a short call uses a whole number and leaves its other
/// bytes to no one.
#[test]
fn with_no_device_the_cpus_generator_gives_the_bytes() {
    let _t = turn();
    device::fresh();
    arch::reset();
    arch::cpu_rng_on(true);
    assert_eq!(found(entropy::init(&mut DmaAlloc::guest_ram())), "Cpu");
    let first = arch::cpu_draws();
    assert_eq!(first, 1, "init draws once, to see that the generator gives");
    let (f, a) = fill(MAX_FILL, CALL_WAIT_US);
    assert_eq!((f, a), ("Done", cpu_bytes(first, MAX_FILL)));
    let after = arch::cpu_draws();
    assert_eq!(after - first, (MAX_FILL / 8) as u64);
    let (f, b) = fill(3, CALL_WAIT_US);
    assert_eq!((f, b), ("Done", cpu_bytes(after, 3)));
    let (f, c) = fill(9, CALL_WAIT_US);
    assert_eq!((f, c), ("Done", cpu_bytes(after + 1, 9)), "the rest of a number a call did not use goes to no one");
    assert_eq!(arch::cpu_draws(), after + 3);
    assert_eq!(fill(MAX_FILL + 1, CALL_WAIT_US).0, "Failed", "more than MAX_FILL is refused whole");
    assert_eq!(fill(0, CALL_WAIT_US).0, "Done");
}

/// A generator that runs dry: a few misses cost nothing, but `CPU_TRIES` of
/// them in a call make it `NotYet`, with nothing written; the next call,
/// once it gives again, is `Done`. One that never gives is no source.
#[test]
fn a_cpu_generator_that_runs_dry_makes_a_call_wait_and_one_that_never_gives_is_none() {
    let _t = turn();
    device::fresh();
    arch::reset();
    arch::cpu_rng_on(true);
    assert_eq!(found(entropy::init(&mut DmaAlloc::guest_ram())), "Cpu");
    arch::cpu_rng_dry(CPU_TRIES as u64 - 1);
    assert_eq!(fill(64, CALL_WAIT_US).0, "Done", "fewer misses than CPU_TRIES");
    arch::cpu_rng_dry(CPU_TRIES as u64);
    assert_eq!(fill(64, CALL_WAIT_US).0, "NotYet", "CPU_TRIES misses");
    assert_eq!(fill(64, CALL_WAIT_US).0, "Done", "and then it gives again");

    arch::cpu_rng_on(true);
    arch::cpu_rng_dry(u64::MAX);
    assert_eq!(found(entropy::init(&mut DmaAlloc::guest_ram())), "None", "a generator that never gives a number");
    assert_eq!(fill(16, CALL_WAIT_US).0, "NoDevice");
}

/// With both, the device is the source, and the CPU's generator is not
/// drawn from.
#[test]
fn a_device_comes_before_the_cpus_generator() {
    let _t = turn();
    arch::reset();
    arch::cpu_rng_on(true);
    device::fresh();
    device::plug(SLOT, device::rng());
    assert_eq!(found(entropy::init(&mut DmaAlloc::guest_ram())), "Device");
    let (f, out) = fill(64, CALL_WAIT_US);
    assert_eq!(f, "Done");
    from_the_device(&out);
    device::clean();
    assert_eq!(arch::cpu_draws(), 0);
}
