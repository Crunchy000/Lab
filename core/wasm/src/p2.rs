//! WASI 0.2 (p2) on the same core. Trusted, unverified glue, like `p3.rs`.
//!
//! A 0.2 component uses the same canonical ABI as a 0.3 one, without the
//! async parts: its streams are `wasi:io/streams` resources with blocking
//! and non-blocking methods, and it waits with `wasi:io/poll`. Everything
//! here lives in the task's one handle table (`Run::table`, the verified
//! `Slots`), every pointer goes through the same verified checks
//! (`Run::rd` / `put` / `alloc_copy`), and files through the verified
//! `files::Store`, exactly as for 0.3.
//!
//! WASI 0.1 programs run here too: `p3plan` wraps a 0.1 core module in a
//! component with the standard `wasi_snapshot_preview1` adapter, which runs
//! inside the task (untrusted, under its memory budget and fuel) and calls
//! these 0.2 functions.
//!
//! The 0.3 functions whose 0.2 versions take the same arguments are shared:
//! the 0.2 export sets `V2` around the call, and the result writers in
//! `p3.rs` then use 0.2's layouts (`error-code` and `descriptor-type` are
//! one-byte enums in 0.2, and 0.2's error-code has `would-block`).
//!
//! The core never blocks. Every stream finishes at once, so the only thing
//! a 0.2 task can wait for is a clock pollable: `poll` and `pollable.block`
//! then return 1 and set `wake_us`, and the page sleeps and calls again,
//! as for `waitable-set.wait`.

use super::*;

/// Run a shared 0.3 function with 0.2 result layouts.
fn as_v2<R>(f: impl FnOnce() -> R) -> R {
    unsafe { V2 = true };
    let x = f();
    unsafe { V2 = false };
    x
}

/// The largest list `poll` takes, and the most bytes one `read` returns.
const MAX_POLL: u32 = 4096;
const MAX_READ: u64 = 1 << 20;
/// What `check-write` offers: the host takes any write at once.
const WRITE_BUDGET: u64 = 1 << 20;

fn stream_in(run: &mut Run, h: u32) -> Option<usize> {
    match run.slot(h).map(|s| &s.h) {
        Some(H::In(k)) => Some(*k),
        _ => None,
    }
}

fn stream_out(run: &mut Run, h: u32) -> Option<usize> {
    match run.slot(h).map(|s| &s.h) {
        Some(H::Out(k)) => Some(*k),
        _ => None,
    }
}

fn new_in(run: &mut Run, src: Source) -> u32 {
    let k = run.new_stream(Stream { elem: ELEM_U8, sink: None, source: Some(src), fut: None, host_done: false });
    run.add(H::In(k))
}

fn new_out(run: &mut Run, sink: Sink) -> u32 {
    let k = run.new_stream(Stream { elem: ELEM_U8, sink: Some(sink), source: None, fut: None, host_done: false });
    run.add(H::Out(k))
}

/// `result<T, stream-error>` errors at `ret`, the payload at `at` (4 or 8):
/// `closed`, or `last-operation-failed` with a new `error` resource.
fn stream_closed(run: &mut Run, ret: u32, at: u32) {
    run.put(ret, &[1]);
    run.put(ret.wrapping_add(at), &[1]);
}

fn stream_failed(run: &mut Run, ret: u32, at: u32, code: u8) {
    let e = run.add(H::Error(code));
    run.put(ret, &[1]);
    run.put(ret.wrapping_add(at), &[0]);
    run.put32(ret.wrapping_add(at).wrapping_add(4), e);
}

// ------------------------------------------------------------- drops --

/// `[resource-drop]T` for 0.2 resources; `kind` is the type the task named
/// (the page maps it from the plan), so a handle of another type traps,
/// as the canonical ABI requires.
#[no_mangle]
pub extern "C" fn p2_resource_drop(kind: u32, h: u32) {
    let run = r();
    let ok = matches!(
        (kind, run.slot(h).map(|s| &s.h)),
        (0, Some(H::Desc(_))) | (1, Some(H::In(_))) | (2, Some(H::Out(_))) | (3, Some(H::Poll { .. })) | (4, Some(H::Error(_))) | (5, Some(H::DirIter(_)))
    );
    if !ok {
        run.trap("resource.drop: not a handle of that resource type");
        return;
    }
    if let Some(H::In(k) | H::Out(k) | H::DirIter(k)) = run.remove(h) {
        if let Some(slot) = run.streams.get_mut(k) {
            *slot = None;
        }
    }
}

// --------------------------------------------------------- wasi:cli --

#[no_mangle]
pub extern "C" fn p2_cli_environment__get_environment(ret: u32) {
    p3_cli_environment__get_environment(ret)
}

#[no_mangle]
pub extern "C" fn p2_cli_environment__get_arguments(ret: u32) {
    p3_cli_environment__get_arguments(ret)
}

#[no_mangle]
pub extern "C" fn p2_cli_environment__initial_cwd(ret: u32) {
    p3_cli_environment__get_initial_cwd(ret)
}

/// `exit(status: result)`: 0 is ok, 1 is err.
#[no_mangle]
pub extern "C" fn p2_cli_exit__exit(status: u32) {
    p3_cli_exit__exit(status)
}

#[no_mangle]
pub extern "C" fn p2_cli_exit__exit_with_code(code: u32) {
    p3_cli_exit__exit_with_code(code)
}

/// stdin: what the run was given (read before it started).
#[no_mangle]
pub extern "C" fn p2_cli_stdin__get_stdin() -> u32 {
    let run = r();
    let data = core::mem::take(&mut run.stdin);
    new_in(run, Source::Bytes { data, off: 0 })
}

#[no_mangle]
pub extern "C" fn p2_cli_stdout__get_stdout() -> u32 {
    new_out(r(), Sink::Stdout)
}

#[no_mangle]
pub extern "C" fn p2_cli_stderr__get_stderr() -> u32 {
    new_out(r(), Sink::Stderr)
}

#[no_mangle]
pub extern "C" fn p2_cli_terminal_stdin__get_terminal_stdin(ret: u32) {
    p3_cli_terminal_stdin__get_terminal_stdin(ret)
}

#[no_mangle]
pub extern "C" fn p2_cli_terminal_stdout__get_terminal_stdout(ret: u32) {
    p3_cli_terminal_stdout__get_terminal_stdout(ret)
}

#[no_mangle]
pub extern "C" fn p2_cli_terminal_stderr__get_terminal_stderr(ret: u32) {
    p3_cli_terminal_stderr__get_terminal_stderr(ret)
}

// ------------------------------------------- clocks, random, errors --

#[no_mangle]
pub extern "C" fn p2_clocks_monotonic_clock__now() -> u64 {
    p3_clocks_monotonic_clock__now()
}

#[no_mangle]
pub extern "C" fn p2_clocks_monotonic_clock__resolution() -> u64 {
    1000
}

/// A pollable ready at monotonic instant `mark` (ns).
#[no_mangle]
pub extern "C" fn p2_clocks_monotonic_clock__subscribe_instant(mark: u64) -> u32 {
    p2_clocks_monotonic_clock__subscribe_duration(mark.saturating_sub(p3_clocks_monotonic_clock__now()))
}

#[no_mangle]
pub extern "C" fn p2_clocks_monotonic_clock__subscribe_duration(ns: u64) -> u32 {
    let run = r();
    let deadline_us = if ns == 0 { 0 } else { now_us().saturating_add(ns.div_ceil(1000)).max(1) };
    run.add(H::Poll { deadline_us })
}

#[no_mangle]
pub extern "C" fn p2_clocks_wall_clock__now(ret: u32) {
    p3_clocks_system_clock__now(ret)
}

/// `datetime { seconds: 0, nanoseconds: 1000 }`.
#[no_mangle]
pub extern "C" fn p2_clocks_wall_clock__resolution(ret: u32) {
    let run = r();
    run.put64(ret, 0);
    run.put32(ret.wrapping_add(8), 1000);
}

#[no_mangle]
pub extern "C" fn p2_random_random__get_random_bytes(len: u64, ret: u32) {
    p3_random_random__get_random_bytes(len, ret)
}

#[no_mangle]
pub extern "C" fn p2_random_random__get_random_u64() -> u64 {
    p3_random_random__get_random_u64()
}

#[no_mangle]
pub extern "C" fn p2_random_insecure__get_insecure_random_bytes(len: u64, ret: u32) {
    let run = r();
    if len > 1 << 20 {
        run.trap("get-insecure-random-bytes: too many bytes");
        return;
    }
    let mut v = Vec::new();
    while (v.len() as u64) < len {
        v.extend_from_slice(&run.next_rand().to_le_bytes());
    }
    v.truncate(len as usize);
    let p = run.alloc_copy(1, &v);
    run.put32(ret, p);
    run.put32(ret.wrapping_add(4), len as u32);
}

#[no_mangle]
pub extern "C" fn p2_random_insecure__get_insecure_random_u64() -> u64 {
    p3_random_insecure__get_insecure_random_u64()
}

#[no_mangle]
pub extern "C" fn p2_random_insecure_seed__insecure_seed(ret: u32) {
    p3_random_insecure_seed__get_insecure_seed(ret)
}

#[no_mangle]
pub extern "C" fn p2_io_error__error_to_debug_string(h: u32, ret: u32) {
    let run = r();
    let msg = match run.slot(h).map(|s| &s.h) {
        Some(H::Error(c)) => format!("filesystem error {c}"),
        _ => {
            run.trap("error.to-debug-string: not an error");
            return;
        }
    };
    let p = run.alloc_copy(1, msg.as_bytes());
    run.put32(ret, p);
    run.put32(ret.wrapping_add(4), msg.len() as u32);
}

/// `filesystem-error-code(borrow<error>) -> option<error-code>`.
#[no_mangle]
pub extern "C" fn p2_filesystem_types__filesystem_error_code(h: u32, ret: u32) {
    let run = r();
    match run.slot(h).map(|s| &s.h) {
        Some(H::Error(c)) => {
            let c = code2(*c);
            run.put(ret, &[1, c]);
        }
        Some(_) => run.put(ret, &[0]),
        None => run.trap("filesystem-error-code: not a handle"),
    }
}

// ---------------------------------------------------------- wasi:io --

/// When pollable `h` is ready (µs on the clock; 0 now), or None if `h` is
/// not a pollable.
fn deadline(run: &mut Run, h: u32) -> Option<u64> {
    match run.slot(h).map(|s| &s.h) {
        Some(H::Poll { deadline_us }) => Some(*deadline_us),
        _ => None,
    }
}

#[no_mangle]
pub extern "C" fn p2_io_poll__pollable_ready(h: u32) -> u32 {
    let run = r();
    match deadline(run, h) {
        Some(d) => (d <= now_us()) as u32,
        None => {
            run.trap("pollable.ready: not a pollable");
            0
        }
    }
}

/// 0 when ready; 1 when the page must sleep until `p3_wake_ms` and call
/// again.
#[no_mangle]
pub extern "C" fn p2_io_poll__pollable_block(h: u32) -> u32 {
    let run = r();
    match deadline(run, h) {
        Some(d) if d <= now_us() => 0,
        Some(d) => {
            run.wake_us = d;
            1
        }
        None => {
            run.trap("pollable.block: not a pollable");
            0
        }
    }
}

/// `poll(list<borrow<pollable>>) -> list<u32>`: the indices of the ready
/// ones; 1 (and `wake_us`) if none is ready yet.
#[no_mangle]
pub extern "C" fn p2_io_poll__poll(ptr: u32, n: u32, ret: u32) -> u32 {
    let run = r();
    if n == 0 || n > MAX_POLL {
        run.trap("poll: an empty or too long list");
        return 0;
    }
    let Some(b) = run.rd(ptr, n.saturating_mul(4)) else {
        run.trap("poll: list out of bounds (refused by the verified check)");
        return 0;
    };
    let now = now_us();
    let (mut ready, mut wake) = (Vec::new(), u64::MAX);
    for (i, c) in b.as_chunks::<4>().0.iter().enumerate() {
        let h = u32::from_le_bytes(*c);
        match deadline(run, h) {
            Some(d) if d <= now => ready.extend_from_slice(&(i as u32).to_le_bytes()),
            Some(d) => wake = wake.min(d),
            None => {
                run.trap("poll: not a pollable");
                return 0;
            }
        }
    }
    if ready.is_empty() {
        run.wake_us = wake;
        return 1;
    }
    let count = (ready.len() / 4) as u32;
    let p = run.alloc_copy(4, &ready);
    run.put32(ret, p);
    run.put32(ret.wrapping_add(4), count);
    0
}

/// Streams are always ready: the host finishes every copy at once.
fn ready_pollable(run: &mut Run) -> u32 {
    run.add(H::Poll { deadline_us: 0 })
}

/// `input-stream.read` and `blocking-read`: `result<list<u8>, stream-error>`.
fn read_in(h: u32, len: u64, ret: u32) {
    let run = r();
    let Some(k) = stream_in(run, h) else {
        run.trap("input-stream.read: not an input stream");
        return;
    };
    let Some(Some(st)) = run.streams.get_mut(k) else { return };
    let data = match st.source.as_mut() {
        Some(src) => source_bytes(src, len.min(MAX_READ) as usize),
        None => Vec::new(),
    };
    if data.is_empty() && len > 0 {
        return stream_closed(run, ret, 4);
    }
    let p = run.alloc_copy(1, &data);
    run.put(ret, &[0]);
    run.put32(ret.wrapping_add(4), p);
    run.put32(ret.wrapping_add(8), data.len() as u32);
}

#[no_mangle]
pub extern "C" fn p2_io_streams__input_stream_read(h: u32, len: u64, ret: u32) {
    read_in(h, len, ret)
}

#[no_mangle]
pub extern "C" fn p2_io_streams__input_stream_blocking_read(h: u32, len: u64, ret: u32) {
    read_in(h, len, ret)
}

/// `skip`: `result<u64, stream-error>`.
fn skip_in(h: u32, len: u64, ret: u32) {
    let run = r();
    let Some(k) = stream_in(run, h) else {
        run.trap("input-stream.skip: not an input stream");
        return;
    };
    let Some(Some(st)) = run.streams.get_mut(k) else { return };
    let n = match st.source.as_mut() {
        Some(src) => source_bytes(src, len.min(MAX_READ) as usize).len() as u64,
        None => 0,
    };
    if n == 0 && len > 0 {
        return stream_closed(run, ret, 8);
    }
    run.put(ret, &[0]);
    run.put64(ret.wrapping_add(8), n);
}

#[no_mangle]
pub extern "C" fn p2_io_streams__input_stream_skip(h: u32, len: u64, ret: u32) {
    skip_in(h, len, ret)
}

#[no_mangle]
pub extern "C" fn p2_io_streams__input_stream_blocking_skip(h: u32, len: u64, ret: u32) {
    skip_in(h, len, ret)
}

#[no_mangle]
pub extern "C" fn p2_io_streams__input_stream_subscribe(h: u32) -> u32 {
    let run = r();
    if stream_in(run, h).is_none() {
        run.trap("input-stream.subscribe: not an input stream");
        return 0;
    }
    ready_pollable(run)
}

#[no_mangle]
pub extern "C" fn p2_io_streams__output_stream_subscribe(h: u32) -> u32 {
    let run = r();
    if stream_out(run, h).is_none() {
        run.trap("output-stream.subscribe: not an output stream");
        return 0;
    }
    ready_pollable(run)
}

/// `check-write`: `result<u64, stream-error>`.
#[no_mangle]
pub extern "C" fn p2_io_streams__output_stream_check_write(h: u32, ret: u32) {
    let run = r();
    let Some(k) = stream_out(run, h) else {
        run.trap("output-stream.check-write: not an output stream");
        return;
    };
    if run.streams.get(k).and_then(|s| s.as_ref()).is_none_or(|s| s.host_done) {
        return stream_closed(run, ret, 8);
    }
    run.put(ret, &[0]);
    run.put64(ret.wrapping_add(8), WRITE_BUDGET);
}

/// Write `data` to output stream `h`: `result<_, stream-error>` at `ret`.
fn write_out(run: &mut Run, h: u32, data: &[u8], ret: u32) {
    let Some(k) = stream_out(run, h) else {
        run.trap("output-stream.write: not an output stream");
        return;
    };
    if run.streams.get(k).and_then(|s| s.as_ref()).is_none_or(|s| s.host_done) {
        return stream_closed(run, ret, 4);
    }
    match sink_write(run, k, data) {
        None => {}
        Some(Ok(())) => run.put(ret, &[0]),
        Some(Err(c)) => {
            if let Some(Some(st)) = run.streams.get_mut(k) {
                st.host_done = true;
            }
            stream_failed(run, ret, 4, c)
        }
    }
}

fn write_list(h: u32, ptr: u32, len: u32, ret: u32) {
    let run = r();
    if u64::from(len) > WRITE_BUDGET {
        run.trap("output-stream.write: more than check-write allowed");
        return;
    }
    let Some(data) = run.rd(ptr, len) else {
        run.trap("output-stream.write: buffer out of bounds (refused by the verified check)");
        return;
    };
    write_out(run, h, &data, ret)
}

#[no_mangle]
pub extern "C" fn p2_io_streams__output_stream_write(h: u32, ptr: u32, len: u32, ret: u32) {
    write_list(h, ptr, len, ret)
}

#[no_mangle]
pub extern "C" fn p2_io_streams__output_stream_blocking_write_and_flush(h: u32, ptr: u32, len: u32, ret: u32) {
    write_list(h, ptr, len, ret)
}

fn write_zeroes(h: u32, len: u64, ret: u32) {
    let run = r();
    if len > WRITE_BUDGET {
        run.trap("output-stream.write-zeroes: more than check-write allowed");
        return;
    }
    let data = vec![0u8; len as usize];
    write_out(run, h, &data, ret)
}

#[no_mangle]
pub extern "C" fn p2_io_streams__output_stream_write_zeroes(h: u32, len: u64, ret: u32) {
    write_zeroes(h, len, ret)
}

#[no_mangle]
pub extern "C" fn p2_io_streams__output_stream_blocking_write_zeroes_and_flush(h: u32, len: u64, ret: u32) {
    write_zeroes(h, len, ret)
}

fn flush(h: u32, ret: u32) {
    let run = r();
    let Some(k) = stream_out(run, h) else {
        run.trap("output-stream.flush: not an output stream");
        return;
    };
    if run.streams.get(k).and_then(|s| s.as_ref()).is_none_or(|s| s.host_done) {
        return stream_closed(run, ret, 4);
    }
    run.put(ret, &[0]);
}

#[no_mangle]
pub extern "C" fn p2_io_streams__output_stream_flush(h: u32, ret: u32) {
    flush(h, ret)
}

#[no_mangle]
pub extern "C" fn p2_io_streams__output_stream_blocking_flush(h: u32, ret: u32) {
    flush(h, ret)
}

/// `splice` / `blocking-splice`: up to `len` bytes from `src` into `h`,
/// `result<u64, stream-error>`.
fn splice(h: u32, src: u32, len: u64, ret: u32) {
    let run = r();
    let (Some(k), Some(ks)) = (stream_out(run, h), stream_in(run, src)) else {
        run.trap("output-stream.splice: not an output and an input stream");
        return;
    };
    let data = match run.streams.get_mut(ks) {
        Some(Some(Stream { source: Some(s), .. })) => source_bytes(s, len.min(MAX_READ) as usize),
        _ => Vec::new(),
    };
    if data.is_empty() && len > 0 {
        return stream_closed(run, ret, 8);
    }
    if run.streams.get(k).and_then(|s| s.as_ref()).is_none_or(|s| s.host_done) {
        return stream_closed(run, ret, 8);
    }
    match sink_write(run, k, &data) {
        None => {}
        Some(Ok(())) => {
            run.put(ret, &[0]);
            run.put64(ret.wrapping_add(8), data.len() as u64);
        }
        Some(Err(c)) => stream_failed(run, ret, 8, c),
    }
}

#[no_mangle]
pub extern "C" fn p2_io_streams__output_stream_splice(h: u32, src: u32, len: u64, ret: u32) {
    splice(h, src, len, ret)
}

#[no_mangle]
pub extern "C" fn p2_io_streams__output_stream_blocking_splice(h: u32, src: u32, len: u64, ret: u32) {
    splice(h, src, len, ret)
}

// -------------------------------------------------- wasi:filesystem --

#[no_mangle]
pub extern "C" fn p2_filesystem_preopens__get_directories(ret: u32) {
    p3_filesystem_preopens__get_directories(ret)
}

/// `result<own<T>, error-code>` at `ret`: a new handle, or the error.
fn ret_handle(run: &mut Run, ret: u32, v: Result<H, u8>) {
    match v {
        Ok(x) => {
            let h = run.add(x);
            run.put(ret, &[0, 0, 0, 0]);
            run.put32(ret.wrapping_add(4), h);
        }
        Err(c) => run.put(ret, &[1, 0, 0, 0, code2(c)]),
    }
}

#[no_mangle]
pub extern "C" fn p2_filesystem_types__descriptor_read_via_stream(h: u32, off: u64, ret: u32) {
    let run = r();
    let v = match desc(run, h) {
        Ok(Desc::File { id, .. }) => Ok(Source::File { id: *id, off }),
        Ok(Desc::Dir { .. }) => Err(E_IS_DIRECTORY),
        Err(e) => Err(e),
    };
    let v = v.map(|src| {
        let k = run.new_stream(Stream { elem: ELEM_U8, sink: None, source: Some(src), fut: None, host_done: false });
        H::In(k)
    });
    ret_handle(run, ret, v)
}

fn write_via(h: u32, off: u64, append: bool, ret: u32) {
    let run = r();
    let v = match desc(run, h) {
        Ok(Desc::File { id, path, write: true }) => Ok(Sink::File { id: *id, path: path.clone(), off, append }),
        Ok(Desc::File { .. }) => Err(E_ACCESS),
        Ok(Desc::Dir { .. }) => Err(E_IS_DIRECTORY),
        Err(e) => Err(e),
    };
    let v = v.map(|sink| {
        let k = run.new_stream(Stream { elem: ELEM_U8, sink: Some(sink), source: None, fut: None, host_done: false });
        H::Out(k)
    });
    ret_handle(run, ret, v)
}

#[no_mangle]
pub extern "C" fn p2_filesystem_types__descriptor_write_via_stream(h: u32, off: u64, ret: u32) {
    write_via(h, off, false, ret)
}

#[no_mangle]
pub extern "C" fn p2_filesystem_types__descriptor_append_via_stream(h: u32, ret: u32) {
    write_via(h, 0, true, ret)
}

/// `read(length, offset) -> result<tuple<list<u8>, bool>, error-code>`.
#[no_mangle]
pub extern "C" fn p2_filesystem_types__descriptor_read(h: u32, len: u64, off: u64, ret: u32) {
    let run = r();
    let id = match desc(run, h) {
        Ok(Desc::File { id, .. }) => *id,
        Ok(Desc::Dir { .. }) => return run.put(ret, &[1, 0, 0, 0, code2(E_IS_DIRECTORY)]),
        Err(e) => return run.put(ret, &[1, 0, 0, 0, code2(e)]),
    };
    let mut src = Source::File { id, off };
    let data = source_bytes(&mut src, len.min(MAX_READ) as usize);
    let end = (data.len() as u64) < len;
    let p = run.alloc_copy(1, &data);
    run.put(ret, &[0]);
    run.put32(ret.wrapping_add(4), p);
    run.put32(ret.wrapping_add(8), data.len() as u32);
    run.put(ret.wrapping_add(12), &[end as u8]);
}

/// `write(buffer, offset) -> result<filesize, error-code>`.
#[no_mangle]
pub extern "C" fn p2_filesystem_types__descriptor_write(h: u32, ptr: u32, len: u32, off: u64, ret: u32) {
    let run = r();
    let sink = match desc(run, h) {
        Ok(Desc::File { id, path, write: true }) => Sink::File { id: *id, path: path.clone(), off, append: false },
        Ok(Desc::File { .. }) => return run.put(ret, &[1, 0, 0, 0, 0, 0, 0, 0, code2(E_ACCESS)]),
        Ok(Desc::Dir { .. }) => return run.put(ret, &[1, 0, 0, 0, 0, 0, 0, 0, code2(E_IS_DIRECTORY)]),
        Err(e) => return run.put(ret, &[1, 0, 0, 0, 0, 0, 0, 0, code2(e)]),
    };
    if u64::from(len) > MAX_READ {
        run.trap("descriptor.write: over 1 MiB in one call");
        return;
    }
    let Some(data) = run.rd(ptr, len) else {
        run.trap("descriptor.write: buffer out of bounds (refused by the verified check)");
        return;
    };
    // A throwaway stream to reuse the one file writer.
    let k = run.new_stream(Stream { elem: ELEM_U8, sink: Some(sink), source: None, fut: None, host_done: false });
    let res = sink_write(run, k, &data);
    if let Some(slot) = run.streams.get_mut(k) {
        *slot = None;
    }
    match res {
        None => {}
        Some(Ok(())) => {
            run.put(ret, &[0]);
            run.put64(ret.wrapping_add(8), data.len() as u64);
        }
        Some(Err(c)) => run.put(ret, &[1, 0, 0, 0, 0, 0, 0, 0, code2(c)]),
    }
}

#[no_mangle]
pub extern "C" fn p2_filesystem_types__descriptor_read_directory(h: u32, ret: u32) {
    let run = r();
    let v = dir_of(run, h).map(|p| {
        let src = Source::Dir { entries: entries(&p), next: 0 };
        let k = run.new_stream(Stream { elem: ELEM_DIRENT, sink: None, source: Some(src), fut: None, host_done: false });
        H::DirIter(k)
    });
    ret_handle(run, ret, v)
}

/// `read-directory-entry -> result<option<directory-entry>, error-code>`.
#[no_mangle]
pub extern "C" fn p2_filesystem_types__directory_entry_stream_read_directory_entry(h: u32, ret: u32) {
    let run = r();
    let k = match run.slot(h).map(|s| &s.h) {
        Some(H::DirIter(k)) => *k,
        _ => {
            run.trap("read-directory-entry: not a directory-entry-stream");
            return;
        }
    };
    let next = match run.streams.get_mut(k) {
        Some(Some(Stream { source: Some(Source::Dir { entries, next }), .. })) => {
            let e = entries.get(*next).cloned();
            *next = next.saturating_add(1);
            e
        }
        _ => None,
    };
    run.put(ret, &[0]);
    match next {
        None => run.put(ret.wrapping_add(4), &[0]),
        Some((t, name)) => {
            let p = run.alloc_copy(1, name.as_bytes());
            run.put(ret.wrapping_add(4), &[1]);
            run.put(ret.wrapping_add(8), &[t.saturating_add(1)]);
            run.put32(ret.wrapping_add(12), p);
            run.put32(ret.wrapping_add(16), name.len() as u32);
        }
    }
}

// The rest take the same arguments as in 0.3; only the result layout differs.

#[no_mangle]
pub extern "C" fn p2_filesystem_types__descriptor_advise(h: u32, o: u64, l: u64, a: u32, ret: u32) {
    as_v2(|| p3_filesystem_types__descriptor_advise(h, o, l, a, ret))
}

#[no_mangle]
pub extern "C" fn p2_filesystem_types__descriptor_sync_data(h: u32, ret: u32) {
    as_v2(|| p3_filesystem_types__descriptor_sync_data(h, ret))
}

#[no_mangle]
pub extern "C" fn p2_filesystem_types__descriptor_sync(h: u32, ret: u32) {
    as_v2(|| p3_filesystem_types__descriptor_sync(h, ret))
}

#[no_mangle]
pub extern "C" fn p2_filesystem_types__descriptor_get_flags(h: u32, ret: u32) {
    as_v2(|| p3_filesystem_types__descriptor_get_flags(h, ret))
}

#[no_mangle]
pub extern "C" fn p2_filesystem_types__descriptor_get_type(h: u32, ret: u32) {
    as_v2(|| p3_filesystem_types__descriptor_get_type(h, ret))
}

#[no_mangle]
pub extern "C" fn p2_filesystem_types__descriptor_set_size(h: u32, size: u64, ret: u32) {
    as_v2(|| p3_filesystem_types__descriptor_set_size(h, size, ret))
}

#[no_mangle]
#[allow(clippy::too_many_arguments)]
pub extern "C" fn p2_filesystem_types__descriptor_set_times(h: u32, a: u32, as_: u64, an: u32, m_: u32, ms: u64, mn: u32, ret: u32) {
    as_v2(|| p3_filesystem_types__descriptor_set_times(h, a, as_, an, m_, ms, mn, ret))
}

#[no_mangle]
pub extern "C" fn p2_filesystem_types__descriptor_create_directory_at(h: u32, ptr: u32, len: u32, ret: u32) {
    as_v2(|| p3_filesystem_types__descriptor_create_directory_at(h, ptr, len, ret))
}

#[no_mangle]
pub extern "C" fn p2_filesystem_types__descriptor_stat(h: u32, ret: u32) {
    as_v2(|| p3_filesystem_types__descriptor_stat(h, ret))
}

#[no_mangle]
pub extern "C" fn p2_filesystem_types__descriptor_stat_at(h: u32, f: u32, ptr: u32, len: u32, ret: u32) {
    as_v2(|| p3_filesystem_types__descriptor_stat_at(h, f, ptr, len, ret))
}

#[no_mangle]
#[allow(clippy::too_many_arguments)]
pub extern "C" fn p2_filesystem_types__descriptor_set_times_at(
    h: u32,
    f: u32,
    ptr: u32,
    len: u32,
    a: u32,
    as_: u64,
    an: u32,
    m_: u32,
    ms: u64,
    mn: u32,
    ret: u32,
) {
    as_v2(|| p3_filesystem_types__descriptor_set_times_at(h, f, ptr, len, a, as_, an, m_, ms, mn, ret))
}

#[no_mangle]
#[allow(clippy::too_many_arguments)]
pub extern "C" fn p2_filesystem_types__descriptor_link_at(h: u32, f: u32, p: u32, l: u32, h2: u32, p2: u32, l2: u32, ret: u32) {
    as_v2(|| p3_filesystem_types__descriptor_link_at(h, f, p, l, h2, p2, l2, ret))
}

#[no_mangle]
#[allow(clippy::too_many_arguments)]
pub extern "C" fn p2_filesystem_types__descriptor_open_at(h: u32, pf: u32, ptr: u32, len: u32, of: u32, fl: u32, ret: u32) {
    as_v2(|| p3_filesystem_types__descriptor_open_at(h, pf, ptr, len, of, fl, ret))
}

#[no_mangle]
pub extern "C" fn p2_filesystem_types__descriptor_readlink_at(h: u32, ptr: u32, len: u32, ret: u32) {
    as_v2(|| p3_filesystem_types__descriptor_readlink_at(h, ptr, len, ret))
}

#[no_mangle]
pub extern "C" fn p2_filesystem_types__descriptor_remove_directory_at(h: u32, ptr: u32, len: u32, ret: u32) {
    as_v2(|| p3_filesystem_types__descriptor_remove_directory_at(h, ptr, len, ret))
}

#[no_mangle]
#[allow(clippy::too_many_arguments)]
pub extern "C" fn p2_filesystem_types__descriptor_rename_at(h: u32, ptr: u32, len: u32, h2: u32, ptr2: u32, len2: u32, ret: u32) {
    as_v2(|| p3_filesystem_types__descriptor_rename_at(h, ptr, len, h2, ptr2, len2, ret))
}

#[no_mangle]
pub extern "C" fn p2_filesystem_types__descriptor_symlink_at(h: u32, p: u32, l: u32, p2: u32, l2: u32, ret: u32) {
    as_v2(|| p3_filesystem_types__descriptor_symlink_at(h, p, l, p2, l2, ret))
}

#[no_mangle]
pub extern "C" fn p2_filesystem_types__descriptor_unlink_file_at(h: u32, ptr: u32, len: u32, ret: u32) {
    as_v2(|| p3_filesystem_types__descriptor_unlink_file_at(h, ptr, len, ret))
}

#[no_mangle]
pub extern "C" fn p2_filesystem_types__descriptor_is_same_object(h: u32, h2: u32) -> u32 {
    p3_filesystem_types__descriptor_is_same_object(h, h2)
}

#[no_mangle]
pub extern "C" fn p2_filesystem_types__descriptor_metadata_hash(h: u32, ret: u32) {
    as_v2(|| p3_filesystem_types__descriptor_metadata_hash(h, ret))
}

#[no_mangle]
pub extern "C" fn p2_filesystem_types__descriptor_metadata_hash_at(h: u32, f: u32, ptr: u32, len: u32, ret: u32) {
    as_v2(|| p3_filesystem_types__descriptor_metadata_hash_at(h, f, ptr, len, ret))
}
