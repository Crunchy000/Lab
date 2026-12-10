//! Run an unmodified WebAssembly program (WASI preview 1, `wasm32-wasip1`)
//! on the core, in the Wasmi interpreter: a plain Rust std program for
//! `aarch64-unknown-linux-musl`, like the rest of guest/linux.
//!
//! usage: wasm [--dir HOST[::GUEST]]... [--env KEY=VALUE]... [--time] MODULE.wasm [ARGS...]
//!
//! The module sees its arguments (MODULE first, as argv[0]), the variables
//! given with --env, stdin/stdout/stderr, and only the directories given
//! with --dir. Its exit code is the process's. `--time` says how long
//! translating and running took, on stderr.
//!
//! The core restarts a thread that runs for 3 s of CPU time without a
//! system call (its watchdog), and Wasm code that only computes makes
//! none. So the module runs on fuel: every `FUEL` units (about that many
//! Wasm instructions) it pauses, the runner yields the CPU (a system call:
//! the core sees it alive, and other threads get their turn), and the call
//! resumes where it stopped.
use std::process::ExitCode;
use std::time::Instant;

use wasmi::{CompilationMode, Config, Engine, Linker, Module, Store, TypedResumableCall};

/// Fuel between two yields: well under a second of Wasm on any core.
const FUEL: u64 = 20_000_000;
use wasmi_wasi::{WasiCtx, WasiCtxBuilder, ambient_authority, Dir};

fn usage() -> ExitCode {
    eprintln!("usage: wasm [--dir HOST[::GUEST]]... [--env KEY=VALUE]... [--time] MODULE.wasm [ARGS...]");
    ExitCode::from(2)
}

fn main() -> ExitCode {
    let mut args = std::env::args().skip(1);
    let mut b = WasiCtxBuilder::new();
    b.inherit_stdio();
    let mut time = false;
    let module = loop {
        let Some(a) = args.next() else { return usage() };
        match a.as_str() {
            "--dir" => {
                let Some(d) = args.next() else { return usage() };
                let (host, guest) = d.split_once("::").unwrap_or((&d, &d));
                let dir = match Dir::open_ambient_dir(host, ambient_authority()) {
                    Ok(dir) => dir,
                    Err(e) => {
                        eprintln!("wasm: {host}: {e}");
                        return ExitCode::from(2);
                    }
                };
                if let Err(e) = b.preopened_dir(dir, guest) {
                    eprintln!("wasm: {guest}: {e}");
                    return ExitCode::from(2);
                }
            }
            "--env" => {
                let Some(kv) = args.next() else { return usage() };
                let Some((k, v)) = kv.split_once('=') else { return usage() };
                if b.env(k, v).is_err() {
                    return usage();
                }
            }
            "--time" => time = true,
            _ if a.starts_with("--") => return usage(),
            _ => break a,
        }
    };
    if b.arg(&module).is_err() {
        return usage();
    }
    for a in args {
        if b.arg(&a).is_err() {
            return usage();
        }
    }
    let bytes = match std::fs::read(&module) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("wasm: {module}: {e}");
            return ExitCode::from(2);
        }
    };
    let t0 = Instant::now();
    let mut config = Config::default();
    config.consume_fuel(true);
    // Translate every function before the run, not on its first call: a
    // lazy translation is charged fuel, and one that runs out cannot be
    // resumed. (And the run's time is then the run's alone.)
    config.compilation_mode(CompilationMode::Eager);
    let engine = Engine::new(&config);
    let m = match Module::new(&engine, &bytes) {
        Ok(m) => m,
        Err(e) => {
            eprintln!("wasm: {module}: not a module Wasmi runs: {e}");
            return ExitCode::from(2);
        }
    };
    let t1 = Instant::now();
    let mut linker = <Linker<WasiCtx>>::new(&engine);
    if let Err(e) = wasmi_wasi::add_to_linker(&mut linker, |ctx| ctx) {
        eprintln!("wasm: WASI: {e}");
        return ExitCode::from(2);
    }
    let mut store = Store::new(&engine, b.build());
    let run = |store: &mut Store<WasiCtx>| -> Result<(), wasmi::Error> {
        store.set_fuel(FUEL)?;
        let start = linker.instantiate_and_start(&mut *store, &m)?.get_typed_func::<(), ()>(&*store, "_start")?;
        let mut call = start.call_resumable(&mut *store, ())?;
        loop {
            match call {
                TypedResumableCall::Finished(()) => return Ok(()),
                // A WASI call that ends the program (proc_exit) or fails:
                // not resumed.
                TypedResumableCall::HostTrap(t) => {
                    let e = t.host_error();
                    return Err(match e.i32_exit_status() {
                        Some(code) => wasmi::Error::i32_exit(code),
                        None => wasmi::Error::new(e.to_string()),
                    });
                }
                TypedResumableCall::OutOfFuel(f) => {
                    std::thread::yield_now();
                    store.set_fuel(FUEL)?;
                    call = f.resume(&mut *store)?;
                }
            }
        }
    };
    let code = match run(&mut store) {
        Ok(()) => 0,
        Err(e) => match e.i32_exit_status() {
            Some(s) => s,
            None => {
                eprintln!("wasm: {module}: {e}");
                134
            }
        },
    };
    if time {
        eprintln!("wasm: translate {} ms, run {} ms", (t1 - t0).as_millis(), t1.elapsed().as_millis());
    }
    ExitCode::from(code as u8)
}
