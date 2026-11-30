// isla-walkcheck: check the isolation core's page tables against the
// authoritative Arm translation function, AArch64_TranslateAddress from the
// Sail Armv8.5-A model (generated from Arm's ASL), symbolically executed by
// Isla.
//
// The tables are the ones `mmu::build` (verified) produces, loaded into the
// model's memory as concrete bytes. The virtual address is symbolic: for
// every L2 entry (and every other region of the 2^64 address space) one
// symbolic run covers all addresses in it. Each finished path is checked
// with Z3 against the isolation policy; a satisfiable violation is a
// counterexample. Lives in the Isla tree as src/walkcheck.rs (see
// tools/isla/build.sh), because it reuses Isla's option parsing.
//
// usage: isla-walkcheck -A armv8p5.ir -C config.toml -R ... \
//          --tables FILE --policy el0|el1-data|el1-ifetch \
//          --acctype AccType_NORMAL|AccType_IFETCH --write true|false

use crossbeam::queue::SegQueue;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::process::exit;
use std::sync::{Arc, Mutex};

use isla_lib::bitvector::b129::B129;
use isla_lib::bitvector::BV;
use isla_lib::error::ExecError;
use isla_lib::executor;
use isla_lib::executor::{reset_registers, Backtrace, LocalFrame, Run, TaskId, TaskState};
use isla_lib::init::{initialize_architecture, Initialized};
use isla_lib::ir::*;
use isla_lib::ir_lexer::new_ir_lexer;
use isla_lib::memory::Memory;
use isla_lib::primop_util::smt_value;
use isla_lib::smt;
use isla_lib::smt::smtlib::{bits64, Def, Exp, Ty as SmtTy};
use isla_lib::smt::{Model, ModelVal, SmtResult, Solver, Sym};
use isla_lib::source_loc::SourceLoc;
use isla_lib::value_parser::ValParser;
use isla_lib::zencode;

mod opts;
use opts::CommonOpts;

const APP: (u64, u64) = (0x4800_0000, 0x4c00_0000);
const CORE: (u64, u64) = (0x4000_0000, 0x4800_0000);
/// Everything the core may touch as data: device block, core, app.
const EL1_DATA_END: u64 = 0x4c00_0000;

#[derive(Clone, Copy, PartialEq)]
enum Policy {
    El0,
    El1Data,
    El1Ifetch,
}

struct Collect {
    va: Mutex<HashMap<TaskId, (Sym, String)>>,
    names: (Name, Name, Name, Name),
    fault_none: Exp<Sym>,
    policy: Policy,
    out: SegQueue<Result<(), String>>,
}

fn main() {
    let code = run();
    unsafe { isla_lib::smt::finalize_solver() };
    exit(code)
}

fn and(a: Exp<Sym>, b: Exp<Sym>) -> Exp<Sym> {
    Exp::And(Box::new(a), Box::new(b))
}
fn or(a: Exp<Sym>, b: Exp<Sym>) -> Exp<Sym> {
    Exp::Or(Box::new(a), Box::new(b))
}
fn not(a: Exp<Sym>) -> Exp<Sym> {
    Exp::Not(Box::new(a))
}
fn eq(a: Exp<Sym>, b: Exp<Sym>) -> Exp<Sym> {
    Exp::Eq(Box::new(a), Box::new(b))
}
fn in_range(v: &Exp<Sym>, (lo, hi): (u64, u64)) -> Exp<Sym> {
    and(Exp::Bvuge(Box::new(v.clone()), Box::new(bits64(lo, 64))), Exp::Bvult(Box::new(v.clone()), Box::new(bits64(hi, 64))))
}

fn run() -> i32 {
    let mut opts = opts::common_opts();
    opts.reqopt("", "tables", "page-table words, one 'address value' pair (hex) per line", "<file>");
    opts.reqopt("", "policy", "el0, el1-data or el1-ifetch", "<policy>");
    opts.reqopt("", "acctype", "AccType_NORMAL or AccType_IFETCH", "<acctype>");
    opts.reqopt("", "write", "true or false", "<bool>");

    let mut hasher = Sha256::new();
    let (matches, arch) = opts::parse::<B129>(&mut hasher, &opts);
    let CommonOpts { num_threads, mut arch, symtab, type_info, isa_config, source_path: _ } =
        opts::parse_with_arch(&mut hasher, &opts, &matches, &arch);
    let policy = match matches.opt_str("policy").unwrap().as_str() {
        "el0" => Policy::El0,
        "el1-data" => Policy::El1Data,
        "el1-ifetch" => Policy::El1Ifetch,
        p => {
            eprintln!("unknown policy {p}");
            return 2;
        }
    };
    let write = matches.opt_str("write").unwrap() == "true";

    // Page tables as concrete memory; everything else reads as zero.
    let mut contents = HashMap::new();
    let (mut lo, mut hi) = (u64::MAX, 0);
    for line in std::fs::read_to_string(matches.opt_str("tables").unwrap()).unwrap().lines() {
        let mut w = line.split_whitespace();
        let (Some(a), Some(v)) = (w.next(), w.next()) else { continue };
        let a = u64::from_str_radix(a.trim_start_matches("0x"), 16).unwrap();
        let v = u64::from_str_radix(v.trim_start_matches("0x"), 16).unwrap();
        for (i, b) in v.to_le_bytes().iter().enumerate() {
            contents.insert(a + i as u64, *b);
        }
        lo = lo.min(a);
        hi = hi.max(a + 8);
    }
    let mut memory = Memory::new();
    memory.add_concrete_region(lo..hi, contents);
    memory.add_zero_region(0..lo);
    memory.add_zero_region(hi..u64::MAX);

    let Initialized { regs, lets, shared_state } =
        initialize_architecture(&mut arch, symtab, type_info, &isa_config, AssertionMode::Pessimistic, true);

    let parse = |s: &str| {
        ValParser::new().parse(&shared_state.symtab, &shared_state.type_info, new_ir_lexer(s)).unwrap()
    };
    let acctype = parse(&matches.opt_str("acctype").unwrap());
    let fault_none = smt_value(&parse("Fault_None"), SourceLoc::unknown()).unwrap();
    let lookup = |s: &str| shared_state.symtab.lookup(&zencode::encode(s));
    let names = (lookup("fault"), lookup("typ"), lookup("paddress"), lookup("address"));

    let function_id = lookup("AArch64_TranslateAddress");
    let (args, ret_ty, instrs) = shared_state.functions.get(&function_id).unwrap();

    // One case per region of the address space: [63:32] nonzero, the 1 GiB
    // blocks 0, 2 and 3, and each of the 512 2 MiB entries of block 1.
    let mut cases: Vec<(String, Box<dyn Fn(&Exp<Sym>) -> Exp<Sym>>)> = Vec::new();
    cases.push(("VA >= 2^32".into(), Box::new(|v| not(eq(Exp::Extract(63, 32, Box::new(v.clone())), bits64(0, 32))))));
    for i in [0u64, 2, 3] {
        cases.push((format!("L1[{i}]"), Box::new(move |v| eq(Exp::Extract(63, 30, Box::new(v.clone())), bits64(i, 34)))));
    }
    for j in 0..512u64 {
        let top = (1u64 << 9) | j; // VA[31:21] = 1:j
        cases.push((format!("L2[{j}]"), Box::new(move |v| eq(Exp::Extract(63, 21, Box::new(v.clone())), bits64(top, 43)))));
    }

    let collect = Arc::new(Collect {
        va: Mutex::new(HashMap::new()),
        names,
        fault_none,
        policy,
        out: SegQueue::new(),
    });
    let task_state = TaskState::new();
    let mut tasks = Vec::new();
    let n = if std::env::var("WALK_ONLY").is_ok() { 0 } else { cases.len() };
    // WALK_ONLY=L2[64],L1[0]: run just these regions (debugging).
    let only: Option<Vec<String>> = std::env::var("WALK_ONLY").ok().map(|v| v.split(',').map(String::from).collect());
    for (what, constrain) in cases {
        if only.as_ref().is_some_and(|o| !o.contains(&what)) {
            continue;
        }
        let ctx = smt::Context::new(smt::Config::new());
        let mut solver = Solver::new(&ctx);
        let va = solver.declare_const(SmtTy::BitVec(64), SourceLoc::unknown());
        solver.add(Def::Assert(constrain(&Exp::Var(va))));
        let fargs = [Val::Symbolic(va), acctype.clone(), Val::Bool(write), Val::Bool(true), Val::I128(8)];
        let mut frame = LocalFrame::new(function_id, args, ret_ty, Some(&fargs), instrs);
        frame.add_lets(&lets).add_regs(&regs).set_memory(memory.clone());
        reset_registers(0, &mut frame, &task_state, &shared_state, &mut solver, SourceLoc::unknown())
            .expect("reset registers");
        let id = TaskId::fresh();
        collect.va.lock().unwrap().insert(id, (va, what));
        let task = frame.task_with_checkpoint(id, &task_state, smt::checkpoint(&mut solver));
        tasks.push(task);
    }
    let start = std::time::Instant::now();
    executor::start_multi(num_threads, None, tasks, &shared_state, collect.clone(), &collector);

    let (mut paths, mut bad) = (0, 0);
    while let Some(r) = collect.out.pop() {
        paths += 1;
        if let Err(msg) = r {
            bad += 1;
            println!("FAIL  {msg}");
        }
    }
    println!(
        "{} {n} regions, {paths} paths, {bad} failures ({:.1} s)",
        if bad == 0 { "ok   " } else { "FAIL " },
        start.elapsed().as_secs_f64()
    );
    if bad == 0 { 0 } else { 1 }
}

fn field<'a, B: BV>(v: &'a Val<B>, name: Name) -> Option<&'a Val<B>> {
    match v {
        Val::Struct(m) => m.get(&name),
        _ => None,
    }
}

fn collector<'ir, B: BV>(
    _tid: usize,
    task_id: TaskId,
    result: Result<(Run<B>, LocalFrame<'ir, B>), (ExecError, Backtrace)>,
    shared_state: &SharedState<'ir, B>,
    mut solver: Solver<B>,
    c: &Collect,
) {
    let (va, what) = c.va.lock().unwrap().get(&task_id).cloned().unwrap();
    eprintln!("[{}] {what} finished", _tid);
    let val = match result {
        Ok((Run::Finished(val), _)) => val,
        Ok((Run::Dead, _)) => return,
        Ok((other, _)) => {
            c.out.push(Err(format!("{what}: run ended as {}", match other { Run::Exit => "exit", _ => "suspended" })));
            return;
        }
        Err((err, bt)) => {
            let bt: Vec<String> = bt.iter().rev().map(|(f, pc)| format!("{}@{}", shared_state.symtab.to_str(*f), pc)).collect();
            c.out.push(Err(format!("{what}: {err:?} in {}", bt.join(" < "))));
            return;
        }
    };
    // The result is a tuple (AddressDescriptor, option(...)); find the descriptor.
    let desc = match &val {
        Val::Struct(m) => m.values().find(|v| field(v, c.names.0).is_some()).cloned(),
        _ => None,
    };
    let Some(desc) = desc else {
        c.out.push(Err(format!("{what}: unexpected result shape {}", val.to_string(shared_state))));
        return;
    };
    let typ = field(field(&desc, c.names.0).unwrap(), c.names.1).unwrap();
    let pa = field(field(&desc, c.names.2).unwrap(), c.names.3).unwrap();
    let (typ, pa) = (smt_value(typ, SourceLoc::unknown()).unwrap(), smt_value(pa, SourceLoc::unknown()).unwrap());

    let v = Exp::Var(va);
    let ok = eq(typ, c.fault_none.clone());
    let identity = eq(pa, Exp::Extract(51, 0, Box::new(v.clone())));
    let violation = match c.policy {
        // EL0: maps only the app region, identity, and all of it.
        Policy::El0 => or(and(ok.clone(), not(and(identity, in_range(&v, APP)))), and(in_range(&v, APP), not(ok))),
        // EL1 data: device + core + app reachable and identity, nothing else.
        Policy::El1Data => or(and(ok.clone(), not(identity)), not(eq(ok, in_range(&v, (0, EL1_DATA_END))))),
        // EL1 instruction fetch: only the core region (never app or device memory).
        Policy::El1Ifetch => or(and(ok.clone(), not(and(identity, in_range(&v, CORE)))), and(in_range(&v, CORE), not(ok))),
    };
    match solver.check_sat_with(&violation, SourceLoc::unknown()) {
        SmtResult::Unsat => c.out.push(Ok(())),
        SmtResult::Sat => {
            solver.add(Def::Assert(violation));
            let _ = solver.check_sat(SourceLoc::unknown());
            let mut model = Model::new(&solver);
            let cex = match model.get_var(va) {
                Ok(ModelVal::Exp(Exp::Bits64(b))) => format!("{:#x}", b.lower_u64()),
                _ => "?".to_string(),
            };
            c.out.push(Err(format!("{what}: policy violated, e.g. VA {cex}")));
        }
        SmtResult::Unknown => c.out.push(Err(format!("{what}: solver returned unknown"))),
    }
}
