//! p3plan: a WASI 0.3 (p3) component -> the bundle the page instantiates.
//!
//!   p3plan [--max-mib N] [--fuel N] [--adapter A.wasm] in.wasm out.p3b
//!
//! `in.wasm` is a WASI 0.3 or 0.2 component, or a WASI 0.1 core module: that
//! one is first wrapped in a 0.2 component with `wit-component` and the
//! standard `wasi_snapshot_preview1` command adapter (`--adapter`; see
//! `../adapter.sh`), exactly as `wasm-tools component new --adapt` does. The
//! adapter is a core module inside the task, like the program's own code.
//!
//! A component is core modules plus a recipe for wiring them: which core
//! instance gets which imports, and which imports are `canon` built-ins
//! (`stream.read`, `waitable-set.wait`, ...) or lowered host functions
//! (`wasi:filesystem/types#[method]descriptor.open-at`, ...). Browsers do not
//! run components, so this tool reads the recipe with `wasmparser` and writes
//! it out flat, as JSON, next to the core modules' bytes:
//!
//!   "P3B1" | json_len u32 LE | json | module bytes ...
//!
//! The page (`web/p3.js`) instantiates the modules in order and wires every
//! `canon` function to the core (`src/p3.rs`), which implements the canonical
//! ABI and WASI behind the verified pointer checks. This tool decides nothing
//! about what a task may do; it only flattens the component's own wiring.
//!
//! Supported: one component level (the shape `wasm-component-ld` and
//! `wit-component` emit for a program), imports that are host instances, and
//! a `wasi:cli/run` export. Nested components are only followed for that export.

use std::fmt::Write as _;
use wasmparser::{
    CanonicalFunction, CanonicalOption, ComponentAlias, ComponentDefinedType, ComponentExternalKind,
    ComponentInstance, ComponentOuterAliasKind, ComponentType, ComponentTypeRef, ComponentValType, ExternalKind,
    Instance, Parser, Payload, PrimitiveValType,
};

#[derive(Clone)]
enum Ty {
    Prim(&'static str),
    Alias { inst: u32, name: String },
    Result { ok: Option<ComponentValType>, err: Option<ComponentValType> },
    /// `stream<T>` / `future<T>`: the `canon stream.*` / `future.*` built-ins
    /// name these, and the element type decides the layout.
    Stream(Option<ComponentValType>),
    Future(Option<ComponentValType>),
    Other,
}

#[derive(Clone)]
enum CInst {
    Import(String),
    Args(Vec<(String, ComponentExternalKind, u32)>),
    Other,
}

#[derive(Clone)]
enum CFunc {
    Alias { inst: u32, name: String },
    Lift(u32),
    Other,
}

struct Plan {
    modules: Vec<(usize, usize)>,
    core_instances: Vec<String>,
    core_funcs: Vec<String>,
    core_memories: Vec<String>,
    core_tables: Vec<String>,
    core_globals: Vec<String>,
    types: Vec<Ty>,
    insts: Vec<CInst>,
    funcs: Vec<CFunc>,
    run: Option<u32>,
}

fn esc(s: &str) -> String {
    let mut o = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => o.push_str("\\\""),
            '\\' => o.push_str("\\\\"),
            c if (c as u32) < 0x20 => {
                let _ = write!(o, "\\u{:04x}", c as u32);
            }
            c => o.push(c),
        }
    }
    o.push('"');
    o
}

fn prim(p: PrimitiveValType) -> &'static str {
    use PrimitiveValType::*;
    match p {
        Bool => "bool",
        S8 => "s8",
        U8 => "u8",
        S16 => "s16",
        U16 => "u16",
        S32 => "s32",
        U32 => "u32",
        S64 => "s64",
        U64 => "u64",
        F32 => "f32",
        F64 => "f64",
        Char => "char",
        String => "string",
        ErrorContext => "error-context",
    }
}

impl Plan {
    fn inst_name(&self, i: u32) -> String {
        match self.insts.get(i as usize) {
            Some(CInst::Import(n)) => n.clone(),
            _ => format!("instance{i}"),
        }
    }

    /// A type as text: `u8`, `wasi:filesystem/types@0.3.0#directory-entry`,
    /// `result<_,wasi:cli/types@0.3.0#error-code>`, or `?`.
    fn describe(&self, t: Option<ComponentValType>) -> String {
        match t {
            None => "_".into(),
            Some(ComponentValType::Primitive(p)) => prim(p).into(),
            Some(ComponentValType::Type(i)) => match self.types.get(i as usize) {
                Some(Ty::Prim(p)) => (*p).into(),
                Some(Ty::Alias { inst, name }) => format!("{}#{}", self.inst_name(*inst), name),
                Some(Ty::Result { ok, err }) => format!("result<{},{}>", self.describe(*ok), self.describe(*err)),
                _ => "?".into(),
            },
        }
    }

    /// The element type of stream/future type `ty`, or the resource `ty` names.
    fn elem(&self, ty: u32) -> String {
        match self.types.get(ty as usize) {
            Some(Ty::Stream(t) | Ty::Future(t)) => self.describe(*t),
            Some(Ty::Other) | None => "?".into(),
            _ => self.describe(Some(ComponentValType::Type(ty))),
        }
    }

    fn opts(&self, o: &[CanonicalOption]) -> String {
        let mut s = String::new();
        for x in o {
            match x {
                CanonicalOption::Memory(i) => {
                    let _ = write!(s, ",\"memory\":{i}");
                }
                CanonicalOption::Realloc(i) => {
                    let _ = write!(s, ",\"realloc\":{i}");
                }
                CanonicalOption::PostReturn(i) => {
                    let _ = write!(s, ",\"postReturn\":{i}");
                }
                CanonicalOption::Callback(i) => {
                    let _ = write!(s, ",\"callback\":{i}");
                }
                CanonicalOption::Async => s.push_str(",\"async\":true"),
                CanonicalOption::UTF16 | CanonicalOption::CompactUTF16 => s.push_str(",\"encoding\":\"utf16\""),
                _ => {}
            }
        }
        s
    }

    fn canon(&mut self, f: CanonicalFunction) -> Result<(), String> {
        use CanonicalFunction as C;
        let op = |name: &str, rest: String| format!("{{\"canon\":{}{}}}", esc(name), rest);
        let e = |s: String| format!(",\"elem\":{}", esc(&s));
        let a = |b: bool| if b { ",\"async\":true".to_string() } else { String::new() };
        let j = match f {
            C::Lift { core_func_index, .. } => {
                self.funcs.push(CFunc::Lift(core_func_index));
                return Ok(());
            }
            C::Lower { func_index, options } => {
                let (iface, name) = match self.funcs.get(func_index as usize) {
                    Some(CFunc::Alias { inst, name }) => (self.inst_name(*inst), name.clone()),
                    _ => return Err(format!("canon lower of func {func_index}: not an import")),
                };
                op("lower", format!(",\"iface\":{},\"name\":{}{}", esc(&iface), esc(&name), self.opts(&options)))
            }
            C::ResourceDrop { resource } => op("resource.drop", format!(",\"resource\":{}", esc(&self.elem(resource)))),
            C::ResourceNew { .. } | C::ResourceRep { .. } => op("unsupported", ",\"what\":\"resource.new/rep (exported resources)\"".into()),
            C::ContextGet { slot, .. } => op("context.get", format!(",\"slot\":{slot}")),
            C::ContextSet { slot, .. } => op("context.set", format!(",\"slot\":{slot}")),
            C::BackpressureInc => op("backpressure.inc", String::new()),
            C::BackpressureDec => op("backpressure.dec", String::new()),
            C::TaskReturn { options, .. } => op("task.return", self.opts(&options)),
            C::TaskCancel => op("task.cancel", String::new()),
            // Cooperative threads (the component model's 🧵 built-ins).
            C::ThreadYield => op("thread.yield", String::new()),
            C::ThreadIndex => op("thread.index", String::new()),
            C::ThreadNewIndirect { table_index, .. } => op("thread.new-indirect", format!(",\"table\":{table_index}")),
            C::ThreadResumeLater => op("thread.resume-later", String::new()),
            C::ThreadSuspend => op("thread.suspend", String::new()),
            C::ThreadSuspendThenResume => op("thread.suspend-then-resume", String::new()),
            C::ThreadYieldThenResume => op("thread.yield-then-resume", String::new()),
            C::ThreadSuspendThenPromote => op("thread.suspend-then-promote", String::new()),
            C::ThreadYieldThenPromote => op("thread.yield-then-promote", String::new()),
            C::SubtaskDrop => op("subtask.drop", String::new()),
            C::SubtaskCancel { async_ } => op("subtask.cancel", a(async_)),
            C::StreamNew { ty } => op("stream.new", e(self.elem(ty))),
            C::StreamRead { ty, options } => op("stream.read", e(self.elem(ty)) + &self.opts(&options)),
            C::StreamWrite { ty, options } => op("stream.write", e(self.elem(ty)) + &self.opts(&options)),
            C::StreamCancelRead { ty, async_ } => op("stream.cancel-read", e(self.elem(ty)) + &a(async_)),
            C::StreamCancelWrite { ty, async_ } => op("stream.cancel-write", e(self.elem(ty)) + &a(async_)),
            C::StreamDropReadable { ty } => op("stream.drop-readable", e(self.elem(ty))),
            C::StreamDropWritable { ty } => op("stream.drop-writable", e(self.elem(ty))),
            C::FutureNew { ty } => op("future.new", e(self.elem(ty))),
            C::FutureRead { ty, options } => op("future.read", e(self.elem(ty)) + &self.opts(&options)),
            C::FutureWrite { ty, options } => op("future.write", e(self.elem(ty)) + &self.opts(&options)),
            C::FutureCancelRead { ty, async_ } => op("future.cancel-read", e(self.elem(ty)) + &a(async_)),
            C::FutureCancelWrite { ty, async_ } => op("future.cancel-write", e(self.elem(ty)) + &a(async_)),
            C::FutureDropReadable { ty } => op("future.drop-readable", e(self.elem(ty))),
            C::FutureDropWritable { ty } => op("future.drop-writable", e(self.elem(ty))),
            C::WaitableSetNew => op("waitable-set.new", String::new()),
            C::WaitableSetWait { memory } => op("waitable-set.wait", format!(",\"memory\":{memory}")),
            C::WaitableSetPoll { memory } => op("waitable-set.poll", format!(",\"memory\":{memory}")),
            C::WaitableSetDrop => op("waitable-set.drop", String::new()),
            C::WaitableJoin => op("waitable.join", String::new()),
            C::ErrorContextNew { .. } | C::ErrorContextDebugMessage { .. } | C::ErrorContextDrop => {
                op("unsupported", ",\"what\":\"error-context\"".into())
            }
            other => op("unsupported", format!(",\"what\":{}", esc(&format!("{other:?}")))),
        };
        self.core_funcs.push(j);
        Ok(())
    }

    fn find_run(&self, exports: &[(String, ComponentExternalKind, u32)]) -> Option<u32> {
        let (_, _, inst) = exports
            .iter()
            .find(|(n, k, _)| (n.starts_with("wasi:cli/run@0.3") || n.starts_with("wasi:cli/run@0.2")) && *k == ComponentExternalKind::Instance)?;
        let CInst::Args(args) = self.insts.get(*inst as usize)? else { return None };
        let (_, _, f) = args.iter().find(|(_, k, _)| *k == ComponentExternalKind::Func)?;
        match self.funcs.get(*f as usize)? {
            CFunc::Lift(core) => Some(*core),
            _ => None,
        }
    }
}

fn kind(k: ExternalKind) -> &'static str {
    match k {
        ExternalKind::Func | ExternalKind::FuncExact => "func",
        ExternalKind::Table => "table",
        ExternalKind::Memory => "memory",
        ExternalKind::Global => "global",
        ExternalKind::Tag => "tag",
    }
}

fn build(bytes: &[u8]) -> Result<(String, Vec<(usize, usize)>), String> {
    let mut p = Plan {
        modules: Vec::new(),
        core_instances: Vec::new(),
        core_funcs: Vec::new(),
        core_memories: Vec::new(),
        core_tables: Vec::new(),
        core_globals: Vec::new(),
        types: Vec::new(),
        insts: Vec::new(),
        funcs: Vec::new(),
        run: None,
    };
    let mut exports = Vec::new();
    let mut depth = 0usize;
    let mut components = 0u32;
    for payload in Parser::new(0).parse_all(bytes) {
        let payload = payload.map_err(|e| e.to_string())?;
        match payload {
            Payload::ModuleSection { unchecked_range, .. } => {
                if depth == 0 {
                    p.modules.push((unchecked_range.start as usize, unchecked_range.end as usize));
                }
                depth += 1;
                continue;
            }
            Payload::ComponentSection { .. } => {
                if depth == 0 {
                    components += 1;
                }
                depth += 1;
                continue;
            }
            Payload::End(_) => {
                depth = depth.saturating_sub(1);
                continue;
            }
            _ if depth > 0 => continue,
            Payload::Version { encoding, .. } => {
                if encoding != wasmparser::Encoding::Component {
                    return Err("not a component (a core module: build for wasm32-wasip3)".into());
                }
            }
            Payload::ComponentTypeSection(r) => {
                for t in r {
                    p.types.push(match t.map_err(|e| e.to_string())? {
                        ComponentType::Defined(ComponentDefinedType::Primitive(x)) => Ty::Prim(prim(x)),
                        ComponentType::Defined(ComponentDefinedType::Result { ok, err }) => Ty::Result { ok, err },
                        ComponentType::Defined(ComponentDefinedType::Stream(t)) => Ty::Stream(t),
                        ComponentType::Defined(ComponentDefinedType::Future(t)) => Ty::Future(t),
                        _ => Ty::Other,
                    });
                }
            }
            Payload::ComponentImportSection(r) => {
                for i in r {
                    let i = i.map_err(|e| e.to_string())?;
                    match i.ty {
                        ComponentTypeRef::Instance(_) => p.insts.push(CInst::Import(i.name.name.to_string())),
                        ComponentTypeRef::Func(_) => p.funcs.push(CFunc::Other),
                        ComponentTypeRef::Type(_) => p.types.push(Ty::Other),
                        ComponentTypeRef::Component(_) => components += 1,
                        ComponentTypeRef::Module(_) => return Err("imported core modules are not supported".into()),
                        ComponentTypeRef::Value(_) => {}
                    }
                }
            }
            Payload::ComponentAliasSection(r) => {
                for a in r {
                    match a.map_err(|e| e.to_string())? {
                        ComponentAlias::InstanceExport { kind, instance_index, name } => match kind {
                            ComponentExternalKind::Func => {
                                p.funcs.push(CFunc::Alias { inst: instance_index, name: name.to_string() })
                            }
                            ComponentExternalKind::Type => {
                                p.types.push(Ty::Alias { inst: instance_index, name: name.to_string() })
                            }
                            ComponentExternalKind::Instance => p.insts.push(CInst::Other),
                            ComponentExternalKind::Component => components += 1,
                            ComponentExternalKind::Module => return Err("aliased core modules are not supported".into()),
                            ComponentExternalKind::Value => {}
                        },
                        ComponentAlias::CoreInstanceExport { kind: k, instance_index, name } => {
                            let j = format!("{{\"alias\":[{instance_index},{}]}}", esc(name));
                            match k {
                                ExternalKind::Func | ExternalKind::FuncExact => p.core_funcs.push(j),
                                ExternalKind::Memory => p.core_memories.push(j),
                                ExternalKind::Table => p.core_tables.push(j),
                                ExternalKind::Global => p.core_globals.push(j),
                                ExternalKind::Tag => {}
                            }
                        }
                        ComponentAlias::Outer { kind, .. } => match kind {
                            ComponentOuterAliasKind::Type => p.types.push(Ty::Other),
                            ComponentOuterAliasKind::Component => components += 1,
                            _ => return Err("outer aliases of core items are not supported".into()),
                        },
                    }
                }
            }
            Payload::ComponentCanonicalSection(r) => {
                for f in r {
                    p.canon(f.map_err(|e| e.to_string())?)?;
                }
            }
            Payload::InstanceSection(r) => {
                for i in r {
                    let j = match i.map_err(|e| e.to_string())? {
                        Instance::Instantiate { module_index, args } => {
                            let a: Vec<String> =
                                args.iter().map(|x| format!("[{},{}]", esc(x.name), x.index)).collect();
                            format!("{{\"module\":{module_index},\"args\":[{}]}}", a.join(","))
                        }
                        Instance::FromExports(ex) => {
                            let a: Vec<String> = ex
                                .iter()
                                .map(|x| format!("[{},\"{}\",{}]", esc(x.name), kind(x.kind), x.index))
                                .collect();
                            format!("{{\"exports\":[{}]}}", a.join(","))
                        }
                    };
                    p.core_instances.push(j);
                }
            }
            Payload::ComponentInstanceSection(r) => {
                for i in r {
                    p.insts.push(match i.map_err(|e| e.to_string())? {
                        ComponentInstance::Instantiate { args, .. } => {
                            CInst::Args(args.iter().map(|x| (x.name.to_string(), x.kind, x.index)).collect())
                        }
                        ComponentInstance::FromExports(ex) => {
                            CInst::Args(ex.iter().map(|x| (x.name.name.to_string(), x.kind, x.index)).collect())
                        }
                    });
                }
            }
            Payload::ComponentExportSection(r) => {
                for x in r {
                    let x = x.map_err(|e| e.to_string())?;
                    exports.push((x.name.name.to_string(), x.kind, x.index));
                    match x.kind {
                        ComponentExternalKind::Func => {
                            let f = p.funcs.get(x.index as usize).cloned().unwrap_or(CFunc::Other);
                            p.funcs.push(f)
                        }
                        ComponentExternalKind::Type => {
                            let t = p.types.get(x.index as usize).cloned().unwrap_or(Ty::Other);
                            p.types.push(t)
                        }
                        ComponentExternalKind::Instance => {
                            let i = p.insts.get(x.index as usize).cloned().unwrap_or(CInst::Other);
                            p.insts.push(i)
                        }
                        ComponentExternalKind::Component => components += 1,
                        _ => {}
                    }
                }
            }
            Payload::CoreTypeSection(_) | Payload::CustomSection(_) => {}
            Payload::ComponentStartSection { .. } => return Err("component start functions are not supported".into()),
            _ => {}
        }
    }
    let _ = components;
    p.run = p.find_run(&exports);
    let Some(run) = p.run else { return Err("no wasi:cli/run@0.3 or @0.2 export (is this a command?)".into()) };
    let mut j = String::from("{\"version\":1");
    let _ = write!(j, ",\"run\":{run}");
    let _ = write!(j, ",\"coreInstances\":[{}]", p.core_instances.join(","));
    let _ = write!(j, ",\"coreFuncs\":[{}]", p.core_funcs.join(","));
    let _ = write!(j, ",\"coreMemories\":[{}]", p.core_memories.join(","));
    let _ = write!(j, ",\"coreTables\":[{}]", p.core_tables.join(","));
    let _ = write!(j, ",\"coreGlobals\":[{}]", p.core_globals.join(","));
    j.push('}');
    Ok((j, p.modules))
}

fn leb(b: &[u8], at: &mut usize) -> Result<u64, String> {
    let (mut v, mut shift) = (0u64, 0u32);
    loop {
        let x = *b.get(*at).ok_or("truncated module")?;
        *at += 1;
        v |= u64::from(x & 0x7f) << shift;
        if x & 0x80 == 0 {
            return Ok(v);
        }
        shift += 7;
        if shift > 63 {
            return Err("bad LEB128".into());
        }
    }
}

fn put_leb(o: &mut Vec<u8>, mut v: u64) {
    loop {
        let x = (v & 0x7f) as u8;
        v >>= 7;
        if v == 0 {
            o.push(x);
            return;
        }
        o.push(x | 0x80);
    }
}

/// The task's memory budget, enforced by the wasm engine itself: every
/// memory a module defines gets a maximum of `max_pages` (64 KiB pages), or
/// keeps a smaller one it already had. `memory.grow` past it fails, so the
/// task sees its own out-of-memory error. A module whose memory starts above
/// the budget is refused. Returns the module and its (initial, maximum).
fn cap_memory(m: &[u8], max_pages: u64) -> Result<(Vec<u8>, Vec<(u64, u64)>), String> {
    if m.len() < 8 || &m[..4] != b"\0asm" {
        return Err("not a core module".into());
    }
    let mut o = m[..8].to_vec();
    let mut at = 8;
    let mut seen = Vec::new();
    while at < m.len() {
        let id = m[at];
        at += 1;
        let size = leb(m, &mut at)? as usize;
        let body = m.get(at..at + size).ok_or("truncated section")?;
        at += size;
        if id != 5 {
            o.push(id);
            put_leb(&mut o, size as u64);
            o.extend_from_slice(body);
            continue;
        }
        let mut p = 0;
        let n = leb(body, &mut p)?;
        let mut nb = Vec::new();
        put_leb(&mut nb, n);
        for _ in 0..n {
            let flags = *body.get(p).ok_or("truncated memory")?;
            p += 1;
            if flags & !0x03 != 0 {
                return Err(format!("memory flags {flags:#x} (64-bit or custom page sizes) are not supported"));
            }
            let min = leb(body, &mut p)?;
            let max = if flags & 1 != 0 { leb(body, &mut p)?.min(max_pages) } else { max_pages };
            if min > max {
                return Err(format!("memory starts at {} KiB, over the {} KiB budget", min * 64, max_pages * 64));
            }
            nb.push(flags | 1);
            put_leb(&mut nb, min);
            put_leb(&mut nb, max);
            seen.push((min, max));
        }
        nb.extend_from_slice(body.get(p..).unwrap_or(&[]));
        o.push(5);
        put_leb(&mut o, nb.len() as u64);
        o.extend_from_slice(&nb);
    }
    Ok((o, seen))
}

mod fuel;

/// A WASI 0.1 command (a core module importing `wasi_snapshot_preview1`)
/// as a WASI 0.2 component: the module, the adapter that implements 0.1 with
/// 0.2 calls, and the wiring between them.
fn wrap_p1(module: &[u8], adapter: &[u8]) -> Result<Vec<u8>, String> {
    wit_component::ComponentEncoder::default()
        .module(module).map_err(|e| format!("{e:#}"))?
        .adapter("wasi_snapshot_preview1", adapter).map_err(|e| format!("{e:#}"))?
        .validate(true)
        .encode()
        .map_err(|e| format!("{e:#}"))
}

fn main() {
    let mut a: Vec<String> = std::env::args().collect();
    // --max-mib N: the task's memory budget (default 128 MiB).
    let mut max_mib = 128u64;
    if let Some(k) = a.iter().position(|x| x == "--max-mib") {
        max_mib = a.get(k + 1).and_then(|x| x.parse().ok()).unwrap_or_else(|| {
            eprintln!("p3plan: --max-mib needs a number");
            std::process::exit(2)
        });
        a.drain(k..k + 2);
    }
    // --fuel N: loop iterations and calls between visits to the host
    // (0: no fuel; see fuel.rs).
    let mut slice = 1_000_000i64;
    if let Some(k) = a.iter().position(|x| x == "--fuel") {
        slice = a.get(k + 1).and_then(|x| x.parse().ok()).unwrap_or_else(|| {
            eprintln!("p3plan: --fuel needs a number");
            std::process::exit(2)
        });
        a.drain(k..k + 2);
    }
    // --adapter FILE: the wasi_snapshot_preview1 command adapter, for 0.1 modules.
    let mut adapter = None;
    if let Some(k) = a.iter().position(|x| x == "--adapter") {
        let Some(f) = a.get(k + 1) else {
            eprintln!("p3plan: --adapter needs a file");
            std::process::exit(2)
        };
        adapter = Some(std::fs::read(f).unwrap_or_else(|e| {
            eprintln!("p3plan: {f}: {e}");
            std::process::exit(1)
        }));
        a.drain(k..k + 2);
    }
    let (Some(inp), Some(out)) = (a.get(1), a.get(2)) else {
        eprintln!("usage: p3plan [--max-mib N] [--fuel N] [--adapter A.wasm] in.wasm out.p3b");
        std::process::exit(2);
    };
    let bytes = std::fs::read(inp).unwrap_or_else(|e| {
        eprintln!("p3plan: {inp}: {e}");
        std::process::exit(1)
    });
    let bytes = if wasmparser::Parser::is_core_wasm(&bytes) {
        let Some(a) = adapter else {
            eprintln!("p3plan: {inp}: a core module (WASI 0.1?): pass --adapter wasi_snapshot_preview1.command.wasm to wrap it");
            std::process::exit(1)
        };
        wrap_p1(&bytes, &a).unwrap_or_else(|e| {
            eprintln!("p3plan: {inp}: wrapping as a WASI 0.1 command: {e:#}");
            std::process::exit(1)
        })
    } else {
        bytes
    };
    let (json, modules) = build(&bytes).unwrap_or_else(|e| {
        eprintln!("p3plan: {inp}: {e}");
        std::process::exit(1)
    });
    // The page refills the counter with the same slice.
    let json = match json.strip_suffix('}') {
        Some(j) => format!("{j},\"fuel\":{slice}}}"),
        None => json,
    };
    // The JSON names modules by index; their bytes follow it in order, each
    // as [len u32][bytes].
    let mut o = Vec::new();
    o.extend_from_slice(b"P3B1");
    o.extend_from_slice(&(json.len() as u32).to_le_bytes());
    o.extend_from_slice(json.as_bytes());
    let mut mems = Vec::new();
    let mut fueled = 0;
    for (s, e) in &modules {
        let (m, seen) = cap_memory(&bytes[*s..*e], max_mib * 16).unwrap_or_else(|e| {
            eprintln!("p3plan: {inp}: {e}");
            std::process::exit(1)
        });
        let m = if slice > 0 {
            let (m, did) = fuel::add_fuel(&m, slice).unwrap_or_else(|e| {
                eprintln!("p3plan: {inp}: {e}");
                std::process::exit(1)
            });
            fueled += did as usize;
            m
        } else {
            m
        };
        mems.extend(seen);
        o.extend_from_slice(&(m.len() as u32).to_le_bytes());
        o.extend_from_slice(&m);
    }
    std::fs::write(out, &o).unwrap_or_else(|e| {
        eprintln!("p3plan: {out}: {e}");
        std::process::exit(1)
    });
    eprintln!(
        "p3plan: {} modules ({} with fuel), plan {} bytes, memory (initial, max) in KiB: {:?}",
        modules.len(),
        fueled,
        json.len(),
        mems.iter().map(|(a, b)| (a * 64, b * 64)).collect::<Vec<_>>()
    );
}
