//! Fuel: a counter in every core module of a task, so a task that computes
//! for long without calling the host still comes back to it.
//!
//! The pass adds to each module that has code a mutable `i64` global (the
//! fuel) and one import, `p3-fuel.refuel: () -> i64`. At the start of every
//! function and every loop iteration the fuel goes down by one; when it is
//! used up the function calls `refuel`, whose result is the new fuel. The
//! page answers `refuel` (`web/p3.js`): it checks the task's time limit in
//! the core (stopping the task when it is over), and with JSPI it first lets
//! other tasks run. So a task can neither hold a CPU from its neighbours nor
//! run past its limit, without a worker being killed.
//!
//! Adding the import shifts every defined function's index by one; the
//! reencoder renumbers calls, exports, element segments and `ref.func`. The
//! `name` section is dropped (its indices would be stale).

use wasm_encoder::reencode::{utils, Error, Reencode};
use wasm_encoder::{CodeSection, EntityType, Function, GlobalSection, GlobalType, ImportSection, Instruction, Module, TypeSection, ValType, ConstExpr};
use wasmparser::{Parser, Payload, TypeRef};

struct Fuel {
    nimp_funcs: u32,
    nimp_globals: u32,
    ndef_globals: u32,
    ntypes: u32,
    slice: i64,
}

impl Fuel {
    fn global(&self) -> u32 {
        self.nimp_globals + self.ndef_globals
    }
    fn check(&self, f: &mut Function) {
        let g = self.global();
        f.instruction(&Instruction::GlobalGet(g));
        f.instruction(&Instruction::I64Const(1));
        f.instruction(&Instruction::I64Sub);
        f.instruction(&Instruction::GlobalSet(g));
        f.instruction(&Instruction::GlobalGet(g));
        f.instruction(&Instruction::I64Const(0));
        f.instruction(&Instruction::I64LeS);
        f.instruction(&Instruction::If(wasm_encoder::BlockType::Empty));
        f.instruction(&Instruction::Call(self.nimp_funcs));
        f.instruction(&Instruction::GlobalSet(g));
        f.instruction(&Instruction::End);
    }
}

impl Reencode for Fuel {
    type Error = std::convert::Infallible;

    fn function_index(&mut self, func: u32) -> Result<u32, Error<Self::Error>> {
        Ok(if func >= self.nimp_funcs { func + 1 } else { func })
    }

    fn parse_type_section(&mut self, types: &mut TypeSection, section: wasmparser::TypeSectionReader<'_>) -> Result<(), Error<Self::Error>> {
        utils::parse_type_section(self, types, section)?;
        types.ty().function([], [ValType::I64]);
        Ok(())
    }

    fn parse_import_section(&mut self, imports: &mut ImportSection, section: wasmparser::ImportSectionReader<'_>) -> Result<(), Error<Self::Error>> {
        utils::parse_import_section(self, imports, section)?;
        imports.import("p3-fuel", "refuel", EntityType::Function(self.ntypes));
        Ok(())
    }

    fn parse_global_section(&mut self, globals: &mut GlobalSection, section: wasmparser::GlobalSectionReader<'_>) -> Result<(), Error<Self::Error>> {
        utils::parse_global_section(self, globals, section)?;
        globals.global(GlobalType { val_type: ValType::I64, mutable: true, shared: false }, &ConstExpr::i64_const(self.slice));
        Ok(())
    }

    fn parse_function_body(&mut self, code: &mut CodeSection, func: wasmparser::FunctionBody<'_>) -> Result<(), Error<Self::Error>> {
        let mut f = self.new_function_with_parsed_locals(&func)?;
        self.check(&mut f);
        let mut reader = func.get_operators_reader()?;
        while !reader.eof() {
            let op = reader.read()?;
            let is_loop = matches!(op, wasmparser::Operator::Loop { .. });
            f.instruction(&self.instruction(op)?);
            if is_loop {
                self.check(&mut f);
            }
        }
        code.function(&f);
        Ok(())
    }

    fn parse_custom_section(&mut self, module: &mut Module, section: wasmparser::CustomSectionReader<'_>) -> Result<(), Error<Self::Error>> {
        if section.name() == "name" {
            return Ok(());
        }
        utils::parse_custom_section(self, module, section)
    }
}

/// Add fuel to a core module. Modules without code, types, imports or
/// globals (tiny glue) are returned as they are: they cannot loop.
pub fn add_fuel(m: &[u8], slice: i64) -> Result<(Vec<u8>, bool), String> {
    let (mut types, mut imports, mut globals, mut code) = (None, false, false, false);
    let (mut nimp_funcs, mut nimp_globals, mut ndef_globals) = (0u32, 0u32, 0u32);
    for p in Parser::new(0).parse_all(m) {
        match p.map_err(|e| e.to_string())? {
            Payload::TypeSection(r) => types = Some(r.count()),
            Payload::ImportSection(r) => {
                imports = true;
                for imp in r.into_imports() {
                    match imp.map_err(|e| e.to_string())?.ty {
                        TypeRef::Func(_) | TypeRef::FuncExact(_) => nimp_funcs += 1,
                        TypeRef::Global(_) => nimp_globals += 1,
                        _ => {}
                    }
                }
            }
            Payload::GlobalSection(r) => {
                globals = true;
                ndef_globals = r.count();
            }
            Payload::CodeSectionStart { .. } => code = true,
            _ => {}
        }
    }
    let Some(ntypes) = types else { return Ok((m.to_vec(), false)) };
    if !(imports && globals && code) {
        return Ok((m.to_vec(), false));
    }
    let mut fuel = Fuel { nimp_funcs, nimp_globals, ndef_globals, ntypes, slice };
    let mut out = Module::new();
    fuel.parse_core_module(&mut out, Parser::new(0), m).map_err(|e| format!("fuel: {e:?}"))?;
    Ok((out.finish(), true))
}
