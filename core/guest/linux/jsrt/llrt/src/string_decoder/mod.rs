#[allow(unused_imports)]
use alloc::{borrow::ToOwned, boxed::Box, format, string::{String, ToString}, vec, vec::Vec};
use crate::utils::module::{export_default, ModuleInfo};
use rquickjs::{
    module::{Declarations, Exports, ModuleDef},
    Class, Ctx, Result,
};

use self::string_decoder::StringDecoder;

mod string_decoder;

pub struct StringDecoderModule;

impl ModuleDef for StringDecoderModule {
    fn declare(declare: &Declarations) -> Result<()> {
        declare.declare(stringify!(StringDecoder))?;
        declare.declare("default")?;

        Ok(())
    }

    fn evaluate<'js>(ctx: &Ctx<'js>, exports: &Exports<'js>) -> Result<()> {
        export_default(ctx, exports, |default| {
            Class::<StringDecoder>::define(default)?;
            Ok(())
        })?;

        Ok(())
    }
}

impl From<StringDecoderModule> for ModuleInfo<StringDecoderModule> {
    fn from(val: StringDecoderModule) -> Self {
        ModuleInfo {
            name: "string_decoder",
            module: val,
        }
    }
}


