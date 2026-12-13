// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
#[allow(unused_imports)]
use alloc::{borrow::ToOwned, boxed::Box, format, string::{String, ToString}, vec, vec::Vec};
use crate::utils::module::{export_default, ModuleInfo};
use rquickjs::{
    function::Func,
    module::{Declarations, Exports, ModuleDef},
    Ctx, Result,
};

mod brotli;
mod zlib;
mod zstd;

mod codec;

use crate::utils::object::ObjectExt;
use rquickjs::{prelude::Opt, Exception, Value};

/// Reads the `maxOutputLength` option, which `node:zlib` uses to cap the output
/// of the convenience methods.
pub(crate) fn max_output_length<'js>(options: &Opt<Value<'js>>) -> Result<Option<usize>> {
    match options.0.as_ref() {
        Some(options) => options.get_optional::<_, usize>("maxOutputLength"),
        None => Ok(None),
    }
}

/// The `level` option (zlib's -1..9, brotli's quality, zstd's level).
pub(crate) fn level<'js>(options: &Opt<Value<'js>>) -> Result<Option<i32>> {
    match options.0.as_ref() {
        Some(options) => options.get_optional::<_, i32>("level"),
        None => Ok(None),
    }
}

/// A codec's result as a Buffer, or the error Node raises: a RangeError
/// past `maxOutputLength`, else an Error with zlib's message. (jsrt: in
/// place of LLRT's `read_to_end_limited`, as the codecs work on whole
/// buffers.)
pub(crate) fn finish<'js>(
    ctx: &Ctx<'js>,
    r: core::result::Result<Vec<u8>, codec::ZError>,
    limit: Option<usize>,
) -> Result<Value<'js>> {
    use rquickjs::IntoJs;
    match r {
        Ok(v) => crate::buffer::Buffer(v).into_js(ctx),
        Err(codec::ZError::TooLong) => Err(Exception::throw_range(
            ctx,
            &[
                "Cannot create a Buffer larger than ",
                &limit.unwrap_or(0).to_string(),
                " bytes",
            ]
            .concat(),
        )),
        Err(codec::ZError::Data(m)) => Err(Exception::throw_message(ctx, m)),
    }
}

use self::brotli::{br_comp, br_comp_sync, br_decomp, br_decomp_sync};
use self::zlib::{
    deflate, deflate_raw, deflate_raw_sync, deflate_sync, gunzip, gunzip_sync, gzip, gzip_sync,
    inflate, inflate_raw, inflate_raw_sync, inflate_sync,
};
use self::zstd::{zstd_comp, zstd_comp_sync, zstd_decomp, zstd_decomp_sync};

#[macro_export]
macro_rules! define_sync_function {
    ($fn_name:ident, $converter:expr, $command:expr) => {
        pub(crate) fn $fn_name<'js>(
            ctx: Ctx<'js>,
            value: ObjectBytes<'js>,
            options: Opt<Value<'js>>,
        ) -> Result<Value<'js>> {
            $converter(ctx.clone(), value, options, $command)
        }
    };
}

#[macro_export]
macro_rules! define_cb_function {
    ($fn_name:ident, $converter:expr, $command:expr) => {
        pub(crate) fn $fn_name<'js>(
            ctx: Ctx<'js>,
            value: ObjectBytes<'js>,
            args: Rest<Value<'js>>,
        ) -> Result<()> {
            let mut args_iter = args.0.into_iter().rev();
            let cb: Function = args_iter
                .next()
                .and_then(|v| v.into_function())
                .or_throw_msg(&ctx, "Callback parameter is not a function")?;
            let options = match args_iter.next() {
                Some(v) => Opt(Some(v)),
                None => Opt(None),
            };

            // jsrt: convert now, call back from a microtask (LLRT
            // spawns a task).
            let (err, res) = match $converter(ctx.clone(), value, options, $command) {
                Ok(obj) => (Null.into_js(&ctx)?, obj),
                Err(err) => {
                    // `Error::Exception` is only a marker; the thrown value
                    // (and therefore the real message) lives in ctx.catch().
                    let err = if matches!(err, Error::Exception) {
                        ctx.catch()
                    } else {
                        Exception::from_message(ctx.clone(), &err.to_string())?.into_value()
                    };
                    (err, Value::new_undefined(ctx.clone()))
                },
            };
            let queue: Function = ctx.globals().get("queueMicrotask")?;
            let bound = Function::new(ctx.clone(), move || cb.call::<_, ()>((err.clone(), res.clone())))?;
            queue.call::<_, ()>((bound,))?;
            Ok(())
        }
    };
}
pub struct ZlibModule;

impl ModuleDef for ZlibModule {
    fn declare(declare: &Declarations) -> Result<()> {
        declare.declare("deflate")?;
        declare.declare("deflateSync")?;

        declare.declare("deflateRaw")?;
        declare.declare("deflateRawSync")?;

        declare.declare("gzip")?;
        declare.declare("gzipSync")?;

        declare.declare("inflate")?;
        declare.declare("inflateSync")?;

        declare.declare("inflateRaw")?;
        declare.declare("inflateRawSync")?;

        declare.declare("gunzip")?;
        declare.declare("gunzipSync")?;

        declare.declare("brotliCompress")?;
        declare.declare("brotliCompressSync")?;

        declare.declare("brotliDecompress")?;
        declare.declare("brotliDecompressSync")?;

        declare.declare("zstdCompress")?;
        declare.declare("zstdCompressSync")?;

        declare.declare("zstdDecompress")?;
        declare.declare("zstdDecompressSync")?;

        declare.declare("default")?;
        Ok(())
    }

    fn evaluate<'js>(ctx: &Ctx<'js>, exports: &Exports<'js>) -> Result<()> {
        export_default(ctx, exports, |default| {
            default.set("deflate", Func::from(deflate))?;
            default.set("deflateSync", Func::from(deflate_sync))?;

            default.set("deflateRaw", Func::from(deflate_raw))?;
            default.set("deflateRawSync", Func::from(deflate_raw_sync))?;

            default.set("gzip", Func::from(gzip))?;
            default.set("gzipSync", Func::from(gzip_sync))?;

            default.set("inflate", Func::from(inflate))?;
            default.set("inflateSync", Func::from(inflate_sync))?;

            default.set("inflateRaw", Func::from(inflate_raw))?;
            default.set("inflateRawSync", Func::from(inflate_raw_sync))?;

            default.set("gunzip", Func::from(gunzip))?;
            default.set("gunzipSync", Func::from(gunzip_sync))?;

            default.set("brotliCompress", Func::from(br_comp))?;
            default.set("brotliCompressSync", Func::from(br_comp_sync))?;

            default.set("brotliDecompress", Func::from(br_decomp))?;
            default.set("brotliDecompressSync", Func::from(br_decomp_sync))?;

            default.set("zstdCompress", Func::from(zstd_comp))?;
            default.set("zstdCompressSync", Func::from(zstd_comp_sync))?;

            default.set("zstdDecompress", Func::from(zstd_decomp))?;
            default.set("zstdDecompressSync", Func::from(zstd_decomp_sync))?;

            Ok(())
        })
    }
}

impl From<ZlibModule> for ModuleInfo<ZlibModule> {
    fn from(val: ZlibModule) -> Self {
        ModuleInfo {
            name: "zlib",
            module: val,
        }
    }
}
