# LLRT's modules, vendored without std

This directory holds code from [LLRT](https://github.com/awslabs/llrt),
Amazon's Low Latency Runtime, at commit
`599ef9190ad3490ae44b7d937788e8bfa909bb04` (2026-12-12). It is licensed
Apache-2.0: see LICENSE and NOTICE, which are LLRT's own.

LLRT's modules are written against rquickjs and quickjs-ng, as jsrt is. They
run on tokio and Rust's std, and the capability ABI has neither. The modules
taken here do no I/O, so they only needed std swapped for `core` and
`alloc`.

## What is here

| here | LLRT | changes |
|---|---|---|
| `src/utils/{bytes,error_messages,macros,module,object,primordials,result,string}.rs` | `libs/llrt_utils/src/` | see below; `Float16Array` dropped from `ObjectBytes` |
| `src/encoding.rs` | `libs/llrt_encoding/src/lib.rs` | see below |
| `src/buffer/{mod,buffer,array_buffer_view}.rs` | `modules/llrt_buffer/src/{lib,buffer,array_buffer_view}.rs` | see below; `Blob` and `File` left out |
| `src/url/{mod,url_class,url_search_params}.rs` | `modules/llrt_url/src/{lib,url_class,url_search_params}.rs` | see below; `HashMap`/`HashSet` are `BTreeMap`/`BTreeSet`; `pathToFileURL` and `fileURLToPath` work on strings, since there are no std paths |
| `src/utils/class.rs` | `libs/llrt_utils/src/class.rs` | see below |

These changes apply to every file:

* `std::` paths are `core::` or `alloc::`.
* Each file imports `alloc`'s `Vec`, `String`, `Box`, `format!` and `vec!`.
* `llrt_utils::` and `llrt_encoding::` are `crate::utils::` and
  `crate::encoding::`.
* The `#[cfg(test)]` modules are removed, since they need LLRT's test
  harness on tokio.

Two pieces are dropped. `Float16Array` support needs the `half` crate with
std, and rquickjs's `half` feature turns that on. `Blob` and `File` need
LLRT's web streams, which come later.

## Not taken

The modules tied to tokio aren't taken: `timers`, `fetch`, `fs`, `net`,
`dns` and `child_process`. jsrt's own loop and the gateway do that work.

## Next

These are to be vendored the same way:

1. `crypto`: RustCrypto hashes, HMAC and SubtleCrypto.
2. `zlib`.
3. `events`, `path`, `string_decoder` and `util`.
