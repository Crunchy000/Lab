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
| `src/utils/{class,clone,error,option}.rs` | `libs/llrt_utils/src/` | see below |
| `src/exceptions.rs`, `src/exceptions_invalid_arg_type.rs` | `libs/llrt_exceptions/src/{lib,invalid_arg_type}.rs` | see below |
| `src/crypto/` | `modules/llrt_crypto/src/` | see below, and the crypto notes |
| `src/zlib/{mod,zlib,brotli,zstd}.rs` | `modules/llrt_zlib/src/{lib,zlib,brotli,zstd}.rs` | see the zlib notes |
| `src/zlib/codec.rs` | (new) | the codecs, in place of `libs/llrt_compression` |
| `src/events/{mod,event,event_target,custom_event}.rs` | `modules/llrt_events/src/` | see below; std's `RwLock` is `utils/rwlock.rs`; `tracing` dropped |
| `src/string_decoder/{mod,string_decoder}.rs` | `modules/llrt_string_decoder/src/{lib,string_decoder}.rs` | see below |
| `src/utils/rwlock.rs` | (new) | std's `RwLock` over a `RefCell`, for one thread |
| `src/sysrng.rs` | (new) | rand's RNG over `getentropy`, in place of `rand::rng()` |

These changes apply to every file:

* `std::` paths are `core::` or `alloc::`.
* Each file imports `alloc`'s `Vec`, `String`, `Box`, `format!` and `vec!`.
* `llrt_utils::`, `llrt_encoding::`, `llrt_buffer::` and
  `llrt_exceptions::` are `crate::utils::`, `crate::encoding::`,
  `crate::buffer::` and `crate::exceptions::`.
* The `#[cfg(test)]` modules are removed, since they need LLRT's test
  harness on tokio.

Two pieces are dropped. `Float16Array` support needs the `half` crate with
std, and rquickjs's `half` feature turns that on. `Blob` and `File` need
LLRT's web streams, which come later.

## Crypto notes

Only the `crypto-rust` provider (RustCrypto) is taken, with `pqc`; the
OpenSSL, ring and Graviola providers are deleted, and their `cfg` branches
are left in place but never on. Beyond the changes above:

* `rand::rng()` and `rand::random()` are `crate::sysrng`'s, which reads
  `getentropy` (WASI's `random_get`, so the core's entropy device).
* The `crc32c` crate needs std, so `Crc32c` uses a small table-driven
  CRC-32C in `crc32.rs`.
* `once_cell`'s `Lazy` provider is a plain `static`, since it has no state.
* SubtleCrypto's operations were `async` (or returned futures) without
  awaiting anything. Here they are plain functions, and jsrt's prelude
  wraps each method to return a promise, a throw becoming a rejection.
  rquickjs's `futures` feature isn't needed.
* `randomFill` fills at once and calls back from a microtask, where LLRT
  spawns a task.
* `wrapKey` and `unwrapKey` use quickjs's `JSON` in place of `llrt_json`.
* `f64::trunc` (std only) is a cast below 2^53 in `subtle/mod.rs`.

## zlib notes

LLRT's zlib reads through `llrt_compression`, which wraps flate2 (on
zlib-ng), brotlic and zstd: `std::io` readers over C libraries. Here
`codec.rs` takes its place, on whole buffers:

* deflate, zlib and gzip: `miniz_oxide`, with the gzip header and trailer
  written and checked in `codec.rs` (several members are read one after
  another, as Node does);
* brotli: the `brotli` and `brotli-decompressor` crates through their
  no-std interface, with an allocator over `alloc`;
* zstd: `ruzstd`. It compresses only at its fastest level (about zstd's
  level 1); a frame may ask for a window of at most 8 MiB, and content
  checksums are checked.

`mod.rs`, `zlib.rs`, `brotli.rs` and `zstd.rs` keep LLRT's exports and
converters; each converter calls `codec.rs`, and `finish` raises LLRT's
`RangeError` past `maxOutputLength` (LLRT's `read_to_end_limited`). The
callback forms convert at once and call back from a microtask, where LLRT
spawns a task.

## events notes

The event lists sit behind std's `RwLock` in LLRT; here it is a
`RefCell` (`utils/rwlock.rs`), as jsrt has one thread. A conflicting
borrow is an error where LLRT's lock would block, and the garbage
collector's trace reads the list without borrowing, since a collection
can start inside a borrow. The two lookups that `unwrap`ped a read lock
treat a conflict as "no listeners".

## Not taken

The modules tied to tokio aren't taken: `timers`, `fetch`, `fs`, `net`,
`dns` and `child_process`. jsrt's own loop and the gateway do that work,
and jsrt stubs them (`src/node.rs`). `path` is built on std's paths and
`util` on LLRT's logging and web streams, so jsrt has them in JS
(`src/node/`).
