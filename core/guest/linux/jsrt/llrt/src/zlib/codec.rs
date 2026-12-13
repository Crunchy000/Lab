//! The codecs behind node:zlib, without std. Added for jsrt: LLRT reads
//! through flate2, brotlic and zstd (std::io and C libraries); here
//! deflate is miniz_oxide, brotli is the `brotli` crate with its no-std
//! interface, and zstd is ruzstd. All work on whole buffers, and every
//! decoder stops one byte past `limit` (maxOutputLength).

use alloc::{boxed::Box, vec, vec::Vec};

pub enum ZError {
    /// More output than `limit`.
    TooLong,
    /// Bad or truncated input, with zlib's own words for it where it has
    /// them.
    Data(&'static str),
}

pub type ZResult = core::result::Result<Vec<u8>, ZError>;

/// Appends to `dst`, refusing to grow past `limit`.
fn push(dst: &mut Vec<u8>, b: &[u8], limit: Option<usize>) -> Result<(), ZError> {
    if let Some(l) = limit {
        if b.len() > l.saturating_sub(dst.len()) {
            return Err(ZError::TooLong);
        }
    }
    dst.extend_from_slice(b);
    Ok(())
}

fn capped(v: Vec<u8>, limit: Option<usize>) -> ZResult {
    match limit {
        Some(l) if v.len() > l => Err(ZError::TooLong),
        _ => Ok(v),
    }
}

// ---- deflate, zlib and gzip (RFC 1951, 1950, 1952)

/// zlib's levels: -1 is its default, 6.
fn deflate_level(level: i32) -> u8 {
    if (0..=9).contains(&level) {
        level as u8
    } else {
        6
    }
}

pub fn deflate_raw(src: &[u8], level: i32, limit: Option<usize>) -> ZResult {
    capped(miniz_oxide::deflate::compress_to_vec(src, deflate_level(level)), limit)
}

pub fn deflate(src: &[u8], level: i32, limit: Option<usize>) -> ZResult {
    capped(miniz_oxide::deflate::compress_to_vec_zlib(src, deflate_level(level)), limit)
}

pub fn gzip(src: &[u8], level: i32, limit: Option<usize>) -> ZResult {
    let level = deflate_level(level);
    let body = miniz_oxide::deflate::compress_to_vec(src, level);
    let xfl = match level {
        9 => 2,
        1 => 4,
        _ => 0,
    };
    // No name or time, and "Unix" as the system, as Node writes them.
    let mut out = Vec::with_capacity(body.len() + 18);
    out.extend_from_slice(&[0x1f, 0x8b, 8, 0, 0, 0, 0, 0, xfl, 3]);
    out.extend_from_slice(&body);
    out.extend_from_slice(&crc32(src).to_le_bytes());
    out.extend_from_slice(&(src.len() as u32).to_le_bytes());
    capped(out, limit)
}

fn crc32(b: &[u8]) -> u32 {
    let mut h = crc32fast::Hasher::new();
    h.update(b);
    h.finalize()
}

/// Inflates one stream from the front of `src` into `dst`; returns how
/// many bytes of `src` it took.
fn inflate_into(
    src: &[u8],
    format: miniz_oxide::DataFormat,
    dst: &mut Vec<u8>,
    limit: Option<usize>,
) -> Result<usize, ZError> {
    use miniz_oxide::inflate::stream::{inflate, InflateState};
    use miniz_oxide::{MZFlush, MZStatus};
    let mut state = InflateState::new_boxed(format);
    let mut buf = vec![0u8; 32 * 1024];
    let mut pos = 0;
    loop {
        let r = inflate(&mut state, &src[pos..], &mut buf, MZFlush::None);
        pos += r.bytes_consumed;
        push(dst, &buf[..r.bytes_written], limit)?;
        match r.status {
            Ok(MZStatus::StreamEnd) => return Ok(pos),
            Ok(_) if r.bytes_consumed > 0 || r.bytes_written > 0 => {}
            Ok(_) | Err(miniz_oxide::MZError::Buf) => return Err(ZError::Data("unexpected end of file")),
            Err(_) => return Err(ZError::Data("invalid compressed data")),
        }
    }
}

pub fn inflate_raw(src: &[u8], limit: Option<usize>) -> ZResult {
    let mut dst = Vec::with_capacity(src.len().min(1 << 20));
    inflate_into(src, miniz_oxide::DataFormat::Raw, &mut dst, limit)?;
    Ok(dst)
}

pub fn inflate(src: &[u8], limit: Option<usize>) -> ZResult {
    // The two header bytes, checked first for zlib's own messages.
    match src {
        [] | [_] => return Err(ZError::Data("unexpected end of file")),
        [cmf, flg, ..] if cmf & 0x0f != 8 || cmf >> 4 > 7 || (u16::from(*cmf) << 8 | u16::from(*flg)) % 31 != 0 => {
            return Err(ZError::Data("incorrect header check"))
        }
        [_, flg, ..] if flg & 0x20 != 0 => return Err(ZError::Data("Missing dictionary")),
        _ => {}
    }
    let mut dst = Vec::with_capacity(src.len().min(1 << 20));
    inflate_into(src, miniz_oxide::DataFormat::Zlib, &mut dst, limit)?;
    Ok(dst)
}

/// Every gzip member in `src`, one after another, as Node reads them;
/// bytes after a member that don't start another are ignored, as zlib
/// does.
pub fn gunzip(src: &[u8], limit: Option<usize>) -> ZResult {
    const EOF: ZError = ZError::Data("unexpected end of file");
    let mut dst = Vec::with_capacity(src.len().min(1 << 20));
    let mut s = src;
    let mut first = true;
    loop {
        if s.len() < 2 || s[0] != 0x1f || s[1] != 0x8b {
            if first {
                return Err(if s.len() < 2 { EOF } else { ZError::Data("incorrect header check") });
            }
            return Ok(dst);
        }
        first = false;
        if s.len() < 10 {
            return Err(EOF);
        }
        if s[2] != 8 {
            return Err(ZError::Data("unknown compression method"));
        }
        let flg = s[3];
        if flg & 0xe0 != 0 {
            return Err(ZError::Data("unknown header flags set"));
        }
        let mut p = 10;
        if flg & 4 != 0 {
            let n = *s.get(p).ok_or(EOF)? as usize | (*s.get(p + 1).ok_or(EOF)? as usize) << 8;
            p = p.checked_add(2 + n).filter(|&q| q <= s.len()).ok_or(EOF)?;
        }
        for bit in [8u8, 16] {
            if flg & bit != 0 {
                let z = s.get(p..).ok_or(EOF)?.iter().position(|&c| c == 0).ok_or(EOF)?;
                p += z + 1;
            }
        }
        if flg & 2 != 0 {
            p += 2;
        }
        let body = s.get(p..).ok_or(EOF)?;
        let start = dst.len();
        let used = inflate_into(body, miniz_oxide::DataFormat::Raw, &mut dst, limit)?;
        let t = body.get(used..used + 8).ok_or(EOF)?;
        let crc = u32::from_le_bytes([t[0], t[1], t[2], t[3]]);
        let isize = u32::from_le_bytes([t[4], t[5], t[6], t[7]]);
        if crc != crc32(&dst[start..]) {
            return Err(ZError::Data("incorrect data check"));
        }
        if isize != (dst.len() - start) as u32 {
            return Err(ZError::Data("incorrect length check"));
        }
        s = &body[used + 8..];
    }
}

// ---- brotli (RFC 7932)

/// The allocator the brotli crates take, over `alloc`'s heap (their own
/// is std's).
#[derive(Default, Clone, Copy)]
struct Heap;

#[derive(Default)]
struct Cells<T>(Box<[T]>);

impl<T> brotli::SliceWrapper<T> for Cells<T> {
    fn slice(&self) -> &[T] {
        &self.0
    }
}

impl<T> brotli::SliceWrapperMut<T> for Cells<T> {
    fn slice_mut(&mut self) -> &mut [T] {
        &mut self.0
    }
}

impl<T: Clone + Default> brotli::Allocator<T> for Heap {
    type AllocatedMemory = Cells<T>;
    fn alloc_cell(&mut self, len: usize) -> Cells<T> {
        Cells(vec![T::default(); len].into_boxed_slice())
    }
    fn free_cell(&mut self, _data: Cells<T>) {}
}

impl brotli::enc::BrotliAlloc for Heap {}

struct SliceIn<'a>(&'a [u8]);

impl<E> brotli::CustomRead<E> for SliceIn<'_> {
    fn read(&mut self, data: &mut [u8]) -> Result<usize, E> {
        let n = data.len().min(self.0.len());
        data[..n].copy_from_slice(&self.0[..n]);
        self.0 = &self.0[n..];
        Ok(n)
    }
}

struct VecOut {
    v: Vec<u8>,
    limit: Option<usize>,
}

impl brotli::CustomWrite<ZError> for VecOut {
    fn write(&mut self, data: &[u8]) -> Result<usize, ZError> {
        push(&mut self.v, data, self.limit)?;
        Ok(data.len())
    }
    fn flush(&mut self) -> Result<(), ZError> {
        Ok(())
    }
}

/// Node's default quality is 11, the slowest; this is the same.
pub fn brotli_compress(src: &[u8], quality: Option<i32>, limit: Option<usize>) -> ZResult {
    let mut params = brotli::enc::BrotliEncoderParams::default();
    params.quality = quality.unwrap_or(11).clamp(0, 11);
    params.size_hint = src.len();
    let mut out = VecOut { v: Vec::with_capacity(src.len() / 2 + 64), limit };
    let mut ib = vec![0u8; 16 * 1024];
    let mut ob = vec![0u8; 16 * 1024];
    brotli::enc::BrotliCompressCustomIo(
        &mut SliceIn(src),
        &mut out,
        &mut ib,
        &mut ob,
        &params,
        Heap,
        &mut |_, _, _, _| (),
        ZError::Data("unexpected end of file"),
    )?;
    Ok(out.v)
}

pub fn brotli_decompress(src: &[u8], limit: Option<usize>) -> ZResult {
    let mut out = VecOut { v: Vec::with_capacity(src.len().min(1 << 20)), limit };
    let mut ib = vec![0u8; 16 * 1024];
    let mut ob = vec![0u8; 16 * 1024];
    brotli_decompressor::BrotliDecompressCustomIo(
        &mut SliceIn(src),
        &mut out,
        &mut ib,
        &mut ob,
        Heap,
        Heap,
        Heap,
        ZError::Data("unexpected end of file"),
    )?;
    Ok(out.v)
}

// ---- zstd (RFC 8878)

/// The largest window a frame may ask for: 8 MiB, what zstd's levels up
/// to 19 use, so a crafted frame can't take the heap.
const ZSTD_MAX_WINDOW: u64 = 8 << 20;

/// ruzstd compresses at its one implemented level, about zstd's level 1,
/// whatever level is asked for.
pub fn zstd_compress(src: &[u8], limit: Option<usize>) -> ZResult {
    capped(
        ruzstd::encoding::compress_to_vec(src, ruzstd::encoding::CompressionLevel::Fastest),
        limit,
    )
}

/// Every frame in `src`, skipping skippable ones, checking each content
/// checksum.
pub fn zstd_decompress(src: &[u8], limit: Option<usize>) -> ZResult {
    use ruzstd::decoding::{BlockDecodingStrategy, FrameDecoder};
    use ruzstd::io::Read;
    const BAD: ZError = ZError::Data("invalid zstd data");
    let mut dst = Vec::with_capacity(src.len().min(1 << 20));
    let mut s = src;
    let mut dec = FrameDecoder::new();
    dec.set_max_window_size(ZSTD_MAX_WINDOW);
    let mut buf = vec![0u8; 32 * 1024];
    if s.is_empty() {
        return Err(ZError::Data("unexpected end of file"));
    }
    while !s.is_empty() {
        if s.len() >= 8 && (0x184D_2A50..=0x184D_2A5F).contains(&u32::from_le_bytes([s[0], s[1], s[2], s[3]])) {
            let n = u32::from_le_bytes([s[4], s[5], s[6], s[7]]) as usize;
            s = s.get(8 + n..).ok_or(ZError::Data("unexpected end of file"))?;
            continue;
        }
        dec.reset(&mut s).map_err(|_| BAD)?;
        loop {
            let done = dec.is_finished();
            if !done {
                dec.decode_blocks(&mut s, BlockDecodingStrategy::UptoBytes(256 * 1024)).map_err(|_| BAD)?;
            }
            loop {
                let n = dec.read(&mut buf).map_err(|_| BAD)?;
                if n == 0 {
                    break;
                }
                push(&mut dst, &buf[..n], limit)?;
            }
            if done {
                break;
            }
        }
        if let (Some(a), Some(b)) = (dec.get_checksum_from_data(), dec.get_calculated_checksum()) {
            if a != b {
                return Err(ZError::Data("zstd checksum mismatch"));
            }
        }
    }
    Ok(dst)
}
