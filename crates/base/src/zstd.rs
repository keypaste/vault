//! Bounded, single-frame compression for the optional storage studies.
use crate::contract::{INVALID, LIMIT, Result, UNSUPPORTED};
use std::ffi::{c_int, c_uint, c_void};
use std::mem::MaybeUninit;
use zeroize::{Zeroize, Zeroizing};

const RAW: u8 = 0;
const ZSTANDARD: u8 = 2;
pub const HEADER: usize = 5;
const LEVEL: c_int = 3;
const _: () = assert!(LIMIT == 1 << 23 && align_of::<u64>() >= 8);

// ZSTD_compressionParameters from zstd.h 1.5.7, passed by value between two library calls.
#[repr(C)]
struct Parameters {
    window_log: c_uint,
    chain_log: c_uint,
    hash_log: c_uint,
    search_log: c_uint,
    min_match: c_uint,
    target_length: c_uint,
    strategy: c_uint,
}

// The caller-owned workspace functions require static linking.
#[link(name = "zstd", kind = "static")]
unsafe extern "C" {
    safe fn ZSTD_versionNumber() -> c_uint;
    safe fn ZSTD_isError(code: usize) -> c_uint;
    safe fn ZSTD_compressBound(size: usize) -> usize;
    safe fn ZSTD_getCParams(level: c_int, size: u64, dict_size: usize) -> Parameters;
    fn ZSTD_estimateCCtxSize_usingCParams(params: Parameters) -> usize;
    safe fn ZSTD_estimateDCtxSize() -> usize;
    fn ZSTD_initStaticCCtx(memory: *mut c_void, size: usize) -> *mut c_void;
    fn ZSTD_initStaticDCtx(memory: *mut c_void, size: usize) -> *mut c_void;
    fn ZSTD_compressCCtx(
        ctx: *mut c_void,
        dst: *mut u8,
        capacity: usize,
        src: *const u8,
        len: usize,
        level: c_int,
    ) -> usize;
    fn ZSTD_getFrameContentSize(src: *const u8, len: usize) -> u64;
    fn ZSTD_findFrameCompressedSize(src: *const u8, len: usize) -> usize;
    fn ZSTD_decompressDCtx(
        ctx: *mut c_void,
        dst: *mut u8,
        capacity: usize,
        src: *const u8,
        len: usize,
    ) -> usize;
}

fn check_version() -> Result<()> {
    if ZSTD_versionNumber() != 10507 {
        return Err(UNSUPPORTED);
    }
    Ok(())
}

fn workspace(bytes: usize) -> Result<Zeroizing<Vec<MaybeUninit<u64>>>> {
    if ZSTD_isError(bytes) != 0 || !(1..=LIMIT).contains(&bytes) {
        return Err(UNSUPPORTED);
    }
    Ok(Zeroizing::new(vec![
        MaybeUninit::uninit();
        bytes.div_ceil(8)
    ]))
}

pub fn encode(clear: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    check_version()?;
    if !(1..=LIMIT).contains(&clear.len()) {
        return Err(UNSUPPORTED);
    }
    let bound = ZSTD_compressBound(clear.len());
    if ZSTD_isError(bound) != 0 || !(clear.len()..=ZSTD_compressBound(LIMIT)).contains(&bound) {
        return Err(UNSUPPORTED);
    }
    let params = ZSTD_getCParams(LEVEL, clear.len() as u64, 0);
    // SAFETY: these parameters come directly from the linked library for this input.
    let size = unsafe { ZSTD_estimateCCtxSize_usingCParams(params) };
    let mut scratch = workspace(size)?;
    let mut frame = Zeroizing::new(vec![0; HEADER.checked_add(bound).ok_or(UNSUPPORTED)?]);
    // SAFETY: scratch is 8-byte aligned and live for the call. Source and output are disjoint.
    let written = unsafe {
        let ctx = ZSTD_initStaticCCtx(scratch.as_mut_ptr().cast(), size);
        if ctx.is_null() {
            return Err(UNSUPPORTED);
        }
        ZSTD_compressCCtx(
            ctx,
            frame[HEADER..].as_mut_ptr(),
            bound,
            clear.as_ptr(),
            clear.len(),
            LEVEL,
        )
    };
    if ZSTD_isError(written) != 0 || !(1..=bound).contains(&written) {
        return Err(UNSUPPORTED);
    }
    let len = HEADER + written.min(clear.len());
    if len > LIMIT {
        return Err(UNSUPPORTED);
    }
    frame[len..].zeroize();
    frame.truncate(len);
    frame[1..HEADER].copy_from_slice(&(clear.len() as u32).to_be_bytes());
    if written < clear.len() {
        frame[0] = ZSTANDARD;
    } else {
        frame[0] = RAW;
        frame[HEADER..].copy_from_slice(clear);
    }
    Ok(frame)
}

fn check_frame(body: &[u8], count: usize) -> Result<()> {
    let &[0x28, 0xb5, 0x2f, 0xfd, flags, next, ..] = body else {
        return Err(INVALID);
    };
    // RFC 8878 §3.1.1.1. Single segments use the content size as their window.
    const MAX_WINDOW_DESCRIPTOR: u8 = (23 - 10) << 3;
    if flags & 3 != 0 || (flags & 0x20 == 0 && next > MAX_WINDOW_DESCRIPTOR) {
        return Err(INVALID);
    }
    // SAFETY: both queries receive the complete readable body with its actual length.
    let (expanded, consumed) = unsafe {
        (
            ZSTD_getFrameContentSize(body.as_ptr(), body.len()),
            ZSTD_findFrameCompressedSize(body.as_ptr(), body.len()),
        )
    };
    if expanded != count as u64 || ZSTD_isError(consumed) != 0 || consumed != body.len() {
        return Err(INVALID);
    }
    Ok(())
}

// Reuse the allocation within one traversal. Every frame starts with a fresh static context.
#[derive(Default)]
pub struct Decoder {
    scratch: Zeroizing<Vec<MaybeUninit<u64>>>,
}

impl Decoder {
    pub fn decode(&mut self, frame: &[u8], max_expanded: usize) -> Result<Zeroizing<Vec<u8>>> {
        check_version()?;
        if !(HEADER + 1..=LIMIT).contains(&frame.len()) {
            return Err(INVALID);
        }
        let (&kind, rest) = frame.split_first().ok_or(INVALID)?;
        let (&bytes, body) = rest.split_first_chunk().ok_or(INVALID)?;
        let count = u32::from_be_bytes(bytes) as usize;
        if !(1..=LIMIT.min(max_expanded)).contains(&count) {
            return Err(INVALID);
        }
        match kind {
            RAW if body.len() == count => return Ok(Zeroizing::new(body.to_vec())),
            ZSTANDARD if body.len() < count => check_frame(body, count)?,
            _ => return Err(INVALID),
        }
        let size = ZSTD_estimateDCtxSize();
        if self.scratch.is_empty() {
            self.scratch = workspace(size)?;
        }
        let mut clear = Zeroizing::new(vec![0; count]);
        // SAFETY: scratch is 8-byte aligned and live for the call. The output has exactly count bytes.
        let written = unsafe {
            let ctx = ZSTD_initStaticDCtx(self.scratch.as_mut_ptr().cast(), self.scratch.len() * 8);
            if ctx.is_null() {
                return Err(UNSUPPORTED);
            }
            ZSTD_decompressDCtx(ctx, clear.as_mut_ptr(), count, body.as_ptr(), body.len())
        };
        if ZSTD_isError(written) != 0 || written != count {
            return Err(INVALID);
        }
        Ok(clear)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decode(frame: &[u8], max_expanded: usize) -> Result<Zeroizing<Vec<u8>>> {
        Decoder::default().decode(frame, max_expanded)
    }

    #[test]
    fn independent_frames_share_only_the_workspace() -> Result<()> {
        let mut decoder = Decoder::default();
        let first = encode(&[b'a'; 1024])?;
        let second = encode(&[b'b'; 2048])?;
        assert_eq!(decoder.decode(&first, 1024)?.as_slice(), &[b'a'; 1024]);
        let allocation = decoder.scratch.as_ptr();
        assert!(decoder.decode(&second, 1024).is_err());
        assert_eq!(decoder.decode(&second, 2048)?.as_slice(), &[b'b'; 2048]);
        assert_eq!(decoder.scratch.as_ptr(), allocation);
        Ok(())
    }

    #[test]
    fn fallback_and_expansion_limit() -> Result<()> {
        assert!(encode(&[]).is_err());
        let raw = encode(b"x")?;
        assert_eq!(raw.as_slice(), &[RAW, 0, 0, 0, 1, b'x']);
        assert_eq!(decode(&raw, LIMIT)?.as_slice(), b"x");
        assert!(decode(&raw, 0).is_err());
        assert!(decode(&[RAW, 0, 0, 0, 2, b'x'], LIMIT).is_err());
        let clear = Zeroizing::new(vec![b'x'; LIMIT]);
        let mut frame = encode(&clear)?;
        assert_eq!(frame[0], ZSTANDARD);
        assert!(decode(&frame, LIMIT - 1).is_err());
        assert_eq!(decode(&frame, LIMIT)?, clear);
        frame[4] += 1;
        assert!(decode(&frame, LIMIT).is_err());
        Ok(())
    }

    #[test]
    fn rejects_truncation_and_extra_frames() -> Result<()> {
        let frame = encode(&[b'a'; 1024])?;
        assert!(decode(&frame[..frame.len() - 1], LIMIT).is_err());
        let mut extra = frame.clone();
        extra.extend_from_slice(&frame[HEADER..]);
        assert!(decode(&extra, LIMIT).is_err());
        extra.truncate(frame.len());
        extra.extend_from_slice(&[0x50, 0x2a, 0x4d, 0x18, 0, 0, 0, 0]);
        assert!(decode(&extra, LIMIT).is_err());
        Ok(())
    }

    #[test]
    fn checks_window_dictionary_and_content_size() -> Result<()> {
        // One run of 256 bytes with an explicit 8 MiB window.
        let mut frame = vec![
            ZSTANDARD, 0, 0, 1, 0, 0x28, 0xb5, 0x2f, 0xfd, 0x40, 104, 0, 0, 3, 8, 0, b'x',
        ];
        assert_eq!(decode(&frame, LIMIT)?.as_slice(), &[b'x'; 256]);
        frame[10] += 1;
        assert!(decode(&frame, LIMIT).is_err());
        frame[10] -= 1;
        frame[9] = 0x41;
        frame.insert(11, 0);
        assert!(decode(&frame, LIMIT).is_err());
        frame[9] = 0;
        frame.drain(11..14);
        assert!(decode(&frame, LIMIT).is_err());
        Ok(())
    }
}
