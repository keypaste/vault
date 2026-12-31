//! C ABI for trusted native hosts. See include/vault.h for the ownership contract.
mod state;

use state::{BUSY, DIRTY, JOURNAL, MAX_BYTES, Storage};
use std::{
    ffi::c_void,
    panic::{AssertUnwindSafe, catch_unwind},
    path::Path,
    slice, str,
};
use vault_base::{COMMIT_UNCERTAIN, INVALID, IO, Result, STALE, UNSUPPORTED};
use vault_scoped::scoped::{CONFLICT, LOCKED};
use zeroize::Zeroize;

type Journal = unsafe extern "C" fn(*mut c_void, *const u8, *const u8) -> i32;

fn status(run: impl FnOnce() -> Result<()>) -> i32 {
    match catch_unwind(AssertUnwindSafe(run)) {
        Ok(Ok(())) => 0,
        Ok(Err(code)) => match code {
            INVALID | "empty_password" | "unsafe_file" => 1,
            LOCKED => 2,
            STALE => 3,
            "missing_record" | "broken_field" | "record_in_trash" => 4,
            "ambiguous" => 5,
            "small" => 6,
            "authentication_or_crypto_failed" | "writer_not_trusted" => 7,
            IO => 8,
            UNSUPPORTED => 9,
            CONFLICT => 10,
            DIRTY => 11,
            BUSY => 12,
            JOURNAL => 13,
            COMMIT_UNCERTAIN => 14,
            _ => 15,
        },
        Err(_) => 15,
    }
}

struct Wipe<'a>(&'a mut [u8]);
impl Drop for Wipe<'_> {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

fn validate(p: *mut u8, len: u32) -> Result<usize> {
    if len > MAX_BYTES {
        return Err(UNSUPPORTED);
    }
    if len != 0 && p.is_null() {
        return Err(INVALID);
    }
    Ok(len as usize)
}

// All slices are confined to the calling function. Inputs arrive initialized.
unsafe fn mutable<'a>(p: *mut u8, len: u32) -> Result<&'a mut [u8]> {
    let len = validate(p, len)?;
    if len == 0 {
        return Ok(&mut []);
    }
    // SAFETY: caller grants exclusive access to these initialized bytes, bounded above.
    Ok(unsafe { slice::from_raw_parts_mut(p, len) })
}

unsafe fn fixed<const N: usize>(p: *const u8) -> Result<[u8; N]> {
    if p.is_null() {
        return Err(INVALID);
    }
    // SAFETY: each fixed input is an initialized byte array supplied by the caller.
    Ok(unsafe { p.cast::<[u8; N]>().read() })
}

unsafe fn text<'a>(p: *const u8, len: u32, max: u32) -> Result<&'a str> {
    if len > max {
        return Err(UNSUPPORTED);
    }
    if len == 0 || p.is_null() {
        return Err(INVALID);
    }
    // SAFETY: caller supplies a readable array for the entire call.
    let bytes = unsafe { slice::from_raw_parts(p, len as usize) };
    if bytes.contains(&0) {
        return Err(INVALID);
    }
    str::from_utf8(bytes).map_err(|_| INVALID)
}

unsafe fn zeroed<'a>(p: *mut u8, len: u32) -> Result<&'a mut [u8]> {
    let len = validate(p, len)?;
    if len == 0 {
        return Ok(&mut []);
    }
    // SAFETY: foreign output can be uninitialized. Only exclusive writable storage is required.
    let out = unsafe { slice::from_raw_parts_mut(p.cast::<std::mem::MaybeUninit<u8>>(), len) };
    out.zeroize();
    // SAFETY: zeroize has written a valid zero byte into every element.
    Ok(unsafe { out.assume_init_mut() })
}

#[unsafe(no_mangle)]
pub extern "C" fn vlt_abi_version() -> u32 {
    1
}

/// # Safety
/// Pass disjoint live buffers of the sizes in vault.h and one writable handle.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vlt_open(
    path: *const u8,
    path_len: u32,
    scope: *const u8,
    password: *mut u8,
    password_len: u32,
    handle: *mut u64,
) -> i32 {
    // SAFETY: the caller supplies the disjoint buffers required by open.
    unsafe {
        open(
            Storage::Directory,
            path,
            path_len,
            scope,
            password,
            password_len,
            handle,
        )
    }
}

/// # Safety
/// Pass disjoint live buffers of the sizes in vault.h and one writable handle.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vlt_open_file(
    path: *const u8,
    path_len: u32,
    scope: *const u8,
    password: *mut u8,
    password_len: u32,
    handle: *mut u64,
) -> i32 {
    // SAFETY: the caller supplies the disjoint buffers required by open.
    unsafe {
        open(
            Storage::File,
            path,
            path_len,
            scope,
            password,
            password_len,
            handle,
        )
    }
}

unsafe fn open(
    storage: Storage,
    path: *const u8,
    path_len: u32,
    scope: *const u8,
    password: *mut u8,
    password_len: u32,
    handle: *mut u64,
) -> i32 {
    status(|| {
        // SAFETY: foreign memory remains live and unaliased for the call.
        let input = unsafe { mutable(password, password_len) }.map(Wipe);
        if handle.is_null() {
            return Err(INVALID);
        }
        // SAFETY: handle is writable for one u64, with no alignment requirement.
        unsafe { handle.write_unaligned(0) };
        let input = input?;
        // SAFETY: the host supplies an exact 112-byte descriptor and a bounded UTF-8 path.
        let (scope, path) = unsafe { (fixed::<112>(scope)?, text(path, path_len, 32768)?) };
        let opened = state::open(storage, Path::new(path), &scope, input.0)?;
        // SAFETY: same checked output slot, never stored by the library.
        unsafe { handle.write_unaligned(opened) };
        Ok(())
    })
}

/// # Safety
/// Pass two bounded UTF-8 slices and a disjoint, writable 96-byte output.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vlt_find(
    handle: u64,
    term: *const u8,
    term_len: u32,
    label: *const u8,
    label_len: u32,
    selection: *mut u8,
) -> i32 {
    status(|| {
        // SAFETY: the three buffers are disjoint and live for this call.
        let (selection, term, label) = unsafe {
            (
                zeroed(selection, 96)?,
                text(term, term_len, 4096)?,
                text(label, label_len, 4096)?,
            )
        };
        let found = state::access(handle, |slot| slot.find(term, label))?;
        selection.copy_from_slice(&found);
        Ok(())
    })
}

/// # Safety
/// Pass a 96-byte input and a separate, writable 96-byte output.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vlt_refresh(handle: u64, saved: *const u8, current: *mut u8) -> i32 {
    status(|| {
        // SAFETY: the two selections are disjoint and live for this call.
        let (current, saved) = unsafe { (zeroed(current, 96)?, fixed(saved)?) };
        let refreshed = state::access(handle, |slot| slot.refresh(&saved))?;
        current.copy_from_slice(&refreshed);
        Ok(())
    })
}

/// # Safety
/// Pass a 96-byte selection, exclusive output buffer and disjoint writable byte count.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vlt_read(
    handle: u64,
    selection: *const u8,
    out: *mut u8,
    capacity: u32,
    written: *mut u32,
) -> i32 {
    status(|| {
        // SAFETY: the output is exclusively writable for capacity bytes.
        let output = unsafe { zeroed(out, capacity) };
        if written.is_null() {
            return Err(INVALID);
        }
        // SAFETY: the caller owns a live count slot separate from the output.
        unsafe { written.write_unaligned(0) };
        let output = output?;
        // SAFETY: the selection is a 96-byte input.
        let selection = unsafe { fixed(selection)? };
        let count = state::access(handle, |slot| slot.read(&selection, output))?;
        // SAFETY: the checked count slot is valid until this function returns.
        unsafe { written.write_unaligned(count) };
        if count > capacity {
            return Err("small");
        }
        Ok(())
    })
}

/// # Safety
/// The 96-byte input and output and mutable input value must be disjoint and live.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vlt_edit(
    handle: u64,
    selection: *const u8,
    value: *mut u8,
    value_len: u32,
    draft: *mut u8,
) -> i32 {
    status(|| {
        // SAFETY: all three buffers satisfy the caller's disjointness and size guarantees.
        let input = unsafe { mutable(value, value_len) }.map(Wipe);
        // SAFETY: the output holds the 96-byte selection at success.
        let output = unsafe { zeroed(draft, 96)? };
        let input = input?;
        // SAFETY: the selection is a complete, separate 96-byte input.
        let selection = unsafe { fixed(selection)? };
        let next = state::access(handle, |slot| slot.edit(&selection, input.0))?;
        output.copy_from_slice(&next);
        Ok(())
    })
}

/// # Safety
/// The output is writable for 64 bytes. The synchronous callback and context
/// must follow vault.h and must never unwind through this boundary.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vlt_save(
    handle: u64,
    retain: Option<Journal>,
    context: *mut c_void,
    pin: *mut u8,
) -> i32 {
    status(|| {
        // SAFETY: the caller keeps the output exclusively writable until return.
        let result = unsafe { zeroed(pin, 64)? };
        let retain = retain.ok_or(INVALID)?;
        let saved = state::access(handle, |slot| {
            slot.save(|prepared| {
                let base = state::pin_bytes(prepared.base.ok_or(INVALID)?);
                let candidate = state::pin_bytes(prepared.candidate);
                // SAFETY: both checkpoint arrays live through this synchronous non-unwinding callback.
                let accepted = unsafe { retain(context, base.as_ptr(), candidate.as_ptr()) };
                if accepted == 0 { Ok(()) } else { Err(JOURNAL) }
            })
        })?;
        result.copy_from_slice(&state::pin_bytes(saved));
        Ok(())
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn vlt_lock(handle: u64) -> i32 {
    status(|| state::lock(handle))
}

/// # Safety
/// Pass exclusive access to a live byte buffer of the indicated length.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vlt_clear(buffer: *mut u8, length: u32) -> i32 {
    // SAFETY: the caller grants exclusive access for the duration of clearing.
    status(|| unsafe { zeroed(buffer, length) }.map(|_| ()))
}
