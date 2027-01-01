use crate::contract::{IO, Result};
use std::fs::{File, OpenOptions};
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::{AsRawHandle, IntoRawHandle};
use std::path::{Component, Path, Prefix};
use windows_sys::Win32::Foundation::CloseHandle;
use windows_sys::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT,
    FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_TYPE_DISK,
    GetFileInformationByHandle, GetFileType, MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH,
    MoveFileExW,
};

const LOCK: &str = ".vault.lock";

fn device(name: &str) -> bool {
    let base = name
        .split('.')
        .next()
        .unwrap_or_default()
        .trim_end_matches(' ')
        .to_ascii_uppercase();
    if matches!(
        base.as_str(),
        "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$"
    ) {
        return true;
    }
    matches!(
        base.strip_prefix("COM")
            .or_else(|| base.strip_prefix("LPT")),
        Some("1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9" | "¹" | "²" | "³")
    )
}

// Joining a name to a canonical parent can switch it into the verbatim Windows namespace.
pub(super) fn validate_path(path: &Path) -> Result<()> {
    for component in path.components() {
        match component {
            Component::Prefix(prefix)
                if !matches!(prefix.kind(), Prefix::Disk(_) | Prefix::VerbatimDisk(_)) =>
            {
                return Err("unsafe_file");
            }
            Component::Normal(name) => {
                let name = name.to_string_lossy();
                if name.contains(['<', '>', ':', '"', '/', '|', '?', '*'])
                    || name.bytes().any(|byte| byte < 32)
                    || name.ends_with(['.', ' '])
                    || name.eq_ignore_ascii_case(LOCK)
                    || device(&name)
                {
                    return Err("unsafe_file");
                }
            }
            _ => {}
        }
    }
    Ok(())
}

fn information(file: &File) -> Result<BY_HANDLE_FILE_INFORMATION> {
    let handle = file.as_raw_handle();
    // SAFETY: file owns the handle for the duration of both queries.
    if unsafe { GetFileType(handle) } != FILE_TYPE_DISK {
        return Err("unsafe_file");
    }
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: the borrowed handle is live and info is a writable Win32 output structure.
    if unsafe { GetFileInformationByHandle(handle, &mut info) } == 0 {
        return Err(IO);
    }
    if info.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
        return Err("unsafe_file");
    }
    Ok(info)
}

fn open(path: &Path, write: bool) -> Result<(File, BY_HANDLE_FILE_INFORMATION)> {
    validate_path(path)?;
    let file = OpenOptions::new()
        .read(true)
        .write(write)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)
        .map_err(|_| IO)?;
    let info = information(&file)?;
    if write && info.nNumberOfLinks != 1 {
        return Err("unsafe_file");
    }
    Ok((file, info))
}

pub fn regular(path: &Path) -> Result<(File, u64)> {
    disk_file(path, false)
}

/// Modify only the checked, unaliased disk file.
pub fn writable_regular(path: &Path) -> Result<(File, u64)> {
    disk_file(path, true)
}

fn disk_file(path: &Path, write: bool) -> Result<(File, u64)> {
    let (file, info) = open(path, write)?;
    let size = (u64::from(info.nFileSizeHigh) << 32) | u64::from(info.nFileSizeLow);
    Ok((file, size))
}

pub fn single_file(path: &Path) -> Result<()> {
    let (_, info) = open(path, false)?;
    if info.nNumberOfLinks != 1 {
        return Err("unsafe_file");
    }
    Ok(())
}

pub fn lock_file(parent: &Path) -> Result<File> {
    // Denying delete sharing keeps all waiters on one file across replacement and process exit.
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
        .open(parent.join(LOCK))
        .map_err(|_| IO)?;
    let info = information(&file)?;
    if info.nNumberOfLinks != 1 || info.nFileSizeHigh != 0 || info.nFileSizeLow != 0 {
        return Err("unsafe_file");
    }
    Ok(file)
}

pub fn close(file: File) -> Result<()> {
    // SAFETY: consuming File transfers its sole handle to this one close call.
    if unsafe { CloseHandle(file.into_raw_handle()) } == 0 {
        Err(IO)
    } else {
        Ok(())
    }
}

fn wide(path: &Path) -> io::Result<Vec<u16>> {
    let mut units: Vec<_> = path.as_os_str().encode_wide().collect();
    if units.contains(&0) {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    units.push(0);
    Ok(units)
}

fn move_file(from: &Path, to: &Path, flags: u32) -> io::Result<()> {
    let from = wide(from)?;
    let to = wide(to)?;
    // SAFETY: both buffers are live, NUL-terminated Windows paths without interior NULs.
    if unsafe { MoveFileExW(from.as_ptr(), to.as_ptr(), flags | MOVEFILE_WRITE_THROUGH) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

pub fn publish_new(from: &Path, to: &Path) -> io::Result<()> {
    move_file(from, to, 0)
}

pub fn replace(from: &Path, to: &Path) -> io::Result<()> {
    move_file(from, to, MOVEFILE_REPLACE_EXISTING)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ordinary_paths_cannot_address_streams_devices_or_the_lock() {
        for name in [
            r"safe.vault:stream",
            r"safe.vault::$DATA",
            r"safe.vault.",
            r"safe.vault ",
            r"CON.txt",
            r"Lpt².log",
            r".VAULT.LOCK",
            r"\\.\pipe\name",
            r"\\?\GLOBALROOT\Device\name",
            "prefix\0suffix",
        ] {
            assert_eq!(validate_path(Path::new(name)), Err("unsafe_file"), "{name}");
        }
        for name in [r"普通.vault", r"C:\private\file", r"\\?\C:\private\file"] {
            assert_eq!(validate_path(Path::new(name)), Ok(()), "{name}");
        }
    }
}
