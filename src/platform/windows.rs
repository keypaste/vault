#![allow(unsafe_code)]
use super::failure;
use crate::contract::{Error, Result};
use std::fs::OpenOptions;
use std::io;
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::AsRawHandle;
use std::path::{Component, Path, PathBuf, Prefix};
use windows_sys::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT,
    FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_TYPE_DISK,
    GetFileInformationByHandle, GetFileType,
};

pub fn folder(path: &Path) -> io::Result<PathBuf> {
    let folder = std::path::absolute(path)?;
    folder.metadata()?;
    Ok(folder)
}

/// Refuses names that Windows gives to devices, streams or another file.
pub fn name(path: &Path) -> Result<()> {
    let allowed = path.components().all(|component| match component {
        Component::Prefix(prefix) => {
            matches!(prefix.kind(), Prefix::Disk(_) | Prefix::VerbatimDisk(_))
        }
        Component::Normal(name) => {
            let name = name.to_string_lossy();
            !name.contains(['<', '>', ':', '"', '/', '|', '?', '*'])
                && !name.bytes().any(|byte| byte < 32)
                && !name.ends_with(['.', ' '])
                && !device(&name)
        }
        _ => true,
    });
    if allowed {
        Ok(())
    } else {
        Err(Error::InvalidInput)
    }
}

fn device(name: &str) -> bool {
    let base = name.split('.').next().unwrap_or_default();
    let base = base.trim_end_matches(' ').to_ascii_uppercase();
    let port = base
        .strip_prefix("COM")
        .or_else(|| base.strip_prefix("LPT"));
    let ports = ["1", "2", "3", "4", "5", "6", "7", "8", "9", "¹", "²", "³"];
    ["CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$"].contains(&base.as_str())
        || port.is_some_and(|port| ports.contains(&port))
}

pub fn new_file() -> OpenOptions {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    options
}

/// Requires an ordinary file with one name. A save through a second name could miss the journal.
pub fn single_file(path: &Path) -> Result<()> {
    let file = OpenOptions::new()
        .read(true)
        // Without backup semantics Windows cannot open a folder, so it would look like a storage failure.
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS)
        .open(path)
        .map_err(|error| failure(&error))?;
    let handle = file.as_raw_handle();
    // SAFETY: the file owns the handle during this call.
    if unsafe { GetFileType(handle) } != FILE_TYPE_DISK {
        return Err(Error::InvalidInput);
    }
    let mut information = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: the handle is open, and the output is a whole structure of this type.
    if unsafe { GetFileInformationByHandle(handle, &mut information) } == 0 {
        return Err(Error::Storage);
    }
    let special = FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT;
    if information.dwFileAttributes & special == 0 && information.nNumberOfLinks == 1 {
        Ok(())
    } else {
        Err(Error::InvalidInput)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_path_cannot_name_a_stream_or_device() {
        for refused in [
            r"safe.vault:stream",
            r"safe.vault::$DATA",
            r"safe.vault.",
            r"safe.vault ",
            r"CON.txt",
            r"Lpt².log",
            r"\\.\pipe\name",
            r"\\?\GLOBALROOT\Device\name",
            "prefix\0suffix",
        ] {
            let found = name(Path::new(refused));
            assert_eq!(found, Err(Error::InvalidInput), "{refused}");
        }
        for allowed in [r"普通.vault", r"C:\private\file", r"\\?\C:\private\file"] {
            assert_eq!(name(Path::new(allowed)), Ok(()), "{allowed}");
        }
    }
}
