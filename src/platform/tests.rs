use super::*;
use crate::testing::Folder;

#[test]
fn only_an_ordinary_file_with_one_name_is_a_vault_file() {
    let folder = Folder::new();
    let (file, second) = (folder.path("a.vault"), folder.path("b.vault"));
    assert_eq!(single_file(&file), Err(Error::Missing));
    create_empty(&file).unwrap();
    assert_eq!(single_file(&file), Ok(()));
    fs::hard_link(&file, &second).unwrap();
    assert_eq!(single_file(&file), Err(Error::InvalidInput));
    assert_eq!(single_file(&second), Err(Error::InvalidInput));
    assert_eq!(single_file(folder.as_ref()), Err(Error::InvalidInput));
}

#[test]
fn a_new_file_never_replaces_another() {
    let folder = Folder::new();
    let file = folder.path("a.vault");
    fs::write(&file, b"kept").unwrap();
    assert_eq!(create_empty(&file), Err(Error::InvalidInput));
    assert_eq!(fs::read(&file).unwrap(), b"kept");
}

#[cfg(unix)]
#[test]
fn a_link_stays_visible_and_a_new_file_is_private() {
    use std::os::unix::fs::{MetadataExt, symlink};
    let folder = Folder::new();
    let (file, link) = (folder.path("a.vault"), folder.path("b.vault"));
    create_empty(&file).unwrap();
    assert_eq!(fs::metadata(&file).unwrap().mode() & 0o777, 0o600);
    symlink(&file, &link).unwrap();
    let local = local_path(&link).unwrap();
    assert!(local.ends_with("b.vault"));
    assert_eq!(single_file(&local), Err(Error::InvalidInput));
}

#[test]
fn a_path_needs_a_name_and_a_folder() {
    let folder = Folder::new();
    assert_eq!(local_path(Path::new("/")), Err(Error::InvalidInput));
    assert_eq!(
        local_path(&folder.path("missing/a.vault")),
        Err(Error::Missing)
    );
}
