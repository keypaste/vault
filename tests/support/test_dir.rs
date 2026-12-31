//! Private scratch directories for synthetic integration and unit tests.
use std::{fs, path::Path};

pub(crate) fn create_test_dir(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        fs::DirBuilder::new().mode(0o700).create(path).unwrap();
    }
    #[cfg(windows)]
    fs::create_dir(path).unwrap();
}
