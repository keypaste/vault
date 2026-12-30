//! Exercise the public Rust interface from outside the library.
use std::fs;
#[cfg(unix)]
use std::os::unix::fs::DirBuilderExt;
use std::path::PathBuf;
use vault::recovery::{LocalVault, recover};
use vault::{BindingKey, Edit, FieldKind, Result, Vault};

struct Sandbox(PathBuf);

impl Drop for Sandbox {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

#[test]
fn create_reopen_edit_and_recover() -> Result<()> {
    let password = b"synthetic host input\0\xff\n";
    let mut created = Vault::new()?;
    let dir = std::env::temp_dir().join(format!("host-test-{}", created.id()));
    #[cfg(unix)]
    fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
    #[cfg(windows)]
    fs::create_dir(&dir).unwrap();
    let folder = Sandbox(dir);
    let path = folder.0.join("Caja fuerte 🔑.vault");
    let before = folder.0.join("before.vault");
    let recovered = folder.0.join("restored.vault");

    let record = created.create_record("Service account")?;
    let field = created.add_field(&record, FieldKind::Secret, "Token", "synthetic-only")?;
    let project = created.create_project("Build")?;
    let key = BindingKey {
        vault: &record.vault,
        project: &project,
        stage: "dev",
        variable: "TOKEN",
    };
    created.bind(key, &created.target(&record.owner)?, &field)?;
    created.save_as(&path, password)?;
    created.lock();

    let mut editor = LocalVault::open(&path, password)?;
    let original = editor.version().to_owned();
    let selected = editor.vault().target(&record.owner)?;
    editor
        .vault_mut()
        .edit(&selected, &field, Edit::Rename("Service token"))?;
    editor.commit(&before, password)?;
    drop(editor);

    let saved = Vault::open(&path, password)?;
    let found = saved.lookup(&project, key.stage, key.variable)?;
    assert_eq!(found.field_id, field);
    assert_eq!(found.after, "Service token");
    assert!(saved.lookup(&project, "prod", key.variable).is_err());
    let current = saved.target(&record.owner)?;
    assert!(saved.field_value(&current, &field)?.expose() == "synthetic-only");
    saved.lock();

    recover(&before, &original, &recovered, password)?;
    let restored = LocalVault::open(&recovered, password)?;
    assert_eq!(restored.version(), original);
    assert_eq!(
        restored
            .vault()
            .lookup(&project, key.stage, key.variable)?
            .after,
        "Token"
    );
    Ok(())
}
