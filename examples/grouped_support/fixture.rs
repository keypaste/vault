//! The same two-field synthetic login in the directory and packed benchmarks.
use super::title;
use vault::{FieldKind, INVALID, Result, Target, Vault, batch::NewField, grouped::Group};

pub const PASSWORD: &[u8] = b"public-synthetic-benchmark-only";
pub const NEW: &str = "synthetic-rotated-0123456789";

pub fn old(index: usize) -> String {
    format!("synthetic-original-{index:09}")
}

pub fn populate(group: &mut Group, indices: std::ops::RangeInclusive<usize>) -> Result<()> {
    for i in indices {
        group.vault_mut().create_record_with_fields(
            &title(i),
            &[
                NewField {
                    kind: FieldKind::Text,
                    label: "UserName",
                    value: &format!("user-{i}@example.test"),
                },
                NewField {
                    kind: FieldKind::Secret,
                    label: "Password",
                    value: &old(i),
                },
            ],
        )?;
    }
    Ok(())
}

pub fn select(vault: &Vault, index: usize, expected: &str) -> Result<(Target, String)> {
    let (target, mut fields) = vault.record_by_title(&title(index))?;
    let password = fields.find(|f| f.label == "Password").ok_or(INVALID)?;
    if password.kind()? != FieldKind::Secret
        || vault.field_value(&target, password.id)?.expose() != expected
    {
        return Err(INVALID);
    }
    Ok((target, password.id.to_owned()))
}
