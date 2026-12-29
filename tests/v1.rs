//! Published v1 files exercise the public reader independently of the writer.
use std::path::Path;
use vault::{INVALID, Result, UNSUPPORTED, Vault};

const FIXTURE_PASSWORD: &[u8] = b"public-test-only-vault-01";

#[test]
fn published_vectors_and_wrong_password() -> Result<()> {
    let folder = Path::new(env!("CARGO_MANIFEST_DIR")).join("vectors");
    let file = folder.join("valid.vault");
    let valid = Vault::open(&file, FIXTURE_PASSWORD)?;
    let record = valid.target("11111111111111111111111111111111")?;
    assert!(
        valid
            .attachment_bytes(&record, "33333333333333333333333333333333")?
            .expose()
            == [0, 255]
    );
    let auth_error = "authentication_or_crypto_failed";
    assert_eq!(Vault::open(&file, b"incorrect").err(), Some(auth_error));
    for (name, error) in [
        ("damaged.vault", auth_error),
        ("duplicate.vault", INVALID),
        ("missing-blob.vault", INVALID),
        ("required.vault", UNSUPPORTED),
    ] {
        assert_eq!(
            Vault::open(&folder.join(name), FIXTURE_PASSWORD).err(),
            Some(error),
            "{name}"
        );
    }
    Ok(())
}

#[test]
fn existing_shop_preserves_stage_identity() -> Result<()> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("example/Shop.vault");
    let shop = Vault::open(&path, FIXTURE_PASSWORD)?;
    let view = serde_json::to_value(shop.inspect()).unwrap();
    let project = view["projects"][0]["id"].as_str().unwrap();
    let resolve = |stage| shop.lookup(project, stage, "PAYMENTS_KEY");
    let dev = resolve("dev")?;
    let staging = resolve("staging")?;
    let prod = resolve("prod")?;
    assert_eq!((dev.owner, dev.field_id), (staging.owner, staging.field_id));
    assert_ne!((dev.owner, dev.field_id), (prod.owner, prod.field_id));
    Ok(())
}
