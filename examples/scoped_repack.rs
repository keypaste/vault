//! Measure fresh copies of one invented package. Never opens a user-supplied path.
#[path = "support/memory.rs"]
mod memory;
#[path = "../tests/support/test_dir.rs"]
mod test_dir;

use memory::Memory;
use std::{fs, path::PathBuf};
use vault::{Result, scoped::*};

struct Scratch(PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).expect("remove synthetic repack files");
    }
}

fn run(count: usize, edits: usize) -> Result<()> {
    let path = std::env::temp_dir().join(format!("vault-repack-{}", Id::random()?.hex()));
    test_dir::create_test_dir(&path);
    let dir = Scratch(path);
    let source_path = dir.0.join("original");
    let (owner, vault) = (Id::random()?, Id::random()?);
    let factors = Factors::password(b"public synthetic example");
    let seed = Memory::default();
    let (mut initial, group) =
        OwnedVault::create_with_format(&seed, owner, vault, &factors, Format::CompactLogin)?;
    initial.publish()?;
    let (writer, mut groups) = initial.unlock(&factors, &[group])?;
    let mut first = None;
    for n in 0..count {
        let user = format!("user{n:05}@example.test");
        let mut search = Search::new(format!("Login-{n:05}"));
        search.usernames.push(user.clone());
        let mut login = Record::new(search)?;
        login.add_field("UserName", user.as_bytes())?;
        let field = login.add_field("Password", format!("{n:024}").as_bytes())?;
        let version = groups[0].put(&initial, &writer, &login)?;
        first.get_or_insert((login.id(), field, version));
    }
    let (id, field, version) = first.unwrap();
    let base = initial.save(&mut groups[0], &writer)?;
    drop((writer, groups));
    let source = FileStore::open(&source_path)?;
    initial.copy_to(&source, &factors)?;
    let fresh = source.usage()?.committed_bytes;
    let mut root = OwnedVault::open(&source, owner, vault, base)?;
    let (writer, mut groups) = root.unlock(&factors, &[group])?;
    let mut versions = vec![version];
    for i in 1..=edits {
        let mut login = groups[0].read(&root, id)?;
        login.set_value(field, format!("{i:024}").as_bytes())?;
        versions.push(groups[0].put(&root, &writer, &login)?);
        root.save(&mut groups[0], &writer)?;
    }
    drop((writer, groups));
    let saved = root.checkpoint().unwrap();
    let original = fs::read(&source_path).unwrap();
    let used = source.usage()?;
    assert_eq!(used.committed_bytes, original.len() as u64);
    println!(
        "{count} logins, {edits} edits. Fresh {fresh} bytes. Retained package {} bytes.",
        used.committed_bytes
    );

    for (name, ancestry) in [("current", None), ("replica", Some(base))] {
        let path = dir.0.join(name);
        let mut projection = None;
        let mut journal = None;
        {
            let dest = FileStore::open(&path)?;
            assert_eq!(dest.usage()?, PackageUsage::default());
            root.copy_with(&dest, &factors, ancestry, |proposal| {
                let usage = dest.usage()?;
                assert_eq!(usage.committed_bytes, 0);
                assert!(!path.exists());
                assert_eq!(proposal.base, None);
                assert_eq!(proposal.candidate, saved);
                if usage.projected_bytes >= used.committed_bytes {
                    return Err("no_saving");
                }
                projection = Some(usage);
                // Real hosts must persist this pair independently before returning.
                journal = Some(proposal);
                Ok(())
            })?;
        }
        let dest = FileStore::open(&path)?;
        assert_eq!(journal.unwrap().observed(&dest)?, Some(saved));
        let bytes = fs::metadata(&path).unwrap().len();
        let projected = projection.unwrap();
        assert_eq!(projected.projected_bytes, bytes);
        assert_eq!(projected.projected_objects, dest.usage()?.committed_objects);
        assert!(dest.backup(&vault.hex())?.is_none());
        if ancestry.is_some() {
            assert_eq!(
                dest.get_published(&base.address())?,
                seed.get_published(&base.address())?
            );
        } else {
            assert_eq!(dest.get_published(&base.address()), Err(vault::IO));
        }
        let mut copy = OwnedVault::open(&dest, owner, vault, saved)?;
        let (copy_writer, mut opened) = copy.unlock(&factors, &[group])?;
        let checked = opened[0].check_all(&copy, |_| {})?;
        assert_eq!(
            (checked.issues, checked.records, checked.revisions),
            (0, count, count + edits)
        );
        assert_eq!(opened[0].history(&copy, id)?, versions[..edits]);
        assert_eq!(opened[0].current(&copy, id)?, versions[edits]);
        for (n, &v) in versions.iter().enumerate() {
            let login = opened[0].read_version(&copy, id, v)?;
            assert_eq!(login.value(field)?, format!("{n:024}").as_bytes());
        }
        println!(
            "{name} copy. Projected and saved {bytes} bytes. All {} versions verified.",
            checked.revisions
        );

        if ancestry.is_some() {
            let (signer, mut offline) = initial.unlock(&factors, &[group])?;
            let mut login = offline[0].read(&initial, id)?;
            login.set_value(field, b"separate offline edit")?;
            let other = offline[0].put(&initial, &signer, &login)?;
            initial.save(&mut offline[0], &signer)?;
            // The peer carries only its tip. The new package must supply the shared base.
            let tip = Memory::default();
            let pin = initial.copy_to(&tip, &factors)?;
            let peer = OwnedVault::open(&tip, owner, vault, pin)?;
            let merged = copy.merge_saved(&factors, base, &peer)?;
            let mut choices = vec![versions[edits], other];
            choices.sort_unstable();
            let reopened = OwnedVault::open(&dest, owner, vault, merged.checkpoint)?;
            let (_, groups) = reopened.unlock(&factors, &[group])?;
            assert_eq!(groups[0].current(&reopened, id), Err(CONFLICT));
            assert_eq!(groups[0].conflicts(&reopened)?[0].revisions, choices);
            println!("The replica kept both competing edits after merge and reopen.");
        } else {
            opened[0].restore(&copy, &copy_writer, id, versions[edits], version)?;
            copy.save(&mut opened[0], &copy_writer)?;
            assert_eq!(opened[0].read(&copy, id)?.value(field)?, &[b'0'; 24]);
        }
        assert_eq!(fs::read(&source_path).unwrap(), original);
    }
    Ok(())
}

fn main() -> Result<()> {
    run(1000, 16)
}

#[test]
fn reduced_copies_retain_edits_and_honor_the_ancestry_choice() -> Result<()> {
    run(8, 4)
}
