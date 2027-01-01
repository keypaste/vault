//! Walk the production sources even for platforms and features missing on this host.
mod source;

use serde_json::Value;
use source::Modules;
use std::{collections::BTreeSet, path::Path, process::Command};

// Earlier rows may use later rows. A dot denotes the code in the parent file itself.
fn layers(parent: &str) -> &'static [&'static str] {
    match parent {
        "vault" => &[".", "batch history index"],
        "vault_ffi" => &[".", "state"],
        "vault_base" => &[
            ".",
            "staging",
            "crypto data json platform zstd",
            "buffer",
            "contract",
        ],
        "vault_base/platform" => &[".", "unix windows"],
        "vault_v1" => &[
            ".",
            "batch history index recovery",
            "catalog",
            "vault",
            "inspect operations storage",
            "model",
        ],
        "vault_scoped" => &[".", "scoped", "store", "contract"],
        "vault_scoped/store" => &[".", "backup", "directory package log", "common"],
        "vault_scoped/store/log" => &[".", "journal", "tree", "bulk", "blocks"],
        "vault_scoped/store/package" => &["sequence", ".", "format"],
        "vault_scoped/scoped" => &[
            ".",
            "exchange",
            "owned session indexed",
            "rotation",
            "archive",
            "merge",
            "history reuse",
            "files",
            "group",
            "budget",
            "paged",
            "order wire",
            "catalog index record",
            "attachment local",
            "device publication version",
            "authority metadata sign",
            "envelope format search status",
        ],
        "vault_scoped/scoped/exchange" => &[".", "desktop", "import", "export", "report"],
        "vault_scoped/scoped/owned" => &["merge migration portable", "replica", "."],
        "vault_scoped/scoped/indexed" => &[
            "replica generation join",
            "audit changes",
            ".",
            "tree",
            "wire",
        ],
        "vault_scoped/scoped/merge" => &[".", "review"],
        "vault_scoped/scoped/group" => &["join publish", "edit load read", "."],
        "vault_scoped/scoped/paged" => &["write", "read", "codec", "writers", "."],
        "vault_scoped/scoped/wire" => &[".", "body catalog", "values"],
        "vault_scoped/scoped/wire/body" => &[".", "read write", "codes login"],
        "vault_scoped/scoped/version" => &["cbor", "."],
        _ => panic!("Classify the children of {parent}"),
    }
}

fn rank(parent: &str, name: &str) -> usize {
    layers(parent)
        .iter()
        .position(|row| row.split_whitespace().any(|n| n == name))
        .unwrap_or_else(|| panic!("Classify {parent}/{name}"))
}

fn downward(from: &str, to: &str) -> bool {
    if from.starts_with("vault_scoped/scoped/") && to.starts_with("vault_scoped/store") {
        return false;
    }
    let mut parent = String::new();
    let mut a = from.split('/');
    let mut b = to.split('/');
    loop {
        match (a.next(), b.next()) {
            (None, None) => return true,
            (Some(x), Some(y)) if x == y => {
                if !parent.is_empty() {
                    parent.push('/');
                }
                parent.push_str(x);
            }
            (x, y) => return rank(&parent, x.unwrap_or(".")) < rank(&parent, y.unwrap_or(".")),
        }
    }
}

#[test]
fn engines_depend_only_on_their_foundation() {
    let result = Command::new(env!("CARGO"))
        .args(["metadata", "--format-version", "1", "--no-deps", "--frozen"])
        .output()
        .unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let workspace: Value = serde_json::from_slice(&result.stdout).unwrap();
    let mut violations = BTreeSet::new();
    for package in workspace["packages"].as_array().unwrap() {
        let name = package["name"].as_str().unwrap();
        let expected = match name {
            "vault" => "vault-v1 vault-scoped vault-base",
            "vault-ffi" => "vault-base vault-scoped",
            "vault-v1" | "vault-scoped" => "vault-base",
            "vault-base" | "vault-architecture" => "",
            _ => panic!("Classify {name}"),
        };
        let deps = package["dependencies"].as_array().unwrap();
        let local: BTreeSet<_> = deps
            .iter()
            .filter(|d| !d["path"].is_null() && d["kind"] != "dev")
            .map(|d| d["name"].as_str().unwrap())
            .collect();
        assert_eq!(
            local,
            expected.split_whitespace().collect(),
            "Dependencies of {name}"
        );
        if name == "vault-architecture" {
            continue;
        }

        let root = name.replace('-', "_");
        let manifest = Path::new(package["manifest_path"].as_str().unwrap());
        let modules = Modules::parse(&root, &manifest.parent().unwrap().join("src"));
        for path in modules.names() {
            if let Some((parent, child)) = path.rsplit_once('/') {
                rank(parent, child);
            }
        }
        for (from, to) in modules.edges() {
            let ok = if to == "keypaste_cbor" {
                matches!(
                    from.strip_prefix("vault_scoped/scoped/"),
                    Some(
                        "version/cbor"
                            | "indexed/wire"
                            | "paged/codec"
                            | "wire/catalog"
                            | "wire/values"
                            | "wire/body"
                            | "wire/body/read"
                            | "wire/body/write"
                    )
                )
            } else {
                downward(from, to)
            };
            if !ok {
                violations.insert(format!("{from} -> {to}"));
            }
        }
    }
    assert!(
        violations.is_empty(),
        "Upward or sideways imports and calls:\n{}",
        violations.into_iter().collect::<Vec<_>>().join("\n")
    );
}
