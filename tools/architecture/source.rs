//! Collect explicit paths and direct calls between inherent impl blocks on the same type.
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::Path,
};
use syn::{
    Attribute, Expr, Item, Meta, Stmt, Token, Type, UseTree,
    punctuated::Punctuated,
    visit::{self, Visit},
};

#[derive(Default)]
struct References {
    paths: BTreeSet<String>,
    receiver: Option<String>,
    methods: BTreeSet<String>,
    calls: BTreeSet<String>,
}

fn test_only(attrs: &[Attribute]) -> bool {
    fn requires_test(meta: &Meta) -> bool {
        match meta {
            Meta::Path(path) => path.is_ident("test"),
            Meta::List(list) if list.path.is_ident("all") => list
                .parse_args_with(Punctuated::<Meta, Token![,]>::parse_terminated)
                .is_ok_and(|args| args.iter().any(requires_test)),
            _ => false,
        }
    }
    attrs.iter().any(|a| {
        a.path().is_ident("test")
            || (a.path().is_ident("cfg") && a.parse_args::<Meta>().is_ok_and(|m| requires_test(&m)))
    })
}

impl References {
    fn import(&mut self, prefix: &str, part: &UseTree) {
        let leaf = match part {
            UseTree::Path(p) => return self.import(&format!("{prefix}{}/", p.ident), &p.tree),
            UseTree::Group(g) => return g.items.iter().for_each(|t| self.import(prefix, t)),
            UseTree::Rename(r) => r.ident.to_string(),
            UseTree::Name(n) => n.ident.to_string(),
            UseTree::Glob(_) => "*".into(),
        };
        self.paths.insert(format!("{prefix}{leaf}"));
    }

    fn call(&mut self, name: &syn::Ident) {
        if let Some(ty) = &self.receiver {
            self.calls.insert(format!("{ty}/{name}"));
        }
    }
}

impl<'a> Visit<'a> for References {
    // Modules are separate owners. Visibility names who may call, not who is called.
    fn visit_item_mod(&mut self, _: &'a syn::ItemMod) {}
    fn visit_visibility(&mut self, _: &'a syn::Visibility) {}

    fn visit_item_use(&mut self, item: &'a syn::ItemUse) {
        if !test_only(&item.attrs) {
            self.import("", &item.tree);
        }
    }

    fn visit_path(&mut self, path: &'a syn::Path) {
        if path.segments.len() > 1 {
            let parts: Vec<_> = path.segments.iter().map(|p| p.ident.to_string()).collect();
            if parts[0] == "Self" {
                self.call(&path.segments[1].ident);
            } else {
                self.calls.insert(parts[parts.len() - 2..].join("/"));
            }
            self.paths.insert(parts.join("/"));
        }
        visit::visit_path(self, path);
    }

    fn visit_item_impl(&mut self, item: &'a syn::ItemImpl) {
        if test_only(&item.attrs) {
            return;
        }
        if let Type::Path(ty) = &*item.self_ty {
            let name = ty.path.segments.last().unwrap().ident.to_string();
            if item.trait_.is_none() {
                for member in &item.items {
                    if let syn::ImplItem::Fn(f) = member
                        && !test_only(&f.attrs)
                    {
                        self.methods.insert(format!("{name}/{}", f.sig.ident));
                    }
                }
            }
            self.receiver = Some(name);
        }
        visit::visit_item_impl(self, item);
        self.receiver = None;
    }

    fn visit_expr_method_call(&mut self, expr: &'a syn::ExprMethodCall) {
        if let Expr::Path(p) = &*expr.receiver
            && p.path.is_ident("self")
        {
            self.call(&expr.method);
        }
        visit::visit_expr_method_call(self, expr);
    }

    fn visit_stmt(&mut self, stmt: &'a Stmt) {
        match stmt {
            Stmt::Local(x) if test_only(&x.attrs) => return,
            Stmt::Expr(Expr::Call(x), _) if test_only(&x.attrs) => return,
            Stmt::Expr(Expr::Block(x), _) if test_only(&x.attrs) => return,
            Stmt::Expr(Expr::MethodCall(x), _) if test_only(&x.attrs) => return,
            _ => {}
        }
        visit::visit_stmt(self, stmt);
    }
}

#[derive(Default)]
pub struct Modules(BTreeMap<String, References>);

impl Modules {
    pub fn parse(name: &str, dir: &Path) -> Self {
        let mut modules = Self::default();
        modules.collect(name, dir, &read(&dir.join("lib.rs")));
        modules
    }

    fn collect(&mut self, name: &str, dir: &Path, items: &[Item]) {
        let mut refs = References::default();
        for item in items {
            if matches!(
                name,
                "vault"
                    | "vault_base"
                    | "vault_v1"
                    | "vault_scoped"
                    | "vault_scoped/scoped"
                    | "vault_scoped/store"
            ) {
                assert!(
                    matches!(item, Item::Use(_) | Item::Mod(_)),
                    "Implementation in the {name} facade"
                );
            }
            match item {
                Item::Mod(m) if !test_only(&m.attrs) => {
                    let id = format!("{name}/{}", m.ident);
                    let subdir = dir.join(m.ident.to_string());
                    if let Some((_, nested)) = &m.content {
                        self.collect(&id, &subdir, nested);
                    } else {
                        assert!(
                            !m.attrs.iter().any(|a| a.path().is_ident("path")),
                            "Check source path of {id}"
                        );
                        let flat = subdir.with_extension("rs");
                        let file = if flat.exists() {
                            flat
                        } else {
                            subdir.join("mod.rs")
                        };
                        self.collect(&id, &subdir, &read(&file));
                    }
                }
                Item::Fn(f) if test_only(&f.attrs) => {}
                _ => refs.visit_item(item),
            }
        }
        assert!(
            self.0.insert(name.to_owned(), refs).is_none(),
            "Duplicate module {name}"
        );
    }

    pub fn names(&self) -> impl Iterator<Item = &str> {
        self.0.keys().map(String::as_str)
    }

    fn resolve<'a>(&'a self, owner: &'a str, path: &str) -> Option<&'a str> {
        let mut module = owner;
        let mut parts = path.split('/').peekable();
        if parts.peek() == Some(&"keypaste_cbor") {
            return Some("keypaste_cbor");
        }
        while let Some(next) = parts.peek() {
            module = match *next {
                "crate" => owner.split('/').next()?,
                "super" => module.rsplit_once('/')?.0,
                "self" => module,
                _ => break,
            };
            parts.next();
        }
        for part in parts {
            let Some((child, _)) = self.0.get_key_value(&format!("{module}/{part}")) else {
                break;
            };
            module = child;
        }
        (module != owner).then_some(module)
    }

    pub fn edges(&self) -> BTreeSet<(&str, &str)> {
        let mut methods = BTreeMap::<_, Vec<_>>::new();
        for (owner, refs) in &self.0 {
            for method in &refs.methods {
                methods.entry(method).or_default().push(owner.as_str());
            }
        }
        let mut edges = BTreeSet::new();
        for (owner, refs) in &self.0 {
            for path in &refs.paths {
                if let Some(target) = self.resolve(owner, path) {
                    edges.insert((owner.as_str(), target));
                }
            }
            for call in &refs.calls {
                for &target in methods.get(call).into_iter().flatten() {
                    if owner != target {
                        edges.insert((owner.as_str(), target));
                    }
                }
            }
        }
        edges
    }
}

fn read(file: &Path) -> Vec<Item> {
    let contents = fs::read_to_string(file).unwrap_or_else(|e| panic!("{}: {e}", file.display()));
    syn::parse_file(&contents)
        .unwrap_or_else(|e| panic!("{}: {e}", file.display()))
        .items
}

#[test]
fn paths_and_calls_identify_the_source_of_a_reverse_dependency() {
    let fixture = syn::parse_file(
        r#"
        mod scoped {
            mod paged {
                #[cfg(windows)]
                use crate::scoped::{budget::validate as inspect};
                #[cfg(all(test, windows))]
                fn only_in_tests() { crate::scoped::other::skip(); }
            }
            mod budget { pub(super) fn validate() {} }
            mod owned {
                struct Vault;
                impl Vault { fn read(&self) { self.copy(); } }
                mod portable {
                    use super::Vault;
                    impl Vault { pub(super) fn copy(&self) {} }
                }
            }
            mod group {
                struct Group;
                impl Group {
                    fn open() {
                        #[cfg(test)] { crate::interruption::hit("test"); }
                        crate::store::Directory::open();
                        Group::load();
                    }
                }
                mod load {
                    use super::Group;
                    impl Group { pub(super) fn load() {} }
                }
            }
        }
        mod store {}
    "#,
    )
    .unwrap();
    let mut sources = Modules::default();
    sources.collect("vault_scoped", Path::new("."), &fixture.items);
    let violations: BTreeSet<_> = sources
        .edges()
        .into_iter()
        .filter(|(from, to)| !super::downward(from, to))
        .collect();
    assert_eq!(
        violations,
        BTreeSet::from([
            ("vault_scoped/scoped/paged", "vault_scoped/scoped/budget"),
            (
                "vault_scoped/scoped/owned",
                "vault_scoped/scoped/owned/portable"
            ),
            ("vault_scoped/scoped/group", "vault_scoped/store"),
            (
                "vault_scoped/scoped/group",
                "vault_scoped/scoped/group/load"
            ),
        ])
    );
}
