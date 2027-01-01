//! Immutable path copying for a group. Only changed paths and bounded leaf metadata are opened.
use super::wire::{Children, Edge, LEVELS, Node, Path, route};
use crate::{
    contract::Store,
    scoped::{
        envelope::{GroupKey, Id},
        index::Entry,
        paged::{BLOCK, codec},
    },
};
use std::collections::BTreeMap;
use vault_base::{INVALID, LIMIT, Result, UNSUPPORTED};

pub(super) type Rows = BTreeMap<Id, Entry>;

pub(super) struct Tree<'a> {
    pub(super) store: &'a dyn Store,
    pub(super) key: &'a GroupKey,
}

impl Tree<'_> {
    pub(super) fn find(&self, mut edge: Option<Edge>, id: Id) -> Result<Option<Entry>> {
        let hash = route(id)?;
        let mut path = Path::default();
        while let Some(pointer) = edge {
            match Node::load(self.store, self.key, path, pointer)? {
                Node::Leaf(mut entries) => {
                    return Ok(entries
                        .binary_search_by_key(&id, |e| e.current.id())
                        .ok()
                        .map(|i| entries.swap_remove(i)));
                }
                Node::Branch(kids) => {
                    let digit = path.slot(hash)?;
                    edge = kids.get(&digit).copied();
                    path = path.child(digit)?;
                }
            }
        }
        Ok(None)
    }

    pub(super) fn replace(&self, base: Option<Edge>, changes: Rows) -> Result<Option<Edge>> {
        if changes.is_empty() {
            return Ok(base);
        }
        Ok(Some(self.rewrite(Path::default(), base, changes)?))
    }

    fn rewrite(&self, path: Path, base: Option<Edge>, mut rows: Rows) -> Result<Edge> {
        let node = base
            .map(|p| Node::load(self.store, self.key, path, p))
            .transpose()?;
        let mut children = match node {
            Some(Node::Branch(children)) => children,
            old => {
                if let Some(Node::Leaf(items)) = old {
                    for item in items {
                        rows.entry(item.current.id()).or_insert(item);
                    }
                }
                if path.depth >= LEVELS && rows.len() <= BLOCK {
                    let size = rows.values().try_fold(0_usize, |n, row| {
                        codec::row_cost(row).and_then(|s| n.checked_add(s).ok_or(UNSUPPORTED))
                    })?;
                    if size <= LIMIT - 64 {
                        return Node::Leaf(rows.into_values().collect())
                            .stage(self.store, self.key, path);
                    }
                    if rows.len() == 1 {
                        return Err(UNSUPPORTED);
                    }
                }
                Children::new()
            }
        };
        let mut buckets = BTreeMap::<u8, Rows>::new();
        for (id, row) in rows {
            let slot = path.slot(route(id)?)?;
            buckets.entry(slot).or_default().insert(id, row);
        }
        for (digit, changes) in buckets {
            let child = self.rewrite(path.child(digit)?, children.get(&digit).copied(), changes)?;
            children.insert(digit, child);
        }
        Node::Branch(children).stage(self.store, self.key, path)
    }

    fn walk(
        &self,
        path: Path,
        edge: Edge,
        visit: &mut impl FnMut(Vec<Entry>) -> Result<()>,
    ) -> Result<()> {
        match Node::load(self.store, self.key, path, edge)? {
            Node::Leaf(items) => visit(items),
            Node::Branch(children) => {
                for (slot, child) in children {
                    self.walk(path.child(slot)?, child, visit)?
                }
                Ok(())
            }
        }
    }

    pub(super) fn visit(
        &self,
        root: Option<Edge>,
        mut visit: impl FnMut(Vec<Entry>) -> Result<()>,
    ) -> Result<()> {
        if let Some(edge) = root {
            self.walk(Path::default(), edge, &mut visit)?
        }
        Ok(())
    }

    /// Report each inserted or changed row once. An unchanged edge includes its count and digest.
    pub(super) fn diff(
        &self,
        root: Option<Edge>,
        old: &Tree<'_>,
        base: Option<Edge>,
        mut visit: impl FnMut(Option<Entry>, Entry) -> Result<()>,
    ) -> Result<()> {
        match root {
            Some(edge) => self.difference(Path::default(), edge, old, base, &mut visit),
            None if base.is_none() => Ok(()),
            None => Err(INVALID),
        }
    }

    fn difference(
        &self,
        path: Path,
        edge: Edge,
        old: &Tree<'_>,
        base: Option<Edge>,
        visit: &mut impl FnMut(Option<Entry>, Entry) -> Result<()>,
    ) -> Result<()> {
        if Some(edge) == base {
            return Ok(());
        }
        if base.is_some_and(|prior| prior.rows > edge.rows) {
            return Err(INVALID);
        }
        let prior = base
            .map(|p| Node::load(old.store, old.key, path, p))
            .transpose()?;
        match prior {
            Some(Node::Branch(mut before)) => {
                let Node::Branch(children) = Node::load(self.store, self.key, path, edge)? else {
                    return Err(INVALID);
                };
                for (slot, next) in children {
                    self.difference(path.child(slot)?, next, old, before.remove(&slot), visit)?;
                }
                if !before.is_empty() {
                    return Err(INVALID);
                }
            }
            leaf => {
                let mut before = Rows::new();
                if let Some(Node::Leaf(entries)) = leaf {
                    for row in entries {
                        before.insert(row.current.id(), row);
                    }
                }
                // A split can move an entire old leaf below a new branch. IDs stay on their unique path.
                self.walk(path, edge, &mut |entries| {
                    for row in entries {
                        let previous = before.remove(&row.current.id());
                        if previous.as_ref() != Some(&row) {
                            visit(previous, row)?
                        }
                    }
                    Ok(())
                })?;
                if !before.is_empty() {
                    return Err(INVALID);
                }
            }
        }
        Ok(())
    }
}
