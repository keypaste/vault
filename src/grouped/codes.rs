//! Website recovery codes belong to the login ID across all its revisions.
//! The host must persist a confirmed use or an uncertain outcome before relying on the counts.

use std::collections::{BTreeSet, HashSet};

use crate::buffer::Buffer;

use crate::model::MAX_RECORDS;
use crate::{INVALID, LIMIT, Result, UNSUPPORTED, Vault, crypto, model, storage};

const MAX_PER_SET: usize = 256;
const MAX_CODE_BYTES: usize = 256;
const MAX_PER_BOOK: usize = 16_384;
const CONFLICT: &str = "code_conflict";

/// Only available codes can be revealed. Unknown means the site may have consumed the code.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CodeStatus {
    Available,
    Unknown,
    Used,
}

/// A stable code ID and its recorded status, without the website's value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CodeInfo<'a> {
    pub id: &'a str,
    pub status: CodeStatus,
}

/// Counts and IDs for the current set, in the order supplied by the website.
pub struct CodeSetInfo<'a> {
    pub id: &'a str,
    pub codes: Vec<CodeInfo<'a>>,
    pub available: usize,
    pub unknown: usize,
    pub used: usize,
}

// Distinguish copies of one recorded event from two devices reporting use of the same code.
#[derive(Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
enum State {
    Available,
    Unknown(String),
    Used(String),
}

impl State {
    fn status(&self) -> CodeStatus {
        match self {
            Self::Available => CodeStatus::Available,
            Self::Unknown(_) => CodeStatus::Unknown,
            Self::Used(_) => CodeStatus::Used,
        }
    }

    fn follows(&self, base: &Self) -> bool {
        self == base
            || matches!(
                (base, self),
                (Self::Available, _) | (Self::Unknown(_), Self::Used(_))
            )
    }
}

model::object! {
    struct Code {
        id: String,
        value: model::Binary,
        state: State,
    }
}

model::object! {
    struct Set {
        owner: String,
        id: String,
        #[serde(deserialize_with = "model::bounded::<MAX_PER_SET, _, _>")]
        codes: Vec<Code>,
    }
}

model::object! {
    #[derive(Default)]
    struct Data {
        #[serde(deserialize_with = "model::bounded::<MAX_RECORDS, _, _>")]
        sets: Vec<Set>,
    }
}

/// One current set per login in this group. Login edits and restores leave this book alone.
#[derive(Default, PartialEq, Eq)]
pub struct CodeBook {
    data: Data,
}

fn check_values<'a>(values: impl Iterator<Item = &'a [u8]>) -> Result<HashSet<&'a [u8]>> {
    let mut seen = HashSet::new();
    for value in values {
        if value.len() > MAX_CODE_BYTES {
            return Err(UNSUPPORTED);
        }
        model::check_name(std::str::from_utf8(value).map_err(|_| INVALID)?)?;
        if !seen.insert(value) {
            return Err(INVALID);
        }
    }
    if seen.is_empty() {
        return Err(INVALID);
    }
    Ok(seen)
}

fn register<'a>(ids: &mut HashSet<&'a str>, id: &'a str) -> Result<()> {
    model::check_id(id)?;
    ids.insert(id).then_some(()).ok_or(INVALID)
}

impl CodeBook {
    fn position(&self, owner: &str) -> std::result::Result<usize, usize> {
        self.data
            .sets
            .binary_search_by(|set| set.owner.as_str().cmp(owner))
    }

    fn set(&self, owner: &str) -> Result<&Set> {
        let index = self.position(owner).map_err(|_| "missing_code_set")?;
        Ok(&self.data.sets[index])
    }

    fn code_index(&self, owner: &str, set_id: &str, code_id: &str) -> Result<(usize, usize)> {
        let index = self.position(owner).map_err(|_| "missing_code_set")?;
        let set = &self.data.sets[index];
        if set.id != set_id {
            return Err("stale_code_set");
        }
        let code = set
            .codes
            .iter()
            .position(|code| code.id == code_id)
            .ok_or("stale_code")?;
        Ok((index, code))
    }

    /// Store the first set for a login. Supply 1 to 256 distinct values of at most 256 bytes each.
    /// Group validation checks that this login exists before the group is committed.
    pub fn issue(&mut self, owner: &str, codes: &[&str]) -> Result<String> {
        self.install(owner, None, codes)
    }

    /// Retire the expected set and install newly issued values with fresh IDs.
    /// Any overlap with the current set is rejected so a copied list cannot revive a used code.
    /// This check covers only the set being replaced. Older sets are discarded from this book.
    pub fn replace(&mut self, owner: &str, set_id: &str, codes: &[&str]) -> Result<String> {
        self.install(owner, Some(set_id), codes)
    }

    fn install(&mut self, owner: &str, expected: Option<&str>, codes: &[&str]) -> Result<String> {
        model::check_id(owner)?;
        if codes.len() > MAX_PER_SET {
            return Err(UNSUPPORTED);
        }
        let position = self.position(owner);
        match (position, expected) {
            (Ok(_), None) => return Err("code_set_exists"),
            (Err(_), Some(_)) => return Err("missing_code_set"),
            (Ok(i), Some(id)) if self.data.sets[i].id != id => return Err("stale_code_set"),
            (Err(_), None) if self.data.sets.len() >= MAX_RECORDS => {
                return Err(UNSUPPORTED);
            }
            _ => {}
        }
        let other_codes: usize = self
            .data
            .sets
            .iter()
            .filter(|set| set.owner != owner)
            .map(|set| set.codes.len())
            .sum();
        if other_codes + codes.len() > MAX_PER_BOOK {
            return Err(UNSUPPORTED);
        }
        let values = check_values(codes.iter().map(|value| value.as_bytes()))?;
        if let Ok(index) = position
            && self.data.sets[index]
                .codes
                .iter()
                .any(|code| values.contains(code.value.as_bytes()))
        {
            return Err(INVALID);
        }
        crypto::init()?;
        let id = crypto::identifier();
        let set = Set {
            owner: owner.to_owned(),
            id: id.clone(),
            codes: codes
                .iter()
                .map(|value| Code {
                    id: crypto::identifier(),
                    value: value.as_bytes().into(),
                    state: State::Available,
                })
                .collect(),
        };
        match position {
            Ok(index) => self.data.sets[index] = set,
            Err(index) => self.data.sets.insert(index, set),
        }
        Ok(id)
    }

    /// List IDs and counts without revealing any values.
    pub fn inspect(&self, owner: &str) -> Result<CodeSetInfo<'_>> {
        let set = self.set(owner)?;
        let mut info = CodeSetInfo {
            id: &set.id,
            codes: Vec::with_capacity(set.codes.len()),
            available: 0,
            used: 0,
            unknown: 0,
        };
        for code in &set.codes {
            let status = code.state.status();
            match status {
                CodeStatus::Available => info.available += 1,
                CodeStatus::Unknown => info.unknown += 1,
                CodeStatus::Used => info.used += 1,
            }
            info.codes.push(CodeInfo {
                id: &code.id,
                status,
            });
        }
        Ok(info)
    }

    /// Borrow one available value. Selection alone says nothing about whether the site accepted it.
    pub fn select(&self, owner: &str, set_id: &str, code_id: &str) -> Result<&str> {
        let (i, j) = self.code_index(owner, set_id, code_id)?;
        let code = &self.data.sets[i].codes[j];
        if code.state != State::Available {
            return Err("code_unavailable");
        }
        std::str::from_utf8(code.value.as_bytes()).map_err(|_| INVALID)
    }

    /// Record the site's acceptance, including later confirmation of an uncertain outcome.
    pub fn confirm_use(&mut self, owner: &str, set_id: &str, code_id: &str) -> Result<()> {
        let (i, j) = self.code_index(owner, set_id, code_id)?;
        let code = &mut self.data.sets[i].codes[j];
        if matches!(code.state, State::Used(_)) {
            return Err("code_unavailable");
        }
        code.state = State::Used(crypto::identifier());
        Ok(())
    }

    /// Suspend a code when the site's response is uncertain.
    pub fn mark_unknown(&mut self, owner: &str, set_id: &str, code_id: &str) -> Result<()> {
        let (i, j) = self.code_index(owner, set_id, code_id)?;
        let code = &mut self.data.sets[i].codes[j];
        if code.state != State::Available {
            return Err("code_unavailable");
        }
        code.state = State::Unknown(crypto::identifier());
        Ok(())
    }

    /// Suspend all remaining codes after restoring a snapshot whose usage may be out of date.
    pub fn mark_all_unknown(&mut self) {
        for set in &mut self.data.sets {
            for code in &mut set.codes {
                if code.state == State::Available {
                    code.state = State::Unknown(crypto::identifier());
                }
            }
        }
    }

    pub(super) fn encode(&self) -> Result<Buffer> {
        storage::encode(&self.data)
    }

    pub(super) fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > LIMIT {
            return Err(UNSUPPORTED);
        }
        crypto::init()?;
        let book = Self {
            data: serde_json::from_slice(bytes).map_err(|_| INVALID)?,
        };
        book.check()?;
        Ok(book)
    }

    fn check(&self) -> Result<()> {
        let sets = &self.data.sets;
        if sets.len() > MAX_RECORDS
            || sets.iter().map(|s| s.codes.len()).sum::<usize>() > MAX_PER_BOOK
        {
            return Err(UNSUPPORTED);
        }
        if sets.windows(2).any(|pair| pair[0].owner >= pair[1].owner) {
            return Err(INVALID);
        }
        let mut ids = HashSet::new();
        for set in sets {
            register(&mut ids, &set.owner)?;
            register(&mut ids, &set.id)?;
            if set.codes.len() > MAX_PER_SET {
                return Err(UNSUPPORTED);
            }
            check_values(set.codes.iter().map(|code| code.value.as_bytes()))?;
            for code in &set.codes {
                register(&mut ids, &code.id)?;
                if let State::Used(event) | State::Unknown(event) = &code.state {
                    register(&mut ids, event)?;
                }
            }
        }
        Ok(())
    }

    pub(super) fn validate(&self, vault: &Vault) -> Result<()> {
        self.check()?;
        if self.data.sets.is_empty() {
            return Ok(());
        }
        let records: HashSet<_> = vault
            .snapshot
            .vault
            .records
            .iter()
            .map(|r| r.id.as_str())
            .collect();
        if self
            .data
            .sets
            .iter()
            .any(|set| !records.contains(set.owner.as_str()))
        {
            return Err("missing_login");
        }
        Ok(())
    }

    pub(super) fn merge(base: &Self, left: &Self, right: &Self) -> Result<Self> {
        let owners: BTreeSet<_> = [base, left, right]
            .into_iter()
            .flat_map(|book| book.data.sets.iter().map(|s| s.owner.as_str()))
            .collect();
        let mut merged = Self::default();
        for owner in owners {
            let versions = [base, left, right].map(|book| book.set(owner).ok());
            let set = match versions {
                [Some(old), Some(a), Some(b)] if old.id == a.id && old.id == b.id => {
                    merge_codes(old, a, b)?
                }
                [Some(_), None, _] | [Some(_), _, None] => return Err(CONFLICT),
                [old, Some(a), b] if Some(a) == b || b == old => a.clone(),
                [old, a, Some(b)] if a == old => b.clone(),
                _ => return Err(CONFLICT),
            };
            merged.data.sets.push(set);
        }
        merged.check()?;
        Ok(merged)
    }
}

fn merge_codes(base: &Set, left: &Set, right: &Set) -> Result<Set> {
    if base.codes.len() != left.codes.len() || base.codes.len() != right.codes.len() {
        return Err(CONFLICT);
    }
    let mut result = base.clone();
    for ((old, a), b) in result.codes.iter_mut().zip(&left.codes).zip(&right.codes) {
        for tip in [a, b] {
            if tip.id != old.id || tip.value != old.value || !tip.state.follows(&old.state) {
                return Err(CONFLICT);
            }
        }
        if a.state == b.state || b.state == old.state {
            old.state = a.state.clone();
        } else if a.state == old.state {
            old.state = b.state.clone();
        } else {
            return Err(CONFLICT);
        }
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    const OWNER: &str = "1234567890abcdef1234567890abcdef";

    fn receipt(book: &CodeBook) -> Result<CodeBook> {
        CodeBook::decode(&book.encode()?)
    }

    #[test]
    fn only_confirmation_records_use_and_uncertainty_survives_reopening() -> Result<()> {
        let mut book = CodeBook::default();
        let set = book.issue(OWNER, &["one", "two", "three"])?;
        let codes = book.inspect(OWNER)?.codes;
        let [a, b, c] = [0, 1, 2].map(|i| codes[i].id.to_owned());
        assert_eq!(book.select(OWNER, &set, &a)?, "one");
        assert_eq!(book.inspect(OWNER)?.available, 3);
        book.confirm_use(OWNER, &set, &a)?;
        book.mark_unknown(OWNER, &set, &b)?;
        let mut saved = receipt(&book)?;
        let info = saved.inspect(OWNER)?;
        assert_eq!((info.available, info.used, info.unknown), (1, 1, 1));
        assert_eq!(info.codes[1].status, CodeStatus::Unknown);
        assert_eq!(saved.select(OWNER, &set, &c)?, "three");
        assert!(saved.select(OWNER, &set, &a).is_err());
        assert!(saved.select(OWNER, &set, &b).is_err());
        assert!(saved.confirm_use(OWNER, &set, &a).is_err());
        saved.mark_all_unknown();
        saved.confirm_use(OWNER, &set, &b)?;
        let info = saved.inspect(OWNER)?;
        assert_eq!((info.available, info.used, info.unknown), (0, 2, 1));
        assert!(saved.select(OWNER, &set, &c).is_err());
        Ok(())
    }

    #[test]
    fn invalid_replacements_leave_the_previous_set_intact_and_stale_ids_fail() -> Result<()> {
        let mut book = CodeBook::default();
        let first = book.issue(OWNER, &["first"])?;
        let old = book.inspect(OWNER)?.codes[0].id.to_owned();
        assert!(book.issue(OWNER, &["second"]).is_err());
        assert!(book.replace(OWNER, &old, &["second"]).is_err());
        for invalid in [&[][..], &[" "], &["duplicate", "duplicate"], &["first"]] {
            assert!(book.replace(OWNER, &first, invalid).is_err());
        }
        assert_eq!(
            book.replace(OWNER, &first, &[&"x".repeat(MAX_CODE_BYTES + 1)]),
            Err(UNSUPPORTED)
        );
        assert_eq!(
            book.replace(OWNER, &first, &["x"; MAX_PER_SET + 1]),
            Err(UNSUPPORTED)
        );
        assert_eq!(book.select(OWNER, &first, &old)?, "first");
        let second = book.replace(OWNER, &first, &["second"])?;
        let current = book.inspect(OWNER)?.codes[0].id.to_owned();
        assert!(book.confirm_use(OWNER, &first, &old).is_err());
        assert!(book.mark_unknown(OWNER, &second, &old).is_err());
        assert!(book.select(OWNER, &first, &current).is_err());
        assert_eq!(book.select(OWNER, &second, &current)?, "second");
        Ok(())
    }

    #[test]
    fn reconcile_independent_uses_but_reject_two_reports_for_one_code() -> Result<()> {
        let mut base = CodeBook::default();
        let set = base.issue(OWNER, &["one", "two"])?;
        let codes = base.inspect(OWNER)?.codes;
        let mut left = receipt(&base)?;
        let mut right = receipt(&base)?;
        left.confirm_use(OWNER, &set, codes[0].id)?;
        right.confirm_use(OWNER, &set, codes[1].id)?;
        let both = CodeBook::merge(&base, &left, &right)?;
        assert_eq!(both.inspect(OWNER)?.used, 2);
        assert_eq!(
            CodeBook::merge(&base, &left, &receipt(&left)?)?
                .inspect(OWNER)?
                .used,
            1
        );
        right.mark_unknown(OWNER, &set, codes[0].id)?;
        assert_eq!(CodeBook::merge(&base, &left, &right).err(), Some(CONFLICT));
        right.confirm_use(OWNER, &set, codes[0].id)?;
        assert_eq!(CodeBook::merge(&base, &left, &right).err(), Some(CONFLICT));
        assert!(CodeBook::merge(&both, &both, &left).is_err());
        Ok(())
    }

    #[test]
    fn an_offline_replacement_conflicts_with_another_replacement_or_use() -> Result<()> {
        let mut base = CodeBook::default();
        let set = base.issue(OWNER, &["old"])?;
        let mut left = receipt(&base)?;
        let mut right = receipt(&base)?;
        let fresh = left.replace(OWNER, &set, &["fresh"])?;
        assert_eq!(
            CodeBook::merge(&base, &left, &right)?.inspect(OWNER)?.id,
            fresh
        );
        right.confirm_use(OWNER, &set, base.inspect(OWNER)?.codes[0].id)?;
        assert_eq!(CodeBook::merge(&base, &left, &right).err(), Some(CONFLICT));
        right.replace(OWNER, &set, &["other"])?;
        assert_eq!(CodeBook::merge(&base, &left, &right).err(), Some(CONFLICT));
        Ok(())
    }

    #[test]
    fn reject_dangling_owners_and_malformed_saved_entries() -> Result<()> {
        let mut vault = Vault::new()?;
        let owner = vault.create_record("Synthetic login")?.owner;
        let mut book = CodeBook::default();
        book.issue(&owner, &["one", "two"])?;
        book.validate(&vault)?;
        assert!(book.validate(&Vault::new()?).is_err());
        let duplicate = book.data.sets[0].codes[0].id.clone();
        book.data.sets[0].codes[1].id = duplicate;
        assert!(receipt(&book).is_err());
        assert!(CodeBook::decode(br#"{"sets":[],"sets":[]}"#).is_err());
        assert!(CodeBook::decode(br#"{"sets":[],"unknown":true}"#).is_err());
        Ok(())
    }
}
