//! The short form must recover every omitted value exactly.
use crate::scoped::{
    metadata::{FieldInfo, ItemKind, Metadata},
    record::{Contents, Field},
    search::Search,
};

pub(super) const SIMPLE: u64 = 0;
pub(super) const DETAILED: u64 = 1;
pub(super) const USERNAME: &str = "UserName";
pub(super) const PASSWORD: &str = "Password";

pub(super) struct Login<'a> {
    pub username: &'a str,
    pub user: &'a Field,
    pub password: &'a Field,
    pub tag: u64,
}

pub(super) fn fields(row: &Contents) -> Option<Login<'_>> {
    let Contents {
        id: _,
        search,
        metadata,
        fields,
        names,
        names_withheld,
        files,
    } = row;
    let Search {
        title: _,
        sites,
        usernames,
        tags,
        places,
    } = search;
    let [username] = usernames.as_slice() else {
        return None;
    };
    let [user, password] = fields.as_slice() else {
        return None;
    };
    if user.label != USERNAME
        || password.label != PASSWORD
        || user.value.as_bytes() != username.as_bytes()
        || !matches!(metadata.kind, ItemKind::Unclassified | ItemKind::Login)
        || !names.is_empty()
        || *names_withheld
        || !files.is_empty()
    {
        return None;
    }
    let plain = sites.is_empty()
        && tags.is_empty()
        && places.is_empty()
        && user.info == FieldInfo::default()
        && password.info == FieldInfo::default()
        && metadata == &Metadata::default();
    Some(Login {
        username,
        user,
        password,
        tag: if plain { SIMPLE } else { DETAILED },
    })
}
