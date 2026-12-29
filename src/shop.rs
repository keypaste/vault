//! The shared five-record synthetic fixture uses fresh identities on every creation.
use crate::crypto::{self, identifier};
use crate::model::*;
use crate::operations::{Edit, Target, edit, lookup, restore, review};
use crate::storage::encode;
use crate::{INVALID, Result};

fn field(label: &str, kind: &str, value: &str) -> Field {
    Field {
        id: identifier(),
        label: label.into(),
        kind: kind.into(),
        value: value.into(),
    }
}

fn record(title: &str, fields: Vec<Field>) -> Record {
    let current = Revision {
        id: identifier(),
        modified: 1768046400,
        title: title.into(),
        fields,
        attachments: vec![],
    };
    Record {
        id: identifier(),
        current,
        history: vec![],
        extras: vec![],
    }
}

fn extra(name: &str, data: &str) -> Extra {
    Extra {
        name: name.into(),
        data: data.as_bytes().into(),
    }
}

fn link(stage: &str, variable: &str, record: &Record) -> Binding {
    let field = &record.current.fields[0];
    Binding {
        stage: stage.into(),
        variable: variable.into(),
        owner: record.id.clone(),
        field_id: field.id.clone(),
        kind: field.kind.clone(),
    }
}

pub(crate) fn shop() -> Vault {
    let test = record(
        "Payments test",
        vec![
            field("Gateway token", "secret", "synthetic-shared-token"),
            field("Issuer", "text", "Example"),
        ],
    );
    let prod = record(
        "Payments production",
        vec![field(
            "Gateway token",
            "secret",
            "synthetic-production-token",
        )],
    );
    let db = record(
        "Orders database",
        vec![
            field("Host", "text", "orders.example.invalid"),
            field("Port", "text", "5432"),
            field("Database", "text", "shop"),
            field("Username", "text", "example"),
            field("Password", "secret", "synthetic-db-value"),
        ],
    );
    let mail = record("Development settings", vec![field("Sender", "text", "")]);
    let project = Project {
        id: identifier(),
        title: "Shop".into(),
        bindings: vec![
            link("dev", "PAYMENTS_KEY", &test),
            link("staging", "PAYMENTS_KEY", &test),
            link("prod", "PAYMENTS_KEY", &prod),
            link("prod", "DB_HOST", &db),
            link("dev", "MAIL_FROM", &mail),
        ],
        extras: vec![extra("org.example.project", "preserve these settings")],
    };
    let mut note = record(
        "Handover",
        vec![field("Body", "note", "Current note · versión B")],
    );
    let a = Blob {
        id: identifier(),
        data: [0, b'A', 10, 255].as_slice().into(),
    };
    let b = Blob {
        id: identifier(),
        data: [0, b'B', 10, 255].as_slice().into(),
    };
    note.current.attachments.push(Attachment {
        id: identifier(),
        name: "runbook.bin".into(),
        blob: b.id.clone(),
    });
    let mut prior = note.current.clone();
    prior.id = identifier();
    prior.fields[0].value = "Reviewed note · versión A".into();
    prior.attachments[0].blob = a.id.clone();
    note.history.push(prior);
    note.extras.push(extra("org.example.note", "keep me"));
    Vault {
        id: identifier(),
        required: vec![],
        records: vec![test, prod, db, mail, note],
        projects: vec![project],
        blobs: vec![a, b],
        extras: vec![extra("org.example.optional", "unknown to the other editor")],
    }
}

pub(crate) fn target(doc: &Vault, item: &Record) -> Target {
    Target {
        vault: doc.id.clone(),
        owner: item.id.clone(),
        current: item.current.id.clone(),
    }
}

pub(crate) fn demo() -> Result<()> {
    let mut doc: Vault = {
        let sealed = crypto::Writer::fresh(crypto::VAULT)?.seal(&encode(&shop())?)?;
        let (header, cipher) = sealed.bytes().split_at(crypto::HEADER);
        let reader = crypto::Reader::new(header.try_into().map_err(|_| INVALID)?, crypto::VAULT)?;
        serde_json::from_slice(&reader.open(cipher)?).map_err(|_| INVALID)?
    };
    validate(&doc)?;
    let project = doc.projects[0].id.clone();
    let field = lookup(&doc, &project, "dev", "PAYMENTS_KEY")?
        .field_id
        .to_owned();
    let prod = lookup(&doc, &project, "prod", "PAYMENTS_KEY")?
        .field_id
        .to_owned();
    let test = target(&doc, &doc.records[0]);
    edit(&mut doc, &test, &field, Edit::Rename("Sandbox token"))?;
    for stage in ["dev", "staging"] {
        let resolved = lookup(&doc, &project, stage, "PAYMENTS_KEY")?;
        if resolved.field_id != field || resolved.after != "Sandbox token" {
            return Err(INVALID);
        }
    }
    let test = target(&doc, &doc.records[0]);
    edit(
        &mut doc,
        &test,
        &field,
        Edit::Replace("different-synthetic-token"),
    )?;
    for stage in ["dev", "staging"] {
        if !matches!(
            lookup(&doc, &project, stage, "PAYMENTS_KEY"),
            Err("broken_field")
        ) {
            return Err(INVALID);
        }
    }
    if lookup(&doc, &project, "prod", "PAYMENTS_KEY")?.field_id != prod {
        return Err(INVALID);
    }
    let note = &doc.records[4];
    let ticket = review(&doc, target(&doc, note), &note.history[0].id)?;
    restore(&mut doc, &ticket)?;
    validate(&doc)?;
    let note = &doc.records[4];
    if note.current.fields != note.history[1].fields
        || note.current.attachments != note.history[1].attachments
    {
        return Err(INVALID);
    }
    Ok(())
}
