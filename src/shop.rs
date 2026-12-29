//! The shared five-record synthetic fixture uses fresh identities on every creation.
use crate::crypto::identifier;
use crate::model::*;
use crate::operations::Target;

pub(crate) const PASSWORD: &[u8] = b"public-test-only-vault-01";

fn field(label: &str, kind: Kind, value: &str) -> Field {
    Field {
        id: identifier(),
        label: label.into(),
        kind,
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
        kind: field.kind,
    }
}

pub(crate) fn shop() -> Vault {
    let test = record(
        "Payments test",
        vec![
            field("Gateway token", Kind::Secret, "synthetic-shared-token"),
            field("Issuer", Kind::Text, "Example"),
        ],
    );
    let prod = record(
        "Payments production",
        vec![field(
            "Gateway token",
            Kind::Secret,
            "synthetic-production-token",
        )],
    );
    let db = record(
        "Orders database",
        vec![
            field("Host", Kind::Text, "orders.example.invalid"),
            field("Port", Kind::Text, "5432"),
            field("Database", Kind::Text, "shop"),
            field("Username", Kind::Text, "example"),
            field("Password", Kind::Secret, "synthetic-db-value"),
        ],
    );
    let mail = record(
        "Development settings",
        vec![field("Sender", Kind::Text, "")],
    );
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
        vec![field("Body", Kind::Note, "Current note · versión B")],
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
