//! Simulated host. Only the host can choose a job, grant access or see an unlocked group.
use serde::{Deserialize, Serialize};
use vault::{INVALID, Result, scoped::*};
use zeroize::Zeroizing;

pub(super) const DENIED: &str = "access_denied";

#[derive(Clone, Copy)]
pub(super) enum Caller {
    BuildAgent,
    Operator,
    Visitor,
}

enum Action {
    Run,
    Reveal,
}

#[derive(Clone, Copy, Serialize, Deserialize)]
pub(super) struct Approval {
    pub scope: Scope,
    pub environment: Reference,
    pub variable: Reference,
    pub login: Reference,
    pub revision: Id,
}

fn link(row: &mut Record, name: &str, target: Reference) -> Result<Reference> {
    let id = row.add_field(name, b"")?;
    let mut info = FieldInfo::new(FieldType::Reference);
    info.reference = Some(target);
    row.set_field_info(id, info)?;
    Ok(Reference {
        group: target.group,
        record: row.id(),
        field: Some(id),
    })
}

pub(super) fn seed(
    group: &mut Group,
    store: &dyn Store,
    writer: &SigningKey,
    password: &[u8],
) -> Result<Approval> {
    let scope = group.scope();
    let mut search = Search::new("Build registry");
    search.usernames.push("build@example.test".into());
    let mut account = Record::new(search)?;
    account.set_metadata(Metadata::new(ItemKind::Login))?;
    account.add_field("UserName", b"build@example.test")?;
    let field = account.add_field("Password", password)?;
    account.set_field_info(field, FieldInfo::new(FieldType::Secret))?;
    let login = Reference {
        group: scope.group,
        record: account.id(),
        field: Some(field),
    };
    let revision = group.put(store, writer, &account)?;

    let mut project = Record::new(Search::new("Shop"))?;
    project.set_metadata(Metadata::new(ItemKind::ProjectDefinition))?;
    let variable = link(&mut project, "Registry password", login)?;
    group.put(store, writer, &project)?;

    let mut stage = Record::new(Search::new("Staging"))?;
    let mut metadata = Metadata::new(ItemKind::Environment);
    metadata.project = Some(project.id());
    stage.set_metadata(metadata)?;
    let environment = link(&mut stage, "REGISTRY_PASSWORD", variable)?;
    group.put(store, writer, &stage)?;
    Ok(Approval {
        scope,
        environment,
        variable,
        login,
        revision,
    })
}

pub(super) struct Host<'a> {
    pub group: &'a Group,
    pub store: &'a dyn Store,
    pub approved: Approval,
    // The simulated job has a fixed destination and knows which invented value to accept.
    pub expected: &'a [u8],
}

impl Host<'_> {
    pub fn run(&self, caller: Caller) -> Result<()> {
        self.access(caller, Action::Run, |value| {
            (value == self.expected).then_some(()).ok_or("job_rejected")
        })?
    }

    pub fn reveal(&self, caller: Caller) -> Result<Zeroizing<Vec<u8>>> {
        self.access(caller, Action::Reveal, |value| {
            Zeroizing::new(value.to_vec())
        })
    }

    fn read(&self, target: Reference, kind: ItemKind) -> Result<Record> {
        let version = self.group.check_reference(self.store, target)?;
        let row = self
            .group
            .read_version(self.store, target.record, version)?;
        if row.metadata().kind != kind {
            return Err(DENIED);
        }
        Ok(row)
    }

    fn access<T>(
        &self,
        caller: Caller,
        action: Action,
        use_value: impl FnOnce(&[u8]) -> T,
    ) -> Result<T> {
        match (caller, action) {
            (Caller::BuildAgent, Action::Run) | (Caller::Operator, Action::Reveal) => {}
            _ => return Err(DENIED),
        }
        let approved = self.approved;
        if self.group.scope() != approved.scope {
            return Err(DENIED);
        }
        let stage = self.read(approved.environment, ItemKind::Environment)?;
        let selection = stage.field_info(approved.environment.field.ok_or(INVALID)?)?;
        if stage.metadata().project != Some(approved.variable.record)
            || selection.reference != Some(approved.variable)
        {
            return Err(DENIED);
        }
        let project = self.read(approved.variable, ItemKind::ProjectDefinition)?;
        let variable = project.field_info(approved.variable.field.ok_or(INVALID)?)?;
        if variable.reference != Some(approved.login) {
            return Err(DENIED);
        }
        let login = self.read(approved.login, ItemKind::Login)?;
        let field = approved.login.field.ok_or(INVALID)?;
        if login.field_info(field)?.kind != FieldType::Secret {
            return Err(DENIED);
        }
        self.group
            .with_value(self.store, login.id(), approved.revision, field, use_value)
    }
}
