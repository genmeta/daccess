use sea_orm::{ConnectionTrait, DatabaseBackend, DbErr, Statement, TransactionTrait};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

use crate::{
    AccessService, ContactStatus, Effect, Method, SubjectId, Visitor,
    pagination::{Page, Pagination},
    policy::database_api,
};

pub type RequestedAccess = BTreeMap<String, Vec<Method>>;
pub type GrantedAccess = BTreeMap<String, GrantedMethods>;

#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct GrantedMethods {
    #[serde(default)]
    pub allow: Vec<Method>,
    #[serde(default)]
    pub review: Vec<Method>,
    #[serde(default)]
    pub deny: Vec<Method>,
}

impl GrantedMethods {
    fn contains(&self, method: &Method) -> bool {
        self.allow.contains(method) || self.review.contains(method) || self.deny.contains(method)
    }

    fn push(&mut self, effect: Effect, method: Method) {
        match effect {
            Effect::Allow => self.allow.push(method),
            Effect::Review => self.review.push(method),
            Effect::Deny => self.deny.push(method),
        }
    }

    fn effect_methods(&self) -> [(Effect, &[Method]); 3] {
        [
            (Effect::Allow, &self.allow),
            (Effect::Review, &self.review),
            (Effect::Deny, &self.deny),
        ]
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NewContact {
    pub name: String,
    pub subject_id: SubjectId,
    pub class: String,
    pub description: String,
    pub requested_access: RequestedAccess,
    pub offers: GrantedAccess,
    pub created_at: i64,
    pub updated_at: i64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ContactPatch {
    LocalUpdate {
        status: Option<ContactStatus>,
        alias: Option<String>,
    },
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ContactRecord {
    pub name: String,
    pub subject_id: SubjectId,
    pub alias: Option<String>,
    pub class: String,
    pub description: String,
    pub status: i32,
    pub created_at: i64,
    pub updated_at: i64,
    pub requested_access: RequestedAccess,
    pub granted_access: GrantedAccess,
    pub offers: GrantedAccess,
}

fn normalize_requested_access(access: &RequestedAccess) -> Result<RequestedAccess, DbErr> {
    let mut normalized = RequestedAccess::new();
    for (api, source) in access {
        if !api.starts_with('/') {
            return Err(DbErr::Type(format!("invalid access API {api:?}")));
        }
        let api = database_api(api);
        let methods = normalized.entry(api.clone()).or_default();
        for method in source {
            if methods.contains(method) {
                return Err(DbErr::Type(format!(
                    "duplicate requested access {} {api:?}",
                    method.to_string()
                )));
            }
            methods.push(method.clone());
        }
    }
    Ok(normalized)
}

fn normalize_granted_access(access: &GrantedAccess) -> Result<GrantedAccess, DbErr> {
    let mut normalized = GrantedAccess::new();
    for (api, source) in access {
        if !api.starts_with('/') {
            return Err(DbErr::Type(format!("invalid access API {api:?}")));
        }
        let api = database_api(api);
        let methods = normalized.entry(api.clone()).or_default();
        for (effect, source) in source.effect_methods() {
            for method in source {
                if methods.contains(method) {
                    return Err(DbErr::Type(format!(
                        "duplicate granted access {} {api:?}",
                        method.to_string()
                    )));
                }
                methods.push(effect, method.clone());
            }
        }
    }
    Ok(normalized)
}

fn encode_requested_access(access: &RequestedAccess) -> Result<String, DbErr> {
    serde_json::to_string(&normalize_requested_access(access)?)
        .map_err(|error| DbErr::Type(error.to_string()))
}

fn encode_granted_access(access: &GrantedAccess) -> Result<String, DbErr> {
    serde_json::to_string(&normalize_granted_access(access)?)
        .map_err(|error| DbErr::Type(error.to_string()))
}

fn decode_requested_access(value: String) -> Result<RequestedAccess, DbErr> {
    let access = serde_json::from_str(&value).map_err(|error| DbErr::Type(error.to_string()))?;
    normalize_requested_access(&access)
}

fn decode_granted_access(value: String) -> Result<GrantedAccess, DbErr> {
    let access = serde_json::from_str(&value).map_err(|error| DbErr::Type(error.to_string()))?;
    normalize_granted_access(&access)
}

fn normalized_name(raw: &str) -> Result<String, crate::api::ApiError> {
    let raw = raw.trim().to_ascii_lowercase();
    let name = raw
        .strip_suffix('~')
        .map_or_else(|| raw.clone(), |short| format!("{short}.dhttp.net"));
    if name.is_empty()
        || name.len() > 253
        || !name.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || c == b'-')
        })
    {
        return Err(crate::api::bad_request("invalid contact name"));
    }
    Ok(name)
}

pub(super) fn contact_subject_id_text(subject_id: &SubjectId) -> String {
    match std::str::from_utf8(subject_id.as_bytes()) {
        Ok(text) if !text.chars().any(char::is_control) => text.to_owned(),
        _ => {
            let hex = subject_id
                .as_bytes()
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>();
            format!("hex:{hex}")
        }
    }
}

const CONTACT_FIELDS: &str =
    "name,subject_id,alias,class,description,offers,requests,status,created_at,updated_at";

async fn contact_row(
    db: &impl ConnectionTrait,
    name: &str,
) -> Result<Option<sea_orm::QueryResult>, DbErr> {
    db.query_one_raw(Statement::from_sql_and_values(
        DatabaseBackend::Sqlite,
        format!("SELECT {CONTACT_FIELDS} FROM contacts WHERE name=? AND status<>6"),
        [name.into()],
    ))
    .await
}

fn decode_contact(row: &sea_orm::QueryResult) -> Result<ContactRecord, DbErr> {
    let name: String = row.try_get("", "name")?;
    let subject_id = SubjectId::new(row.try_get::<Vec<u8>>("", "subject_id")?)
        .map_err(|_| DbErr::Type("invalid contact subject".into()))?;
    Ok(ContactRecord {
        name,
        subject_id,
        alias: row.try_get("", "alias")?,
        class: row
            .try_get::<Option<String>>("", "class")?
            .unwrap_or_default(),
        description: row.try_get("", "description")?,
        status: row.try_get("", "status")?,
        created_at: row.try_get("", "created_at")?,
        updated_at: row.try_get("", "updated_at")?,
        requested_access: decode_requested_access(row.try_get("", "requests")?)?,
        offers: decode_granted_access(row.try_get("", "offers")?)?,
        granted_access: GrantedAccess::new(),
    })
}

pub(super) async fn upsert_contact_rule(
    db: &impl ConnectionTrait,
    visitor: &str,
    method: &Method,
    path: &str,
    effect: Effect,
    subject: Option<&SubjectId>,
) -> Result<(), DbErr> {
    let subject = subject.map(|subject| subject.as_bytes().to_vec());
    db.execute_raw(Statement::from_sql_and_values(DatabaseBackend::Sqlite,
        "INSERT INTO access_rules(grantee,method,api,effect,grantee_subject,created_at,updated_at)
         VALUES(?1,?2,?3,?4,coalesce(?5,(SELECT subject_id FROM contacts WHERE name=?1)),unixepoch(),unixepoch())
         ON CONFLICT(grantee,method,api) DO UPDATE SET effect=excluded.effect,
             grantee_subject=excluded.grantee_subject,updated_at=excluded.updated_at",
        [visitor.into(),method.to_string().into(),database_api(path).into(),effect.as_str().into(),subject.into()])).await?;
    Ok(())
}

async fn granted_access(
    db: &impl ConnectionTrait,
    name: &str,
    subject: &SubjectId,
) -> Result<GrantedAccess, DbErr> {
    let mut output = GrantedAccess::new();
    for row in db
        .query_all_raw(Statement::from_sql_and_values(
            DatabaseBackend::Sqlite,
            "SELECT api,method,effect FROM access_rules WHERE grantee=?
         AND (grantee_subject IS NULL OR grantee_subject=?) ORDER BY api,method",
            [name.into(), subject.as_bytes().to_vec().into()],
        ))
        .await?
    {
        let path: String = row.try_get("", "api")?;
        let method: String = row.try_get("", "method")?;
        let effect: String = row.try_get("", "effect")?;
        output
            .entry(path)
            .or_default()
            .push(effect.parse()?, method.parse()?);
    }
    Ok(output)
}

impl AccessService {
    pub async fn find_contact_by_name(&self, name: &str) -> Result<ContactRecord, DbErr> {
        let row = contact_row(&self.db, name)
            .await?
            .ok_or_else(|| DbErr::RecordNotFound("contact not found".into()))?;
        let mut contact = decode_contact(&row)?;
        if contact.status == ContactStatus::Active as i32 {
            contact.granted_access = granted_access(&self.db, name, &contact.subject_id).await?;
        }
        Ok(contact)
    }

    /// Record the authenticated peer and return the current relationship.
    pub async fn create_contact(&self, contact: NewContact) -> Result<(), DbErr> {
        self.record_outbound_contact(contact).await
    }

    pub async fn record_outbound_contact(&self, contact: NewContact) -> Result<(), DbErr> {
        self.save_contact(contact, ContactStatus::Pending, &[])
            .await
    }

    pub async fn confirm_contact(
        &self,
        contact: NewContact,
        rules: &[(Method, String)],
    ) -> Result<(), DbErr> {
        self.save_contact(contact, ContactStatus::Active, rules)
            .await
    }

    async fn save_contact(
        &self,
        contact: NewContact,
        status: ContactStatus,
        rules: &[(Method, String)],
    ) -> Result<(), DbErr> {
        if contact.name == self.owner_name
            || normalized_name(&contact.name).map_err(|(_, error)| DbErr::Type(error))?
                != contact.name
            || contact.description.chars().count() > 80
            || contact.description.chars().any(char::is_control)
        {
            return Err(DbErr::Type("invalid contact".into()));
        }
        let requests = encode_requested_access(&contact.requested_access)?;
        let offers = encode_granted_access(&contact.offers)?;
        let mut policies = self.policies.write().await;
        let tx = self.db.begin().await?;
        let current = contact_row(&tx, &contact.name).await?;
        if let Some(current) = &current {
            if current.try_get::<Vec<u8>>("", "subject_id")? != contact.subject_id.as_bytes()
                || !matches!(current.try_get::<i32>("", "status")?, 0 | 2 | 7)
            {
                return Err(DbErr::RecordNotUpdated);
            }
        } else {
            tx.execute_raw(Statement::from_sql_and_values(DatabaseBackend::Sqlite,
                "INSERT INTO contacts(name,subject_id,class,description,status,requests,offers,created_at,updated_at)
                 VALUES(?,?,?,?,0,?,?,?,?)
                 ON CONFLICT(name) DO UPDATE SET subject_id=excluded.subject_id,class=excluded.class,
                    description=excluded.description,status=0,requests=excluded.requests,offers=excluded.offers,
                    created_at=excluded.created_at,updated_at=max(contacts.updated_at+1,excluded.updated_at)
                 WHERE contacts.status=6",
                [contact.name.as_str().into(),contact.subject_id.as_bytes().to_vec().into(),
                 contact.class.into(),contact.description.into(),requests.into(),offers.into(),
                 contact.created_at.into(),contact.updated_at.into()])).await?;
        }
        if status == ContactStatus::Active {
            let changed = tx
                .execute_raw(Statement::from_sql_and_values(
                    DatabaseBackend::Sqlite,
                    "UPDATE contacts SET status=2,updated_at=max(unixepoch(),updated_at+1)
                 WHERE name=? AND subject_id=? AND status=0",
                    [
                        contact.name.as_str().into(),
                        contact.subject_id.as_bytes().to_vec().into(),
                    ],
                ))
                .await?
                .rows_affected();
            if changed == 1 {
                for (method, path) in rules {
                    upsert_contact_rule(
                        &tx,
                        &contact.name,
                        method,
                        path,
                        Effect::Allow,
                        Some(&contact.subject_id),
                    )
                    .await?;
                }
            } else if current
                .as_ref()
                .and_then(|row| row.try_get::<i32>("", "status").ok())
                != Some(2)
            {
                return Err(DbErr::RecordNotUpdated);
            }
        }
        let next = Self::policies_from_db(&tx, &self.owner_name).await?;
        tx.commit().await?;
        *policies = next;
        self.contacts
            .write()
            .await
            .insert(contact.name, contact.subject_id);
        Ok(())
    }

    pub async fn decide_contact(
        &self,
        name: &str,
        subject: &SubjectId,
        status: ContactStatus,
        grants: &[(Method, String)],
    ) -> Result<(), DbErr> {
        if !matches!(status, ContactStatus::Active | ContactStatus::Denied)
            || (status != ContactStatus::Active && !grants.is_empty())
        {
            return Err(DbErr::Type("invalid contact decision".into()));
        }
        let mut policies = self.policies.write().await;
        let tx = self.db.begin().await?;
        let changed = tx
            .execute_raw(Statement::from_sql_and_values(
                DatabaseBackend::Sqlite,
                "UPDATE contacts SET status=?1,updated_at=max(unixepoch(),updated_at+1)
             WHERE name=?2 AND subject_id=?3 AND status=0",
                [
                    (status as i32).into(),
                    name.into(),
                    subject.as_bytes().to_vec().into(),
                ],
            ))
            .await?
            .rows_affected();
        if changed != 1 {
            let row = contact_row(&tx, name)
                .await?
                .ok_or_else(|| DbErr::RecordNotFound("contact not found".into()))?;
            if row.try_get::<Vec<u8>>("", "subject_id")? != subject.as_bytes()
                || row.try_get::<i32>("", "status")? != status as i32
            {
                return Err(DbErr::RecordNotUpdated);
            }
            if !grants.is_empty() {
                return Err(DbErr::RecordNotUpdated);
            }
            return Ok(());
        }
        for (method, path) in grants {
            upsert_contact_rule(&tx, name, method, path, Effect::Allow, Some(subject)).await?;
        }
        let next = Self::policies_from_db(&tx, &self.owner_name).await?;
        tx.commit().await?;
        *policies = next;
        Ok(())
    }

    pub async fn patch_contact(&self, name: &str, patch: ContactPatch) -> Result<(), DbErr> {
        let ContactPatch::LocalUpdate { status, alias } = patch;
        if let Some(status) = status {
            let current = self.find_contact_by_name(name).await?;
            if (status == ContactStatus::Blocked && matches!(current.status, 2 | 3))
                || (status == ContactStatus::Active
                    && current.status == ContactStatus::Blocked as i32)
            {
                let updated = self
                    .db
                    .execute_raw(Statement::from_sql_and_values(
                        DatabaseBackend::Sqlite,
                        "UPDATE contacts SET status=?1,updated_at=max(unixepoch(),updated_at+1)
                     WHERE name=?2 AND subject_id=?3 AND status=?4",
                        [
                            (status as i32).into(),
                            name.into(),
                            current.subject_id.as_bytes().to_vec().into(),
                            current.status.into(),
                        ],
                    ))
                    .await?
                    .rows_affected();
                if updated != 1 {
                    return Err(DbErr::RecordNotUpdated);
                }
            } else {
                self.decide_contact(name, &current.subject_id, status, &[])
                    .await?;
            }
        }
        if let Some(alias) = alias {
            if alias.chars().count() > 80 || alias.chars().any(char::is_control) {
                return Err(DbErr::Type("invalid alias".into()));
            }
            let changed=self.db.execute_raw(Statement::from_sql_and_values(DatabaseBackend::Sqlite,
                "UPDATE contacts SET alias=nullif(?1,''),updated_at=max(unixepoch(),updated_at+1)
                 WHERE name=?2 AND status<>6", [alias.into(),name.into()],
            )).await?.rows_affected();
            if changed == 0 {
                return Err(DbErr::RecordNotFound("contact not found".into()));
            }
        }
        Ok(())
    }

    pub async fn delete_contacts(&self, names: &[String]) -> Result<(), DbErr> {
        let mut policies = self.policies.write().await;
        let tx = self.db.begin().await?;
        for name in names {
            if name == &self.owner_name || name.contains("~#") {
                return Err(DbErr::Type("invalid contact deletion".into()));
            }
            let changed = tx
                .execute_raw(Statement::from_sql_and_values(
                    DatabaseBackend::Sqlite,
                    "UPDATE contacts SET status=6,updated_at=max(unixepoch(),updated_at+1)
                 WHERE name=? AND status<>6",
                    [name.as_str().into()],
                ))
                .await?
                .rows_affected();
            if changed == 0 {
                return Err(DbErr::RecordNotFound("contact not found".into()));
            }
            tx.execute_raw(Statement::from_sql_and_values(
                DatabaseBackend::Sqlite,
                "DELETE FROM access_rules WHERE grantee=?",
                [name.as_str().into()],
            ))
            .await?;
        }
        Self::validate_management_administrators(&tx, &self.owner_name).await?;
        let next = Self::policies_from_db(&tx, &self.owner_name).await?;
        tx.commit().await?;
        *policies = next;
        let mut subjects = self.contacts.write().await;
        for name in names {
            subjects.remove(name);
        }
        Ok(())
    }
}

fn contact_json(
    contact: ContactRecord,
    full: bool,
) -> Result<serde_json::Value, crate::api::ApiError> {
    let status = ContactStatus::try_from(contact.status)
        .map_err(|_| crate::api::internal("invalid contact status"))?;
    let mut value = serde_json::json!({"name":contact.name,"subject_id":contact_subject_id_text(&contact.subject_id),
        "status":status,"granted_access":contact.granted_access});
    if full {
        let fields = value.as_object_mut().unwrap();
        let detail = serde_json::json!({"alias":contact.alias,"class":contact.class,
            "description":contact.description,"created_at":contact.created_at,"updated_at":contact.updated_at,
            "requested_access":contact.requested_access,"offers":contact.offers});
        fields.extend(detail.as_object().unwrap().clone());
    }
    Ok(value)
}

#[derive(Deserialize)]
pub(crate) struct NameQuery {
    name: String,
}

pub(crate) async fn get(
    axum::extract::State(state): axum::extract::State<crate::api::ApiState>,
    axum::extract::Query(query): axum::extract::Query<NameQuery>,
    visitor: Option<axum::Extension<Visitor>>,
) -> Result<axum::Json<serde_json::Value>, crate::api::ApiError> {
    let name = normalized_name(&query.name)?;
    let visitor = visitor.ok_or((
        http::StatusCode::FORBIDDEN,
        "verified caller required".into(),
    ))?;
    let full = visitor.name() == state.service.owner_name;
    if !full && visitor.name() != name {
        return Err((
            http::StatusCode::FORBIDDEN,
            "contact details require management access".into(),
        ));
    }
    let contact = state
        .service
        .find_contact_by_name(&name)
        .await
        .map_err(crate::api::database)?;
    if !full && visitor.subject_id() != &contact.subject_id {
        return Err((
            http::StatusCode::FORBIDDEN,
            "contact subject changed".into(),
        ));
    }
    Ok(axum::Json(contact_json(contact, full)?))
}

pub(crate) async fn list(
    axum::extract::State(state): axum::extract::State<crate::api::ApiState>,
    axum::extract::Query(pagination): axum::extract::Query<Pagination>,
) -> Result<axum::Json<Page<Vec<serde_json::Value>>>, crate::api::ApiError> {
    let (offset, limit) = pagination.offset_limit()?;
    let rows = state
        .service
        .db
        .query_all_raw(Statement::from_sql_and_values(
            DatabaseBackend::Sqlite,
            format!(
                "SELECT {CONTACT_FIELDS},(SELECT count(*) FROM contacts WHERE status<>6) AS total
                 FROM contacts WHERE status<>6 ORDER BY updated_at DESC,name LIMIT ? OFFSET ?"
            ),
            [limit.into(), offset.into()],
        ))
        .await
        .map_err(crate::api::database)?;
    let total = rows
        .first()
        .map(|row| row.try_get::<i64>("", "total"))
        .transpose()
        .map_err(crate::api::database)?
        .unwrap_or(0);
    let items = rows
        .iter()
        .map(|row| contact_json(decode_contact(row).map_err(crate::api::database)?, true))
        .collect::<Result<Vec<_>, _>>()?;
    Ok(axum::Json(Page::new(items, total as u64, pagination)))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PatchBody {
    status: Option<ContactStatus>,
    alias: Option<String>,
}

pub(crate) async fn patch(
    axum::extract::State(state): axum::extract::State<crate::api::ApiState>,
    axum::extract::Query(query): axum::extract::Query<NameQuery>,
    axum::Json(body): axum::Json<PatchBody>,
) -> Result<http::StatusCode, crate::api::ApiError> {
    state
        .service
        .patch_contact(
            &normalized_name(&query.name)?,
            ContactPatch::LocalUpdate {
                status: body.status,
                alias: body.alias,
            },
        )
        .await
        .map_err(crate::api::database)?;
    Ok(http::StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct DeleteBody {
    names: Vec<String>,
}

pub(crate) async fn delete(
    axum::extract::State(state): axum::extract::State<crate::api::ApiState>,
    axum::Json(body): axum::Json<DeleteBody>,
) -> Result<http::StatusCode, crate::api::ApiError> {
    let mut names = body
        .names
        .iter()
        .map(|name| normalized_name(name))
        .collect::<Result<Vec<_>, _>>()?;
    names.sort_unstable();
    names.dedup();
    if names.is_empty() {
        return Err(crate::api::bad_request("names are required"));
    }
    state
        .service
        .delete_contacts(&names)
        .await
        .map_err(crate::api::database)?;
    Ok(http::StatusCode::NO_CONTENT)
}
