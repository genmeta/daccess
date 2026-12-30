//! A presentation snapshot for review and a trusted operation match for admission.
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};

use crate::{
    Effect, Error, Visitor,
    review::{ReviewContext, ReviewTarget},
};

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize, Deserialize)]
pub struct Operation {
    pub method: String,
    pub path: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct PermissionSet {
    pub package: String,
    pub version: String,
    pub key: String,
    pub title: serde_json::Value,
    pub endpoints: Vec<Operation>,
}

/// The host must supply the actual OpenAPI match, including static-path
/// precedence, from the release selected for this invocation.
pub struct PermissionMatch {
    pub package: String,
    pub set: Option<PermissionSet>,
    pub template: String,
}

/// The authorization identity of a group excludes labels and declaration order.
/// One canonical representation is used by storage, live reviews and the host.
#[derive(Serialize, Deserialize)]
struct Scope {
    version: String,
    key: String,
    endpoints: Vec<Operation>,
}

impl PermissionSet {
    fn scope(&self) -> Scope {
        let mut endpoints = self.endpoints.clone();
        endpoints.sort_unstable_by(|a, b| (&a.path, &a.method).cmp(&(&b.path, &b.method)));
        endpoints.dedup();
        Scope {
            version: self.version.clone(),
            key: self.key.clone(),
            endpoints,
        }
    }

    // The public confirmation binds the provider as well as its members.
    pub fn scope_key(&self) -> String {
        #[derive(Serialize)]
        struct BoundScope<'a> {
            package: &'a str,
            #[serde(flatten)]
            scope: Scope,
        }
        serde_json::to_string(&BoundScope {
            package: &self.package,
            scope: self.scope(),
        })
        .expect("permission scope only contains strings")
    }

    pub(crate) fn stored_scope(&self) -> String {
        serde_json::to_string(&self.scope()).expect("permission scope only contains strings")
    }
}

/// One immutable snapshot of the facts that cannot be reconstructed from
/// the request row. The title is presentation data and never part of a key.
#[derive(Serialize, Deserialize)]
struct Snapshot {
    #[serde(skip_serializing_if = "Option::is_none")]
    package: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    template: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    permission: Option<Scope>,
    #[serde(skip_serializing_if = "Option::is_none")]
    title: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    wire: Option<Operation>,
}

impl ReviewTarget {
    // Check the original route before deciding. Listing receipts only needs
    // the display data: a mismatched route must not hide unrelated requests.
    pub(crate) fn validate_binding(&self) -> Result<(), Error> {
        if let (Some(package), Some(template)) = (&self.context.package, &self.context.template) {
            validate_match(
                package,
                template,
                self.permission.as_ref(),
                &self.method,
                &self.api,
            )?;
        }
        Ok(())
    }

    pub(crate) fn snapshot(&self) -> Result<Option<String>, Error> {
        let context = &self.context;
        if context.package.is_none() && context.wire.is_none() {
            return Ok(None);
        }
        let snapshot = Snapshot {
            package: context.package.clone(),
            template: context
                .template
                .clone()
                .filter(|template| template != &self.api),
            permission: self.permission.as_ref().map(PermissionSet::scope),
            title: self.permission.as_ref().map(|set| set.title.clone()),
            wire: context.wire.clone(),
        };
        serde_json::to_string(&snapshot)
            .map(Some)
            .map_err(|e| Error::InvalidInput(e.to_string()))
    }
}

pub(crate) fn read_snapshot(
    row: &rusqlite::Row<'_>,
) -> rusqlite::Result<(ReviewContext, Option<PermissionSet>)> {
    let Some(text) = row.get::<_, Option<String>>("permission_snapshot")? else {
        return Ok((ReviewContext::default(), None));
    };
    let column = row.as_ref().column_index("permission_snapshot")?;
    let stored: Snapshot = serde_json::from_str(&text).map_err(|e| {
        rusqlite::Error::FromSqlConversionFailure(column, rusqlite::types::Type::Text, Box::new(e))
    })?;
    let template = match (&stored.package, stored.template) {
        (Some(_), None) => Some(row.get("api")?),
        (_, template) => template,
    };
    let permission = match (stored.permission, stored.title) {
        (Some(scope), Some(title)) => Some(PermissionSet {
            package: stored
                .package
                .clone()
                .ok_or(rusqlite::Error::InvalidQuery)?,
            version: scope.version,
            key: scope.key,
            title,
            endpoints: scope.endpoints,
        }),
        (None, None) => None,
        _ => return Err(rusqlite::Error::InvalidQuery),
    };
    Ok((
        ReviewContext {
            package: stored.package,
            template,
            wire: stored.wire,
        },
        permission,
    ))
}

fn validate_match(
    package: &str,
    template: &str,
    set: Option<&PermissionSet>,
    method: &str,
    api: &str,
) -> Result<(), Error> {
    let mut actual = api.split('/');
    let matches = template.split('/').all(|part| {
        actual.next().is_some_and(|value| {
            part == value || (part.starts_with('{') && part.ends_with('}') && !value.is_empty())
        })
    }) && actual.next().is_none();
    if !matches
        || package.trim().is_empty()
        || set.is_some_and(|set| {
            package != set.package
                || set.version.is_empty()
                || set.key.is_empty()
                || !match &set.title {
                    serde_json::Value::String(title) => !title.trim().is_empty(),
                    serde_json::Value::Object(labels) => {
                        !labels.is_empty()
                            && labels
                                .values()
                                .all(|label| label.as_str().is_some_and(|s| !s.trim().is_empty()))
                    }
                    _ => false,
                }
                || !set
                    .endpoints
                    .iter()
                    .any(|op| op.method == method && op.path == template)
        })
    {
        return Err(Error::Conflict(
            "permission does not contain the selected operation".into(),
        ));
    }
    Ok(())
}

impl PermissionMatch {
    pub(crate) fn effect(
        &self,
        db: &Connection,
        visitor: &Visitor,
        method: &str,
        api: &str,
    ) -> Result<Option<Effect>, Error> {
        validate_match(
            &self.package,
            &self.template,
            self.set.as_ref(),
            method,
            api,
        )?;
        operation_effect(db, visitor, &self.package, method, &self.template)
    }
}

pub(crate) fn operation_effect(
    db: &Connection,
    visitor: &Visitor,
    package: &str,
    method: &str,
    template: &str,
) -> Result<Option<Effect>, Error> {
    let found: Option<String> = db
        .query_row(
            "SELECT effect FROM access_rule WHERE grantee=?1 AND visitor_sid=?2
             AND scope='operation' AND package=?3 AND method=?4 AND api=?5",
            params![
                visitor.name(),
                visitor.subject_id().as_str(),
                package,
                method,
                template
            ],
            |row| row.get(0),
        )
        .optional()?;
    Ok(found.map(|s| s.parse()).transpose()?)
}
