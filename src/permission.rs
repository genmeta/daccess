//! A presentation snapshot for review and a trusted operation match for admission.
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};

use crate::{Effect, Error, Visitor};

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

impl PermissionSet {
    pub(crate) fn encode(&self) -> Result<String, Error> {
        serde_json::to_string(self).map_err(|e| Error::InvalidInput(e.to_string()))
    }

    pub(crate) fn read(row: &rusqlite::Row<'_>, col: usize) -> rusqlite::Result<Option<Self>> {
        row.get::<_, Option<String>>(col)?
            .map(|text| {
                serde_json::from_str(&text).map_err(|error| {
                    rusqlite::Error::FromSqlConversionFailure(
                        col,
                        rusqlite::types::Type::Text,
                        Box::new(error),
                    )
                })
            })
            .transpose()
    }
}

impl PermissionMatch {
    pub(crate) fn effect(
        &self,
        db: &Connection,
        visitor: &Visitor,
        method: &str,
        api: &str,
    ) -> Result<Option<Effect>, Error> {
        let mut actual = api.split('/');
        let matches = self.template.split('/').all(|part| {
            actual.next().is_some_and(|value| {
                part == value || (part.starts_with('{') && part.ends_with('}') && !value.is_empty())
            })
        }) && actual.next().is_none();
        if !matches
            || self.set.as_ref().is_some_and(|set| {
                self.package != set.package
                    || !set
                        .endpoints
                        .iter()
                        .any(|op| op.method == method && op.path == self.template)
            })
        {
            return Err(Error::Conflict(
                "permission does not contain the selected operation".into(),
            ));
        }
        let found: Option<String> = db
            .query_row(
                "SELECT effect FROM access_operation_rule WHERE grantee=?1 AND visitor_sid=?2
             AND package=?3 AND method=?4 AND api=?5",
                params![
                    visitor.name(),
                    visitor.subject_id().as_str(),
                    self.package,
                    method,
                    self.template
                ],
                |row| row.get(0),
            )
            .optional()?;
        Ok(found.map(|s| s.parse()).transpose()?)
    }
}
