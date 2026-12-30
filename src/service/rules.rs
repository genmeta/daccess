//! Path rules, exact operation rules and their management view.
use super::*;

const DELETE_RULE: &str = "DELETE FROM access_rule WHERE grantee = ?1 AND method = ?2 AND api = ?3";
impl AccessService {
    pub async fn set_rule(
        &self,
        method: Method,
        api: &str,
        effect: Effect,
        grantee: Grantee,
    ) -> Result<(), Error> {
        self.set_scoped_rule(method, api, effect, grantee, None)
            .await
    }

    /// Only an approval can create an operation grant. A replay without a
    /// scope (published clients) may preserve an existing operation, never
    /// replace it with a path rule. An explicit change of scope conflicts.
    pub async fn set_scoped_rule(
        &self,
        method: Method,
        api: &str,
        effect: Effect,
        grantee: Grantee,
        scope: Option<RuleScope>,
    ) -> Result<(), Error> {
        let api = rule_api(api)?;
        let method = method_key(&method)?;
        let name = grantee_name(&grantee)?;
        self.change_rules(|tx| {
            let operation = tx
                .query_row(
                    "SELECT package,effect FROM access_rule
                 WHERE scope='operation' AND grantee=?1 AND method=?2 AND api=?3",
                    params![name, method, api],
                    |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?)),
                )
                .optional()?;
            match (operation, scope) {
                (Some((package, saved)), requested) => {
                    let same = match requested {
                        None => true,
                        Some(RuleScope::Operation { package: expected }) => expected == package,
                        Some(RuleScope::Path) => false,
                    };
                    return if same && saved == effect.as_str() {
                        Ok(())
                    } else {
                        Err(scope_conflict())
                    };
                }
                (None, Some(RuleScope::Operation { .. })) => {
                    return Err(Error::Conflict("operation grant no longer exists".into()));
                }
                (None, _) => {}
            }
            for conflict in grantee.conflicts() {
                tx.execute(DELETE_RULE, params![conflict.to_string(), method, api])?;
            }
            write_rule(tx, &name, method, api, effect)
        })
        .await
    }

    pub async fn remove_rule(
        &self,
        method: Method,
        api: &str,
        grantee: Grantee,
    ) -> Result<bool, Error> {
        let api = rule_api(api)?;
        let method = method_key(&method)?;
        let name = grantee_name(&grantee)?;
        self.change_rules(|tx| Ok(tx.execute(DELETE_RULE, params![name, method, api])? != 0))
            .await
    }

    pub async fn remove_rules_for_grantee(&self, grantee: &str) -> Result<u64, Error> {
        let selector = grantee.parse::<Grantee>()?;
        self.change_rules(|tx| {
            if let Grantee::One(name) = &selector {
                validate_name(name)?;
                tx.execute(INVALIDATE_GRANTS, params![now(), "*", "/", name])?;
            }
            Ok(tx.execute("DELETE FROM access_rule WHERE grantee=?1", [grantee])? as u64)
        })
        .await
    }

    pub async fn remove_rules_for_api(&self, api: &str) -> Result<u64, Error> {
        let api = rule_api(api)?;
        self.change_rules(
            |tx| Ok(tx.execute("DELETE FROM access_rule WHERE api=?1", [api])? as u64),
        )
        .await
    }

    /// Scope-aware management view. The original lists below return the
    /// path rules representable by the published RuleRecord API.
    pub async fn list_scoped_rules(&self, grantee: Option<&str>) -> Result<Vec<ScopedRule>, Error> {
        let conn = self.connection();
        let mut stmt = conn.prepare(
            "SELECT grantee,method,api,effect,created_at,updated_at,scope,package
             FROM access_rule WHERE ?1 IS NULL OR grantee=?1 ORDER BY grantee,method,api",
        )?;
        let mut rows = stmt.query([grantee])?;
        let mut rules = Vec::new();
        while let Some(row) = rows.next()? {
            let scope = match row.get_ref(6)?.as_str().map_err(rusqlite::Error::from)? {
                "path" => RuleScope::Path,
                "operation" => RuleScope::Operation {
                    package: row.get(7)?,
                },
                _ => return Err(Error::InvalidInput("unknown access rule scope".into())),
            };
            rules.push(ScopedRule {
                rule: read_rule(row)?,
                scope,
            });
        }
        Ok(rules)
    }

    pub async fn list_rules(&self) -> Result<Vec<RuleRecord>, Error> {
        direct_rules(&self.connection(), None, None)
    }

    pub async fn list_rules_for_grantee(&self, grantee: &str) -> Result<Vec<RuleRecord>, Error> {
        direct_rules(&self.connection(), Some(grantee), None)
    }

    pub async fn list_rules_for_api(&self, api: &str) -> Result<Vec<RuleRecord>, Error> {
        direct_rules(&self.connection(), None, Some(rule_api(api)?))
    }

    pub async fn reload_policies(&self) -> Result<(), Error> {
        self.change_rules(|_| Ok(())).await
    }
}

fn scope_conflict() -> Error {
    Error::Conflict("revoke the operation before creating a path rule".into())
}

fn read_rule(row: &Row<'_>) -> Result<RuleRecord, Error> {
    Ok(RuleRecord {
        grantee: row.get(0)?,
        method: row.get::<_, String>(1)?.parse()?,
        api: row.get(2)?,
        effect: row.get::<_, String>(3)?.parse()?,
        created_at: row.get(4)?,
        updated_at: row.get(5)?,
    })
}

fn direct_rules(
    conn: &Connection,
    grantee: Option<&str>,
    api: Option<&str>,
) -> Result<Vec<RuleRecord>, Error> {
    let mut statement = conn.prepare(
        "SELECT grantee,method,api,effect,created_at,updated_at FROM access_rule
         WHERE scope='path' AND (?1 IS NULL OR grantee=?1) AND (?2 IS NULL OR api=?2) ORDER BY rule_id",
    )?;
    let mut rows = statement.query(params![grantee, api])?;
    let mut rules = Vec::new();
    while let Some(row) = rows.next()? {
        rules.push(read_rule(row)?);
    }
    Ok(rules)
}

pub(super) fn write_rule(
    conn: &Connection,
    grantee: &str,
    method: &str,
    api: &str,
    effect: Effect,
) -> Result<(), Error> {
    let changed = conn.execute(
        "INSERT INTO access_rule (grantee, method, api, effect, created_at, updated_at)
         SELECT ?1, ?2, ?3, ?4, ?5, ?5
         WHERE NOT EXISTS (SELECT 1 FROM access_rule
             WHERE grantee=?1 AND method=?2 AND api=?3 AND scope='operation')
         ON CONFLICT (grantee, method, api) DO UPDATE SET effect = excluded.effect, updated_at = excluded.updated_at
         WHERE access_rule.scope='path'",
        params![grantee, method, api, effect.as_str(), now()],
    )?;
    if changed == 0 {
        return Err(scope_conflict());
    }
    Ok(())
}

pub(super) fn load_policies(conn: &Connection, owner_name: &str) -> Result<Policies, Error> {
    let mut policies = Policies::default();
    let owner = Grantee::One(owner_name.into());
    policies.insert(Method::Unspecified, "/", Effect::Allow, &owner);
    for rule in direct_rules(conn, None, None)? {
        // Retain historical group rules in storage. Authenticated names cannot match them.
        if rule.grantee.contains('@') {
            continue;
        }
        let owner_management = matches!(rule.api.as_str(), "/" | "/std" | "/std/acl")
            || rule.api.starts_with("/std/acl/");
        if owner_management && rule.grantee == owner_name && rule.effect != Effect::Allow {
            return Err(Error::Conflict(format!(
                "owner must retain allow access to {}",
                rule.api
            )));
        }
        policies.insert(rule.method, &rule.api, rule.effect, &rule.grantee.parse()?);
    }
    Ok(policies)
}
