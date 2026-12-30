//! One published baseline and one in-place upgrade. Embedded callers own
//! user_version; the standalone service owns it only for its own database.
use super::*;
use std::sync::OnceLock;

const VERSION: i64 = 2;
const BASE: &str = include_str!("../sql/schema.sql");
const UPGRADE: &str = include_str!("../sql/migrations/v2_permission_reviews.sql");

#[derive(Clone, Copy, PartialEq, Eq)]
enum Layout {
    Empty,
    Published,
    Current,
}

// Compare the actual table definitions (including keys, types and CHECKs),
// named indexes and triggers with the same DDL executed by this SQLite build.
// An index with the right name but the wrong predicate is not usable for UPSERT.
type Definitions = Vec<(String, String, String)>;
fn definitions(db: &Connection) -> Result<Definitions, Error> {
    let mut statement = db.prepare(
        "SELECT type,name,sql FROM main.sqlite_schema
         WHERE sql IS NOT NULL AND (tbl_name COLLATE NOCASE IN ('access_rule','access_review')
           OR name COLLATE NOCASE IN ('access_operation_rule','access_review_context','access_review_permission'))
         ORDER BY type,name",
    )?;
    let rows = statement.query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

fn layout(db: &Connection) -> Result<Layout, Error> {
    static EXPECTED: OnceLock<(Definitions, Definitions)> = OnceLock::new();
    if EXPECTED.get().is_none() {
        let reference = Connection::open_in_memory()?;
        reference.execute_batch(BASE)?;
        let published = definitions(&reference)?;
        reference.execute_batch(UPGRADE)?;
        let _ = EXPECTED.set((published, definitions(&reference)?));
    }
    let (published, current) = EXPECTED.get().expect("initialized above");
    let found = definitions(db)?;
    if found.is_empty() {
        Ok(Layout::Empty)
    } else if &found == published {
        Ok(Layout::Published)
    } else if &found == current {
        Ok(Layout::Current)
    } else {
        Err(Error::InvalidInput(
            "unsupported access database schema".into(),
        ))
    }
}

pub fn init_schema(conn: &Connection) -> Result<(), Error> {
    // A host may handle our error and still commit its enclosing transaction.
    conn.execute_batch("SAVEPOINT daccess_schema")?;
    if let Err(error) = layout(conn).and_then(|source| install(conn, source)) {
        conn.execute_batch("ROLLBACK TO daccess_schema; RELEASE daccess_schema")?;
        return Err(error);
    }
    conn.execute_batch("RELEASE daccess_schema")?;
    Ok(())
}

fn install(db: &Connection, source: Layout) -> Result<(), Error> {
    match source {
        Layout::Current => return Ok(()),
        Layout::Empty => db.execute_batch(BASE)?,
        Layout::Published => {
            // No table is dropped. Refuse dependent host objects rather than
            // silently changing the host's referenced names or view columns.
            if db.prepare(
                "SELECT 1 FROM main.sqlite_schema s, pragma_foreign_key_list(s.name) fk
                 WHERE s.type='table' AND fk.\"table\" COLLATE NOCASE='access_rule'
                 UNION ALL SELECT 1 FROM main.sqlite_schema
                 WHERE type IN ('view','trigger') AND tbl_name NOT IN ('access_rule','access_review')
                   AND (lower(sql||' ') GLOB '*[^a-z0-9_]access_rule[^a-z0-9_]*'
                     OR lower(sql||' ') GLOB '*[^a-z0-9_]access_review[^a-z0-9_]*')"
            )?.exists([])? {
                return Err(Error::InvalidInput("host object depends on the access schema".into()));
            }
        }
    }
    db.execute_batch(UPGRADE)?;
    if layout(db)? != Layout::Current {
        return Err(Error::InvalidInput(
            "access schema upgrade incomplete".into(),
        ));
    }
    Ok(())
}

pub(super) fn initialize_standalone(conn: &mut Connection) -> Result<(), Error> {
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let version: i64 = tx.pragma_query_value(None, "user_version", |row| row.get(0))?;
    let source = layout(&tx)?;
    match (version, source) {
        (VERSION, Layout::Current) => return Ok(()),
        (1, Layout::Published) => (),
        (0, Layout::Empty)
            if !tx
                .prepare("SELECT 1 FROM sqlite_schema WHERE name NOT LIKE 'sqlite_%'")?
                .exists([])? => {}
        (0, _) => {
            return Err(Error::InvalidInput(
                "unrecognized unversioned access database".into(),
            ));
        }
        _ => {
            return Err(Error::InvalidInput(format!(
                "unsupported access database version {version}"
            )));
        }
    }
    install(&tx, source)?;
    tx.pragma_update(None, "user_version", VERSION)?;
    tx.commit()?;
    Ok(())
}
