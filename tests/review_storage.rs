//! Only the operation rule has a lifetime independent of the review.
use std::collections::HashMap;

use access_control::{
    AccessService, Action, AuthResult, Headers, OnMiss, Operation, PermissionMatch, PermissionSet,
    ReviewId, ReviewStatus, SubjectId, Visitor, init_schema,
};
use rusqlite::Connection;

const ALICE: &str = "alice.example";
const PACKAGE: &str = "author.example/notes";

fn sid() -> SubjectId {
    SubjectId::parse(&"ab".repeat(32)).unwrap()
}

fn open(dir: &tempfile::TempDir) -> AccessService {
    AccessService::open(
        dir.path().join("acl"),
        "owner.example",
        SubjectId::parse(&"cd".repeat(32)).unwrap(),
        HashMap::from([(ALICE.to_owned(), sid())]),
    )
    .unwrap()
}

fn operation(package: &str, template: &str, grouped: bool) -> PermissionMatch {
    PermissionMatch {
        package: package.into(),
        template: template.into(),
        set: grouped.then(|| PermissionSet {
            package: package.into(),
            version: "1.0.0".into(),
            key: "read".into(),
            title: serde_json::json!({"en":"Read notes","zh-CN":"阅读"}),
            endpoints: ["/notes/list", "/notes/{id}"]
                .into_iter()
                .map(|path| Operation {
                    method: "GET".into(),
                    path: path.into(),
                })
                .collect(),
        }),
    }
}

async fn request(service: &AccessService, path: &str, matched: PermissionMatch) -> AuthResult {
    service
        .authorize(
            Headers {
                method: http::Method::GET,
                path: path.into(),
                fields: Default::default(),
            },
            &Visitor::new(ALICE, sid()),
            None,
            |_, _| Ok(OnMiss::Operation(matched)),
        )
        .await
        .unwrap()
}

#[tokio::test]
async fn two_tables_keep_the_selected_route_and_single_package_across_restarts() {
    let dir = tempfile::tempdir().unwrap();
    let service = open(&dir);
    let AuthResult::Reviewing(first) = request(
        &service,
        "/notes/list",
        operation(PACKAGE, "/notes/list", true),
    )
    .await
    else {
        panic!()
    };
    let AuthResult::Reviewing(second) = request(
        &service,
        "/notes/42",
        operation(PACKAGE, "/notes/{id}", true),
    )
    .await
    else {
        panic!()
    };
    drop(service);
    let db = Connection::open(dir.path().join("acl")).unwrap();
    assert_eq!(
        db.query_row(
            "SELECT count(*) FROM sqlite_schema WHERE type='table' AND name NOT LIKE 'sqlite_%'",
            [],
            |r| r.get::<_, i64>(0)
        )
        .unwrap(),
        2
    );
    for (id, expected) in [
        (first.id(), None),
        (second.id(), Some("/notes/{id}".to_owned())),
    ] {
        let snapshot: String = db
            .query_row(
                "SELECT permission_snapshot FROM access_review WHERE id=?1",
                [id],
                |row| row.get(0),
            )
            .unwrap();
        let stored: serde_json::Value = serde_json::from_str(&snapshot).unwrap();
        assert_eq!(stored["package"], PACKAGE);
        assert!(stored["permission"].get("package").is_none());
        assert_eq!(stored["template"].as_str(), expected.as_deref());
        assert!(stored.get("wire").is_none());
    }
    let service = open(&dir);
    let pending = service.list_pending_review_groups().await.unwrap();
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].request_count, 2);
    let set = pending[0].permission.as_ref().unwrap();
    assert_eq!(set.package, PACKAGE);
    assert_eq!(set.title["zh-CN"], "阅读");
    service
        .decide_with(
            ReviewId::Persistent(second.id()),
            Action::Allow,
            true,
            |_, t| Ok(t.permission() == Some(set)),
        )
        .await
        .unwrap();
    assert_eq!(
        service
            .review_status(first.id(), &Visitor::new(ALICE, sid()))
            .await
            .unwrap()
            .status,
        ReviewStatus::Allowed
    );
    assert!(matches!(
        request(
            &service,
            "/notes/43",
            operation(PACKAGE, "/notes/{id}", false)
        )
        .await,
        AuthResult::Allowed
    ));
}

#[tokio::test]
async fn ungrouped_once_requires_same_package_and_exact_resolved_template() {
    let dir = tempfile::tempdir().unwrap();
    let service = open(&dir);
    let path = "/notes/list";
    let AuthResult::Reviewing(id) = request(&service, path, operation(PACKAGE, path, false)).await
    else {
        panic!()
    };
    service
        .decide_with(
            ReviewId::Persistent(id.id()),
            Action::Allow,
            false,
            |_, _| Ok(true),
        )
        .await
        .unwrap();
    drop(service);
    let service = open(&dir);
    for other in [
        operation("other.example/notes", path, false),
        operation(PACKAGE, "/notes/{id}", false),
    ] {
        assert!(matches!(
            request(&service, path, other).await,
            AuthResult::Reviewing(_)
        ));
    }
    assert!(matches!(
        request(&service, path, operation(PACKAGE, path, false)).await,
        AuthResult::Allowed
    ));
    assert_eq!(
        service
            .review_status(id.id(), &Visitor::new(ALICE, sid()))
            .await
            .unwrap()
            .status,
        ReviewStatus::Consumed
    );
}

#[test]
fn published_review_upgrade_is_atomic_and_preserves_the_host_version() {
    let mut db = Connection::open_in_memory().unwrap();
    db.execute_batch(include_str!("fixtures/access/v1.sql"))
        .unwrap();
    db.execute_batch("PRAGMA user_version=6;
        INSERT INTO access_review(id,visitor,visitor_sid,method,api,stage,reason,created_at,updated_at,expired_after)
        VALUES(42,'alice.example',printf('%064x',1),'GET','/notes','pending','matched review rule: GET /notes **',1,2,4102444800);").unwrap();
    let tx = db.transaction().unwrap();
    init_schema(&tx).unwrap();
    tx.rollback().unwrap();
    assert!(
        db.prepare("SELECT permission_snapshot FROM access_review")
            .is_err()
    );
    for _ in 0..2 {
        init_schema(&db).unwrap();
        assert_eq!(
            db.pragma_query_value(None, "user_version", |r| r.get::<_, i64>(0))
                .unwrap(),
            6
        );
        assert!(db.prepare("SELECT id FROM access_review WHERE id=42 AND stage='pending' AND permission_snapshot IS NULL").unwrap().exists([]).unwrap());
    }
}

#[test]
fn one_rule_key_has_one_explicit_immutable_scope() {
    let db = Connection::open_in_memory().unwrap();
    init_schema(&db).unwrap();
    assert!(db.prepare("SELECT template FROM access_rule").is_err());
    assert!(
        db.prepare("SELECT permission_snapshot FROM access_review")
            .is_ok()
    );
    assert_eq!(
        db.query_row(
            "SELECT count(*) FROM pragma_table_info('access_rule')",
            [],
            |r| r.get::<_, u32>(0)
        )
        .unwrap(),
        9
    );
    assert_eq!(
        db.query_row(
            "SELECT count(*) FROM pragma_table_info('access_review')",
            [],
            |r| r.get::<_, u32>(0)
        )
        .unwrap(),
        16
    );
    db.execute("INSERT INTO access_rule(grantee,visitor_sid,method,package,api,effect,created_at,updated_at)
        VALUES(?1,?2,'GET',?3,'/notes','deny',1,1)",rusqlite::params![ALICE,sid().as_str(),PACKAGE]).unwrap();
    for invalid in [
        "INSERT OR REPLACE INTO access_rule(grantee,method,api,effect,created_at,updated_at) VALUES('alice.example','GET','/notes','allow',1,2)",
        "INSERT OR REPLACE INTO access_rule(rule_id,grantee,method,api,effect,created_at,updated_at) VALUES(1,'bob.example','GET','/other','allow',1,2)",
        "UPDATE access_rule SET api=NULL",
        "UPDATE access_rule SET package=NULL",
        "UPDATE access_rule SET visitor_sid=NULL",
        "UPDATE access_rule SET package=NULL,visitor_sid=NULL",
        "UPDATE access_rule SET package='other.example/notes'",
        "UPDATE access_rule SET visitor_sid=printf('%064x',9)",
        "UPDATE access_rule SET api='/changed'",
        "UPDATE access_rule SET effect='allow'",
        "UPDATE access_rule SET method='PUT'",
        "UPDATE access_rule SET grantee='bob.example'",
        "UPDATE access_rule SET grantee='**'",
        "UPDATE access_rule SET method='*'",
        "UPDATE access_rule SET effect='review'",
        "INSERT INTO access_rule(grantee,method,api,effect,created_at,updated_at) VALUES('alice.example','GET','/notes','allow',1,1)",
    ] {
        assert_eq!(
            db.execute(invalid, []).unwrap_err().sqlite_error_code(),
            Some(rusqlite::ErrorCode::ConstraintViolation),
            "{invalid}"
        );
    }
    assert!(
        db.prepare(
            "SELECT 1 FROM access_rule WHERE scope='operation' AND api='/notes' AND effect='deny'"
        )
        .unwrap()
        .exists([])
        .unwrap()
    );
    assert!(
        db.execute("UPDATE access_rule SET scope='path'", [])
            .is_err()
    );
    db.execute_batch(
        "INSERT INTO access_rule(grantee,method,api,effect,created_at,updated_at)
        VALUES('alice.example','GET','/other','allow',1,2);",
    )
    .unwrap();
    assert!(
        db.execute(
            "UPDATE OR REPLACE access_rule SET api='/notes' WHERE api='/other'",
            []
        )
        .is_err()
    );
    assert_eq!(
        db.query_row("SELECT count(*) FROM access_rule", [], |r| r
            .get::<_, u32>(0))
            .unwrap(),
        2
    );
    // v0.3.0's embedded loader does not check the host's user_version.
    assert!(
        db.prepare(
            "SELECT grantee,method,api,effect,created_at,updated_at FROM access_rule ORDER BY id"
        )
        .is_err()
    );
}

#[tokio::test]
async fn same_members_from_another_package_never_resolve_the_other_receipt() {
    let dir = tempfile::tempdir().unwrap();
    let service = open(&dir);
    let AuthResult::Reviewing(own) = request(
        &service,
        "/notes/list",
        operation(PACKAGE, "/notes/list", true),
    )
    .await
    else {
        panic!()
    };
    let AuthResult::Reviewing(other) = request(
        &service,
        "/notes/9",
        operation("other.example/notes", "/notes/{id}", true),
    )
    .await
    else {
        panic!()
    };
    assert_eq!(service.list_pending_review_groups().await.unwrap().len(), 2);
    service
        .decide_with(
            ReviewId::Persistent(own.id()),
            Action::Allow,
            true,
            |_, _| Ok(true),
        )
        .await
        .unwrap();
    let alice = Visitor::new(ALICE, sid());
    assert_eq!(
        service
            .review_status(other.id(), &alice)
            .await
            .unwrap()
            .status,
        ReviewStatus::Pending
    );
    let remaining = service.list_pending_review_groups().await.unwrap();
    assert_eq!(remaining.len(), 1);
    assert_eq!(
        remaining[0].permission.as_ref().unwrap().package,
        "other.example/notes"
    );
}

fn published() -> Connection {
    let db = Connection::open_in_memory().unwrap();
    db.pragma_update(None, "foreign_keys", true).unwrap();
    db.execute_batch(include_str!("fixtures/access/v1.sql"))
        .unwrap();
    db.execute_batch(
        "PRAGMA user_version=6;
        INSERT INTO access_rule VALUES(27,'**','GET','/a','review',1,2);",
    )
    .unwrap();
    db
}

#[test]
fn host_dependencies_survive_a_rejected_upgrade_even_if_outer_transaction_commits() {
    for parent in ["access_rule", "Access_Rule", "ACCESS_RULE"] {
        let mut db = published();
        db.execute_batch(&format!(
            "CREATE TABLE history(rule INTEGER REFERENCES {parent}(id) ON DELETE CASCADE);
                       INSERT INTO history VALUES (27)"
        ))
        .unwrap();
        let tx = db.transaction().unwrap();
        tx.execute_batch("CREATE TABLE unrelated(data); INSERT INTO unrelated VALUES (42);")
            .unwrap();
        assert!(init_schema(&tx).is_err());
        tx.commit().unwrap();
        assert_eq!(
            db.query_row(
                "SELECT count(*) FROM history JOIN access_rule ON id=rule WHERE rule=27",
                [],
                |r| r.get::<_, u32>(0)
            )
            .unwrap(),
            1
        );
        assert!(
            db.prepare("SELECT 1 FROM unrelated WHERE data=42")
                .unwrap()
                .exists([])
                .unwrap()
        );
        assert!(
            db.prepare("SELECT permission_snapshot FROM access_review")
                .is_err()
        );
        assert!(
            !db.prepare("PRAGMA foreign_key_check")
                .unwrap()
                .exists([])
                .unwrap()
        );
    }
}

#[test]
fn host_views_and_triggers_are_not_rewritten_or_lost() {
    for trigger in [false, true] {
        let db = published();
        db.execute_batch("CREATE TABLE history(rule INTEGER)")
            .unwrap();
        if trigger {
            db.execute_batch("CREATE TRIGGER host_change AFTER DELETE ON access_rule BEGIN INSERT INTO history VALUES(OLD.id); END;").unwrap();
        } else {
            db.execute_batch("CREATE VIEW host_rules AS SELECT id FROM Access_Rule")
                .unwrap();
        }
        assert!(init_schema(&db).is_err());
        if trigger {
            db.execute_batch("DELETE FROM access_rule WHERE id=27")
                .unwrap();
            assert!(
                db.prepare("SELECT 1 FROM history WHERE rule=27")
                    .unwrap()
                    .exists([])
                    .unwrap()
            );
        } else {
            assert!(
                db.prepare("SELECT 1 FROM host_rules WHERE id=27")
                    .unwrap()
                    .exists([])
                    .unwrap()
            );
        }
    }
}

#[test]
fn partial_and_experimental_schemas_are_rejected_without_repair_or_data_loss() {
    for sql in [
        "DROP INDEX idx_access_review_pending",
        "DROP INDEX idx_access_review_pending; CREATE INDEX idx_access_review_pending ON access_review(visitor)",
        "DROP TRIGGER trg_access_rule_no_all_with_named_insert",
        "ALTER TABLE access_review RENAME COLUMN expired_after TO wrong",
        "CREATE TABLE access_operation_rule(example); CREATE TABLE access_review_context(example)",
        "ALTER TABLE access_rule ADD COLUMN template TEXT",
    ] {
        let db = published();
        db.execute_batch(sql).unwrap();
        assert!(init_schema(&db).is_err(), "{sql}");
        assert!(
            db.prepare("SELECT 1 FROM access_rule WHERE id=27 AND effect='review'")
                .unwrap()
                .exists([])
                .unwrap()
        );
        assert!(
            db.prepare("SELECT permission_snapshot FROM access_review")
                .is_err()
        );
    }
    for sql in [
        "DROP INDEX idx_access_review_pending",
        "DROP TRIGGER trg_access_rule_binding",
    ] {
        let db = published();
        init_schema(&db).unwrap();
        db.execute_batch(sql).unwrap();
        assert!(init_schema(&db).is_err());
    }
}

#[test]
fn ddl_failure_rolls_back_in_place_renames_and_grant_changes() {
    let mut db = published();
    // Conflict at the very end of DDL, after the v1 data update.
    db.execute_batch("CREATE TABLE owner_events(id);
        CREATE TRIGGER trg_access_review_snapshot_insert AFTER INSERT ON owner_events BEGIN SELECT 1; END;
        INSERT INTO access_review(visitor,visitor_sid,method,api,stage,remember,reason,expired_after,created_at,updated_at)
        VALUES ('alice.example',printf('%064x',1),'GET','/a','allowed',0,'legacy',99,1,2);").unwrap();
    let tx = db.transaction().unwrap();
    let error = init_schema(&tx).unwrap_err();
    assert!(
        error
            .to_string()
            .contains("trg_access_review_snapshot_insert"),
        "{error}"
    );
    tx.commit().unwrap();
    assert!(
        db.prepare("SELECT 1 FROM access_rule WHERE id=27")
            .unwrap()
            .exists([])
            .unwrap()
    );
    assert!(
        db.prepare("SELECT 1 FROM access_review WHERE invalidated_at IS NULL")
            .unwrap()
            .exists([])
            .unwrap()
    );
    assert!(
        db.prepare("SELECT permission_snapshot FROM access_review")
            .is_err()
    );
}

#[tokio::test]
async fn invalid_snapshots_cannot_poison_the_review_inbox() {
    let db = published();
    init_schema(&db).unwrap();
    let insert="INSERT INTO access_review(visitor,visitor_sid,method,api,stage,reason,expired_after,created_at,updated_at,permission_snapshot)
       VALUES('alice.example',printf('%064x',1),'GET','/a','pending','friend_default',4102444800,1,1,?1)";
    for invalid in [
        "invalid",
        "{}",
        "[]",
        r#"{"package":"a","permission":{},"title":"Read"}"#,
        r#"{"package":"a","package":"b"}"#,
        r#"{"package":"a","template":"/other"}"#,
        r#"{"wire":{"method":"lower","path":"/a"}}"#,
        r#"{"package":"a","permission":{"key":"k","version":"1","endpoints":[{"method":"GET","path":"/a"}]},"title":{}}"#,
        r#"{"package":"a","permission":{"key":"k","version":"1","endpoints":[]},"title":"Read"}"#,
        r#"{"package":"a","permission":{"key":"k","version":"1","endpoints":[{"method":"GET","path":"/b"}]},"title":"Read"}"#,
        r#"{"package":"a","permission":{"key":"k","version":"1","endpoints":[{"method":"GET","path":"/a"}]},"title":17}"#,
        r#"{"wire":{"method":"POST"}}"#,
        r#"{"package":"","template":"/{id}"}"#,
        r#"{"template":"/{id}"}"#,
    ] {
        assert!(db.execute(insert, [invalid]).is_err(), "{invalid}");
    }
    db.execute(insert, [r#"{"package":"a"}"#]).unwrap();
    assert!(
        db.execute("UPDATE access_review SET permission_snapshot=NULL", [])
            .is_err()
    );
    let service =
        AccessService::from_connection(db, "owner.example", sid(), HashMap::new()).unwrap();
    assert_eq!(service.list_pending_reviews().await.unwrap().len(), 1);
}

#[tokio::test]
async fn a_mismatched_route_cannot_be_approved_or_hide_other_receipts() {
    let db = published();
    init_schema(&db).unwrap();
    db.execute(
        "INSERT INTO access_review(id,visitor,visitor_sid,method,api,stage,reason,expired_after,created_at,updated_at,permission_snapshot)
        VALUES (11,?1,?2,'GET','/notes/4','pending','friend_default',4102444800,1,1,?3),
               (12,?1,?2,'GET','/notes/5','pending','friend_default',4102444800,1,1,NULL)",
        rusqlite::params![ALICE,sid().as_str(),r#"{"package":"author.example/notes","template":"/other/{id}"}"#],
    ).unwrap();
    let service = AccessService::from_connection(
        db,
        "owner.example",
        sid(),
        HashMap::from([(ALICE.to_owned(), sid())]),
    )
    .unwrap();
    assert_eq!(service.list_pending_reviews().await.unwrap().len(), 2);
    assert!(matches!(
        service
            .decide_with(ReviewId::Persistent(11), Action::Allow, true, |_, _| Ok(
                true
            ))
            .await,
        Err(access_control::Error::Conflict(_))
    ));
    assert!(
        service
            .list_scoped_rules(Some(ALICE))
            .await
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        service
            .review_status(12, &Visitor::new(ALICE, sid()))
            .await
            .unwrap()
            .status,
        ReviewStatus::Pending
    );
}
