use std::{
    collections::HashMap,
    future::Future,
    pin::Pin,
    task::{Context, Poll, Waker},
};

use access_control::{
    AccessService, Action, AuthResult, Effect, Error, Grantee, Headers, Method, ReviewKind,
    ReviewStatus, SubjectId, Visitor, init_schema,
};
use http::HeaderMap;
use rusqlite::Connection;

const OWNER: &str = "owner.example";
const ALICE: &str = "alice.example";
const RESOURCE: &str = "/std/comm/message";
const METHOD: Method = Method::Specified(http::Method::PUT);

fn visitor(name: &str, sid: u8) -> Visitor {
    Visitor::new(name, SubjectId::new([sid]).unwrap())
}

fn service() -> AccessService {
    AccessService::from_connection(
        Connection::open_in_memory().unwrap(),
        OWNER,
        SubjectId::new([1]).unwrap(),
        HashMap::new(),
    )
    .unwrap()
}

fn headers(path: &str) -> Headers {
    Headers {
        method: http::Method::PUT,
        path: path.into(),
        fields: HeaderMap::new(),
    }
}

fn waiting() -> Headers {
    let mut request = headers(RESOURCE);
    request
        .fields
        .insert("if-reviewed", "waiting".parse().unwrap());
    request
}

async fn review_rule(service: &AccessService) {
    service
        .set_rule(METHOD, RESOURCE, Effect::Review, Grantee::Named)
        .await
        .unwrap();
}

async fn pending(service: &AccessService, visitor: &Visitor) -> i64 {
    let AuthResult::Reviewing(review) = service
        .auth(headers(RESOURCE), Some(visitor))
        .await
        .unwrap()
    else {
        panic!("expected a persistent review");
    };
    review.id()
}

#[test]
fn subject_id_has_byte_limits_and_visitor_preserves_verified_identity() {
    for length in [1, 64] {
        let subject = SubjectId::new(vec![1; length]).unwrap();
        let visitor = Visitor::new(ALICE, subject.clone());
        assert_eq!(visitor.name(), ALICE);
        assert_eq!(visitor.subject_id(), &subject);
        assert_eq!(visitor.subject_id().as_bytes(), vec![1; length]);
    }
    for length in [0, 65] {
        let error = SubjectId::new(vec![1; length]).unwrap_err();
        assert_eq!(error.to_string(), "subject ID must contain 1 to 64 bytes");
    }
}

#[test]
fn schema_embeds_idempotently_and_enforces_both_selector_triggers() {
    let conn = Connection::open_in_memory().unwrap();
    conn.execute_batch("CREATE TABLE identity (id INTEGER PRIMARY KEY)")
        .unwrap();
    init_schema(&conn).unwrap();
    init_schema(&conn).unwrap();
    let mut statement = conn.prepare(
        "SELECT name FROM sqlite_schema WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name",
    ).unwrap();
    let tables: Vec<String> = statement
        .query_map([], |row| row.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    assert_eq!(tables, ["access_review", "access_rule", "identity"]);
    conn.execute_batch(
        "INSERT INTO access_rule VALUES (1, '**', 'GET', '/docs', 'allow', 1, 1);
         INSERT INTO access_rule VALUES (2, '?', 'GET', '/docs', 'deny', 1, 1);
         INSERT INTO access_rule VALUES (3, '*?', 'GET', '/', 'deny', 1, 1);",
    )
    .unwrap();
    assert!(
        conn.execute(
            "INSERT INTO access_rule VALUES (4, '*?', 'GET', '/docs', 'deny', 1, 1)",
            []
        )
        .is_err()
    );
    assert!(
        conn.execute(
            "INSERT INTO access_rule VALUES (4, '?', 'GET', '/', 'allow', 1, 1)",
            []
        )
        .is_err()
    );
    assert!(
        conn.execute("UPDATE access_rule SET api = '/docs' WHERE id = 3", [])
            .is_err()
    );
}

#[tokio::test]
async fn auth_validates_input_and_keeps_owners_administrative_binding() {
    let service = service();
    let owner = visitor(OWNER, 1);
    let alice = visitor(ALICE, 2);
    service.remove_subject(OWNER).await;
    assert!(matches!(
        service
            .auth(headers("/std/acl/review/2"), Some(&owner))
            .await,
        Ok(AuthResult::Allowed)
    ));
    assert!(matches!(
        service.auth(headers("/docs"), None).await,
        Ok(AuthResult::Denied)
    ));
    for path in ["/", "/std/acl/"] {
        assert!(matches!(
            service
                .set_rule(METHOD, path, Effect::Deny, Grantee::One(OWNER.into()))
                .await,
            Err(Error::Conflict(_))
        ));
    }
    assert!(matches!(
        service.auth(headers("docs"), Some(&alice)).await,
        Err(Error::InvalidInput(_))
    ));
    for invalid in ["", "**", "*?", "?"] {
        assert!(matches!(
            service
                .auth(headers("/docs"), Some(&visitor(invalid, 2)))
                .await,
            Err(Error::InvalidInput(_))
        ));
    }
    service
        .set_rule(METHOD, RESOURCE, Effect::Review, Grantee::All)
        .await
        .unwrap();
    assert!(matches!(
        service.auth(waiting(), None).await,
        Ok(AuthResult::Denied)
    ));
    assert!(service.list_pending_reviews().await.unwrap().is_empty());
    assert!(
        service
            .list_rules_for_grantee(OWNER)
            .await
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn owner_retains_access_to_acl_ancestors_and_subpaths() {
    let service = service();
    let owner = visitor(OWNER, 1);
    let grantee = Grantee::One(OWNER.into());
    for path in ["/", "/std", "/std/acl", "/std/acl/rule", "/std/acl/review/"] {
        for effect in [Effect::Deny, Effect::Review] {
            assert!(matches!(
                service
                    .set_rule(METHOD, path, effect, grantee.clone())
                    .await,
                Err(Error::Conflict(_))
            ));
        }
        assert!(matches!(
            service.auth(headers(path), Some(&owner)).await,
            Ok(AuthResult::Allowed)
        ));
    }
    assert!(
        service
            .list_rules_for_grantee(OWNER)
            .await
            .unwrap()
            .is_empty()
    );
    service
        .set_rule(METHOD, "/std/acl-other", Effect::Deny, grantee)
        .await
        .unwrap();
}

#[tokio::test]
async fn subject_change_requires_review_for_exact_rules_and_preserves_broad_access() {
    let service = service();
    let alice = visitor(ALICE, 2);
    let replacement = visitor(ALICE, 3);
    service.set_subject(ALICE, alice.subject_id().clone()).await;
    service
        .set_rule(METHOD, RESOURCE, Effect::Allow, Grantee::One(ALICE.into()))
        .await
        .unwrap();
    assert!(matches!(
        service.auth(headers(RESOURCE), Some(&alice)).await,
        Ok(AuthResult::Allowed)
    ));
    let id = pending(&service, &replacement).await;
    assert_eq!(
        service.list_pending_reviews().await.unwrap()[0].reason,
        "subject_id changed"
    );
    assert!(matches!(
        service.review_status(id, &alice).await,
        Err(Error::NotFound(_))
    ));
    assert!(matches!(
        service
            .decide_persistent_review(id, Action::Allow, true)
            .await,
        Err(Error::Conflict(_))
    ));
    assert_eq!(service.remove_rules_for_grantee(ALICE).await.unwrap(), 1);
    assert_eq!(service.remove_rules_for_grantee(ALICE).await.unwrap(), 0);
    service
        .set_rule(METHOD, RESOURCE, Effect::Allow, Grantee::Named)
        .await
        .unwrap();
    assert!(matches!(
        service.auth(headers(RESOURCE), Some(&replacement)).await,
        Ok(AuthResult::Allowed)
    ));
}

#[tokio::test]
async fn released_attachment_policy_preserves_a_grant_and_respects_a_more_specific_denial() {
    let service = service();
    let alice = visitor(ALICE, 2);
    service.set_subject(ALICE, alice.subject_id().clone()).await;
    let current = "/std/comm/message/alice.example/file/shared";
    let request = || Headers {
        method: http::Method::GET,
        ..headers(current)
    };
    let wire = || (http::Method::POST, RESOURCE.to_owned());
    let alice_grantee = Grantee::One(ALICE.into());
    service
        .set_rule(
            Method::Specified(http::Method::POST),
            RESOURCE,
            Effect::Allow,
            alice_grantee.clone(),
        )
        .await
        .unwrap();
    assert!(matches!(
        service
            .auth_translated(request(), Some(&alice), wire())
            .await,
        Ok(AuthResult::Allowed)
    ));
    assert!(matches!(
        service.auth(request(), Some(&alice)).await,
        Ok(AuthResult::Denied)
    ));
    service
        .set_rule(
            Method::Specified(http::Method::GET),
            current,
            Effect::Deny,
            alice_grantee,
        )
        .await
        .unwrap();
    assert!(matches!(
        service
            .auth_translated(request(), Some(&alice), wire())
            .await,
        Ok(AuthResult::Denied)
    ));
}

#[tokio::test]
async fn acl_rejects_noncanonical_paths_in_requests_and_rules() {
    let service = service();
    let owner = visitor(OWNER, 1);
    for path in [
        "/docs//files",
        "/docs/./file",
        "/docs/../file",
        "/docs/.",
        "/docs/..",
        "/docs#section",
        "/docs%2fpart",
        "/docs%2Fpart",
        "/docs/%2e",
        "/docs/%2E",
        "/docs/with space",
        "/docs/\u{0085}",
        "/docs/\0",
    ] {
        assert!(
            matches!(
                service.auth(headers(path), Some(&owner)).await,
                Err(Error::InvalidInput(_))
            ),
            "{path:?}"
        );
        assert!(
            matches!(
                service
                    .set_rule(METHOD, path, Effect::Allow, Grantee::Named)
                    .await,
                Err(Error::InvalidInput(_))
            ),
            "{path:?}"
        );
    }
    for path in ["/docs/..?view=all", "/docs?view=all#section"] {
        assert!(
            matches!(
                service.auth(headers(path), Some(&owner)).await,
                Err(Error::InvalidInput(_))
            ),
            "{path:?}"
        );
    }
    assert!(matches!(
        service
            .set_rule(
                METHOD,
                "/docs",
                Effect::Allow,
                Grantee::One("two names".into())
            )
            .await,
        Err(Error::InvalidInput(_))
    ));
}

#[tokio::test]
async fn acl_validates_the_path_without_applying_path_rules_to_the_query() {
    let service = service();
    let alice = visitor(ALICE, 2);
    service
        .set_rule(METHOD, "/api", Effect::Allow, Grantee::Named)
        .await
        .unwrap();
    assert!(matches!(
        service
            .auth(headers("/api?url=https://a.example/b%2Fc"), Some(&alice))
            .await,
        Ok(AuthResult::Allowed)
    ));
    for path in [
        "/api//x?ok=1",
        "/api/%2e%2e?ok=1",
        "/api?ok=1#fragment",
        "/api?ok=one two",
        "/api?ok=\0",
    ] {
        assert!(matches!(
            service.auth(headers(path), Some(&alice)).await,
            Err(Error::InvalidInput(_))
        ));
    }
}

#[tokio::test]
async fn translated_auth_rejects_invalid_wire_and_uses_normalized_review_scope() {
    let service = service();
    let alice = visitor(ALICE, 2);
    review_rule(&service).await;
    for path in [
        "docs",
        "/docs//files",
        "/docs/..?view=all",
        "/docs?view=all#section",
    ] {
        assert!(
            matches!(
                service
                    .auth_translated(
                        headers("/current"),
                        Some(&alice),
                        (http::Method::PUT, path.into())
                    )
                    .await,
                Err(Error::InvalidInput(_))
            ),
            "{path:?}"
        );
    }
    assert!(
        service
            .auth_translated(
                headers("/current"),
                Some(&alice),
                ("put".parse().unwrap(), RESOURCE.into())
            )
            .await
            .is_err()
    );
    assert!(service.list_pending_reviews().await.unwrap().is_empty());
    assert!(matches!(
        service
            .auth_translated(
                headers("/current"),
                Some(&alice),
                (http::Method::PUT, format!("{RESOURCE}/?view=all"))
            )
            .await,
        Ok(AuthResult::Reviewing(_))
    ));
    assert_eq!(
        service.list_pending_reviews().await.unwrap()[0].api,
        RESOURCE
    );
}

#[tokio::test]
async fn remembered_denial_does_not_bind_a_stranger_subject() {
    let service = service();
    review_rule(&service).await;
    let id = pending(&service, &visitor(ALICE, 2)).await;
    service
        .decide_persistent_review(id, Action::Deny, true)
        .await
        .unwrap();
    assert!(matches!(
        service
            .auth(headers(RESOURCE), Some(&visitor(ALICE, 2)))
            .await,
        Ok(AuthResult::Denied)
    ));
    let other = "/docs";
    service
        .set_rule(METHOD, other, Effect::Review, Grantee::Named)
        .await
        .unwrap();
    let AuthResult::Reviewing(review) = service
        .auth(headers(other), Some(&visitor(ALICE, 3)))
        .await
        .unwrap()
    else {
        panic!("expected a review for the other resource");
    };
    service
        .decide_persistent_review(review.id(), Action::Allow, true)
        .await
        .unwrap();
}

#[tokio::test]
async fn break_deduplicates_and_once_is_bound_and_consumed_exactly_once() {
    let service = service();
    let alice = visitor(ALICE, 2);
    review_rule(&service).await;
    let id = pending(&service, &alice).await;
    assert_eq!(pending(&service, &alice).await, id);
    service
        .decide_persistent_review(id, Action::Allow, false)
        .await
        .unwrap();
    service
        .decide_persistent_review(id, Action::Allow, false)
        .await
        .unwrap();
    assert!(matches!(
        service
            .decide_persistent_review(id, Action::Deny, false)
            .await,
        Err(Error::Conflict(_))
    ));
    let status = service.review_status(id, &alice).await.unwrap();
    assert_eq!(status.status, ReviewStatus::Allowed);
    assert_eq!(status.remember, Some(false));
    assert!(status.valid_before.is_some());

    assert!(matches!(
        service
            .auth(headers(RESOURCE), Some(&visitor(ALICE, 3)))
            .await,
        Ok(AuthResult::Reviewing(_))
    ));
    assert!(matches!(
        service
            .auth(headers(&format!("{RESOURCE}/child")), Some(&alice))
            .await,
        Ok(AuthResult::Reviewing(_))
    ));
    let retry = headers(&format!("{RESOURCE}/?display=other"));
    let (first, second) = tokio::join!(
        service.auth(retry.clone(), Some(&alice)),
        service.auth(retry, Some(&alice)),
    );
    assert_eq!(
        [first.unwrap(), second.unwrap()]
            .iter()
            .filter(|result| matches!(result, AuthResult::Allowed))
            .count(),
        1
    );
    assert_eq!(
        service.review_status(id, &alice).await.unwrap().status,
        ReviewStatus::Consumed
    );
}

#[tokio::test]
async fn rule_changes_invalidate_unused_grants_at_matching_resources() {
    let service = service();
    let alice = visitor(ALICE, 2);
    service
        .set_rule(Method::Unspecified, "/std", Effect::Review, Grantee::Named)
        .await
        .unwrap();
    let id = pending(&service, &alice).await;
    service
        .decide_persistent_review(id, Action::Allow, false)
        .await
        .unwrap();
    for path in ["/std/comm/message-other", "/std/comm/message/child"] {
        service
            .set_rule(METHOD, path, Effect::Deny, Grantee::Named)
            .await
            .unwrap();
        assert_eq!(
            service.review_status(id, &alice).await.unwrap().status,
            ReviewStatus::Allowed
        );
    }
    service
        .set_rule(METHOD, "/std/comm", Effect::Review, Grantee::Named)
        .await
        .unwrap();
    assert_eq!(
        service.review_status(id, &alice).await.unwrap().status,
        ReviewStatus::Expired
    );
    assert_ne!(pending(&service, &alice).await, id);
    service.delete_expired_review(id).await.unwrap();
    assert!(matches!(
        service.review_status(id, &alice).await,
        Err(Error::NotFound(_))
    ));
}

#[tokio::test]
async fn live_cancellation_and_once_only_release_the_selected_waiter() {
    let service = service();
    let alice = visitor(ALICE, 2);
    review_rule(&service).await;
    let AuthResult::Waiting(mut first) = service.auth(waiting(), Some(&alice)).await.unwrap()
    else {
        panic!("expected live review")
    };
    let AuthResult::Waiting(second) = service.auth(waiting(), Some(&alice)).await.unwrap() else {
        panic!("expected live review")
    };
    let queue = service.list_pending_reviews().await.unwrap();
    assert_eq!(queue.len(), 2);
    assert!(
        queue
            .iter()
            .all(|record| record.kind == ReviewKind::Live && record.expired_after.is_none())
    );
    let mut context = Context::from_waker(Waker::noop());
    assert!(matches!(
        Pin::new(&mut first).poll(&mut context),
        Poll::Pending
    ));
    drop(second);
    assert!(matches!(
        service
            .decide_live_review(queue[0].id as u64, Action::Allow, false)
            .await,
        Err(Error::NotFound(_))
    ));
    service
        .decide_live_review(queue[1].id as u64, Action::Allow, false)
        .await
        .unwrap();
    assert_eq!(first.await.unwrap(), Action::Allow);
    assert!(service.list_pending_reviews().await.unwrap().is_empty());
    pending(&service, &alice).await;
}

#[tokio::test]
async fn remembered_review_wakes_waiters_and_persists_exact_rule_across_wal_reopen() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("identity.db");
    let alice = visitor(ALICE, 2);
    let open = || {
        AccessService::open(
            &path,
            OWNER,
            SubjectId::new([1]).unwrap(),
            HashMap::from([(ALICE.into(), alice.subject_id().clone())]),
        )
        .unwrap()
    };
    let service = open();
    review_rule(&service).await;
    let id = pending(&service, &alice).await;
    let AuthResult::Waiting(live) = service.auth(waiting(), Some(&alice)).await.unwrap() else {
        panic!("expected live review")
    };
    service
        .decide_persistent_review(id, Action::Allow, true)
        .await
        .unwrap();
    assert_eq!(live.await.unwrap(), Action::Allow);
    assert!(service.list_pending_reviews().await.unwrap().is_empty());
    let rule = service
        .list_rules_for_grantee(ALICE)
        .await
        .unwrap()
        .pop()
        .unwrap();
    assert_eq!(
        (rule.method, rule.api.as_str(), rule.effect),
        (METHOD, RESOURCE, Effect::Allow)
    );
    assert_eq!(
        service
            .list_rules_for_api(&format!("{RESOURCE}/"))
            .await
            .unwrap()
            .len(),
        2
    );
    let mode: String = Connection::open(&path)
        .unwrap()
        .pragma_query_value(None, "journal_mode", |row| row.get(0))
        .unwrap();
    assert_eq!(mode, "wal");
    drop(service);
    let service = open();
    assert!(matches!(
        service.auth(headers(RESOURCE), Some(&alice)).await,
        Ok(AuthResult::Allowed)
    ));
    pending(&service, &visitor(ALICE, 3)).await;
    assert_eq!(
        service.review_status(id, &alice).await.unwrap().remember,
        Some(true)
    );
    assert!(
        service
            .remove_rule(METHOD, RESOURCE, Grantee::One(ALICE.into()))
            .await
            .unwrap()
    );
    assert!(
        !service
            .remove_rule(METHOD, RESOURCE, Grantee::One(ALICE.into()))
            .await
            .unwrap()
    );
    assert_ne!(pending(&service, &alice).await, id);
}

#[tokio::test]
async fn delete_expired_review_distinguishes_existing_and_missing_ids() {
    let service = service();
    let alice = visitor(ALICE, 2);
    review_rule(&service).await;
    let id = pending(&service, &alice).await;
    assert!(matches!(
        service.delete_expired_review(id).await,
        Err(Error::Conflict(_))
    ));
    assert!(matches!(
        service.delete_expired_review(id + 1).await,
        Err(Error::NotFound(_))
    ));
    assert_eq!(
        service.review_status(id, &alice).await.unwrap().status,
        ReviewStatus::Pending
    );
}

#[tokio::test]
async fn pending_deadlines_are_replaced_and_expired_reviews_can_be_deleted() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("identity.db");
    let service =
        AccessService::open(&path, OWNER, SubjectId::new([1]).unwrap(), HashMap::new()).unwrap();
    let conn = Connection::open(&path).unwrap();
    let alice = visitor(ALICE, 2);
    review_rule(&service).await;
    let old = pending(&service, &alice).await;
    conn.execute(
        "UPDATE access_review SET created_at = 1, expired_after = 2 WHERE id = ?1",
        [old],
    )
    .unwrap();
    assert!(service.list_pending_reviews().await.unwrap().is_empty());
    assert!(matches!(
        service
            .decide_persistent_review(old, Action::Allow, false)
            .await,
        Err(Error::Conflict(_))
    ));
    let new = pending(&service, &alice).await;
    assert_ne!(old, new);
    assert_eq!(service.list_expired_reviews().await.unwrap()[0].id, old);
    service.delete_expired_review(old).await.unwrap();
    assert!(service.list_expired_reviews().await.unwrap().is_empty());
}

#[tokio::test]
async fn selector_replacement_and_reload_keep_database_and_memory_consistent() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("identity.db");
    let service =
        AccessService::open(&path, OWNER, SubjectId::new([1]).unwrap(), HashMap::new()).unwrap();
    let conn = Connection::open(&path).unwrap();
    service
        .set_rule(METHOD, RESOURCE, Effect::Deny, Grantee::Anony)
        .await
        .unwrap();
    review_rule(&service).await;
    service
        .set_rule(METHOD, RESOURCE, Effect::Allow, Grantee::All)
        .await
        .unwrap();
    assert_eq!(service.list_rules().await.unwrap()[0].grantee, "*?");
    assert_eq!(service.list_rules().await.unwrap().len(), 1);
    assert!(matches!(
        service.auth(headers(RESOURCE), None).await,
        Ok(AuthResult::Allowed)
    ));

    conn.execute("UPDATE access_rule SET effect = 'deny'", [])
        .unwrap();
    service.reload_policies().await.unwrap();
    assert!(matches!(
        service.auth(headers(RESOURCE), None).await,
        Ok(AuthResult::Denied)
    ));
}

#[tokio::test]
async fn scoped_review_uses_real_request_and_can_issue_one_grant() {
    let service = service();
    let alice = visitor(ALICE, 2);
    let scoped = Some((Effect::Review, Grantee::Named));
    let AuthResult::Reviewing(review) = service
        .auth_scoped(headers(RESOURCE), Some(&alice), scoped.clone())
        .await
        .unwrap()
    else {
        panic!("expected a scoped review");
    };
    service
        .decide_persistent_review(review.id(), Action::Allow, false)
        .await
        .unwrap();
    assert!(matches!(
        service.auth(headers(RESOURCE), Some(&alice)).await,
        Ok(AuthResult::Denied)
    ));
    assert!(matches!(
        service
            .auth_scoped(headers(RESOURCE), Some(&alice), scoped.clone())
            .await,
        Ok(AuthResult::Allowed)
    ));
    assert!(matches!(
        service
            .auth_scoped(headers(RESOURCE), Some(&alice), scoped)
            .await,
        Ok(AuthResult::Reviewing(_))
    ));
}

#[tokio::test]
async fn two_wal_connections_can_only_consume_one_grant() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("identity.db");
    let alice = visitor(ALICE, 2);
    let open =
        || AccessService::open(&path, OWNER, SubjectId::new([1]).unwrap(), HashMap::new()).unwrap();
    let service = open();
    review_rule(&service).await;
    let id = pending(&service, &alice).await;
    service
        .decide_persistent_review(id, Action::Allow, false)
        .await
        .unwrap();
    let peer = open();
    let barrier = std::sync::Barrier::new(2);
    let allowed = std::thread::scope(|scope| {
        let handles = [&service, &peer].map(|service| {
            scope.spawn(|| {
                let runtime = tokio::runtime::Builder::new_current_thread()
                    .build()
                    .unwrap();
                barrier.wait();
                let result = runtime
                    .block_on(service.auth(headers(RESOURCE), Some(&alice)))
                    .unwrap();
                matches!(result, AuthResult::Allowed)
            })
        });
        handles
            .into_iter()
            .filter_map(|handle| handle.join().unwrap().then_some(()))
            .count()
    });
    assert_eq!(allowed, 1);
    assert_eq!(
        service.review_status(id, &alice).await.unwrap().status,
        ReviewStatus::Consumed
    );
}
