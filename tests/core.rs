use std::{
    collections::HashMap,
    future::Future,
    pin::Pin,
    task::{Context, Poll, Waker},
};

use access_control::{
    AccessService, Action, AuthResult, Effect, Error, Grantee, Headers, InvalidSubjectId, Method,
    OnMiss, ReviewKind, ReviewStatus, SubjectId, Visitor, init_schema,
};
use http::HeaderMap;
use rusqlite::Connection;

const OWNER: &str = "owner.example";
const ALICE: &str = "alice.example";
const RESOURCE: &str = "/std/comm/message";
const METHOD: Method = Method::Specified(http::Method::PUT);

fn subject(byte: u8) -> SubjectId {
    SubjectId::try_from(format!("{byte:02x}").repeat(32)).unwrap()
}

fn visitor(name: &str, sid: u8) -> Visitor {
    Visitor::new(name, subject(sid))
}

fn service() -> AccessService {
    AccessService::from_connection(
        Connection::open_in_memory().unwrap(),
        OWNER,
        subject(1),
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
fn subject_id_requires_lowercase_hex_and_visitor_preserves_verified_identity() {
    let input = "0123456789abcdef".repeat(4);
    let subject = SubjectId::parse(&input).unwrap();
    assert_eq!(input.parse::<SubjectId>().unwrap(), subject);
    let visitor = Visitor::new(ALICE, subject.clone());
    assert_eq!(visitor.name(), ALICE);
    assert_eq!(visitor.subject_id(), &subject);
    assert_eq!(subject.as_str(), input);
    assert_eq!(subject.to_string(), input);
    assert_eq!(SubjectId::try_from(input.as_str()), Ok(subject.clone()));
    assert_eq!(SubjectId::try_from(input), Ok(subject));
    for invalid in [
        "a".repeat(63),
        "a".repeat(65),
        "A".repeat(64),
        "g".repeat(64),
        "é".repeat(32),
    ] {
        assert_eq!(SubjectId::parse(&invalid), Err(InvalidSubjectId));
        assert_eq!(invalid.parse::<SubjectId>(), Err(InvalidSubjectId));
    }
}

#[test]
fn schema_embeds_idempotently_and_enforces_selector_and_review_constraints() {
    let conn = Connection::open_in_memory().unwrap();
    conn.execute_batch("CREATE TABLE identity (id INTEGER PRIMARY KEY); PRAGMA user_version = 7;")
        .unwrap();
    init_schema(&conn).unwrap();
    init_schema(&conn).unwrap();
    assert_eq!(
        conn.pragma_query_value(None, "user_version", |row| row.get::<_, i64>(0))
            .unwrap(),
        7
    );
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
        "INSERT INTO access_rule(rule_id,grantee,method,api,effect,created_at,updated_at) VALUES (1, '**', 'GET', '/docs', 'allow', 1, 1);
         INSERT INTO access_rule(rule_id,grantee,method,api,effect,created_at,updated_at) VALUES (2, '?', 'GET', '/docs', 'deny', 1, 1);
         INSERT INTO access_rule(rule_id,grantee,method,api,effect,created_at,updated_at) VALUES (3, '*?', 'GET', '/', 'deny', 1, 1);",
    )
    .unwrap();
    assert!(
        conn.execute(
            "INSERT INTO access_rule(rule_id,grantee,method,api,effect,created_at,updated_at) VALUES (4, '*?', 'GET', '/docs', 'deny', 1, 1)",
            []
        )
        .is_err()
    );
    assert!(
        conn.execute(
            "INSERT INTO access_rule(rule_id,grantee,method,api,effect,created_at,updated_at) VALUES (4, '?', 'GET', '/', 'allow', 1, 1)",
            []
        )
        .is_err()
    );
    assert!(
        conn.execute("UPDATE access_rule SET api = '/docs' WHERE rule_id = 3", [])
            .is_err()
    );
    assert!(
        conn.execute("UPDATE access_rule SET api = '/' WHERE rule_id = 1", [])
            .is_err()
    );
    let insert_review = "INSERT INTO access_review
        (visitor, visitor_sid, method, api, stage, reason, expired_after, created_at, updated_at)
        VALUES ('alice.example', ?1, 'GET', ?2, 'pending', 'fixture', 2, 1, 1)";
    assert!(
        conn.execute(insert_review, ["g".repeat(64).as_str(), "/"])
            .is_err()
    );
    assert!(
        conn.execute(
            insert_review,
            rusqlite::params![subject(2).as_str().as_bytes(), "/"]
        )
        .is_err()
    );
    assert!(
        conn.execute(
            insert_review,
            rusqlite::params![format!("{}\0x", subject(2)), "/"]
        )
        .is_err()
    );
    assert!(
        conn.execute(insert_review, [subject(2).as_str(), "/docs/"])
            .is_err()
    );
    conn.execute(insert_review, [subject(2).as_str(), "/"])
        .unwrap();
}

#[tokio::test]
async fn auth_validates_input_and_keeps_owners_administrative_binding() {
    let service = service();
    let owner = visitor(OWNER, 1);
    let alice = visitor(ALICE, 2);
    service.remove_subject(OWNER).await;
    assert!(matches!(
        service.set_subject(OWNER, subject(2)).await,
        Err(Error::Conflict(_))
    ));
    assert!(matches!(
        service.set_subject("*?", subject(2)).await,
        Err(Error::InvalidInput(_))
    ));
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
    assert!(matches!(
        service.auth(headers("/std/acl-other"), Some(&owner)).await,
        Ok(AuthResult::Denied)
    ));
}

#[tokio::test]
async fn wildcard_rules_do_not_override_owner_access_or_explicit_owner_rules() {
    let service = service();
    let owner = visitor(OWNER, 1);
    let spoofed_owner = visitor(OWNER, 9);
    let alice = visitor(ALICE, 2);
    let get = |path: &str| Headers {
        method: http::Method::GET,
        ..headers(path)
    };

    for (method, path, effect, grantee) in [
        (
            Method::Specified(http::Method::GET),
            "/std/contact/list",
            Effect::Deny,
            Grantee::All,
        ),
        (Method::Unspecified, "/std/acl", Effect::Deny, Grantee::All),
        (METHOD, RESOURCE, Effect::Review, Grantee::Named),
    ] {
        service
            .set_rule(method, path, effect, grantee)
            .await
            .unwrap();
    }

    assert!(matches!(
        service.auth(get("/std/contact/list"), Some(&owner)).await,
        Ok(AuthResult::Allowed)
    ));
    assert!(matches!(
        service.auth(get("/std/contact/list"), Some(&alice)).await,
        Ok(AuthResult::Denied)
    ));
    assert!(matches!(
        service.auth(get("/std/contact/list"), None).await,
        Ok(AuthResult::Denied)
    ));
    assert!(matches!(
        service.auth(get("/std/acl/rule/list"), Some(&owner)).await,
        Ok(AuthResult::Allowed)
    ));
    assert!(matches!(
        service.auth(headers(RESOURCE), Some(&owner)).await,
        Ok(AuthResult::Allowed)
    ));
    assert!(matches!(
        service.auth(headers(RESOURCE), Some(&alice)).await,
        Ok(AuthResult::Reviewing(_))
    ));
    assert!(matches!(
        service
            .auth(get("/std/contact/list"), Some(&spoofed_owner))
            .await,
        Ok(AuthResult::Reviewing(_))
    ));

    service
        .set_rule(
            METHOD,
            "/std/acl-other",
            Effect::Deny,
            Grantee::One(OWNER.into()),
        )
        .await
        .unwrap();
    service
        .set_rule(METHOD, "/std/acl-other/child", Effect::Allow, Grantee::All)
        .await
        .unwrap();
    assert!(matches!(
        service
            .auth(headers("/std/acl-other/child"), Some(&owner))
            .await,
        Ok(AuthResult::Denied)
    ));
    assert!(matches!(
        service
            .auth(headers("/std/acl-other/child"), Some(&alice))
            .await,
        Ok(AuthResult::Allowed)
    ));
}

#[tokio::test]
async fn subject_change_requires_review_for_exact_rules_and_preserves_broad_access() {
    let service = service();
    let alice = visitor(ALICE, 2);
    let replacement = visitor(ALICE, 3);
    service
        .set_subject(ALICE, alice.subject_id().clone())
        .await
        .unwrap();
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
    service
        .decide_persistent_review(id, Action::Deny, false)
        .await
        .unwrap();
    assert_eq!(
        service
            .review_status(id, &replacement)
            .await
            .unwrap()
            .status,
        ReviewStatus::Denied
    );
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
    service
        .set_subject(ALICE, alice.subject_id().clone())
        .await
        .unwrap();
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
async fn translated_root_policy_compares_method_and_grantee_specificity() {
    let service = service();
    let alice = visitor(ALICE, 2);
    service
        .set_subject(ALICE, alice.subject_id().clone())
        .await
        .unwrap();
    let wire = || (http::Method::POST, "/released".into());
    service
        .set_rule(Method::Unspecified, "/", Effect::Deny, Grantee::Named)
        .await
        .unwrap();
    service
        .set_rule(
            Method::Specified(http::Method::POST),
            "/",
            Effect::Allow,
            Grantee::Named,
        )
        .await
        .unwrap();
    assert!(matches!(
        service
            .auth_translated(headers("/current"), Some(&alice), wire())
            .await,
        Ok(AuthResult::Allowed)
    ));

    service
        .set_rule(METHOD, "/", Effect::Deny, Grantee::Named)
        .await
        .unwrap();
    service
        .set_rule(
            Method::Specified(http::Method::POST),
            "/",
            Effect::Allow,
            Grantee::One(ALICE.into()),
        )
        .await
        .unwrap();
    assert!(matches!(
        service
            .auth_translated(headers("/current"), Some(&alice), wire())
            .await,
        Ok(AuthResult::Allowed)
    ));
}

#[tokio::test]
async fn an_unmatched_child_rule_does_not_block_wildcard_method_or_parent_fallback() {
    let service = service();
    let alice = visitor(ALICE, 2);
    service
        .set_rule(Method::Unspecified, "/std", Effect::Allow, Grantee::Named)
        .await
        .unwrap();
    service
        .set_rule(Method::Unspecified, RESOURCE, Effect::Allow, Grantee::Named)
        .await
        .unwrap();
    let bob = Grantee::One("bob.example".into());
    service
        .set_rule(METHOD, RESOURCE, Effect::Deny, bob)
        .await
        .unwrap();
    assert!(matches!(
        service.auth(headers(RESOURCE), Some(&alice)).await,
        Ok(AuthResult::Allowed)
    ));
    service
        .remove_rule(Method::Unspecified, RESOURCE, Grantee::Named)
        .await
        .unwrap();
    assert!(matches!(
        service.auth(headers(RESOURCE), Some(&alice)).await,
        Ok(AuthResult::Allowed)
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
    assert_eq!(status.valid_before, None);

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
    let status = service.review_status(id, &alice).await.unwrap();
    assert_eq!(status.status, ReviewStatus::Expired);
    assert_eq!(
        status.valid_before,
        service.list_expired_reviews().await.unwrap()[0].expired_after
    );
    assert_ne!(pending(&service, &alice).await, id);
    service.delete_expired_review(id).await.unwrap();
    assert!(matches!(
        service.review_status(id, &alice).await,
        Err(Error::NotFound(_))
    ));
}

#[tokio::test]
async fn an_unrelated_rule_preserves_another_visitors_grant_until_contact_removal() {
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
    service
        .set_rule(
            METHOD,
            RESOURCE,
            Effect::Deny,
            Grantee::One("bob.example".into()),
        )
        .await
        .unwrap();
    assert_eq!(
        service.review_status(id, &alice).await.unwrap().status,
        ReviewStatus::Allowed
    );
    assert_eq!(service.remove_rules_for_grantee(ALICE).await.unwrap(), 0);
    assert_eq!(
        service.review_status(id, &alice).await.unwrap().status,
        ReviewStatus::Expired
    );
}

#[tokio::test]
async fn successful_policy_updates_advance_the_version() {
    let service = service();
    let start = service.policy_version();
    review_rule(&service).await;
    assert_eq!(service.policy_version(), start + 1);
    assert!(
        service
            .set_rule(METHOD, "/", Effect::Deny, Grantee::One(OWNER.into()))
            .await
            .is_err()
    );
    assert_eq!(service.policy_version(), start + 1);
    service
        .remove_rule(METHOD, RESOURCE, Grantee::Named)
        .await
        .unwrap();
    assert_eq!(service.policy_version(), start + 2);
    service.remove_rules_for_grantee(ALICE).await.unwrap();
    assert_eq!(service.policy_version(), start + 3);
    service.remove_rules_for_api(RESOURCE).await.unwrap();
    assert_eq!(service.policy_version(), start + 4);
    service.reload_policies().await.unwrap();
    assert_eq!(service.policy_version(), start + 5);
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
    assert_eq!(queue[0].id, second.id());
    assert_eq!(queue[1].id, first.id());
    let mut context = Context::from_waker(Waker::noop());
    assert!(matches!(
        Pin::new(&mut first).poll(&mut context),
        Poll::Pending
    ));
    drop(second);
    assert!(matches!(
        service
            .decide_live_review(queue[0].id, Action::Allow, false)
            .await,
        Err(Error::NotFound(_))
    ));
    service
        .decide_live_review(queue[1].id, Action::Allow, false)
        .await
        .unwrap();
    assert_eq!(first.await.unwrap(), Action::Allow);
    assert!(service.list_pending_reviews().await.unwrap().is_empty());
    pending(&service, &alice).await;
}

#[tokio::test]
async fn deciding_only_a_live_request_does_not_take_an_sqlite_write_lock() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("identity.db");
    let service = AccessService::open(&path, OWNER, subject(1), HashMap::new()).unwrap();
    let alice = visitor(ALICE, 2);
    review_rule(&service).await;
    let AuthResult::Waiting(live) = service.auth(waiting(), Some(&alice)).await.unwrap() else {
        panic!("expected live review");
    };
    let conn = Connection::open(path).unwrap();
    conn.execute_batch("BEGIN IMMEDIATE").unwrap();
    service
        .decide_live_review(live.id(), Action::Allow, false)
        .await
        .unwrap();
    assert_eq!(live.await.unwrap(), Action::Allow);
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
            subject(1),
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
    let service = AccessService::open(&path, OWNER, subject(1), HashMap::new()).unwrap();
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

#[test]
fn standalone_open_rejects_unknown_versions() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("access.db");
    let conn = Connection::open(&path).unwrap();
    conn.pragma_update(None, "user_version", 3).unwrap();
    assert!(matches!(
        AccessService::open(&path, OWNER, subject(1), HashMap::new()),
        Err(Error::InvalidInput(message)) if message == "unsupported access database version 3"
    ));
    assert_eq!(
        conn.pragma_query_value(None, "user_version", |row| row.get::<_, i64>(0))
            .unwrap(),
        3
    );
}

#[test]
fn standalone_open_initializes_only_an_empty_database() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("access.db");
    let service = AccessService::open(&path, OWNER, subject(1), HashMap::new()).unwrap();
    let conn = Connection::open(&path).unwrap();
    assert_eq!(
        conn.pragma_query_value(None, "user_version", |row| row.get::<_, i64>(0))
            .unwrap(),
        2
    );
    drop(service);

    let legacy = dir.path().join("legacy.db");
    let conn = Connection::open(&legacy).unwrap();
    conn.execute_batch("CREATE TABLE legacy (value TEXT); INSERT INTO legacy VALUES ('original');")
        .unwrap();
    assert!(matches!(
        AccessService::open(&legacy, OWNER, subject(1), HashMap::new()),
        Err(Error::InvalidInput(_))
    ));
    assert_eq!(
        conn.query_row("SELECT value FROM legacy", [], |row| row
            .get::<_, String>(0))
            .unwrap(),
        "original"
    );
}

#[tokio::test]
async fn selector_replacement_and_reload_keep_database_and_memory_consistent() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("identity.db");
    let service = AccessService::open(&path, OWNER, subject(1), HashMap::new()).unwrap();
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
    let open = || AccessService::open(&path, OWNER, subject(1), HashMap::new()).unwrap();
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

async fn friend_pending(access: &AccessService, alice: &Visitor, path: &str) -> i64 {
    let AuthResult::Reviewing(r) = access
        .authorize(headers(path), alice, None, |_, target| {
            assert_eq!(target.visitor(), alice);
            assert_eq!(target.method(), "PUT");
            Ok(OnMiss::Review)
        })
        .await
        .unwrap()
    else {
        panic!("expected friend approval")
    };
    r.id()
}

#[tokio::test]
async fn friend_default_only_fills_a_bound_miss_and_rechecks_before_remembering() {
    use access_control::ReviewId::Persistent;
    let access = service();
    let alice = visitor(ALICE, 2);
    access.set_subject(ALICE, subject(2)).await.unwrap();
    assert!(matches!(
        access.auth(headers(RESOURCE), Some(&alice)).await.unwrap(),
        AuthResult::Denied
    ));
    for v in [visitor(ALICE, 3), visitor("unknown", 4)] {
        assert!(matches!(
            access
                .authorize(headers(RESOURCE), &v, None, |_, _| panic!())
                .await
                .unwrap(),
            AuthResult::Denied
        ));
    }
    access
        .set_rule(Method::Unspecified, "/", Effect::Deny, Grantee::All)
        .await
        .unwrap();
    assert!(matches!(
        access
            .authorize(headers(RESOURCE), &alice, None, |_, _| panic!())
            .await
            .unwrap(),
        AuthResult::Denied
    ));
    access
        .remove_rule(Method::Unspecified, "/", Grantee::All)
        .await
        .unwrap();
    let id = friend_pending(&access, &alice, RESOURCE).await;
    let first = access.list_pending_reviews().await.unwrap();
    assert_eq!(
        id,
        friend_pending(&access, &alice, &format!("{RESOURCE}?id=2")).await
    );
    assert_eq!(access.list_pending_reviews().await.unwrap(), first);
    assert_eq!(first[0].reason, "friend_default");
    for remember in [false, true] {
        assert!(matches!(
            access
                .decide_persistent_review(id, Action::Allow, remember)
                .await,
            Err(Error::Conflict(_))
        ));
        assert!(matches!(
            access
                .decide_with(Persistent(id), Action::Deny, remember, |_, _| Ok(false))
                .await,
            Err(Error::Conflict(_))
        ));
    }
    access
        .set_rule(METHOD, "/std", Effect::Deny, Grantee::Named)
        .await
        .unwrap();
    assert!(matches!(
        access
            .decide_with(Persistent(id), Action::Allow, true, |_, _| panic!())
            .await,
        Err(Error::Conflict(_))
    ));
    review_rule(&access).await;
    let explicit = pending(&access, &alice).await;
    assert_ne!(id, explicit);
    assert_eq!(
        access.review_status(id, &alice).await.unwrap().status,
        ReviewStatus::Expired
    );
    access
        .decide_persistent_review(explicit, Action::Allow, false)
        .await
        .unwrap();
    assert!(
        !access
            .check(&waiting(), Some(&alice), None, |_, _| panic!())
            .await
            .unwrap()
    );
    assert!(matches!(
        access.auth(headers(RESOURCE), Some(&alice)).await.unwrap(),
        AuthResult::Allowed
    ));
}

#[tokio::test]
async fn friend_once_persists_is_consumed_only_once_and_remember_resolves_both_kinds() {
    use access_control::ReviewId;
    let dir = tempfile::tempdir().unwrap();
    let open = || {
        AccessService::open(
            dir.path().join("access"),
            OWNER,
            subject(1),
            HashMap::from([(ALICE.into(), subject(2))]),
        )
        .unwrap()
    };
    let alice = visitor(ALICE, 2);
    let access = open();
    let id = friend_pending(&access, &alice, RESOURCE).await;
    for _ in 0..2 {
        access
            .decide_with(ReviewId::Persistent(id), Action::Allow, false, |_, _| {
                Ok(true)
            })
            .await
            .unwrap();
    }
    drop(access);
    let access = open();
    assert!(
        !access
            .check(&headers(RESOURCE), Some(&alice), None, |_, _| Ok(
                OnMiss::Review
            ))
            .await
            .unwrap()
    );
    assert!(matches!(
        access.auth(headers(RESOURCE), Some(&alice)).await.unwrap(),
        AuthResult::Denied
    ));
    assert_eq!(
        access.review_status(id, &alice).await.unwrap().status,
        ReviewStatus::Allowed
    );
    let (a, b) = tokio::join!(
        access.authorize(headers(RESOURCE), &alice, None, |_, _| Ok(OnMiss::Review)),
        access.authorize(headers(RESOURCE), &alice, None, |_, _| Ok(OnMiss::Review))
    );
    assert_eq!(
        [a, b]
            .iter()
            .filter(|r| matches!(r, Ok(AuthResult::Allowed)))
            .count(),
        1
    );
    assert_eq!(
        access.review_status(id, &alice).await.unwrap().status,
        ReviewStatus::Consumed
    );
    let next = friend_pending(&access, &alice, RESOURCE).await;
    let AuthResult::Waiting(live) = access
        .authorize(waiting(), &alice, None, |_, _| Ok(OnMiss::Review))
        .await
        .unwrap()
    else {
        panic!()
    };
    access
        .decide_with(ReviewId::Live(live.id()), Action::Deny, true, |_, _| {
            Ok(true)
        })
        .await
        .unwrap();
    assert_eq!(live.await.unwrap(), Action::Deny);
    assert_eq!(
        access.review_status(next, &alice).await.unwrap().status,
        ReviewStatus::Denied
    );
    drop(access);
    let access = open();
    assert!(matches!(
        access
            .authorize(headers(RESOURCE), &alice, None, |_, _| panic!())
            .await
            .unwrap(),
        AuthResult::Denied
    ));
    access
        .remove_rule(METHOD, RESOURCE, Grantee::One(ALICE.into()))
        .await
        .unwrap();
    assert_ne!(friend_pending(&access, &alice, RESOURCE).await, next);
}

#[tokio::test]
async fn deleting_a_friend_cancels_default_waits_and_grants_only_after_commit() {
    use access_control::ReviewId;
    let access = service();
    let alice = visitor(ALICE, 2);
    access.set_subject(ALICE, subject(2)).await.unwrap();
    let grant = friend_pending(&access, &alice, "/grant").await;
    access
        .decide_with(ReviewId::Persistent(grant), Action::Allow, false, |_, _| {
            Ok(true)
        })
        .await
        .unwrap();
    let id = friend_pending(&access, &alice, RESOURCE).await;
    let AuthResult::Waiting(live) = access
        .authorize(waiting(), &alice, None, |_, _| Ok(OnMiss::Review))
        .await
        .unwrap()
    else {
        panic!()
    };
    let failed = access
        .change_contact::<(), Error>(ALICE, |db| {
            db.execute("DELETE FROM access_review", [])?;
            Err(Error::Conflict("rollback".into()))
        })
        .await;
    assert!(failed.is_err());
    assert_eq!(access.list_pending_reviews().await.unwrap().len(), 2);
    access
        .change_contact::<_, Error>(ALICE, |_| Ok(((), None)))
        .await
        .unwrap();
    assert!(live.await.is_err());
    access.set_subject(ALICE, subject(2)).await.unwrap();
    for i in [grant, id] {
        assert_eq!(
            access.review_status(i, &alice).await.unwrap().status,
            ReviewStatus::Expired
        );
    }
    let fresh = friend_pending(&access, &alice, "/grant").await;
    access
        .decide_with(ReviewId::Persistent(fresh), Action::Deny, false, |_, _| {
            Ok(true)
        })
        .await
        .unwrap();
    assert_ne!(friend_pending(&access, &alice, "/grant").await, fresh);
    assert!(access.list_rules().await.unwrap().is_empty());
}

fn read_permission(template: &str) -> access_control::PermissionMatch {
    use access_control::{Operation, PermissionMatch, PermissionSet};
    PermissionMatch {
        template: template.into(),
        package: "author.example/journal".into(),
        set: Some(PermissionSet {
            package: "author.example/journal".into(),
            version: "1.0.0".into(),
            key: "read".into(),
            title: serde_json::json!({"en":"Read journal","zh-CN":"阅读手记"}),
            endpoints: [
                "/app/journal",
                "/journal/list",
                "/journal/{id}",
                "/journal/{id}/photo",
            ]
            .into_iter()
            .map(|path| Operation {
                method: "GET".into(),
                path: path.into(),
            })
            .collect(),
        }),
    }
}

async fn read_as(
    access: &AccessService,
    alice: &Visitor,
    path: &str,
    template: &str,
) -> AuthResult {
    let mut req = headers(path);
    req.method = http::Method::GET;
    access
        .authorize(req, alice, None, |_, _| {
            Ok(OnMiss::Operation(read_permission(template)))
        })
        .await
        .unwrap()
}

#[tokio::test]
async fn one_review_per_set_but_once_only_consumes_the_original_call_without_a_timer() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("db");
    let open = || {
        AccessService::open(
            &path,
            OWNER,
            subject(1),
            HashMap::from([(ALICE.into(), subject(2))]),
        )
        .unwrap()
    };
    let a = visitor(ALICE, 2);
    let access = open();
    let AuthResult::Reviewing(page) = read_as(&access, &a, "/app/journal", "/app/journal").await
    else {
        panic!()
    };
    let AuthResult::Reviewing(list) = read_as(&access, &a, "/journal/list", "/journal/list").await
    else {
        panic!()
    };
    assert_eq!(access.list_pending_reviews().await.unwrap().len(), 2);
    let rows = access.list_pending_review_groups().await.unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].request_count, 2);
    assert_eq!(rows[0].item.id, page.id());
    assert_eq!(rows[0].permission.as_ref().unwrap().key, "read");
    access
        .decide_with(
            access_control::ReviewId::Persistent(page.id()),
            Action::Allow,
            false,
            |_, _| Ok(true),
        )
        .await
        .unwrap();
    let db = Connection::open(&path).unwrap();
    db.execute(
        "UPDATE access_review SET created_at=1,decided_at=2,expired_after=3 WHERE id=?1",
        [page.id()],
    )
    .unwrap();
    drop(access);
    let access = open();
    let status = access.review_status(page.id(), &a).await.unwrap();
    assert_eq!(status.status, ReviewStatus::Allowed);
    assert_eq!(status.valid_before, None);
    assert!(
        matches!(read_as(&access,&a,"/journal/list","/journal/list").await,AuthResult::Reviewing(r) if r==list)
    );
    assert!(matches!(
        read_as(&access, &a, "/app/journal", "/app/journal").await,
        AuthResult::Allowed
    ));
    assert_eq!(
        access.review_status(page.id(), &a).await.unwrap().status,
        ReviewStatus::Consumed
    );
    assert!(matches!(
        read_as(&access, &a, "/app/journal", "/app/journal").await,
        AuthResult::Reviewing(_)
    ));
    assert!(access.list_rules().await.unwrap().is_empty());
}

#[tokio::test]
async fn remembered_set_covers_only_listed_operations_and_keeps_explicit_denials() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("db");
    let open = || {
        AccessService::open(
            &path,
            OWNER,
            subject(1),
            HashMap::from([(ALICE.into(), subject(2))]),
        )
        .unwrap()
    };
    let a = visitor(ALICE, 2);
    let access = open();
    let get = Method::Specified(http::Method::GET);
    access
        .set_rule(
            get.clone(),
            "/journal/private",
            Effect::Deny,
            Grantee::Named,
        )
        .await
        .unwrap();
    let AuthResult::Reviewing(page) = read_as(&access, &a, "/app/journal", "/app/journal").await
    else {
        panic!()
    };
    let AuthResult::Reviewing(item) = read_as(&access, &a, "/journal/x", "/journal/{id}").await
    else {
        panic!()
    };
    let mut req = waiting();
    req.path = "/journal/x/photo".into();
    req.method = http::Method::GET;
    let AuthResult::Waiting(live) = access
        .authorize(req, &a, None, |_, _| {
            Ok(OnMiss::Operation(read_permission("/journal/{id}/photo")))
        })
        .await
        .unwrap()
    else {
        panic!()
    };
    assert_eq!(
        access.list_pending_review_groups().await.unwrap()[0].request_count,
        3
    );
    access
        .decide_with(
            access_control::ReviewId::Persistent(page.id()),
            Action::Allow,
            true,
            |_, _| Ok(true),
        )
        .await
        .unwrap();
    assert_eq!(live.await.unwrap(), Action::Allow);
    assert_eq!(
        access.review_status(item.id(), &a).await.unwrap().status,
        ReviewStatus::Allowed
    );
    assert!(access.list_pending_reviews().await.unwrap().is_empty());
    drop(access);
    let access = open();
    for (actual, pattern) in [
        ("/app/journal", "/app/journal"),
        ("/journal/y", "/journal/{id}"),
        ("/journal/z/photo", "/journal/{id}/photo"),
    ] {
        assert!(matches!(
            read_as(&access, &a, actual, pattern).await,
            AuthResult::Allowed
        ));
    }
    assert!(matches!(
        read_as(&access, &a, "/journal/private/photo", "/journal/{id}/photo").await,
        AuthResult::Denied
    ));
    let mut private = headers("/journal/list/secrets");
    private.method = http::Method::GET;
    assert!(matches!(
        access.auth(private, Some(&a)).await.unwrap(),
        AuthResult::Denied
    ));
    let mut added = read_permission("/journal/export");
    added.set.as_mut().unwrap().version = "1.1.0".into();
    added
        .set
        .as_mut()
        .unwrap()
        .endpoints
        .push(access_control::Operation {
            method: "GET".into(),
            path: added.template.clone(),
        });
    let mut req = headers("/journal/export");
    req.method = http::Method::GET;
    assert!(matches!(
        access
            .authorize(req, &a, None, |_, _| Ok(OnMiss::Operation(added)))
            .await
            .unwrap(),
        AuthResult::Reviewing(_)
    ));
    assert!(matches!(
        access
            .authorize(headers("/journal/y"), &a, None, |_, _| Ok(OnMiss::Review))
            .await
            .unwrap(),
        AuthResult::Reviewing(_)
    ));
    assert!(
        access
            .remove_rule(get, "/journal/{id}", Grantee::One(ALICE.into()))
            .await
            .unwrap()
    );
    assert!(matches!(
        read_as(&access, &a, "/journal/y", "/journal/{id}").await,
        AuthResult::Reviewing(_)
    ));
    assert!(matches!(
        read_as(&access, &a, "/journal/y/photo", "/journal/{id}/photo").await,
        AuthResult::Allowed
    ));
    access
        .change_contact::<_, Error>(ALICE, |_| Ok(((), None)))
        .await
        .unwrap();
    access.set_subject(ALICE, subject(2)).await.unwrap();
    assert!(matches!(
        read_as(&access, &a, "/journal/y/photo", "/journal/{id}/photo").await,
        AuthResult::Reviewing(_)
    ));
}

#[tokio::test]
async fn set_writes_are_atomic_and_do_not_overwrite_current_policy() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("db");
    let access = AccessService::open(
        &path,
        OWNER,
        subject(1),
        HashMap::from([(ALICE.into(), subject(2))]),
    )
    .unwrap();
    let a = visitor(ALICE, 2);
    let AuthResult::Reviewing(page) = read_as(&access, &a, "/app/journal", "/app/journal").await
    else {
        panic!()
    };
    let db = Connection::open(&path).unwrap();
    db.execute_batch(
        "CREATE TRIGGER stop_operation BEFORE INSERT ON access_rule
        WHEN NEW.scope='operation' AND NEW.api='/journal/list' BEGIN SELECT RAISE(ABORT,'stop'); END;",
    )
    .unwrap();
    assert!(
        access
            .decide_with(
                access_control::ReviewId::Persistent(page.id()),
                Action::Allow,
                true,
                |_, _| Ok(true)
            )
            .await
            .is_err()
    );
    assert_eq!(
        access.review_status(page.id(), &a).await.unwrap().status,
        ReviewStatus::Pending
    );
    assert!(access.list_rules().await.unwrap().is_empty());
    db.execute_batch("DROP TRIGGER stop_operation").unwrap();
    access
        .set_rule(
            Method::Unspecified,
            "/journal/list",
            Effect::Allow,
            Grantee::Named,
        )
        .await
        .unwrap();
    access
        .decide_with(
            access_control::ReviewId::Persistent(page.id()),
            Action::Deny,
            true,
            |_, _| Ok(true),
        )
        .await
        .unwrap();
    assert!(matches!(
        read_as(&access, &a, "/journal/list", "/journal/list").await,
        AuthResult::Allowed
    ));
    assert!(matches!(
        read_as(&access, &a, "/journal/z", "/journal/{id}").await,
        AuthResult::Denied
    ));
}

#[tokio::test]
async fn legacy_expired_or_incomplete_once_grants_do_not_revive_on_schema_upgrade() {
    let conn = Connection::open_in_memory().unwrap();
    conn.execute_batch(include_str!("fixtures/access/v1.sql"))
        .unwrap();
    // Historical reason encoding from the v0.3.0 policy evaluator.
    conn.execute_batch(
        "INSERT INTO access_rule(grantee,method,api,effect,created_at,updated_at)
        VALUES ('**','GET','/legacy','review',1,1)",
    )
    .unwrap();
    for (id, expiry) in [(1, Some(10_i64)), (2, None), (3, Some(4102444800_i64))] {
        conn.execute(
            "INSERT INTO access_review(id,visitor,visitor_sid,method,api,stage,reason,
            remember,decided_at,grant_expires_at,created_at,updated_at,expired_after)
            VALUES(?1,?2,?3,'GET','/legacy','allowed','matched review rule: GET /legacy **',0,2,?4,1,2,3)",
            rusqlite::params![id, ALICE, subject(2).as_str(), expiry],
        )
        .unwrap();
    }
    let access = AccessService::from_connection(conn, OWNER, subject(1), HashMap::new()).unwrap();
    let v = visitor(ALICE, 2);
    for id in [1, 2] {
        assert_eq!(
            access.review_status(id, &v).await.unwrap().status,
            ReviewStatus::Expired
        );
    }
    let status = access.review_status(3, &v).await.unwrap();
    assert_eq!(status.status, ReviewStatus::Allowed);
    assert_eq!(status.valid_before, Some(4102444800));
    let request = || Headers {
        method: http::Method::GET,
        ..headers("/legacy")
    };
    assert!(matches!(
        access.auth(request(), Some(&v)).await.unwrap(),
        AuthResult::Allowed
    ));
    assert_eq!(
        access.review_status(3, &v).await.unwrap().status,
        ReviewStatus::Consumed
    );
    assert!(matches!(
        access.auth(request(), Some(&v)).await.unwrap(),
        AuthResult::Reviewing(_)
    ));
}

#[tokio::test]
async fn an_approval_is_detached_from_group_labels_but_never_from_the_publisher_or_operation() {
    let access = service();
    access.set_subject(ALICE, subject(2)).await.unwrap();
    let v = visitor(ALICE, 2);
    let AuthResult::Reviewing(page) = read_as(&access, &v, "/app/journal", "/app/journal").await
    else {
        panic!()
    };
    access
        .decide_with(
            access_control::ReviewId::Persistent(page.id()),
            Action::Allow,
            true,
            |_, _| Ok(true),
        )
        .await
        .unwrap();
    let incoming = || {
        let mut request = headers("/journal/one");
        request.method = http::Method::GET;
        request
    };
    let mut current = read_permission("/journal/{id}");
    current.set = None;
    assert!(matches!(
        access
            .authorize(incoming(), &v, None, |_, _| Ok(OnMiss::Operation(current)))
            .await
            .unwrap(),
        AuthResult::Allowed
    ));
    let mut replaced = read_permission("/journal/{id}");
    replaced.package = "other.example/journal".into();
    replaced.set.as_mut().unwrap().package = replaced.package.clone();
    let AuthResult::Reviewing(next) = access
        .authorize(incoming(), &v, None, |_, _| Ok(OnMiss::Operation(replaced)))
        .await
        .unwrap()
    else {
        panic!()
    };
    let before = access.list_scoped_rules(Some(ALICE)).await.unwrap();
    assert!(matches!(
        access
            .decide_with(
                access_control::ReviewId::Persistent(next.id()),
                Action::Allow,
                true,
                |_, _| Ok(true)
            )
            .await,
        Err(Error::Conflict(_))
    ));
    assert_eq!(access.list_scoped_rules(Some(ALICE)).await.unwrap(), before);
    assert_eq!(
        access.review_status(next.id(), &v).await.unwrap().status,
        ReviewStatus::Pending
    );
    assert!(matches!(
        read_as(&access, &v, "/journal/one", "/journal/{id}").await,
        AuthResult::Allowed
    ));
}

#[tokio::test]
async fn translated_permission_is_resolved_only_when_both_policies_miss() {
    let access = service();
    let alice = visitor(ALICE, 2);
    access
        .set_subject(ALICE, alice.subject_id().clone())
        .await
        .unwrap();
    let current = "/journal/123";
    let request = || Headers {
        method: http::Method::GET,
        ..headers(current)
    };
    let wire = || Some((http::Method::POST, "/legacy".into()));
    let released = Method::Specified(http::Method::POST);
    access
        .set_rule(released.clone(), "/legacy", Effect::Deny, Grantee::Named)
        .await
        .unwrap();
    assert!(matches!(
        access
            .authorize(request(), &alice, wire(), |_, _| panic!(
                "released deny must win"
            ))
            .await,
        Ok(AuthResult::Denied)
    ));
    access
        .remove_rule(released, "/legacy", Grantee::Named)
        .await
        .unwrap();
    let read = || {
        access.authorize(request(), &alice, wire(), |_, target| {
            assert_eq!(target.api(), current);
            Ok(OnMiss::Operation(read_permission("/journal/{id}")))
        })
    };
    let AuthResult::Reviewing(pending) = read().await.unwrap() else {
        panic!()
    };
    access
        .decide_with(
            access_control::ReviewId::Persistent(pending.id()),
            Action::Allow,
            true,
            |_, _| Ok(true),
        )
        .await
        .unwrap();
    assert!(matches!(read().await, Ok(AuthResult::Allowed)));
    access
        .set_rule(
            Method::Specified(http::Method::GET),
            current,
            Effect::Deny,
            Grantee::Named,
        )
        .await
        .unwrap();
    assert!(matches!(
        access
            .authorize(request(), &alice, wire(), |_, _| panic!(
                "current deny must win"
            ))
            .await,
        Ok(AuthResult::Denied)
    ));
    assert!(access.list_pending_reviews().await.unwrap().is_empty());
}

#[tokio::test]
async fn overlapping_versions_cannot_resolve_an_older_request_against_its_rule() {
    use access_control::ReviewId::{Live, Persistent};
    let s = service();
    s.set_subject(ALICE, subject(2)).await.unwrap();
    let a = visitor(ALICE, 2);
    let AuthResult::Reviewing(old) = read_as(&s, &a, "/journal/list", "/journal/list").await else {
        panic!()
    };
    let mut req = waiting();
    req.method = http::Method::GET;
    req.path = "/journal/x".into();
    let AuthResult::Waiting(live) = s
        .authorize(req, &a, None, |_, _| {
            Ok(OnMiss::Operation(read_permission("/journal/{id}")))
        })
        .await
        .unwrap()
    else {
        panic!()
    };
    let mut updated = read_permission("/journal/{id}");
    updated.set.as_mut().unwrap().version = "1.1.0".into();
    let req = Headers {
        method: http::Method::GET,
        ..headers("/journal/y")
    };
    let AuthResult::Reviewing(new) = s
        .authorize(req, &a, None, |_, _| Ok(OnMiss::Operation(updated)))
        .await
        .unwrap()
    else {
        panic!()
    };
    s.decide_with(Persistent(new.id()), Action::Deny, true, |_, _| Ok(true))
        .await
        .unwrap();
    for review in [Persistent(old.id()), Live(live.id())] {
        assert!(matches!(
            s.decide_with(review, Action::Allow, true, |_, _| Ok(true))
                .await,
            Err(Error::NotFound(_) | Error::Conflict(_))
        ));
    }
    assert_eq!(
        s.review_status(old.id(), &a).await.unwrap().status,
        ReviewStatus::Expired
    );
    assert!(live.await.is_err());
    assert!(matches!(
        read_as(&s, &a, "/journal/x", "/journal/{id}").await,
        AuthResult::Denied
    ));
}

#[tokio::test]
async fn released_policy_supersedes_pending_live_and_unused_grants_across_reopen() {
    use access_control::ReviewId::{Live, Persistent};
    let dir = tempfile::tempdir().unwrap();
    let open = || {
        AccessService::open(
            dir.path().join("acl"),
            OWNER,
            subject(1),
            HashMap::from([(ALICE.into(), subject(2))]),
        )
        .unwrap()
    };
    let a = visitor(ALICE, 2);
    let legacy = || Some((http::Method::POST, "/legacy/read/?q=1".to_owned()));
    let check = async |s: &AccessService, path: &str, live: bool| {
        let mut req = if live { waiting() } else { headers(path) };
        req.method = http::Method::GET;
        req.path = path.into();
        s.authorize(req, &a, legacy(), |_, _| {
            Ok(OnMiss::Operation(read_permission("/journal/{id}")))
        })
        .await
        .unwrap()
    };
    let s = open();
    let AuthResult::Reviewing(grant) = check(&s, "/journal/a", false).await else {
        panic!()
    };
    s.decide_with(Persistent(grant.id()), Action::Allow, false, |_, _| {
        Ok(true)
    })
    .await
    .unwrap();
    let AuthResult::Reviewing(old) = check(&s, "/journal/b", false).await else {
        panic!()
    };
    drop(s);
    let s = open();
    let AuthResult::Waiting(live) = check(&s, "/journal/c", true).await else {
        panic!()
    };
    s.set_rule(Method::Unspecified, "/legacy", Effect::Deny, Grantee::Named)
        .await
        .unwrap();
    assert!(matches!(
        check(&s, "/journal/c", false).await,
        AuthResult::Denied
    ));
    for review in [Live(live.id()), Persistent(old.id())] {
        assert!(matches!(
            s.decide_with(review, Action::Allow, false, |_, _| Ok(true))
                .await,
            Err(Error::NotFound(_) | Error::Conflict(_))
        ));
    }
    assert!(live.await.is_err());
    s.remove_rule(Method::Unspecified, "/legacy", Grantee::Named)
        .await
        .unwrap();
    for r in [grant, old] {
        assert_eq!(
            s.review_status(r.id(), &a).await.unwrap().status,
            ReviewStatus::Expired
        );
    }
    assert!(matches!(
        check(&s, "/journal/a", false).await,
        AuthResult::Reviewing(_)
    ));
}

#[tokio::test]
async fn read_only_check_uses_the_selected_operation_but_never_opens_or_consumes_reviews() {
    let s = service();
    let a = visitor(ALICE, 2);
    s.set_subject(ALICE, subject(2)).await.unwrap();
    let req = Headers {
        method: http::Method::GET,
        ..headers("/journal/one")
    };
    let probe = async |op: access_control::PermissionMatch| {
        s.check(&req, Some(&a), None, |_, _| Ok(OnMiss::Operation(op)))
            .await
            .unwrap()
    };
    let matched = || read_permission("/journal/{id}");
    assert!(!probe(matched()).await);
    assert!(s.list_pending_reviews().await.unwrap().is_empty());
    for remember in [false, true] {
        let AuthResult::Reviewing(r) = read_as(&s, &a, "/journal/one", "/journal/{id}").await
        else {
            panic!()
        };
        s.decide_with(
            access_control::ReviewId::Persistent(r.id()),
            Action::Allow,
            remember,
            |_, _| Ok(true),
        )
        .await
        .unwrap();
        assert_eq!(probe(matched()).await, remember);
        assert!(matches!(
            read_as(&s, &a, "/journal/one", "/journal/{id}").await,
            AuthResult::Allowed
        ));
    }
    let mut replaced = matched();
    replaced.set = None;
    replaced.package = "other.example/journal".into();
    assert!(!probe(replaced).await);
    let mut static_path = matched();
    static_path.set = None;
    static_path.template = req.path.clone();
    assert!(!probe(static_path).await);
    assert!(
        !s.check(&req, Some(&a), None, |_, _| Ok(OnMiss::Deny))
            .await
            .unwrap()
    );
    s.set_rule(
        Method::Unspecified,
        "/journal",
        Effect::Deny,
        Grantee::Named,
    )
    .await
    .unwrap();
    assert!(
        !s.check(&req, Some(&a), None, |_, _| panic!(
            "explicit deny must win"
        ))
        .await
        .unwrap()
    );
}

#[tokio::test]
async fn released_review_item_and_listing_signatures_still_compile() {
    use access_control::ReviewItem;
    let item = ReviewItem {
        kind: ReviewKind::Persistent,
        id: 1,
        visitor: ALICE.into(),
        method: "GET".into(),
        api: "/journal".into(),
        reason: "matched review rule".into(),
        requested_at: 1,
        expired_after: Some(2),
    };
    assert_eq!(item.id, 1);
    let s = service();
    let _: Vec<ReviewItem> = s.list_pending_reviews().await.unwrap();
    let _: Vec<ReviewItem> = s.list_expired_reviews().await.unwrap();
}

#[tokio::test]
async fn live_decision_rechecks_operation_rules_committed_by_another_connection() {
    use access_control::ReviewId;
    let dir = tempfile::tempdir().unwrap();
    let open = || {
        AccessService::open(
            dir.path().join("db"),
            OWNER,
            subject(1),
            HashMap::from([(ALICE.into(), subject(2))]),
        )
        .unwrap()
    };
    let (listener, reviewer) = (open(), open());
    let a = visitor(ALICE, 2);
    let req = Headers {
        method: http::Method::GET,
        path: "/journal/one".into(),
        ..waiting()
    };
    let AuthResult::Waiting(live) = listener
        .authorize(req, &a, None, |_, _| {
            Ok(OnMiss::Operation(read_permission("/journal/{id}")))
        })
        .await
        .unwrap()
    else {
        panic!()
    };
    let AuthResult::Reviewing(r) = read_as(&reviewer, &a, "/app/journal", "/app/journal").await
    else {
        panic!()
    };
    reviewer
        .decide_with(ReviewId::Persistent(r.id()), Action::Deny, true, |_, _| {
            Ok(true)
        })
        .await
        .unwrap();
    for remember in [false, true] {
        assert!(matches!(
            listener
                .decide_with(
                    ReviewId::Live(live.id()),
                    Action::Allow,
                    remember,
                    |_, _| Ok(true)
                )
                .await,
            Err(Error::Conflict(_))
        ));
    }
    assert!(matches!(
        read_as(&listener, &a, "/journal/one", "/journal/{id}").await,
        AuthResult::Denied
    ));
}

#[tokio::test]
async fn live_decision_sees_a_released_denial_from_another_connection() {
    let dir = tempfile::tempdir().unwrap();
    let open = || {
        AccessService::open(
            dir.path().join("db"),
            OWNER,
            subject(1),
            HashMap::from([(ALICE.into(), subject(2))]),
        )
        .unwrap()
    };
    let (listener, reviewer) = (open(), open());
    let a = visitor(ALICE, 2);
    let AuthResult::Waiting(live) = listener
        .authorize(
            waiting(),
            &a,
            Some((http::Method::POST, "/legacy".into())),
            |_, _| Ok(OnMiss::Review),
        )
        .await
        .unwrap()
    else {
        panic!()
    };
    reviewer
        .set_rule(
            Method::Specified(http::Method::POST),
            "/legacy",
            Effect::Deny,
            Grantee::Named,
        )
        .await
        .unwrap();
    for remember in [false, true] {
        assert!(matches!(
            listener
                .decide_with(
                    access_control::ReviewId::Live(live.id()),
                    Action::Allow,
                    remember,
                    |_, _| Ok(true)
                )
                .await,
            Err(Error::Conflict(_))
        ));
    }
}

#[tokio::test]
async fn saving_the_listed_operation_never_grants_its_children_or_changes_scope() {
    let access = service();
    let alice = visitor(ALICE, 2);
    access.set_subject(ALICE, subject(2)).await.unwrap();
    let path = "/journal/list";
    let AuthResult::Reviewing(r) = read_as(&access, &alice, path, path).await else {
        panic!()
    };
    access
        .decide_with(
            access_control::ReviewId::Persistent(r.id()),
            Action::Allow,
            true,
            |_, _| Ok(true),
        )
        .await
        .unwrap();
    let get = Method::Specified(http::Method::GET);
    let user = Grantee::One(ALICE.into());
    let check = async || {
        let child = Headers {
            method: http::Method::GET,
            ..headers("/journal/list/stats")
        };
        assert!(matches!(
            access.auth(child, Some(&alice)).await.unwrap(),
            AuthResult::Denied
        ));
        assert!(matches!(
            read_as(&access, &alice, path, path).await,
            AuthResult::Allowed
        ));
    };
    let scoped = access.list_scoped_rules(Some(ALICE)).await.unwrap();
    let listed = scoped.iter().find(|entry| entry.rule.api == path).unwrap();
    assert_eq!(
        listed.scope,
        access_control::RuleScope::Operation {
            package: "author.example/journal".into()
        }
    );
    assert!(access.list_rules_for_api(path).await.unwrap().is_empty());
    let conflict = access
        .change_contact::<_, Error>(ALICE, |db| {
            db.execute(
                "INSERT INTO access_rule(grantee,method,api,effect,created_at,updated_at)
                    VALUES (?1,'GET',?2,'allow',1,1)",
                [ALICE, path],
            )?;
            Ok(((), Some(subject(2))))
        })
        .await;
    // The database now rejects duplicate keys at INSERT, before commit.
    assert!(matches!(conflict, Err(Error::Database(ref db))
        if db.sqlite_error_code() == Some(rusqlite::ErrorCode::ConstraintViolation)));
    assert_eq!(access.list_scoped_rules(Some(ALICE)).await.unwrap(), scoped);
    check().await;
    access
        .set_rule(get.clone(), path, Effect::Allow, user.clone())
        .await
        .unwrap();
    check().await;
    assert!(matches!(
        access
            .set_rule(get.clone(), path, Effect::Deny, user.clone())
            .await,
        Err(Error::Conflict(_))
    ));
    check().await;
    access
        .set_rule(
            Method::Unspecified,
            "/journal",
            Effect::Deny,
            Grantee::Named,
        )
        .await
        .unwrap();
    assert!(matches!(
        read_as(&access, &alice, path, path).await,
        AuthResult::Denied
    ));
    access
        .remove_rule(Method::Unspecified, "/journal", Grantee::Named)
        .await
        .unwrap();
    check().await;
}

#[tokio::test]
async fn display_changes_preserve_pending_receipts_waiters_and_one_use_permissions() {
    let access = service();
    access.set_subject(ALICE, subject(2)).await.unwrap();
    let alice = visitor(ALICE, 2);
    let path = "/journal/list";
    let AuthResult::Reviewing(first) = read_as(&access, &alice, path, path).await else {
        panic!()
    };
    let renamed = async |live: bool| {
        let mut op = read_permission(path);
        let set = op.set.as_mut().unwrap();
        set.title = serde_json::json!({"en":"View entries"});
        set.endpoints.reverse();
        let req = Headers {
            method: http::Method::GET,
            path: path.into(),
            ..if live { waiting() } else { headers(path) }
        };
        access
            .authorize(req, &alice, None, |_, _| Ok(OnMiss::Operation(op)))
            .await
            .unwrap()
    };
    assert!(matches!(renamed(false).await,AuthResult::Reviewing(r) if r==first));
    access
        .decide_with(
            access_control::ReviewId::Persistent(first.id()),
            Action::Allow,
            false,
            |_, _| Ok(true),
        )
        .await
        .unwrap();
    assert!(matches!(renamed(false).await, AuthResult::Allowed));
    assert_eq!(
        access
            .review_status(first.id(), &alice)
            .await
            .unwrap()
            .status,
        ReviewStatus::Consumed
    );
    let AuthResult::Reviewing(next) = read_as(&access, &alice, path, path).await else {
        panic!()
    };
    let AuthResult::Waiting(live) = renamed(true).await else {
        panic!()
    };
    let groups = access.list_pending_review_groups().await.unwrap();
    assert_eq!(groups.len(), 1);
    assert_eq!(groups[0].request_count, 2);
    access
        .decide_with(
            access_control::ReviewId::Persistent(next.id()),
            Action::Allow,
            true,
            |_, _| Ok(true),
        )
        .await
        .unwrap();
    assert_eq!(live.await.unwrap(), Action::Allow);
}
