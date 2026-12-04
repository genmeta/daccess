use super::*;

#[tokio::test]
async fn resource_rules_use_the_path_and_bind_an_existing_named_contact() {
    use tower::ServiceExt;
    let service = Arc::new(
        AccessService::load_from_db(
            "sqlite::memory:",
            "owner.example",
            &crate::SubjectId::new(b"owner").unwrap(),
        )
        .await
        .unwrap(),
    );
    service.database().execute_unprepared("INSERT INTO contacts(name,subject_id,status,created_at,updated_at,expired_after) VALUES('peer.example',X'6161',2,1,2,3)").await.unwrap();
    let app = router(service);
    let call = |method: &str, path: &str, body: &str| {
        http::Request::builder()
            .method(method)
            .uri(path)
            .header("content-type", "application/json")
            .body(axum::body::Body::from(body.to_owned()))
            .unwrap()
    };
    let url = "/std/acl/rules/peer.example/GET/std/comm/message/owner~%23dev/history";
    assert_eq!(
        app.clone()
            .oneshot(call(
                "PUT",
                url,
                r#"{"effect":"allow","subject_id":"wrong"}"#
            ))
            .await
            .unwrap()
            .status(),
        http::StatusCode::CONFLICT
    );
    assert_eq!(
        app.clone()
            .oneshot(call("PUT", url, r#"{"effect":"allow","subject_id":"aa"}"#))
            .await
            .unwrap()
            .status(),
        http::StatusCode::NO_CONTENT
    );
    let response = app
        .clone()
        .oneshot(call("GET", "/std/acl/rules", ""))
        .await
        .unwrap();
    use http_body_util::BodyExt;
    let tree: serde_json::Value =
        serde_json::from_slice(&response.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(
        tree["items"],
        serde_json::json!([{
            "grantee":"peer.example","method":"GET","api":"/std/comm/message/owner~%23dev/history",
            "effect":"allow","subject_id":"aa"
        }])
    );
    assert_eq!(
        app.oneshot(call("DELETE", url, "")).await.unwrap().status(),
        http::StatusCode::NO_CONTENT
    );
}
