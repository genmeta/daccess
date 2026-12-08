use super::*;

#[test]
fn review_mode_defaults_to_break_and_rejects_duplicate_headers() {
    let mut fields = http::HeaderMap::new();
    assert_eq!(
        ReviewMode::from_headers(&fields).unwrap(),
        ReviewMode::Break
    );
    fields.append("if-reviewed", "waiting".parse().unwrap());
    fields.append("if-reviewed", "break".parse().unwrap());
    assert!(ReviewMode::from_headers(&fields).is_err());
}

#[test]
fn pending_response_points_to_the_acl_managed_status_resource() {
    let response = PendingReviewResponse::from(PendingReview::new(12));
    assert_eq!(response.status, "pending_review");
    assert_eq!(response.review_id, 12);
    assert_eq!(response.status_url, "/std/acl/review/12");
}

#[test]
fn review_mode_accepts_single_defined_values() {
    let mut fields = http::HeaderMap::new();
    fields.insert("if-reviewed", "waiting".parse().unwrap());
    assert_eq!(
        ReviewMode::from_headers(&fields).unwrap(),
        ReviewMode::Waiting
    );
    fields.insert("if-reviewed", "break".parse().unwrap());
    assert_eq!(
        ReviewMode::from_headers(&fields).unwrap(),
        ReviewMode::Break
    );
    fields.insert("if-reviewed", "Waiting".parse().unwrap());
    assert!(matches!(
        ReviewMode::from_headers(&fields),
        Err(Error::InvalidInput(_))
    ));
}
