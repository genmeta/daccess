use super::*;

#[test]
fn policy_values_have_one_canonical_conversion_path() {
    assert_eq!("*".parse(), Ok(Method::Unspecified));
    assert_eq!("GET".parse(), Ok(Method::Specified(http::Method::GET)));
    assert!(matches!(
        "get".parse::<Method>(),
        Err(PolicyError::UnknownMethod(_))
    ));

    assert_eq!("allow".parse(), Ok(Effect::Allow));
    assert_eq!(Effect::Review.as_str(), "review");
    assert!(matches!(
        "unknown".parse::<Effect>(),
        Err(PolicyError::InvalidEffect(_))
    ));

    assert_eq!(
        "alice.example".parse(),
        Ok(Grantee::One("alice.example".into()))
    );
    assert_eq!(
        "student@example.edu".parse(),
        Ok(Grantee::Group {
            title: "student".into(),
            issuer: "example.edu".into(),
        })
    );
    assert_eq!("*?".parse(), Ok(Grantee::All));
    assert_eq!("**".parse(), Ok(Grantee::Named));
    assert_eq!("?".parse(), Ok(Grantee::Anony));
    assert!(matches!(
        "@example.edu".parse::<Grantee>(),
        Err(PolicyError::InvalidGroup(_))
    ));
}

#[test]
fn falls_back_when_longest_api_has_no_matching_grantee() {
    let mut policies = Policies::default();
    policies.modify(
        Method::Specified(http::Method::GET),
        "/files/private",
        Effect::Deny,
        Grantee::One(String::from("alice.example")),
    );
    policies.modify(
        Method::Specified(http::Method::GET),
        "/files",
        Effect::Allow,
        Grantee::Named,
    );

    assert_eq!(
        policies
            .evaluate(
                &http::Method::GET,
                "/files/private/report",
                &[Grantee::One(String::from("bob.example")), Grantee::Named],
            )
            .0,
        Effect::Allow
    );
}

#[test]
fn observes_path_segment_boundaries() {
    let mut policies = Policies::default();
    policies.modify(Method::Unspecified, "/api/a", Effect::Allow, Grantee::All);

    assert_eq!(
        policies
            .evaluate(&http::Method::GET, "/api/abc", &[Grantee::All])
            .0,
        Effect::Deny
    );
    policies.remove(Method::Unspecified, "/api/a", Grantee::All);
    assert_eq!(
        policies
            .evaluate(&http::Method::GET, "/api/a", &[Grantee::All])
            .0,
        Effect::Deny
    );
}

#[test]
fn path_then_method_then_caller_supplied_grantee_order() {
    let get = Method::Specified(http::Method::GET);
    let alice = Grantee::One("alice.example".into());
    let mut policies = Policies::default();
    policies.modify(get.clone(), "/", Effect::Deny, alice.clone());
    policies.modify(Method::Unspecified, "/files", Effect::Review, alice.clone());
    assert_eq!(
        policies.evaluate(
            &http::Method::GET,
            "/files/item/",
            std::slice::from_ref(&alice)
        ),
        (
            Effect::Review,
            Method::Unspecified,
            "/files".into(),
            alice.clone()
        )
    );
    policies.modify(get.clone(), "/files", Effect::Allow, Grantee::Named);
    assert_eq!(
        policies.evaluate(
            &http::Method::GET,
            "/files",
            &[alice.clone(), Grantee::Named]
        ),
        (Effect::Allow, get.clone(), "/files".into(), Grantee::Named)
    );
    policies.modify(get.clone(), "/files", Effect::Deny, alice.clone());
    assert_eq!(
        policies
            .evaluate(
                &http::Method::GET,
                "/files",
                &[alice.clone(), Grantee::Named]
            )
            .0,
        Effect::Deny
    );
    assert_eq!(
        policies
            .evaluate(&http::Method::GET, "/files", &[Grantee::Named, alice])
            .0,
        Effect::Allow
    );
}

#[test]
fn anyone_replaces_the_category_selectors_and_vice_versa() {
    let mut policies = Policies::default();
    let method = Method::Unspecified;
    policies.modify(method.clone(), "/", Effect::Allow, Grantee::Named);
    policies.modify(method.clone(), "/", Effect::Allow, Grantee::Anony);
    policies.modify(method.clone(), "/", Effect::Review, Grantee::All);
    assert_eq!(
        policies
            .evaluate(&http::Method::GET, "/", &[Grantee::Named, Grantee::All])
            .0,
        Effect::Review
    );
    policies.modify(method, "/", Effect::Allow, Grantee::Anony);
    assert_eq!(
        policies
            .evaluate(&http::Method::GET, "/", &[Grantee::Anony, Grantee::All])
            .0,
        Effect::Allow
    );
    assert_eq!(
        policies.evaluate(&http::Method::GET, "/", &[Grantee::Named, Grantee::All]),
        (Effect::Deny, Method::Unspecified, "/".into(), Grantee::All)
    );
}
