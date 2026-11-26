use super::*;

#[test]
fn policy_values_have_one_canonical_conversion_path() {
    assert_eq!("*".parse(), Ok(Method::Unspecified));
    assert_eq!("GET".parse(), Ok(Method::Specified(http::Method::GET)));
    assert!(matches!(
        "get".parse::<Method>(),
        Err(PolicyError::UnknownMethod { .. })
    ));

    assert_eq!("allow".parse(), Ok(Effect::Allow));
    assert_eq!(<&'static str>::from(Effect::Review), "review");
    assert!(matches!(
        "unknown".parse::<Effect>(),
        Err(PolicyError::InvalidEffect { .. })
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
    assert_eq!(Grantee::try_from((4, "*?".into())), Ok(Grantee::All));
    assert!(matches!(
        Grantee::try_from((0, "*?".into())),
        Err(PolicyError::ParseError { .. })
    ));
    assert!(matches!(
        "@example.edu".parse::<Grantee>(),
        Err(PolicyError::InvalidGroup { .. })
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
fn named_full_access_overrides_child_rules_until_revoked() {
    let mut policies = Policies::default();
    let agent = Grantee::One("zero.ai.dhttp.net".into());
    let conversation = "/std/comm/message/sky.lee";
    let file = "/std/comm/message/sky.lee/file";
    policies.modify(
        Method::Specified(http::Method::POST),
        conversation,
        Effect::Deny,
        agent.clone(),
    );
    policies.modify(
        Method::Specified(http::Method::GET),
        file,
        Effect::Review,
        agent.clone(),
    );
    policies.modify(Method::Unspecified, "/", Effect::Allow, agent.clone());

    let subjects = [agent.clone(), Grantee::Named, Grantee::All];
    assert_eq!(
        policies
            .evaluate(&http::Method::POST, conversation, &subjects)
            .0,
        Effect::Allow
    );
    assert_eq!(
        policies
            .evaluate(&http::Method::GET, &format!("{file}/abc"), &subjects)
            .0,
        Effect::Allow
    );
    assert_eq!(
        policies
            .evaluate(&http::Method::GET, conversation, &subjects)
            .0,
        Effect::Allow
    );
    policies.remove(Method::Unspecified, "/", agent);
    assert_eq!(
        policies
            .evaluate(&http::Method::GET, conversation, &subjects)
            .0,
        Effect::Deny
    );
    assert_eq!(
        policies.evaluate(&http::Method::GET, file, &subjects).0,
        Effect::Review
    );
}

#[test]
fn named_full_access_overrides_public_denial_only_for_the_delegate() {
    let mut policies = Policies::default();
    let zero = Grantee::One("zero.ai".into());
    let path = "/std/contact/list";
    let get = http::Method::GET;
    policies.modify(
        Method::Specified(get.clone()),
        path,
        Effect::Deny,
        Grantee::All,
    );
    policies.modify(Method::Unspecified, "/", Effect::Allow, zero.clone());
    let subjects = [zero.clone(), Grantee::Named, Grantee::All];
    assert_eq!(policies.evaluate(&get, path, &subjects).0, Effect::Allow);
    for visitor in [Grantee::One("sky.lee".into()), Grantee::Anony] {
        assert_eq!(
            policies.evaluate(&get, path, &[visitor, Grantee::All]).0,
            Effect::Deny
        );
    }
    policies.modify(Method::Specified(get.clone()), path, Effect::Review, zero);
    assert_eq!(policies.evaluate(&get, path, &subjects).0, Effect::Allow);
}
