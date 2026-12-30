//! One policy selection path for admission and read-only checks.
use super::*;

const REVIEW_TTL: i64 = 86_400;
const CONSUME_GRANT: &str = "UPDATE access_review SET consumed_at = ?1, updated_at = ?1 WHERE id = (
    SELECT id FROM access_review WHERE visitor = ?2 AND visitor_sid = ?3 AND method = ?4 AND api = ?5
      AND stage = 'allowed' AND remember = 0 AND consumed_at IS NULL AND invalidated_at IS NULL
      AND (grant_expires_at IS NULL OR grant_expires_at > ?1) AND reason=?6
      AND json_remove(permission_snapshot,'$.title') IS json_remove(?7,'$.title')
      ORDER BY id LIMIT 1)";
const EXPIRE_PENDING: &str = "UPDATE access_review SET stage = 'expired', updated_at = ?1
    WHERE visitor = ?2 AND visitor_sid = ?3 AND method = ?4 AND api = ?5
      AND stage = 'pending' AND (expired_after <= ?1 OR reason<>?6 OR
        json_remove(permission_snapshot,'$.title') IS NOT json_remove(?7,'$.title'))";
const UPSERT_PENDING: &str = "INSERT INTO access_review
    (visitor,visitor_sid,method,api,reason,stage,created_at,updated_at,expired_after,
     permission_snapshot)
    VALUES (?1,?2,?3,?4,?5,'pending',?6,?6,?7,?8)
    ON CONFLICT (visitor, visitor_sid, method, api) WHERE stage = 'pending'
    DO UPDATE SET updated_at = excluded.updated_at RETURNING id";
#[derive(PartialEq, Eq)]
enum Intent {
    Authorize,
    Check,
}

type Eligibility = fn(&Connection, &ReviewTarget) -> Result<OnMiss, Error>;
type Matched = (Effect, Method, String, Grantee);

impl AccessService {
    pub async fn auth(
        &self,
        headers: Headers,
        visitor: Option<&Visitor>,
    ) -> Result<AuthResult, Error> {
        self.auth_scoped(headers, visitor, None).await
    }

    pub async fn auth_scoped(
        &self,
        headers: Headers,
        visitor: Option<&Visitor>,
        decision: Option<(Effect, Grantee)>,
    ) -> Result<AuthResult, Error> {
        self.evaluate_request(
            headers,
            visitor,
            decision,
            None,
            None::<Eligibility>,
            Intent::Authorize,
        )
        .await
    }

    /// Select the most specific configured policy before authorizing a
    /// released wire request with a current resource equivalent.
    pub async fn auth_translated(
        &self,
        headers: Headers,
        visitor: Option<&Visitor>,
        wire: (http::Method, String),
    ) -> Result<AuthResult, Error> {
        self.evaluate_request(
            headers,
            visitor,
            None,
            Some(wire),
            None::<Eligibility>,
            Intent::Authorize,
        )
        .await
    }

    /// Compare both policies first. Resolve the current operation only for a
    /// bound visitor on a miss, using the same transaction as grant consumption.
    pub async fn authorize(
        &self,
        headers: Headers,
        visitor: &Visitor,
        wire: Option<(http::Method, String)>,
        on_miss: impl FnOnce(&Connection, &ReviewTarget) -> Result<OnMiss, Error> + Send,
    ) -> Result<AuthResult, Error> {
        self.evaluate_request(
            headers,
            Some(visitor),
            None,
            wire,
            Some(on_miss),
            Intent::Authorize,
        )
        .await
    }

    /// Reuse the admission policy and the host's trusted route resolution.
    /// A probe never consumes a grant or creates a pending or waiting review.
    pub async fn check(
        &self,
        headers: &Headers,
        visitor: Option<&Visitor>,
        wire: Option<(http::Method, String)>,
        on_miss: impl FnOnce(&Connection, &ReviewTarget) -> Result<OnMiss, Error> + Send,
    ) -> Result<bool, Error> {
        Ok(matches!(
            self.evaluate_request(
                headers.clone(),
                visitor,
                None,
                wire,
                Some(on_miss),
                Intent::Check
            )
            .await?,
            AuthResult::Allowed
        ))
    }

    async fn evaluate_request(
        &self,
        mut headers: Headers,
        visitor: Option<&Visitor>,
        decision: Option<(Effect, Grantee)>,
        mut wire: Option<(http::Method, String)>,
        on_miss: Option<impl FnOnce(&Connection, &ReviewTarget) -> Result<OnMiss, Error> + Send>,
        intent: Intent,
    ) -> Result<AuthResult, Error> {
        let mode = ReviewMode::from_headers(&headers.fields)?;
        // Order evaluation, grant consumption and registration with all policy changes.
        let policies = self.policies.read().await;
        let subjects = self.subjects.read().await;
        let selected = select(
            &policies,
            &self.owner_name,
            &mut headers,
            visitor,
            &mut wire,
        )?;
        let api = headers.api();
        let binding = visitor.and_then(|visitor| subjects.get(visitor.name()));
        let mismatch = visitor
            .zip(binding)
            .is_some_and(|(v, known)| v.subject_id() != known);
        let scoped = decision.is_some();
        let selected = decision
            .map(|(effect, g)| {
                (
                    effect,
                    Method::Specified(headers.method.clone()),
                    api.into(),
                    g,
                )
            })
            .or(selected);
        let reason = match selected {
            Some((Effect::Allow, _, _, Grantee::One(_))) if mismatch => {
                ReviewSource::SubjectChanged
            }
            Some((Effect::Allow, _, _, Grantee::One(_))) if binding.is_none() && !scoped => {
                ReviewSource::SubjectUnbound
            }
            Some((Effect::Allow, ..)) => return Ok(AuthResult::Allowed),
            Some((Effect::Deny, ..)) => return Ok(AuthResult::Denied),
            Some((Effect::Review, matched_method, matched_api, grantee)) => {
                ReviewSource::rule(scoped, matched_method.as_str(), &matched_api, &grantee)
            }
            None if on_miss.is_some()
                && binding.is_some()
                && !mismatch
                && visitor.is_some_and(|v| v.name() != self.owner_name) =>
            {
                ReviewSource::FriendDefault
            }
            None => return Ok(AuthResult::Denied),
        };
        let Some(visitor) = visitor else {
            return Ok(AuthResult::Denied);
        };
        let (name, subject, method) = (
            visitor.name(),
            visitor.subject_id().as_str(),
            headers.method.as_str(),
        );
        if intent == Intent::Check && reason != ReviewSource::FriendDefault {
            return Ok(AuthResult::Denied);
        }
        let mut target = ReviewTarget {
            context: ReviewContext::default(),
            permission: None,
            visitor: visitor.clone(),
            method: method.into(),
            api: api.into(),
        };
        let mut conn = self.connection();
        let tx = conn.transaction_with_behavior(if intent == Intent::Check {
            TransactionBehavior::Deferred
        } else {
            TransactionBehavior::Immediate
        })?;
        if reason == ReviewSource::FriendDefault {
            if let Some((method, path)) = wire {
                target.context.wire = Some(crate::Operation {
                    method: method.to_string(),
                    path: database_api(&path).into(),
                });
            }
            match on_miss.expect("checked fallback")(&tx, &target)? {
                OnMiss::Deny => return Ok(AuthResult::Denied),
                OnMiss::Review => (),
                OnMiss::Operation(matched) => {
                    if let Some(effect) = matched.effect(&tx, visitor, method, api)? {
                        return Ok(if effect == Effect::Allow {
                            AuthResult::Allowed
                        } else {
                            AuthResult::Denied
                        });
                    }
                    target.context.package = Some(matched.package);
                    target.context.template = Some(matched.template);
                    target.permission = matched.set;
                }
            }
        }
        if intent == Intent::Check {
            return Ok(AuthResult::Denied);
        }
        let time = now();
        let snapshot = target.snapshot()?;
        let key = params![time, name, subject, method, api, reason.stored(), snapshot];
        if !mismatch && tx.execute(CONSUME_GRANT, key)? == 1 {
            tx.commit()?;
            return Ok(AuthResult::Allowed);
        }
        tx.execute(EXPIRE_PENDING, key)?;
        if mode == ReviewMode::Waiting {
            tx.commit()?;
            return Ok(AuthResult::Waiting(self.reviews.add(target, reason)));
        }
        let id = tx.query_row(
            UPSERT_PENDING,
            params![
                name,
                subject,
                method,
                api,
                reason.stored(),
                time,
                time + REVIEW_TTL,
                snapshot
            ],
            |row| row.get(0),
        )?;
        tx.commit()?;
        Ok(AuthResult::Reviewing(PendingReview::new(id)))
    }
}

fn select(
    policies: &Policies,
    owner: &str,
    headers: &mut Headers,
    visitor: Option<&Visitor>,
    wire: &mut Option<(http::Method, String)>,
) -> Result<Option<Matched>, Error> {
    validate_request_path(&mut headers.path)?;
    method_key(&Method::Specified(headers.method.clone()))?;
    if let Some(v) = visitor {
        validate_name(v.name())?;
    }
    let current = evaluate(policies, owner, &headers.method, headers.api(), visitor);
    if let Some((method, path)) = wire {
        validate_request_path(path)?;
        method_key(&Method::Specified(method.clone()))?;
        let released = evaluate(policies, owner, method, path, visitor);
        if released.as_ref().map(policy_specificity) > current.as_ref().map(policy_specificity) {
            headers.method = method.clone();
            headers.path.clone_from(path);
            return Ok(released);
        }
    }
    Ok(current)
}

// A default review is eligible only while *both* operations still miss.
// Invalid stored methods must never make a review eligible.
pub(super) fn has_policy(policies: &Policies, owner: &str, target: &ReviewTarget) -> bool {
    let matched = |method: &str, api: &str| {
        method.parse().map_or(true, |method| {
            evaluate(policies, owner, &method, api, Some(&target.visitor)).is_some()
        })
    };
    matched(&target.method, &target.api)
        || target
            .context
            .wire
            .as_ref()
            .is_some_and(|wire| matched(&wire.method, &wire.path))
}

fn policy_specificity(
    (_, method, api, grantee): &(Effect, Method, String, Grantee),
) -> (usize, bool, u8) {
    (
        api.len(),
        matches!(method, Method::Specified(_)),
        grantee.specificity(),
    )
}

pub(super) fn evaluate(
    policies: &Policies,
    owner_name: &str,
    method: &http::Method,
    api: &str,
    visitor: Option<&Visitor>,
) -> Option<Matched> {
    match visitor {
        Some(visitor) if visitor.name() == owner_name => {
            policies.matched(method, api, &[Grantee::One(owner_name.into())])
        }
        Some(visitor) => policies.matched(
            method,
            api,
            &[
                Grantee::One(visitor.name().into()),
                Grantee::Named,
                Grantee::All,
            ],
        ),
        None => policies.matched(method, api, &[Grantee::Anony, Grantee::All]),
    }
}
