use std::{
    collections::HashMap,
    path::Path,
    sync::{
        Arc, Mutex, MutexGuard,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

use rusqlite::{Connection, OptionalExtension, Row, Transaction, TransactionBehavior, params};
use tokio::sync::RwLock;

use crate::{
    Action, Effect, Error, Grantee, Headers, LiveReview, Method, PendingReview, PermissionMatch,
    PermissionSet, Policies, ReviewItem, ReviewKind, ReviewMode, ReviewStatus, ReviewStatusInfo,
    SubjectId, Visitor,
    policy::database_api,
    review::{LiveReviews, ReviewTarget, now},
};

pub(crate) const FRIEND_DEFAULT: &str = "friend_default";
const REVIEW_TTL: i64 = 86_400;
const STANDALONE_SCHEMA_VERSION: i64 = 1;
const SCOPED_REVIEW: &str = "matched scoped review rule";
const EXPIRED: &str = "stage = 'expired' OR (stage = 'pending' AND expired_after <= ?1)
    OR (stage = 'allowed' AND remember = 0 AND consumed_at IS NULL
        AND (invalidated_at IS NOT NULL OR grant_expires_at <= ?1))";
const DELETE_RULE: &str = "DELETE FROM access_rule WHERE grantee = ?1 AND method = ?2 AND api = ?3";
const CONSUME_GRANT: &str = "UPDATE access_review SET consumed_at = ?1, updated_at = ?1 WHERE id = (
    SELECT id FROM access_review WHERE visitor = ?2 AND visitor_sid = ?3 AND method = ?4 AND api = ?5
      AND stage = 'allowed' AND remember = 0 AND consumed_at IS NULL AND invalidated_at IS NULL
      AND (grant_expires_at IS NULL OR grant_expires_at > ?1) AND reason=?6
      AND NOT EXISTS (SELECT 1 FROM access_review_permission WHERE review_id=access_review.id AND definition IS NOT ?7)
      ORDER BY id LIMIT 1)";
const EXPIRE_PENDING: &str = "UPDATE access_review SET stage = 'expired', updated_at = ?1
    WHERE visitor = ?2 AND visitor_sid = ?3 AND method = ?4 AND api = ?5
      AND stage = 'pending' AND (expired_after <= ?1 OR reason<>?6 OR
        (SELECT definition FROM access_review_permission WHERE review_id=access_review.id) IS NOT ?7)";
const UPSERT_PENDING: &str = "INSERT INTO access_review
    (visitor, visitor_sid, method, api, reason, stage, created_at, updated_at, expired_after)
    VALUES (?1, ?2, ?3, ?4, ?5, 'pending', ?6, ?6, ?7)
    ON CONFLICT (visitor, visitor_sid, method, api) WHERE stage = 'pending'
    DO UPDATE SET updated_at = excluded.updated_at RETURNING id";
const INVALIDATE_GRANTS: &str = "UPDATE access_review SET invalidated_at = ?1, updated_at = ?1
    WHERE stage = 'allowed' AND remember = 0 AND consumed_at IS NULL AND invalidated_at IS NULL
      AND (grant_expires_at IS NULL OR grant_expires_at > ?1) AND (?2 = '*' OR method = ?2)
      AND (?3 = '/' OR api = ?3 OR substr(api, 1, length(?3) + 1) = ?3 || '/')
      AND (?4 IN ('**', '*?') OR visitor = ?4)";

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RuleRecord {
    pub grantee: String,
    pub method: Method,
    pub api: String,
    pub effect: Effect,
    pub created_at: i64,
    pub updated_at: i64,
}

/// Result of a host lookup after both the current and released policies miss.
/// Only an existing rule or the review process can authorize the request.
pub enum OnMiss {
    Deny,
    Review,
    Operation(PermissionMatch),
}

pub enum ReviewId {
    Persistent(i64),
    Live(i64),
}

#[derive(Debug)]
pub enum AuthResult {
    Allowed,
    Denied,
    Reviewing(PendingReview),
    Waiting(LiveReview),
}

pub struct AccessService {
    conn: Mutex<Connection>,
    owner_name: String,
    subjects: RwLock<HashMap<String, SubjectId>>,
    policies: RwLock<Policies>,
    policy_version: Arc<AtomicU64>,
    reviews: LiveReviews,
}

pub fn init_schema(conn: &Connection) -> Result<(), Error> {
    conn.execute_batch(include_str!("sql/schema.sql"))?;
    let ready: bool = conn.query_row(
        "SELECT count(*)=2 FROM sqlite_schema WHERE type='table'
         AND name IN ('access_operation_rule','access_review_permission')",
        [],
        |r| r.get(0),
    )?;
    if !ready {
        const MIGRATION: &str = include_str!("sql/migrations/v2_permission_reviews.sql");
        if conn.is_autocommit() {
            let tx = conn.unchecked_transaction()?;
            tx.execute_batch(MIGRATION)?;
            tx.commit()?;
        } else {
            conn.execute_batch(MIGRATION)?;
        }
    }
    Ok(())
}

fn initialize_standalone(conn: &mut Connection) -> Result<(), Error> {
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let version: i64 = tx.pragma_query_value(None, "user_version", |row| row.get(0))?;
    match version {
        STANDALONE_SCHEMA_VERSION => return Ok(()),
        0 => (),
        _ => {
            return Err(Error::InvalidInput(format!(
                "unsupported access database version {version}"
            )));
        }
    }
    let empty: bool = tx.query_row(
        "SELECT NOT EXISTS (SELECT 1 FROM sqlite_schema WHERE name NOT LIKE 'sqlite_%')",
        [],
        |row| row.get(0),
    )?;
    if !empty {
        return Err(Error::InvalidInput(
            "unrecognized unversioned access database".into(),
        ));
    }
    init_schema(&tx)?;
    tx.pragma_update(None, "user_version", STANDALONE_SCHEMA_VERSION)?;
    tx.commit()?;
    Ok(())
}

impl AccessService {
    pub fn open(
        path: impl AsRef<Path>,
        owner_name: impl Into<String>,
        owner_subject: SubjectId,
        subjects: HashMap<String, SubjectId>,
    ) -> Result<Self, Error> {
        let mut conn = Connection::open(path)?;
        conn.busy_timeout(Duration::from_millis(3000))?;
        initialize_standalone(&mut conn)?;
        conn.pragma_update(None, "journal_mode", "WAL")?;
        Self::from_connection(conn, owner_name, owner_subject, subjects)
    }

    pub fn from_connection(
        conn: Connection,
        owner_name: impl Into<String>,
        owner_subject: SubjectId,
        mut subjects: HashMap<String, SubjectId>,
    ) -> Result<Self, Error> {
        let owner_name = owner_name.into();
        validate_name(&owner_name)?;
        conn.busy_timeout(Duration::from_millis(3000))?;
        conn.pragma_update(None, "foreign_keys", true)?;
        init_schema(&conn)?;
        let policies = load_policies(&conn, &owner_name)?;
        subjects.insert(owner_name.clone(), owner_subject);
        Ok(Self {
            conn: Mutex::new(conn),
            owner_name,
            subjects: RwLock::new(subjects),
            policies: RwLock::new(policies),
            policy_version: Arc::new(AtomicU64::new(0)),
            reviews: LiveReviews::default(),
        })
    }

    pub async fn set_subject(
        &self,
        name: impl Into<String>,
        subject_id: SubjectId,
    ) -> Result<(), Error> {
        let name = name.into();
        validate_name(&name)?;
        if name == self.owner_name {
            return Err(Error::Conflict(
                "cannot overwrite the owner's subject ID".into(),
            ));
        }
        let mut subjects = self.subjects.write().await;
        if subjects.get(&name) != Some(&subject_id) {
            subjects.insert(name, subject_id);
            self.policy_version.fetch_add(1, Ordering::Release);
        }
        Ok(())
    }

    pub async fn remove_subject(&self, name: &str) {
        if name != self.owner_name {
            let mut subjects = self.subjects.write().await;
            if subjects.remove(name).is_some() {
                self.policy_version.fetch_add(1, Ordering::Release);
            }
        }
    }

    pub fn policy_version(&self) -> u64 {
        self.policy_version.load(Ordering::Acquire)
    }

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
        self.authorize(headers, visitor, decision, None, None::<Eligibility>)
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
        self.authorize(headers, visitor, None, Some(wire), None::<Eligibility>)
            .await
    }

    /// Only an authenticated, bound visitor with no matching policy can use this fallback.
    pub async fn auth_or_review(
        &self,
        headers: Headers,
        visitor: &Visitor,
        on_miss: impl FnOnce(&Connection, &ReviewTarget) -> Result<bool, Error> + Send,
    ) -> Result<AuthResult, Error> {
        self.auth_permission(headers, visitor, None, |db, target| {
            Ok(if on_miss(db, target)? {
                OnMiss::Review
            } else {
                OnMiss::Deny
            })
        })
        .await
    }

    /// Compare both policies first. Resolve the current operation only for a
    /// bound visitor on a miss, using the same transaction as grant consumption.
    pub async fn auth_permission(
        &self,
        headers: Headers,
        visitor: &Visitor,
        wire: Option<(http::Method, String)>,
        on_miss: impl FnOnce(&Connection, &ReviewTarget) -> Result<OnMiss, Error> + Send,
    ) -> Result<AuthResult, Error> {
        self.authorize(headers, Some(visitor), None, wire, Some(on_miss))
            .await
    }

    /// Check configured access without consuming a grant or registering a review.
    pub async fn allows(
        &self,
        headers: &Headers,
        visitor: Option<&Visitor>,
        wire: Option<(http::Method, String)>,
    ) -> Result<bool, Error> {
        ReviewMode::from_headers(&headers.fields)?;
        let mut headers = headers.clone();
        let policies = self.policies.read().await;
        let subjects = self.subjects.read().await;
        let matched = select(&policies, &self.owner_name, &mut headers, visitor, wire)?;
        Ok(match matched {
            Some((Effect::Allow, _, _, Grantee::One(_))) => {
                visitor.is_some_and(|v| subjects.get(v.name()) == Some(v.subject_id()))
            }
            Some((Effect::Allow, ..)) => true,
            _ => false,
        })
    }

    async fn authorize(
        &self,
        mut headers: Headers,
        visitor: Option<&Visitor>,
        decision: Option<(Effect, Grantee)>,
        wire: Option<(http::Method, String)>,
        on_miss: Option<impl FnOnce(&Connection, &ReviewTarget) -> Result<OnMiss, Error> + Send>,
    ) -> Result<AuthResult, Error> {
        let mode = ReviewMode::from_headers(&headers.fields)?;
        // Order evaluation, grant consumption and registration with all policy changes.
        let policies = self.policies.read().await;
        let subjects = self.subjects.read().await;
        let selected = select(&policies, &self.owner_name, &mut headers, visitor, wire)?;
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
            Some((Effect::Allow, _, _, Grantee::One(_))) if mismatch => "subject_id changed".into(),
            Some((Effect::Allow, _, _, Grantee::One(_))) if binding.is_none() && !scoped => {
                "subject_id unbound".into()
            }
            Some((Effect::Allow, ..)) => return Ok(AuthResult::Allowed),
            Some((Effect::Deny, ..)) => return Ok(AuthResult::Denied),
            Some((Effect::Review, matched_method, matched_api, grantee)) => {
                let source = if scoped {
                    SCOPED_REVIEW
                } else {
                    "matched review rule"
                };
                format!(
                    "{source}: {} {matched_api} {grantee}",
                    matched_method.as_str()
                )
            }
            None if on_miss.is_some()
                && binding.is_some()
                && !mismatch
                && visitor.is_some_and(|v| v.name() != self.owner_name) =>
            {
                FRIEND_DEFAULT.into()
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
        let mut target = ReviewTarget {
            permission: None,
            visitor: visitor.clone(),
            method: method.into(),
            api: api.into(),
        };
        let mut conn = self.connection();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        if reason == FRIEND_DEFAULT {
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
                    target.permission = matched.set;
                }
            }
        }
        let time = now();
        let definition = target
            .permission
            .as_ref()
            .map(PermissionSet::encode)
            .transpose()?;
        let key = params![time, name, subject, method, api, reason, definition];
        if !mismatch && tx.execute(CONSUME_GRANT, key)? == 1 {
            tx.commit()?;
            return Ok(AuthResult::Allowed);
        }
        tx.execute(EXPIRE_PENDING, key)?;
        if mode == ReviewMode::Waiting {
            tx.commit()?;
            return Ok(AuthResult::Waiting(self.reviews.add(target, reason)));
        }
        let deadline = time + REVIEW_TTL;
        let id = tx.query_row(
            UPSERT_PENDING,
            params![name, subject, method, api, reason, time, deadline],
            |row| row.get(0),
        )?;
        if let Some(definition) = definition {
            tx.execute(
                "INSERT INTO access_review_permission(review_id,definition) VALUES (?1,?2)
                ON CONFLICT(review_id) DO NOTHING",
                params![id, definition],
            )?;
        }
        tx.commit()?;
        Ok(AuthResult::Reviewing(PendingReview::new(id)))
    }

    pub async fn set_rule(
        &self,
        method: Method,
        api: &str,
        effect: Effect,
        grantee: Grantee,
    ) -> Result<(), Error> {
        let api = rule_api(api)?;
        let method = method_key(&method)?;
        let name = grantee_name(&grantee)?;
        self.change_rules(|tx| {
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
        self.change_rules(|tx| {
            let count = tx.execute(
                "DELETE FROM access_operation_rule WHERE grantee=?1 AND method=?2 AND api=?3",
                params![name, method, api],
            )?;
            Ok(tx.execute(DELETE_RULE, params![name, method, api])? + count != 0)
        })
        .await
    }

    pub async fn remove_rules_for_grantee(&self, grantee: &str) -> Result<u64, Error> {
        let selector = grantee.parse::<Grantee>()?;
        self.change_rules(|tx| {
            if let Grantee::One(name) = &selector {
                validate_name(name)?;
                tx.execute(INVALIDATE_GRANTS, params![now(), "*", "/", name])?;
            }
            let extra = tx.execute(
                "DELETE FROM access_operation_rule WHERE grantee=?1",
                [grantee],
            )?;
            Ok(
                (tx.execute("DELETE FROM access_rule WHERE grantee = ?1", [grantee])? + extra)
                    as u64,
            )
        })
        .await
    }

    pub async fn remove_rules_for_api(&self, api: &str) -> Result<u64, Error> {
        let api = rule_api(api)?;
        self.change_rules(|tx| {
            let extra = tx.execute("DELETE FROM access_operation_rule WHERE api=?1", [api])?;
            Ok((tx.execute("DELETE FROM access_rule WHERE api = ?1", [api])? + extra) as u64)
        })
        .await
    }

    pub async fn list_rules(&self) -> Result<Vec<RuleRecord>, Error> {
        read_rules(&self.connection(), None, None)
    }

    pub async fn list_rules_for_grantee(&self, grantee: &str) -> Result<Vec<RuleRecord>, Error> {
        read_rules(&self.connection(), Some(grantee), None)
    }

    pub async fn list_rules_for_api(&self, api: &str) -> Result<Vec<RuleRecord>, Error> {
        read_rules(&self.connection(), None, Some(rule_api(api)?))
    }

    pub async fn reload_policies(&self) -> Result<(), Error> {
        self.change_rules(|_| Ok(())).await
    }

    fn connection(&self) -> MutexGuard<'_, Connection> {
        self.conn.lock().unwrap_or_else(|error| error.into_inner())
    }

    /// Apply the host's contact mutation and publish its binding only after commit.
    /// A missing binding means the contact and its named permissions were deleted.
    pub async fn change_contact<T, E: From<Error>>(
        &self,
        name: &str,
        apply: impl FnOnce(&Connection) -> Result<(T, Option<SubjectId>), E> + Send,
    ) -> Result<T, E> {
        validate_name(name)?;
        if name == self.owner_name {
            return Err(Error::Conflict("cannot change owner binding".into()).into());
        }
        let mut policies = self.policies.write().await;
        let mut subjects = self.subjects.write().await;
        let mut conn = self.connection();
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(Error::from)?;
        let (result, binding) = apply(&tx)?;
        let invalidate = binding.is_none()
            || subjects
                .get(name)
                .is_some_and(|old| Some(old) != binding.as_ref());
        if invalidate {
            tx.execute("DELETE FROM access_operation_rule WHERE grantee=?1", [name])
                .map_err(Error::from)?;
            tx.execute(
                "UPDATE access_review SET stage='expired',updated_at=?1
                 WHERE visitor=?2 AND stage='pending' AND reason=?3",
                params![now(), name, FRIEND_DEFAULT],
            )
            .map_err(Error::from)?;
            tx.execute(INVALIDATE_GRANTS, params![now(), "*", "/", name])
                .map_err(Error::from)?;
        }
        if binding.is_none() {
            tx.execute("DELETE FROM access_rule WHERE grantee=?1", [name])
                .map_err(Error::from)?;
        }
        self.commit_rules(tx, &mut policies)?;
        self.cancel_superseded(&policies);
        if let Some(subject) = binding {
            subjects.insert(name.into(), subject);
        } else {
            subjects.remove(name);
        }
        if invalidate {
            self.reviews
                .cancel_defaults(|target| target.visitor.name() == name);
        }
        Ok(result)
    }

    async fn change_rules<T>(
        &self,
        change: impl FnOnce(&Connection) -> Result<T, Error>,
    ) -> Result<T, Error> {
        let mut policies = self.policies.write().await;
        let mut conn = self.connection();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let result = change(&tx)?;
        self.commit_rules(tx, &mut policies)?;
        self.cancel_superseded(&policies);
        Ok(result)
    }

    fn cancel_superseded(&self, policies: &Policies) {
        self.reviews.cancel_defaults(|target| {
            target.method.parse().is_ok_and(|method| {
                evaluate(
                    policies,
                    &self.owner_name,
                    &method,
                    &target.api,
                    Some(&target.visitor),
                )
                .is_some()
            })
        });
    }

    fn commit_rules(&self, tx: Transaction<'_>, policies: &mut Policies) -> Result<(), Error> {
        let next = load_policies(&tx, &self.owner_name)?;
        // Direct grants may also arrive through the host's contact transaction.
        // Once replaced, an operation rule must not reappear on later removal.
        tx.execute(
            "DELETE FROM access_operation_rule AS op WHERE EXISTS (
            SELECT 1 FROM access_rule AS r WHERE r.grantee=op.grantee
            AND r.method=op.method AND r.api=op.api)",
            [],
        )?;
        let time = now();
        let removed = policies
            .entries()
            .filter(|(api, method, grantee, _)| next.effect(api, method, grantee).is_none());
        let changed = next.entries().filter(|(api, method, grantee, effect)| {
            policies.effect(api, method, grantee) != Some(*effect)
        });
        for (api, method, grantee, _) in removed.chain(changed) {
            // A matching ACL supersedes the default, even if it also asks for review.
            // Removing that rule later must not bring the old round back to life.
            if next.effect(api, method, grantee).is_some() {
                tx.execute(
                    "UPDATE access_review SET stage='expired',updated_at=?1
                     WHERE stage='pending' AND reason=?5 AND (?2='*' OR method=?2)
                       AND (?3='/' OR api=?3 OR substr(api,1,length(?3)+1)=?3||'/')
                       AND (?4 IN ('**','*?') OR visitor=?4)",
                    params![time, method.as_str(), api, grantee, FRIEND_DEFAULT],
                )?;
            }
            tx.execute(
                INVALIDATE_GRANTS,
                params![time, method.as_str(), api, grantee],
            )?;
        }
        tx.commit()?;
        *policies = next;
        self.policy_version.fetch_add(1, Ordering::Release);
        Ok(())
    }

    pub async fn list_pending_reviews(&self) -> Result<Vec<ReviewItem>, Error> {
        let conn = self.connection();
        let mut items = read_reviews(&conn, "stage = 'pending' AND expired_after > ?1")?;
        items.extend(self.reviews.pending());
        items.sort_by_key(|item| std::cmp::Reverse((item.requested_at, item.id)));
        // Keep each receipt independently addressable. Present one decision per
        // authenticated applicant and immutable set, oldest request first.
        let mut grouped: Vec<ReviewItem> = Vec::new();
        let mut positions = HashMap::<(String, String, String), usize>::new();
        for item in items.into_iter().rev() {
            if let Some(set) = &item.permission {
                let key = (
                    item.visitor.clone(),
                    item.visitor_sid.clone(),
                    set.encode()?,
                );
                if let Some(i) = positions.get(&key) {
                    grouped[*i].request_count += 1;
                    continue;
                }
                positions.insert(key, grouped.len());
            }
            grouped.push(item);
        }
        grouped.reverse();
        Ok(grouped)
    }

    pub async fn list_expired_reviews(&self) -> Result<Vec<ReviewItem>, Error> {
        read_reviews(&self.connection(), EXPIRED)
    }

    pub async fn review_status(
        &self,
        id: i64,
        visitor: &Visitor,
    ) -> Result<ReviewStatusInfo, Error> {
        validate_name(visitor.name())?;
        let conn = self.connection();
        let sql = format!(
            "SELECT CASE WHEN ({EXPIRED}) THEN 'expired'
                         WHEN stage = 'allowed' AND remember = 0 AND consumed_at IS NOT NULL
                            THEN 'consumed'
                         ELSE stage END,
                    remember, CASE WHEN stage = 'allowed' AND remember = 0
                                   THEN coalesce(invalidated_at, grant_expires_at)
                                   ELSE expired_after END
             FROM access_review WHERE id = ?2 AND visitor = ?3 AND visitor_sid = ?4",
        );
        conn.query_row(
            &sql,
            params![now(), id, visitor.name(), visitor.subject_id().as_str()],
            |row| {
                let status = match row.get_ref(0)?.as_str()? {
                    "pending" => ReviewStatus::Pending,
                    "expired" => ReviewStatus::Expired,
                    "denied" => ReviewStatus::Denied,
                    "allowed" => ReviewStatus::Allowed,
                    "consumed" => ReviewStatus::Consumed,
                    _ => return Err(rusqlite::Error::InvalidQuery),
                };
                Ok(ReviewStatusInfo {
                    status,
                    remember: row.get(1)?,
                    valid_before: row.get(2)?,
                })
            },
        )
        .optional()?
        .ok_or_else(|| Error::NotFound(format!("review {id}")))
    }

    pub async fn decide_persistent_review(
        &self,
        id: i64,
        action: Action,
        remember: bool,
    ) -> Result<(), Error> {
        self.decide(ReviewId::Persistent(id), action, remember)
            .await
    }

    pub async fn decide_live_review(
        &self,
        id: i64,
        action: Action,
        remember: bool,
    ) -> Result<(), Error> {
        self.decide(ReviewId::Live(id), action, remember).await
    }

    async fn decide(&self, source: ReviewId, action: Action, remember: bool) -> Result<(), Error> {
        self.decide_with(source, action, remember, |_, _| Ok(false))
            .await
    }

    pub async fn decide_with(
        &self,
        source: ReviewId,
        action: Action,
        remember: bool,
        still_eligible: impl FnOnce(&Connection, &ReviewTarget) -> Result<bool, Error> + Send,
    ) -> Result<(), Error> {
        if let ReviewId::Live(id) = source
            && !remember
        {
            let policies = self.policies.read().await;
            let subjects = self.subjects.read().await;
            let (target, reason) = self
                .reviews
                .target(id)
                .ok_or_else(|| Error::NotFound(format!("live review {id}")))?;
            validate_decision(
                &policies,
                &self.owner_name,
                &subjects,
                &target,
                &reason,
                (action, false),
                || still_eligible(&self.connection(), &target),
            )?;
            return self.reviews.resolve_one(id, action);
        }
        let mut policies = self.policies.write().await;
        let mut subjects = self.subjects.write().await;
        let mut conn = self.connection();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let time = now();
        let (stage, effect) = match action {
            Action::Allow => ("allowed", Effect::Allow),
            Action::Deny => ("denied", Effect::Deny),
        };
        let (target, reason) = match source {
            ReviewId::Live(id) => self
                .reviews
                .target(id)
                .ok_or_else(|| Error::NotFound(format!("live review {id}")))?,
            ReviewId::Persistent(id) => {
                let mut statement = tx.prepare(
                    "SELECT visitor, visitor_sid, method, api, reason, stage, remember, expired_after,
                         (SELECT definition FROM access_review_permission WHERE review_id=access_review.id)
                     FROM access_review WHERE id = ?1",
                )?;
                let mut rows = statement.query([id])?;
                let row = rows
                    .next()?
                    .ok_or_else(|| Error::NotFound(format!("review {id}")))?;
                let previous = row.get_ref(5)?.as_str().map_err(rusqlite::Error::from)?;
                if previous == stage && row.get::<_, Option<bool>>(6)? == Some(remember) {
                    return Ok(());
                }
                if previous != "pending" || row.get::<_, i64>(7)? <= time {
                    return Err(Error::Conflict(format!(
                        "review {id} is resolved or expired"
                    )));
                }
                let sid = SubjectId::try_from(row.get::<_, String>(1)?)
                    .map_err(|error| Error::InvalidInput(error.to_string()))?;
                let visitor = Visitor::new(row.get::<_, String>(0)?, sid);
                (
                    ReviewTarget {
                        permission: PermissionSet::read(row, 8)?,
                        visitor,
                        method: row.get(2)?,
                        api: row.get(3)?,
                    },
                    row.get(4)?,
                )
            }
        };
        validate_decision(
            &policies,
            &self.owner_name,
            &subjects,
            &target,
            &reason,
            (action, remember),
            || still_eligible(&tx, &target),
        )?;
        let visitor = &target.visitor;
        let (name, sid) = (visitor.name(), visitor.subject_id());

        if let ReviewId::Persistent(id) = source
            && !remember
        {
            tx.execute(
                "UPDATE access_review SET stage = ?1, remember = 0, decided_at = ?2,
                     updated_at = ?2, grant_expires_at = NULL WHERE id = ?3",
                params![stage, time, id],
            )?;
            tx.commit()?;
            return Ok(());
        }
        if let Some(set) = &target.permission {
            // Preserve pre-existing explicit policies. Template rows are looked
            // up only for a matching operation, never as inheritable prefixes.
            for op in &set.endpoints {
                let method = op
                    .method
                    .parse::<http::Method>()
                    .map_err(|_| Error::InvalidInput("invalid permission method".into()))?;
                method_key(&Method::Specified(method.clone()))?;
                let api = rule_api(&op.path)?;
                if evaluate(&policies, &self.owner_name, &method, api, Some(visitor)).is_some() {
                    continue;
                }
                tx.execute(
                    "INSERT INTO access_operation_rule
                    (grantee,visitor_sid,package,method,api,effect,created_at,updated_at)
                    VALUES (?1,?2,?3,?4,?5,?6,?7,?7)
                    ON CONFLICT(grantee,method,api) DO UPDATE SET
                     visitor_sid=excluded.visitor_sid,package=excluded.package,
                     effect=excluded.effect,updated_at=excluded.updated_at
                    WHERE access_operation_rule.package<>excluded.package
                       OR access_operation_rule.visitor_sid<>excluded.visitor_sid",
                    params![
                        name,
                        sid.as_str(),
                        set.package,
                        op.method,
                        api,
                        effect.as_str(),
                        time
                    ],
                )?;
            }
            let definition = set.encode()?;
            tx.execute(
                "UPDATE access_review SET stage=?1,remember=1,decided_at=?2,updated_at=?2
                 WHERE visitor=?3 AND visitor_sid=?4 AND reason=?5 AND stage='pending' AND expired_after>?2
                   AND id IN (SELECT review_id FROM access_review_permission WHERE definition=?6)",
                params![stage,time,name,sid.as_str(),FRIEND_DEFAULT,definition])?;
            tx.execute(
                "UPDATE access_review SET invalidated_at=?1,updated_at=?1
                 WHERE visitor=?2 AND visitor_sid=?3 AND stage='allowed' AND remember=0
                   AND consumed_at IS NULL AND invalidated_at IS NULL
                   AND id IN (SELECT review_id FROM access_review_permission WHERE definition=?4)",
                params![time, name, sid.as_str(), definition],
            )?;
        } else {
            write_rule(&tx, name, &target.method, &target.api, effect)?;
            tx.execute(
                "UPDATE access_review SET stage = ?1, remember = 1, decided_at = ?2, updated_at = ?2
                 WHERE visitor = ?3 AND visitor_sid = ?4 AND method = ?5 AND api = ?6
                   AND stage = 'pending' AND expired_after > ?2 AND (reason=?7)=?8
                   AND NOT EXISTS(SELECT 1 FROM access_review_permission WHERE review_id=access_review.id)",
                params![
                    stage,
                    time,
                    name,
                    sid.as_str(),
                    target.method,
                    target.api,
                    FRIEND_DEFAULT,
                    reason == FRIEND_DEFAULT
                ],
            )?;
        }
        self.commit_rules(tx, &mut policies)?;
        if action == Action::Allow {
            subjects.entry(name.into()).or_insert_with(|| sid.clone());
        }
        self.reviews
            .resolve(&target, action, reason == FRIEND_DEFAULT);
        self.cancel_superseded(&policies);
        Ok(())
    }

    pub async fn delete_expired_review(&self, id: i64) -> Result<(), Error> {
        let mut conn = self.connection();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let sql = format!("DELETE FROM access_review WHERE id = ?2 AND ({EXPIRED})");
        if tx.execute(&sql, params![now(), id])? == 1 {
            tx.commit()?;
            return Ok(());
        }
        let exists = tx.query_row(
            "SELECT EXISTS (SELECT 1 FROM access_review WHERE id = ?1)",
            [id],
            |row| row.get(0),
        )?;
        if exists {
            return Err(Error::Conflict(format!(
                "review {id} is not eligible for deletion"
            )));
        }
        Err(Error::NotFound(format!("review {id}")))
    }
}

type Eligibility = fn(&Connection, &ReviewTarget) -> Result<OnMiss, Error>;
type Matched = (Effect, Method, String, Grantee);

fn select(
    policies: &Policies,
    owner: &str,
    headers: &mut Headers,
    visitor: Option<&Visitor>,
    wire: Option<(http::Method, String)>,
) -> Result<Option<Matched>, Error> {
    validate_request_path(&mut headers.path)?;
    method_key(&Method::Specified(headers.method.clone()))?;
    if let Some(v) = visitor {
        validate_name(v.name())?;
    }
    let current = evaluate(policies, owner, &headers.method, headers.api(), visitor);
    if let Some((method, mut path)) = wire {
        validate_request_path(&mut path)?;
        method_key(&Method::Specified(method.clone()))?;
        let released = evaluate(policies, owner, &method, &path, visitor);
        if released.as_ref().map(policy_specificity) > current.as_ref().map(policy_specificity) {
            headers.method = method;
            headers.path = path;
            return Ok(released);
        }
    }
    Ok(current)
}

fn validate_decision(
    policies: &Policies,
    owner_name: &str,
    subjects: &HashMap<String, SubjectId>,
    target: &ReviewTarget,
    reason: &str,
    (action, remember): (Action, bool),
    eligible: impl FnOnce() -> Result<bool, Error>,
) -> Result<(), Error> {
    let visitor = &target.visitor;
    let name = visitor.name();
    validate_name(name)?;
    let binding = subjects.get(name);
    if reason == FRIEND_DEFAULT {
        let method = target
            .method
            .parse()
            .map_err(|_| Error::InvalidInput("invalid review method".into()))?;
        if name == owner_name
            || binding != Some(visitor.subject_id())
            || evaluate(policies, owner_name, &method, &target.api, Some(visitor)).is_some()
            || !eligible()?
        {
            return Err(Error::Conflict(
                "friend review is no longer applicable".into(),
            ));
        }
        return Ok(());
    }
    if binding.is_some_and(|known| known != visitor.subject_id()) {
        return match action {
            Action::Allow => Err(Error::Conflict(format!("subject_id changed for {name:?}"))),
            Action::Deny => Ok(()),
        };
    }
    if !remember && !reason.starts_with(SCOPED_REVIEW) {
        let method = target
            .method
            .parse()
            .map_err(|_| Error::InvalidInput("invalid review method".into()))?;
        let (effect, _, _, grantee) =
            evaluate(policies, owner_name, &method, &target.api, Some(visitor))
                .ok_or_else(|| Error::Conflict("request no longer requires review".into()))?;
        let unbound =
            effect == Effect::Allow && matches!(grantee, Grantee::One(_)) && binding.is_none();
        if effect != Effect::Review && !unbound {
            return Err(Error::Conflict("request no longer requires review".into()));
        }
    }
    Ok(())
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

fn evaluate(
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

fn read_rules(
    conn: &Connection,
    grantee: Option<&str>,
    api: Option<&str>,
) -> Result<Vec<RuleRecord>, Error> {
    let mut rules = direct_rules(conn, grantee, api)?;
    rules.extend(query_rules(
        conn,
        grantee,
        api,
        "SELECT grantee,method,api,effect,created_at,updated_at
        FROM access_operation_rule WHERE (?1 IS NULL OR grantee=?1) AND (?2 IS NULL OR api=?2)
        ORDER BY grantee,method,api",
    )?);
    Ok(rules)
}

fn direct_rules(
    conn: &Connection,
    grantee: Option<&str>,
    api: Option<&str>,
) -> Result<Vec<RuleRecord>, Error> {
    query_rules(
        conn,
        grantee,
        api,
        "SELECT grantee, method, api, effect, created_at, updated_at FROM access_rule
         WHERE (?1 IS NULL OR grantee = ?1) AND (?2 IS NULL OR api = ?2) ORDER BY id",
    )
}

fn query_rules(
    conn: &Connection,
    grantee: Option<&str>,
    api: Option<&str>,
    sql: &str,
) -> Result<Vec<RuleRecord>, Error> {
    let mut statement = conn.prepare(sql)?;
    let mut rows = statement.query(params![grantee, api])?;
    let mut rules = Vec::new();
    while let Some(row) = rows.next()? {
        rules.push(RuleRecord {
            grantee: row.get(0)?,
            method: row.get::<_, String>(1)?.parse()?,
            api: row.get(2)?,
            effect: row.get::<_, String>(3)?.parse()?,
            created_at: row.get(4)?,
            updated_at: row.get(5)?,
        });
    }
    Ok(rules)
}

fn write_rule(
    conn: &Connection,
    grantee: &str,
    method: &str,
    api: &str,
    effect: Effect,
) -> Result<(), Error> {
    conn.execute(
        "INSERT INTO access_rule (grantee, method, api, effect, created_at, updated_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?5)
         ON CONFLICT (grantee, method, api) DO UPDATE SET effect = excluded.effect, updated_at = excluded.updated_at",
        params![grantee, method, api, effect.as_str(), now()],
    )?;
    Ok(())
}

fn load_policies(conn: &Connection, owner_name: &str) -> Result<Policies, Error> {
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

fn read_reviews(conn: &Connection, condition: &str) -> Result<Vec<ReviewItem>, Error> {
    let sql = format!(
        "SELECT id, visitor, method, api, reason, created_at,
                CASE WHEN stage = 'allowed' THEN coalesce(invalidated_at, grant_expires_at, expired_after)
                     ELSE expired_after END,visitor_sid,
                (SELECT definition FROM access_review_permission WHERE review_id=access_review.id)
         FROM access_review WHERE {condition} ORDER BY created_at DESC, id DESC",
    );
    let mut statement = conn.prepare(&sql)?;
    let reviews = statement
        .query_map([now()], |row: &Row<'_>| {
            Ok(ReviewItem {
                kind: ReviewKind::Persistent,
                visitor_sid: row.get(7)?,
                permission: PermissionSet::read(row, 8)?,
                request_count: 1,
                id: row.get(0)?,
                visitor: row.get(1)?,
                method: row.get(2)?,
                api: row.get(3)?,
                reason: row.get(4)?,
                requested_at: row.get(5)?,
                expired_after: row.get(6)?,
            })
        })?
        .collect::<Result<_, _>>()?;
    Ok(reviews)
}

fn rule_api(api: &str) -> Result<&str, Error> {
    validate_path(api)?;
    if api.contains('?') {
        return Err(Error::InvalidInput(format!("invalid rule path {api:?}")));
    }
    Ok(database_api(api))
}

fn validate_request_path(path: &mut String) -> Result<(), Error> {
    if invalid_uri_characters(path) {
        return Err(Error::InvalidInput(format!("invalid ACL path {path:?}")));
    }
    if let Some(query) = path.find('?') {
        path.truncate(query);
    }
    validate_path(path)
}

fn invalid_uri_characters(path: &str) -> bool {
    path.contains('#') || path.chars().any(|ch| ch.is_whitespace() || ch.is_control())
}

fn validate_path(path: &str) -> Result<(), Error> {
    if !path.starts_with('/')
        || path.contains("//")
        || invalid_uri_characters(path)
        || path.split('/').any(|segment| matches!(segment, "." | ".."))
        || path
            .as_bytes()
            .windows(3)
            .any(|bytes| matches!(bytes, [b'%', b'2', b'f' | b'F' | b'e' | b'E']))
    {
        return Err(Error::InvalidInput(format!("invalid ACL path {path:?}")));
    }
    Ok(())
}

fn method_key(method: &Method) -> Result<&str, Error> {
    let key = method.as_str();
    if key.parse::<Method>()? != *method {
        return Err(Error::InvalidInput(format!("invalid method {key:?}")));
    }
    Ok(key)
}

fn grantee_name(grantee: &Grantee) -> Result<String, Error> {
    if let Grantee::One(name) = grantee {
        validate_name(name)?;
    }
    let name = grantee.to_string();
    if name.parse::<Grantee>()? != *grantee {
        return Err(Error::InvalidInput(format!("invalid selector {name:?}")));
    }
    Ok(name)
}

fn validate_name(name: &str) -> Result<(), Error> {
    if !matches!(name.parse(), Ok(Grantee::One(_)))
        || name.chars().any(|ch| ch.is_whitespace() || ch.is_control())
    {
        return Err(Error::InvalidInput(format!(
            "invalid identity name {name:?}"
        )));
    }
    Ok(())
}
