//! Identity-local access service. Policy and contact changes publish
//! their in-memory state only after the database transaction commits.
mod authorization;
mod decisions;
mod reviews;
mod rules;
mod schema;
pub use schema::init_schema;
use schema::initialize_standalone;
mod validation;

use authorization::{evaluate, has_policy};
use rules::{load_policies, write_rule};
use validation::{grantee_name, method_key, rule_api, validate_name, validate_request_path};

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
    PermissionSet, Policies, ReviewGroup, ReviewItem, ReviewKind, ReviewMode, ReviewStatus,
    ReviewStatusInfo, SubjectId, Visitor,
    policy::database_api,
    review::{LiveReviews, ReviewContext, ReviewSource, ReviewTarget, now},
};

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

/// Path rules apply to descendants. Operation rules belong to one publisher's
/// route template and can be created only by an approved permission set.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RuleScope {
    Path,
    Operation { package: String },
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ScopedRule {
    pub rule: RuleRecord,
    pub scope: RuleScope,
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
            tx.execute(
                "DELETE FROM access_rule WHERE grantee=?1 AND scope='operation'",
                [name],
            )
            .map_err(Error::from)?;
            tx.execute(
                "UPDATE access_review SET stage='expired',updated_at=?1
                 WHERE visitor=?2 AND stage='pending' AND reason=?3",
                params![now(), name, ReviewSource::FriendDefault.stored()],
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
        self.reviews
            .cancel_defaults(|target| has_policy(policies, &self.owner_name, target));
    }

    fn commit_rules(&self, tx: Transaction<'_>, policies: &mut Policies) -> Result<(), Error> {
        let next = load_policies(&tx, &self.owner_name)?;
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
                    params![
                        time,
                        method.as_str(),
                        api,
                        grantee,
                        ReviewSource::FriendDefault.stored()
                    ],
                )?;
            }
            // A rule on the released operation supersedes the same reviews
            // as one on the current operation, even across a process restart.
            tx.execute(
                "WITH original AS (
                     SELECT id,json_extract(permission_snapshot,'$.wire.method') AS method,
                               json_extract(permission_snapshot,'$.wire.path') AS api
                     FROM access_review WHERE reason=?5 AND permission_snapshot IS NOT NULL
                       AND (?4 IN ('**','*?') OR visitor=?4)
                       AND (stage='pending' OR (stage='allowed' AND remember=0
                           AND consumed_at IS NULL AND invalidated_at IS NULL))
                 )
                 UPDATE access_review SET updated_at=?1,
                    stage=CASE WHEN stage='pending' THEN 'expired' ELSE stage END,
                    invalidated_at=CASE WHEN stage='allowed' THEN ?1 ELSE invalidated_at END
                 WHERE id IN (SELECT id FROM original WHERE api IS NOT NULL
                     AND (?2='*' OR method=?2)
                     AND (?3='/' OR api=?3 OR substr(api,1,length(?3)+1)=?3||'/'))",
                params![
                    time,
                    method.as_str(),
                    api,
                    grantee,
                    ReviewSource::FriendDefault.stored()
                ],
            )?;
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
}
