//! Validate and atomically apply a decision before waking waiters.
use super::*;

impl AccessService {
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
        // A live request may outlast an operation decision made through a
        // different connection. Check its actual route in the decision snapshot.
        let eligible = |db: &Connection, target: &ReviewTarget| {
            // Persistent receipts are expired by the writing transaction.
            // A second connection cannot cancel this process's live waiter.
            if matches!(source, ReviewId::Live(_))
                && has_policy(
                    &load_policies(db, &self.owner_name)?,
                    &self.owner_name,
                    target,
                )
            {
                return Ok(false);
            }
            if let (Some(package), Some(template)) =
                (&target.context.package, &target.context.template)
                && crate::permission::operation_effect(
                    db,
                    &target.visitor,
                    package,
                    &target.method,
                    template,
                )?
                .is_some()
            {
                return Ok(false);
            }
            still_eligible(db, target)
        };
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
                || {
                    let mut conn = self.connection();
                    let tx = conn.transaction()?;
                    eligible(&tx, &target)
                },
            )?;
            return self.reviews.resolve_one(id, action);
        }
        let mut policies = self.policies.write().await;
        let mut subjects = self.subjects.write().await;
        let mut conn = self.connection();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let time = now();
        let (stage, effect) = outcome(action);
        let (target, reason) = match source {
            ReviewId::Live(id) => self
                .reviews
                .target(id)
                .ok_or_else(|| Error::NotFound(format!("live review {id}")))?,
            ReviewId::Persistent(id) => {
                let mut statement = tx.prepare(
                    "SELECT visitor, visitor_sid, method, api, reason, stage, remember, expired_after,
                         permission_snapshot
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
                let (context, permission) = crate::permission::read_snapshot(row)?;
                (
                    ReviewTarget {
                        context,
                        permission,
                        visitor,
                        method: row.get(2)?,
                        api: row.get(3)?,
                    },
                    ReviewSource::from_storage(row.get(4)?),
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
            || eligible(&tx, &target),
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
            remember_set(&tx, &policies, &self.owner_name, visitor, set, action, time)?;
        } else {
            write_rule(&tx, name, &target.method, &target.api, effect)?;
            tx.execute(
                "UPDATE access_review SET stage = ?1, remember = 1, decided_at = ?2, updated_at = ?2
                 WHERE visitor = ?3 AND visitor_sid = ?4 AND method = ?5 AND api = ?6
                   AND stage = 'pending' AND expired_after > ?2 AND (reason=?7)=?8
                   AND json_type(permission_snapshot,'$.permission') IS NULL",
                params![
                    stage,
                    time,
                    name,
                    sid.as_str(),
                    target.method,
                    target.api,
                    ReviewSource::FriendDefault.stored(),
                    reason == ReviewSource::FriendDefault
                ],
            )?;
        }
        self.commit_rules(tx, &mut policies)?;
        if action == Action::Allow {
            subjects.entry(name.into()).or_insert_with(|| sid.clone());
        }
        self.reviews
            .resolve(&target, action, reason == ReviewSource::FriendDefault);
        if let Some(set) = &target.permission {
            self.reviews.cancel_defaults(|other| {
                other.visitor == target.visitor
                    && other.context.package.as_ref() == Some(&set.package)
                    && set.endpoints.iter().any(|op| {
                        op.method == other.method
                            && other.context.template.as_ref() == Some(&op.path)
                    })
            });
        }
        self.cancel_superseded(&policies);
        Ok(())
    }
}

fn outcome(action: Action) -> (&'static str, Effect) {
    match action {
        Action::Allow => ("allowed", Effect::Allow),
        Action::Deny => ("denied", Effect::Deny),
    }
}

fn remember_set(
    tx: &Transaction<'_>,
    policies: &Policies,
    owner: &str,
    visitor: &Visitor,
    set: &PermissionSet,
    action: Action,
    time: i64,
) -> Result<(), Error> {
    let (name, sid) = (visitor.name(), visitor.subject_id());
    let (stage, effect) = outcome(action);
    // Preserve pre-existing explicit policies. Template rows are looked
    // up only for a matching operation, never as inheritable prefixes.
    for op in &set.endpoints {
        let method = op
            .method
            .parse::<http::Method>()
            .map_err(|_| Error::InvalidInput("invalid permission method".into()))?;
        method_key(&Method::Specified(method.clone()))?;
        let api = rule_api(&op.path)?;
        if evaluate(policies, owner, &method, api, Some(visitor)).is_some() {
            continue;
        }
        let inserted = tx.execute(
            "INSERT INTO access_rule
                    (grantee,visitor_sid,package,method,api,effect,created_at,updated_at)
             SELECT ?1,?2,?3,?4,?5,?6,?7,?7
             WHERE NOT EXISTS(SELECT 1 FROM access_rule WHERE grantee=?1 AND method=?4 AND api=?5)",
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
        if inserted == 0
            && crate::permission::operation_effect(tx, visitor, &set.package, &op.method, api)?
                .is_none()
        {
            return Err(Error::Conflict(
                "another package or subject owns this operation rule".into(),
            ));
        }
    }
    let scope = set.stored_scope();
    tx.execute(
        "UPDATE access_review SET stage=?1,remember=1,decided_at=?2,updated_at=?2
         WHERE visitor=?3 AND visitor_sid=?4 AND reason=?5 AND stage='pending' AND expired_after>?2
           AND json_extract(permission_snapshot,'$.permission')=?6 AND json_extract(permission_snapshot,'$.package')=?7",
        params![
            stage,
            time,
            name,
            sid.as_str(),
            ReviewSource::FriendDefault.stored(),
            scope,
            set.package
        ],
    )?;
    // Only the confirmed snapshot is resolved above. Other snapshots
    // of the same actual operation are no longer eligible for review.
    tx.execute(
        "UPDATE access_review SET updated_at=?1,
                    stage=CASE WHEN stage='pending' THEN 'expired' ELSE stage END,
                    invalidated_at=CASE WHEN stage='allowed' THEN ?1 ELSE invalidated_at END
                 WHERE visitor=?2 AND visitor_sid=?3 AND reason=?4
                   AND (stage='pending' OR (stage='allowed' AND remember=0
                       AND consumed_at IS NULL AND invalidated_at IS NULL))
                   AND EXISTS (SELECT 1 FROM access_rule op
                     WHERE op.grantee=?2 AND op.visitor_sid=?3 AND op.package=json_extract(access_review.permission_snapshot,'$.package')
                       AND op.scope='operation' AND op.api=coalesce(json_extract(access_review.permission_snapshot,'$.template'),access_review.api)
                       AND op.method=access_review.method)",
        params![
            time,
            name,
            sid.as_str(),
            ReviewSource::FriendDefault.stored()
        ],
    )?;
    Ok(())
}

fn validate_decision(
    policies: &Policies,
    owner_name: &str,
    subjects: &HashMap<String, SubjectId>,
    target: &ReviewTarget,
    reason: &ReviewSource,
    (action, remember): (Action, bool),
    eligible: impl FnOnce() -> Result<bool, Error>,
) -> Result<(), Error> {
    let visitor = &target.visitor;
    let name = visitor.name();
    validate_name(name)?;
    let binding = subjects.get(name);
    if *reason == ReviewSource::FriendDefault {
        target.validate_binding()?;
        if name == owner_name
            || binding != Some(visitor.subject_id())
            || has_policy(policies, owner_name, target)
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
    if !remember && !matches!(reason, ReviewSource::Scoped(_)) {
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
