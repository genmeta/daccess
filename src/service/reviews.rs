//! Read-only review lists, status and expiry.
use super::*;

const EXPIRED: &str = "stage = 'expired' OR (stage = 'pending' AND expired_after <= ?1)
    OR (stage = 'allowed' AND remember = 0 AND consumed_at IS NULL
        AND (invalidated_at IS NOT NULL OR grant_expires_at <= ?1))";
impl AccessService {
    /// Original, ungrouped receipt list for clients using the 0.3.0 API.
    pub async fn list_pending_reviews(&self) -> Result<Vec<ReviewItem>, Error> {
        Ok(self.pending()?.into_iter().map(|row| row.item).collect())
    }

    pub async fn list_expired_reviews(&self) -> Result<Vec<ReviewItem>, Error> {
        Ok(read_reviews(&self.connection(), EXPIRED)?
            .into_iter()
            .map(|row| row.item)
            .collect())
    }

    fn pending(&self) -> Result<Vec<ReviewGroup>, Error> {
        let conn = self.connection();
        let mut items = read_reviews(&conn, "stage = 'pending' AND expired_after > ?1")?;
        items.extend(self.reviews.pending());
        items.sort_by_key(|row| std::cmp::Reverse((row.item.requested_at, row.item.id)));
        Ok(items)
    }

    pub async fn list_pending_review_groups(&self) -> Result<Vec<ReviewGroup>, Error> {
        // Keep each receipt independently addressable. Present the oldest
        // request per authenticated applicant and immutable set.
        let mut grouped: Vec<ReviewGroup> = Vec::new();
        let mut positions = HashMap::<(String, String, String), usize>::new();
        for row in self.pending()?.into_iter().rev() {
            if let Some(set) = &row.permission {
                let key = (
                    row.item.visitor.clone(),
                    row.visitor_sid.clone(),
                    set.scope_key(),
                );
                if let Some(i) = positions.get(&key) {
                    grouped[*i].request_count += 1;
                    continue;
                }
                positions.insert(key, grouped.len());
            }
            grouped.push(row);
        }
        grouped.reverse();
        Ok(grouped)
    }

    pub async fn list_expired_review_groups(&self) -> Result<Vec<ReviewGroup>, Error> {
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
}

impl AccessService {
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

fn read_reviews(conn: &Connection, condition: &str) -> Result<Vec<ReviewGroup>, Error> {
    let sql = format!(
        "SELECT id, visitor, method, api, reason, created_at,
                CASE WHEN stage = 'allowed' THEN coalesce(invalidated_at, grant_expires_at, expired_after)
                     ELSE expired_after END,visitor_sid,
                permission_snapshot
         FROM access_review WHERE {condition} ORDER BY created_at DESC, id DESC",
    );
    let mut statement = conn.prepare(&sql)?;
    let reviews = statement
        .query_map([now()], |row: &Row<'_>| {
            Ok(ReviewGroup {
                visitor_sid: row.get(7)?,
                permission: crate::permission::read_snapshot(row)?.1,
                request_count: 1,
                item: ReviewItem {
                    kind: ReviewKind::Persistent,
                    id: row.get(0)?,
                    visitor: row.get(1)?,
                    method: row.get(2)?,
                    api: row.get(3)?,
                    reason: row.get(4)?,
                    requested_at: row.get(5)?,
                    expired_after: row.get(6)?,
                },
            })
        })?
        .collect::<Result<_, _>>()?;
    Ok(reviews)
}
