mod source;
pub(crate) use source::ReviewSource;

use std::{
    collections::HashMap,
    future::Future,
    pin::Pin,
    sync::{Arc, Mutex, MutexGuard},
    task::{Context, Poll},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use std::sync::atomic::{AtomicI64, Ordering::Relaxed};

use serde::Serialize;

use tokio::sync::oneshot;

use crate::{Error, PermissionSet, Visitor, policy::database_api};

#[derive(Clone, Debug)]
pub struct Headers {
    pub method: http::Method,
    pub path: String,
    pub fields: http::HeaderMap,
}

impl Headers {
    pub(crate) fn api(&self) -> &str {
        let path = self.path.split('?').next().unwrap_or("/");
        database_api(path)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Action {
    Allow,
    Deny,
}

/// A pending review returned synchronously to an adapter.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PendingReview {
    id: i64,
}

impl PendingReview {
    pub(crate) fn new(id: i64) -> Self {
        Self { id }
    }

    pub fn id(self) -> i64 {
        self.id
    }
}

/// The response body returned by an adapter for an asynchronous review.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct PendingReviewResponse {
    pub status: &'static str,
    pub review_id: i64,
    pub status_url: String,
}

impl From<PendingReview> for PendingReviewResponse {
    fn from(review: PendingReview) -> Self {
        let review_id = review.id();
        Self {
            status: "pending_review",
            review_id,
            status_url: format!("/std/acl/review/{review_id}"),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReviewStatus {
    Pending,
    Allowed,
    Denied,
    Expired,
    Consumed,
}

/// How a request handles an ACL review. Omitted headers default to asynchronous review.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReviewMode {
    Waiting,
    Break,
}

impl ReviewMode {
    pub fn from_headers(fields: &http::HeaderMap) -> Result<Self, Error> {
        let mut values = fields.get_all("if-reviewed").iter();
        match (
            values.next().map(http::HeaderValue::as_bytes),
            values.next(),
        ) {
            (None | Some(b"break"), None) => Ok(Self::Break),
            (Some(b"waiting"), None) => Ok(Self::Waiting),
            (_, Some(_)) => Err(Error::InvalidInput("duplicate If-Reviewed header".into())),
            _ => Err(Error::InvalidInput(
                "If-Reviewed must be waiting or break".into(),
            )),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReviewStatusInfo {
    pub status: ReviewStatus,
    pub remember: Option<bool>,
    pub valid_before: Option<i64>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReviewKind {
    Live,
    Persistent,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReviewItem {
    pub kind: ReviewKind,
    pub id: i64,
    pub visitor: String,
    pub method: String,
    pub api: String,
    pub reason: String,
    pub requested_at: i64,
    pub expired_after: Option<i64>,
}

/// One display row, with an original receipt and the confirmed scope.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReviewGroup {
    pub item: ReviewItem,
    pub permission: Option<PermissionSet>,
    pub request_count: usize,
    pub(crate) visitor_sid: String,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub(crate) struct ReviewContext {
    pub(crate) package: Option<String>,
    pub(crate) template: Option<String>,
    pub(crate) wire: Option<crate::Operation>,
}

pub(crate) fn now() -> i64 {
    elapsed().as_secs() as i64
}

fn elapsed() -> Duration {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReviewTarget {
    pub(crate) context: ReviewContext,
    pub(crate) permission: Option<PermissionSet>,
    pub(crate) visitor: Visitor,
    pub(crate) method: String,
    pub(crate) api: String,
}

impl ReviewTarget {
    pub fn permission(&self) -> Option<&PermissionSet> {
        self.permission.as_ref()
    }
    pub fn visitor(&self) -> &Visitor {
        &self.visitor
    }
    pub fn method(&self) -> &str {
        &self.method
    }
    pub fn api(&self) -> &str {
        &self.api
    }
}

#[derive(Debug)]
struct LiveRequest {
    source: ReviewSource,
    target: ReviewTarget,
    item: ReviewItem,
    sender: oneshot::Sender<Action>,
}

#[derive(Clone, Debug, Default)]
pub(crate) struct LiveReviews(Arc<Mutex<HashMap<i64, LiveRequest>>>);

impl LiveReviews {
    pub(crate) fn add(&self, target: ReviewTarget, source: ReviewSource) -> LiveReview {
        static NEXT_ID: AtomicI64 = AtomicI64::new(1);
        let time = elapsed();
        NEXT_ID.fetch_max(time.as_micros() as i64, Relaxed);
        let id = NEXT_ID.fetch_add(1, Relaxed);
        let (sender, receiver) = oneshot::channel();
        let item = ReviewItem {
            kind: ReviewKind::Live,
            id,
            visitor: target.visitor.name().into(),
            method: target.method.clone(),
            api: target.api.clone(),
            reason: source.stored().into(),
            requested_at: time.as_secs() as i64,
            expired_after: None,
        };
        self.lock().insert(
            id,
            LiveRequest {
                source,
                target,
                item,
                sender,
            },
        );
        LiveReview {
            id,
            receiver,
            registry: self.clone(),
        }
    }

    fn lock(&self) -> MutexGuard<'_, HashMap<i64, LiveRequest>> {
        self.0.lock().unwrap_or_else(|error| error.into_inner())
    }

    pub(crate) fn pending(&self) -> Vec<ReviewGroup> {
        self.lock()
            .values()
            .map(|request| ReviewGroup {
                item: request.item.clone(),
                permission: request.target.permission.clone(),
                request_count: 1,
                visitor_sid: request.target.visitor.subject_id().as_str().to_owned(),
            })
            .collect()
    }

    pub(crate) fn target(&self, id: i64) -> Option<(ReviewTarget, ReviewSource)> {
        self.lock()
            .get(&id)
            .map(|request| (request.target.clone(), request.source.clone()))
    }

    pub(crate) fn resolve_one(&self, id: i64, action: Action) -> Result<(), Error> {
        let request = self
            .lock()
            .remove(&id)
            .ok_or_else(|| Error::NotFound(format!("live review {id}")))?;
        request
            .sender
            .send(action)
            .map_err(|_| Error::Conflict(format!("live review {id} was cancelled")))
    }

    pub(crate) fn cancel_defaults(&self, matches: impl Fn(&ReviewTarget) -> bool) {
        self.lock().retain(|_, request| {
            request.source != ReviewSource::FriendDefault || !matches(&request.target)
        });
    }

    pub(crate) fn resolve(&self, target: &ReviewTarget, action: Action, friend: bool) {
        let matching: Vec<_> = self
            .lock()
            .extract_if(|_, request| {
                (request.target == *target
                    || target.permission.is_some()
                        && request.target.visitor == target.visitor
                        && request
                            .target
                            .permission
                            .as_ref()
                            .map(PermissionSet::scope_key)
                            == target.permission.as_ref().map(PermissionSet::scope_key))
                    && (request.source == ReviewSource::FriendDefault) == friend
            })
            .collect();
        for (_, request) in matching {
            let _ = request.sender.send(action);
        }
    }
}

/// Owns one waiting request and unregisters it when the caller drops it.
#[derive(Debug)]
pub struct LiveReview {
    id: i64,
    receiver: oneshot::Receiver<Action>,
    registry: LiveReviews,
}

impl LiveReview {
    pub fn id(&self) -> i64 {
        self.id
    }
}

impl Future for LiveReview {
    type Output = Result<Action, oneshot::error::RecvError>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        Pin::new(&mut self.receiver).poll(cx)
    }
}

impl Drop for LiveReview {
    fn drop(&mut self) {
        self.registry.lock().remove(&self.id);
    }
}

#[cfg(test)]
#[path = "../tests/unit/review.rs"]
mod tests;
