use std::{
    collections::HashMap,
    fmt::Write as _,
    future::Future,
    pin::Pin,
    sync::{Arc, Mutex, MutexGuard},
    task::{Context, Poll},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use std::sync::atomic::{AtomicU64, Ordering::Relaxed};

use serde::Serialize;
use sha2::{Digest, Sha256};

use tokio::sync::oneshot;

use crate::{Error, SubjectId, Visitor, policy::database_api};

/// Identifies the verified request scope independently of caller-supplied IDs.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub(crate) struct RequestId(String);

impl RequestId {
    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn for_request(headers: &Headers, visitor: &str, subject_id: &SubjectId) -> Self {
        let mut digest = Sha256::new();
        digest.update(b"dhttp/request-id/1\0");
        for value in [
            headers.method.as_str().as_bytes(),
            headers.api().as_bytes(),
            visitor.as_bytes(),
            subject_id.as_bytes(),
        ] {
            digest.update((value.len() as u64).to_be_bytes());
            digest.update(value);
        }

        let mut request_id = String::with_capacity(64);
        for byte in digest.finalize() {
            write!(request_id, "{byte:02x}").expect("writing to String cannot fail");
        }
        Self(request_id)
    }
}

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

pub(crate) fn now() -> i64 {
    elapsed().as_secs() as i64
}

fn elapsed() -> Duration {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct ReviewTarget {
    pub visitor: Visitor,
    pub method: String,
    pub api: String,
}

#[derive(Debug)]
struct LiveRequest {
    target: ReviewTarget,
    item: ReviewItem,
    sender: oneshot::Sender<Action>,
}

#[derive(Clone, Debug, Default)]
pub(crate) struct LiveReviews(Arc<Mutex<HashMap<u64, LiveRequest>>>);

impl LiveReviews {
    pub(crate) fn add(&self, target: ReviewTarget, reason: String) -> LiveReview {
        static NEXT_ID: AtomicU64 = AtomicU64::new(1);
        let time = elapsed();
        NEXT_ID.fetch_max(time.as_micros() as u64, Relaxed);
        let id = NEXT_ID.fetch_add(1, Relaxed);
        let (sender, receiver) = oneshot::channel();
        let item = ReviewItem {
            kind: ReviewKind::Live,
            id: id as i64,
            visitor: target.visitor.name().into(),
            method: target.method.clone(),
            api: target.api.clone(),
            reason,
            requested_at: time.as_secs() as i64,
            expired_after: None,
        };
        self.lock().insert(
            id,
            LiveRequest {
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

    fn lock(&self) -> MutexGuard<'_, HashMap<u64, LiveRequest>> {
        self.0.lock().unwrap_or_else(|error| error.into_inner())
    }

    pub(crate) fn pending(&self) -> Vec<ReviewItem> {
        self.lock()
            .values()
            .map(|request| request.item.clone())
            .collect()
    }

    pub(crate) fn target(&self, id: u64) -> Option<(ReviewTarget, String)> {
        self.lock()
            .get(&id)
            .map(|request| (request.target.clone(), request.item.reason.clone()))
    }

    pub(crate) fn resolve_one(&self, id: u64, action: Action) -> Result<(), Error> {
        let request = self
            .lock()
            .remove(&id)
            .ok_or_else(|| Error::NotFound(format!("live review {id}")))?;
        request
            .sender
            .send(action)
            .map_err(|_| Error::Conflict(format!("live review {id} was cancelled")))
    }

    pub(crate) fn resolve(&self, target: &ReviewTarget, action: Action) {
        let matching: Vec<_> = self
            .lock()
            .extract_if(|_, request| request.target == *target)
            .collect();
        for (_, request) in matching {
            let _ = request.sender.send(action);
        }
    }
}

/// Owns one waiting request and unregisters it when the caller drops it.
#[derive(Debug)]
pub struct LiveReview {
    id: u64,
    receiver: oneshot::Receiver<Action>,
    registry: LiveReviews,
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
