//! Storage codec for the published access_review.reason column. Keep the
//! original bytes for historic receipts and never infer a grant from prose.
const FRIEND: &str = "friend_default";
const SCOPED: &str = "matched scoped review rule: ";
const CHANGED: &str = "subject_id changed";
const UNBOUND: &str = "subject_id unbound";

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum ReviewSource {
    FriendDefault,
    Explicit(String),
    Scoped(String),
    SubjectChanged,
    SubjectUnbound,
}

impl ReviewSource {
    pub(crate) fn rule(scoped: bool, method: &str, path: &str, grantee: &crate::Grantee) -> Self {
        if scoped {
            Self::Scoped(format!("{SCOPED}{method} {path} {grantee}"))
        } else {
            Self::Explicit(format!("matched review rule: {method} {path} {grantee}"))
        }
    }

    pub(crate) fn from_storage(value: String) -> Self {
        match value.as_str() {
            FRIEND => Self::FriendDefault,
            CHANGED => Self::SubjectChanged,
            UNBOUND => Self::SubjectUnbound,
            text if text.starts_with(SCOPED) => Self::Scoped(value),
            _ => Self::Explicit(value),
        }
    }

    pub(crate) fn stored(&self) -> &str {
        match self {
            Self::FriendDefault => FRIEND,
            Self::SubjectChanged => CHANGED,
            Self::SubjectUnbound => UNBOUND,
            Self::Explicit(detail) | Self::Scoped(detail) => detail,
        }
    }
}
