use std::fmt;

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct SubjectId(Vec<u8>);

impl SubjectId {
    pub fn new(value: impl Into<Vec<u8>>) -> Result<Self, SubjectIdError> {
        let value = value.into();
        if !(1..=64).contains(&value.len()) {
            return Err(SubjectIdError);
        }
        Ok(Self(value))
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SubjectIdError;

impl fmt::Display for SubjectIdError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("subject ID must contain 1 to 64 bytes")
    }
}

impl std::error::Error for SubjectIdError {}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Visitor {
    name: String,
    subject_id: SubjectId,
}

impl Visitor {
    pub fn new(name: impl Into<String>, subject_id: SubjectId) -> Self {
        Self {
            name: name.into(),
            subject_id,
        }
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn subject_id(&self) -> &SubjectId {
        &self.subject_id
    }
}
