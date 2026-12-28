use std::fmt;

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct SubjectId(String);

impl SubjectId {
    pub fn parse(value: &str) -> Result<Self, InvalidSubjectId> {
        validate_subject_id(value)?;
        Ok(Self(value.to_owned()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::str::FromStr for SubjectId {
    type Err = InvalidSubjectId;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Self::parse(value)
    }
}

impl TryFrom<&str> for SubjectId {
    type Error = InvalidSubjectId;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        Self::parse(value)
    }
}

impl TryFrom<String> for SubjectId {
    type Error = InvalidSubjectId;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        validate_subject_id(&value)?;
        Ok(Self(value))
    }
}

impl fmt::Display for SubjectId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

fn validate_subject_id(value: &str) -> Result<(), InvalidSubjectId> {
    if value.len() == 64
        && value
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
    {
        Ok(())
    } else {
        Err(InvalidSubjectId)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct InvalidSubjectId;

impl fmt::Display for InvalidSubjectId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("subject ID must contain exactly 64 lowercase hexadecimal characters")
    }
}

impl std::error::Error for InvalidSubjectId {}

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
