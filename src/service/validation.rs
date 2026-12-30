//! Validate and canonicalize ACL keys at the service boundary.
use super::*;

pub(super) fn rule_api(api: &str) -> Result<&str, Error> {
    validate_path(api)?;
    if api.contains('?') {
        return Err(Error::InvalidInput(format!("invalid rule path {api:?}")));
    }
    Ok(database_api(api))
}

pub(super) fn validate_request_path(path: &mut String) -> Result<(), Error> {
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

pub(super) fn method_key(method: &Method) -> Result<&str, Error> {
    let key = method.as_str();
    if key.parse::<Method>()? != *method {
        return Err(Error::InvalidInput(format!("invalid method {key:?}")));
    }
    Ok(key)
}

pub(super) fn grantee_name(grantee: &Grantee) -> Result<String, Error> {
    if let Grantee::One(name) = grantee {
        validate_name(name)?;
    }
    let name = grantee.to_string();
    if name.parse::<Grantee>()? != *grantee {
        return Err(Error::InvalidInput(format!("invalid selector {name:?}")));
    }
    Ok(name)
}

pub(super) fn validate_name(name: &str) -> Result<(), Error> {
    if !matches!(name.parse(), Ok(Grantee::One(_)))
        || name.chars().any(|ch| ch.is_whitespace() || ch.is_control())
    {
        return Err(Error::InvalidInput(format!(
            "invalid identity name {name:?}"
        )));
    }
    Ok(())
}
