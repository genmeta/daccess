use std::{collections::HashMap, fmt, str::FromStr};

use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Effect {
    Allow,
    Deny,
    Review,
}

#[derive(Debug, Eq, PartialEq)]
pub enum PolicyError {
    InvalidEffect(String),
    UnknownMethod(String),
    InvalidGroup(String),
}

impl fmt::Display for PolicyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidEffect(value) => write!(f, "invalid access rule effect {value:?}"),
            Self::UnknownMethod(value) => write!(f, "invalid access rule method {value:?}"),
            Self::InvalidGroup(value) => write!(f, "invalid access rule grantee {value:?}"),
        }
    }
}

impl std::error::Error for PolicyError {}

impl Effect {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Effect::Allow => "allow",
            Effect::Deny => "deny",
            Effect::Review => "review",
        }
    }
}

impl FromStr for Effect {
    type Err = PolicyError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "allow" => Ok(Self::Allow),
            "deny" => Ok(Self::Deny),
            "review" => Ok(Self::Review),
            _ => Err(PolicyError::InvalidEffect(value.into())),
        }
    }
}

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub enum Method {
    Specified(http::Method),
    Unspecified,
}

impl Method {
    pub(crate) fn as_str(&self) -> &str {
        match self {
            Self::Specified(method) => method.as_str(),
            Self::Unspecified => "*",
        }
    }
}

impl FromStr for Method {
    type Err = PolicyError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        if value == "*" {
            return Ok(Self::Unspecified);
        }
        if value.bytes().any(|byte| byte.is_ascii_lowercase()) {
            return Err(PolicyError::UnknownMethod(value.into()));
        }
        value
            .parse()
            .map(Self::Specified)
            .map_err(|_| PolicyError::UnknownMethod(value.into()))
    }
}

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub enum Grantee {
    One(String),
    Named,
    Anony,
    All,
}

impl Grantee {
    pub(crate) fn conflicts(&self) -> &'static [Self] {
        match self {
            Self::All => &[Self::Named, Self::Anony],
            Self::Named | Self::Anony => &[Self::All],
            Self::One(_) => &[],
        }
    }

    pub(crate) fn specificity(&self) -> u8 {
        match self {
            Self::One(_) => 2,
            Self::Named | Self::Anony => 1,
            Self::All => 0,
        }
    }
}

impl FromStr for Grantee {
    type Err = PolicyError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "**" => Ok(Self::Named),
            "?" => Ok(Self::Anony),
            "*?" => Ok(Self::All),
            _ if !value.is_empty() && !value.contains('@') => Ok(Self::One(value.into())),
            _ => Err(PolicyError::InvalidGroup(value.into())),
        }
    }
}

impl fmt::Display for Grantee {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::One(name) => f.write_str(name),
            Self::Named => f.write_str("**"),
            Self::Anony => f.write_str("?"),
            Self::All => f.write_str("*?"),
        }
    }
}

#[derive(Default)]
pub struct Policies(HashMap<String, HashMap<Method, HashMap<String, Effect>>>);

impl Policies {
    pub(crate) fn insert(&mut self, method: Method, api: &str, effect: Effect, grantee: &Grantee) {
        self.0
            .entry(database_api(api).into())
            .or_default()
            .entry(method)
            .or_default()
            .insert(grantee.to_string(), effect);
    }

    pub fn modify(&mut self, method: Method, api: &str, effect: Effect, grantee: Grantee) {
        for conflict in grantee.conflicts() {
            self.remove(method.clone(), api, conflict.clone());
        }
        self.insert(method, api, effect, &grantee);
    }

    pub fn remove(&mut self, method: Method, api: &str, grantee: Grantee) {
        let api = database_api(api);
        if let Some(methods) = self.0.get_mut(api)
            && let Some(grantees) = methods.get_mut(&method)
        {
            grantees.remove(&grantee.to_string());
            if grantees.is_empty() {
                methods.remove(&method);
            }
            if methods.is_empty() {
                self.0.remove(api);
            }
        }
    }

    pub(crate) fn entries(&self) -> impl Iterator<Item = (&str, &Method, &str, Effect)> {
        self.0.iter().flat_map(|(api, methods)| {
            methods.iter().flat_map(move |(method, grantees)| {
                grantees
                    .iter()
                    .map(move |(grantee, effect)| (api.as_str(), method, grantee.as_str(), *effect))
            })
        })
    }

    pub(crate) fn effect(&self, api: &str, method: &Method, grantee: &str) -> Option<Effect> {
        self.0.get(api)?.get(method)?.get(grantee).copied()
    }

    pub fn evaluate(
        &self,
        method: &http::Method,
        api: &str,
        grantees: &[Grantee],
    ) -> (Effect, Method, String, Grantee) {
        self.matched(method, api, grantees)
            .unwrap_or_else(|| (Effect::Deny, Method::Unspecified, "/".into(), Grantee::All))
    }

    pub(crate) fn matched(
        &self,
        method: &http::Method,
        api: &str,
        grantees: &[Grantee],
    ) -> Option<(Effect, Method, String, Grantee)> {
        let candidates = [Method::Specified(method.clone()), Method::Unspecified];
        let keys: Vec<_> = grantees.iter().map(ToString::to_string).collect();
        let mut api = database_api(api);
        loop {
            for method in &candidates {
                for (grantee, key) in grantees.iter().zip(&keys) {
                    if let Some(effect) = self.effect(api, method, key) {
                        return Some((effect, method.clone(), api.into(), grantee.clone()));
                    }
                }
            }
            if api == "/" {
                break;
            }
            api = database_api(api.rsplit_once('/').map_or("/", |(parent, _)| parent));
        }
        None
    }
}

pub(crate) fn database_api(api: &str) -> &str {
    let trimmed = api.trim_end_matches('/');
    if trimmed.is_empty() { "/" } else { trimmed }
}

#[cfg(test)]
#[path = "../tests/unit/policy.rs"]
mod tests;
