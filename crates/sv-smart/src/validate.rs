//! Load-time validation. Bad data is rejected with a typed reason, never
//! panicked on: `smart.json` is user-editable and must not take the engine
//! down with it.

use crate::{
    Domain, Method, Profile, ProfileSlot, Smart, SmartFile, FILE_VERSION, MAX_DOMAINS,
    MIN_INTERVAL_S, VERSION,
};
use serde::Deserialize;
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use thiserror::Error;

const REQUEST_LIMIT: usize = 8192;
const HOST_LIMIT: usize = 253;
const LABEL_LIMIT: usize = 63;

#[derive(Debug, Error)]
pub enum LoadError {
    #[error("unsupported smart.json version {found} (this build reads {expected})")]
    Version { found: u32, expected: u32 },
    #[error("invalid group name: {0}")]
    Group(String),
    #[error("too many domains: {0} (limit {MAX_DOMAINS})")]
    TooManyDomains(usize),
    #[error("resolver {0:?} is not an IP address or IP:port")]
    Resolver(String),
    #[error("invalid JSON: {0}")]
    Json(#[from] serde_json::Error),
    #[error("domain #{index} ({domain:?}): {problem}")]
    Domain {
        index: usize,
        domain: String,
        problem: DomainProblem,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum DomainProblem {
    #[error("domain is empty")]
    Empty,
    #[error("domain must be ASCII")]
    NotAscii,
    #[error("domain must be lowercase")]
    NotLowercase,
    #[error("domain must not start with a dot")]
    LeadingDot,
    #[error("domain must be at least two labels")]
    TooFewLabels,
    #[error("domain has an empty label")]
    EmptyLabel,
    #[error("domain must not contain '*'")]
    Wildcard,
    #[error("domain contains an invalid character {0:?}")]
    BadCharacter(char),
    #[error("domain is longer than 253 bytes")]
    TooLong,
    #[error("domain label is longer than 63 bytes")]
    LabelTooLong,
    #[error("interval_s is {0}; the minimum is 60")]
    IntervalTooSmall(u64),
    #[error("at least one of IPv4, IPv6 or tunnel must be selected")]
    NoExit,
    #[error(transparent)]
    Request(#[from] RequestProblem),
    #[error("request is not a valid http(s) URL: {0}")]
    BadUrl(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum RequestProblem {
    #[error("request is {0} bytes; the limit is 8192")]
    TooLarge(usize),
    #[error("request must start with GET or HEAD")]
    NotGetOrHead,
    #[error("request line uses an absolute URI")]
    AbsoluteUri,
    #[error("request has no Host header")]
    MissingHost,
    #[error("Host must be the entry domain or contain the {{host}} placeholder")]
    HostMismatch,
    #[error("request must not have a body")]
    Body,
}

impl Smart {
    /// Parses and normalizes `smart.json`. Lowercasing and interval clamping
    /// happen before validation, so a file written by hand with `Example.COM`
    /// and `interval_s: 5` loads as `example.com` every 60 seconds instead of
    /// being rejected for cosmetics.
    pub fn from_json(text: &str) -> Result<Self, LoadError> {
        let mut smart: Smart = serde_json::from_str(text)?;
        smart.normalize();
        smart.validate()?;
        Ok(smart)
    }

    fn normalize(&mut self) {
        self.normalize_names();
        for domain in &mut self.domains {
            // A hand-edited typo must not quarantine the whole file and turn
            // smart routing off; the write path still rejects it loudly. The
            // filter is the hosts writer's rule, not the model's looser one:
            // an alias the writer refuses would make the whole row
            // un-publishable instead of just this name.
            domain.aliases.retain(|alias| {
                crate::hosts::validate_names(std::slice::from_ref(alias)).is_ok()
            });
            domain.interval_s = domain.interval_s.max(MIN_INTERVAL_S);
            domain.ensure_exits();
        }
    }

    /// Trims and case-folds the user-editable names, and deduplicates each
    /// row's aliases against itself and its primary name. Kept separate from
    /// the interval clamp because the write path must reject an under-floor
    /// interval instead of silently raising it. Invalid aliases survive this
    /// step: the write path must reject them with a 400 instead of silently
    /// dropping what the user typed.
    fn normalize_names(&mut self) {
        self.resolvers = self
            .resolvers
            .iter()
            .map(|r| r.trim().to_string())
            .filter(|r| !r.is_empty())
            .collect();
        for domain in &mut self.domains {
            let name = domain.domain.trim();
            let name = name.strip_suffix('.').unwrap_or(name);
            domain.domain = name.to_ascii_lowercase();
            let mut seen = std::collections::HashSet::new();
            domain.aliases = domain
                .aliases
                .iter()
                .map(|alias| {
                    let alias = alias.trim();
                    let alias = alias.strip_suffix('.').unwrap_or(alias);
                    alias.to_ascii_lowercase()
                })
                .filter(|alias| !alias.is_empty() && *alias != domain.domain)
                .filter(|alias| seen.insert(alias.clone()))
                .collect();
        }
    }

    /// Checks an already-normalized value. `from_json` calls this after
    /// normalization; constructors built in code can call it directly and see
    /// the stricter "must already be lowercase" rule.
    pub fn validate(&self) -> Result<(), LoadError> {
        if self.version != VERSION {
            return Err(LoadError::Version {
                found: self.version,
                expected: VERSION,
            });
        }
        if self.domains.len() > MAX_DOMAINS {
            return Err(LoadError::TooManyDomains(self.domains.len()));
        }
        for resolver in &self.resolvers {
            if !is_resolver_literal(resolver) {
                return Err(LoadError::Resolver(resolver.clone()));
            }
        }
        for (index, domain) in self.domains.iter().enumerate() {
            domain
                .validate()
                .map_err(|problem| LoadError::Domain {
                    index,
                    domain: domain.domain.clone(),
                    problem,
                })?;
        }
        Ok(())
    }

    /// Validates a value submitted through the control API, collecting every
    /// problem instead of stopping at the first.
    ///
    /// This is deliberately stricter than [`from_json`](Self::from_json) where
    /// a remote edit must not get away with something the engine cannot use:
    /// an interval below the floor is reported instead of clamped, duplicate
    /// names are refused, and the name must be a bare host (not a URL or a
    /// `host:port`). A forced family is not tied to `manual`: the classifier
    /// derives one by itself, so an automatic entry can legitimately hold it.
    ///
    /// The returned value is normalized and will pass [`from_json`](Self::from_json)
    /// on the next reload.
    pub fn prepare_for_write(mut self) -> Result<Self, Vec<String>> {
        let mut problems = Vec::new();
        self.normalize_names();

        if self.version != VERSION {
            problems.push(format!(
                "unsupported smart.json version {} (this build writes {})",
                self.version, VERSION
            ));
        }
        if self.domains.len() > MAX_DOMAINS {
            problems.push(format!(
                "too many domains: {} (limit {})",
                self.domains.len(),
                MAX_DOMAINS
            ));
        }
        for resolver in &self.resolvers {
            if !is_resolver_literal(resolver) {
                problems.push(format!(
                    "resolver {resolver:?} is not an IP address or IP:port"
                ));
            }
        }

        let mut seen: HashMap<&str, usize> = HashMap::new();
        for (index, domain) in self.domains.iter_mut().enumerate() {
            let prefix = format!("domain #{index} ({:?}): ", domain.domain);
            domain.ensure_exits();
            // A payload can carry a state the (possibly migrated) exit set no
            // longer allows; the file must not store one the engine cannot use.
            domain.reconcile_state();
            if !domain.exit_set().is_valid() {
                problems.push(format!(
                    "{prefix}at least one of IPv4, IPv6 or tunnel must be selected"
                ));
            }
            if let Some(first) = seen.insert(domain.domain.as_str(), index) {
                problems.push(format!("{prefix}duplicate of domain #{first}"));
            }
            if let Some(problem) = write_host_problem(&domain.domain) {
                problems.push(format!("{prefix}{problem}"));
            }
            for alias in &domain.aliases {
                if let Some(first) = seen.insert(alias.as_str(), index) {
                    problems.push(format!(
                        "{prefix}alias {alias:?} is already used by domain #{first}"
                    ));
                }
                if let Some(problem) = write_host_problem(alias) {
                    problems.push(format!("{prefix}alias {alias:?}: {problem}"));
                }
            }
            if domain.interval_s < MIN_INTERVAL_S {
                problems.push(format!(
                    "{prefix}interval_s is {}; the minimum is {}",
                    domain.interval_s, MIN_INTERVAL_S
                ));
            }
            // The write path is the strict one. `auto_http` is derived from
            // the request, never required from the caller: a URL (or empty)
            // means "URL mode", a GET/HEAD text means "template mode".
            if domain.method == Method::Http {
                if domain.request.len() > REQUEST_LIMIT {
                    problems.push(format!(
                        "{prefix}request is {} bytes; the limit is {}",
                        domain.request.len(),
                        REQUEST_LIMIT
                    ));
                } else if let Err(problem) =
                    validate_http_request(&domain.request, &domain.domain)
                {
                    problems.push(format!("{prefix}{problem}"));
                }
                domain.auto_http = domain.request.trim().is_empty() || looks_like_url(&domain.request);
            } else {
                // Non-HTTP methods never probe the request; keep the file honest
                // instead of storing a URL that looks active but is not.
                domain.request.clear();
                domain.auto_http = false;
            }
        }

        if problems.is_empty() {
            Ok(self)
        } else {
            Err(problems)
        }
    }
}

impl SmartFile {
    /// Parses structure and group identity only. Every profile body stays raw
    /// JSON: a malformed inactive profile must not quarantine the file or
    /// disable the active group. The selected profile is deserialized and
    /// validated by [`profile_smart`](Self::profile_smart).
    pub fn from_json(text: &str) -> Result<Self, LoadError> {
        #[derive(Deserialize)]
        struct Raw {
            version: u32,
            #[serde(default)]
            profiles: Vec<serde_json::Value>,
        }

        let raw: Raw = serde_json::from_str(text)?;
        if raw.version != FILE_VERSION {
            return Err(LoadError::Version {
                found: raw.version,
                expected: FILE_VERSION,
            });
        }
        // The group name is the identity: it has to survive a trim to match a
        // policy group, and two profiles for one name would make "which profile
        // is active?" unanswerable.
        let mut seen = std::collections::HashSet::new();
        let mut profiles = Vec::with_capacity(raw.profiles.len());
        for body in raw.profiles {
            let group = body
                .get("group")
                .and_then(|g| g.as_str())
                .unwrap_or_default()
                .trim()
                .to_string();
            if group.is_empty() || !seen.insert(group.clone()) {
                return Err(LoadError::Group(group));
            }
            profiles.push(ProfileSlot { group, body });
        }
        Ok(SmartFile {
            version: raw.version,
            profiles,
        })
    }

    /// Deserializes and validates one profile as the runtime `Smart` model.
    /// A body that cannot parse fails here, for this group only. A key this
    /// build no longer has (an old `group_id`, say) is ignored, and the next
    /// full write drops it.
    pub fn profile_smart(&self, group: &str) -> Result<Smart, LoadError> {
        let slot = self
            .for_group(group)
            .ok_or_else(|| LoadError::Group(group.to_string()))?;
        let profile: Profile = serde_json::from_value(slot.body.clone())?;
        let mut smart = Smart {
            version: VERSION,
            resolvers: profile.resolvers,
            domains: profile.domains,
        };
        smart.normalize();
        smart.validate()?;
        Ok(smart)
    }

    /// Turns a v1 `smart.json` into a v2 file whose single profile belongs to
    /// `active_group` — the group the old flat file was already routing.
    pub fn migrate_v1(text: &str, active_group: &str) -> Result<Self, LoadError> {
        let legacy = Smart::from_json(text)?;
        let mut file = SmartFile {
            version: FILE_VERSION,
            profiles: Vec::new(),
        };
        file.upsert(Profile {
            group: active_group.to_string(),
            resolvers: legacy.resolvers,
            domains: legacy.domains,
        });
        Ok(file)
    }
}

impl Domain {
    pub fn validate(&self) -> Result<(), DomainProblem> {
        validate_name(&self.domain)?;
        if self.interval_s < MIN_INTERVAL_S {
            return Err(DomainProblem::IntervalTooSmall(self.interval_s));
        }
        if !self.exit_set().is_valid() {
            return Err(DomainProblem::NoExit);
        }
        // Load is deliberately lenient: a file written by an older build must
        // keep loading. An empty or http(s)-URL request is accepted whatever
        // `auto_http` says; only a hand-written template is checked. A URL that
        // does not fit (bad shape) is reported at probe time as `Invalid`
        // instead of quarantining the whole file.
        if self.method == Method::Http {
            let text = self.request.trim();
            if !text.is_empty() && !looks_like_url(text) {
                validate_request(&self.request, &self.domain)?;
            }
        }
        Ok(())
    }
}

/// A bare address or `IP:port`; the resolver layer accepts both (a nonstandard
/// local resolver is why the port exists), so the loader must not be stricter.
fn is_resolver_literal(text: &str) -> bool {
    let text = text.trim();
    text.parse::<IpAddr>().is_ok() || text.parse::<SocketAddr>().is_ok()
}

/// The editor accepts an exact host only: rules' suffix entries are not this
/// field, and an underscore (legal in private DNS) is not a host label a probe
/// can rely on. The loader stays looser, so hand-edited files keep loading.
fn write_host_problem(name: &str) -> Option<String> {
    if name.is_empty() {
        return Some("domain is empty".to_string());
    }
    if !name.is_ascii() {
        return Some("domain must be ASCII".to_string());
    }
    if name.len() > HOST_LIMIT {
        return Some("domain is longer than 253 bytes".to_string());
    }
    if name.starts_with('.') {
        return Some("domain must not start with a dot".to_string());
    }
    if name.ends_with('.') {
        return Some("domain must not end with a dot".to_string());
    }
    if name.contains('*') {
        return Some("domain must not contain '*'".to_string());
    }
    if name.contains("://") {
        return Some("domain must not contain a scheme (http:// or https://)".to_string());
    }
    if name.contains('/') {
        return Some("domain must not contain '/'".to_string());
    }
    if name.contains(':') {
        return Some("domain must not contain a port (':')".to_string());
    }
    let labels: Vec<&str> = name.split('.').collect();
    if labels.len() < 2 {
        return Some("domain must be at least two labels".to_string());
    }
    for label in labels {
        if label.is_empty() {
            return Some("domain has an empty label".to_string());
        }
        if label.len() > LABEL_LIMIT {
            return Some("domain label is longer than 63 bytes".to_string());
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Some("domain label must not start or end with '-'".to_string());
        }
        for ch in label.chars() {
            if !(ch.is_ascii_lowercase() || ch.is_ascii_digit() || ch == '-') {
                return Some(format!("domain contains an invalid character {ch:?}"));
            }
        }
    }
    None
}

fn validate_name(name: &str) -> Result<(), DomainProblem> {
    if name.is_empty() {
        return Err(DomainProblem::Empty);
    }
    if !name.is_ascii() {
        return Err(DomainProblem::NotAscii);
    }
    if name.starts_with('.') {
        return Err(DomainProblem::LeadingDot);
    }
    if name.contains('*') {
        return Err(DomainProblem::Wildcard);
    }
    if name.bytes().any(|b| b.is_ascii_uppercase()) {
        return Err(DomainProblem::NotLowercase);
    }
    if name.len() > HOST_LIMIT {
        return Err(DomainProblem::TooLong);
    }
    let labels: Vec<&str> = name.split('.').collect();
    if labels.len() < 2 {
        return Err(DomainProblem::TooFewLabels);
    }
    for label in labels {
        if label.is_empty() {
            return Err(DomainProblem::EmptyLabel);
        }
        if label.len() > LABEL_LIMIT {
            return Err(DomainProblem::LabelTooLong);
        }
        for ch in label.chars() {
            // Underscores are not valid hostnames but do appear in private
            // DNS and service records; rejecting them would block entries the
            // rules engine already accepts.
            if !(ch.is_ascii_lowercase() || ch.is_ascii_digit() || ch == '-' || ch == '_') {
                return Err(DomainProblem::BadCharacter(ch));
            }
        }
    }
    Ok(())
}

/// Scheme names are case-insensitive (RFC 3986 §3.1): `HTTPS://example.com/`
/// is a URL, must take the URL path in every validator, and must never be
/// mistaken for a GET/HEAD template (that used to quarantine such a file).
pub fn is_http_url(text: &str) -> bool {
    url::Url::parse(text.trim())
        .map(|url| matches!(url.scheme(), "http" | "https"))
        .unwrap_or(false)
}

fn looks_like_url(text: &str) -> bool {
    is_http_url(text)
}

/// Strict check for the write path and `/api/smart/test`.
pub fn validate_http_request(request: &str, domain: &str) -> Result<(), DomainProblem> {
    let text = request.trim();
    if text.is_empty() {
        return Ok(());
    }
    if looks_like_url(text) {
        return validate_url(text, domain);
    }
    validate_request(request, domain).map_err(Into::into)
}

/// A standard URL: http/https, optional port, path and query. The URL is used
/// verbatim; the entry name is published from whatever address the probe
/// confirmed, so the host inside the URL need not be the entry itself.
/// `auto_http` plays no part: the string is the switch.
fn validate_url(text: &str, _domain: &str) -> Result<(), DomainProblem> {
    let url = url::Url::parse(text).map_err(|e| DomainProblem::BadUrl(e.to_string()))?;
    if !matches!(url.scheme(), "http" | "https") {
        return Err(DomainProblem::BadUrl(format!(
            "scheme {:?} is not http or https",
            url.scheme()
        )));
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(DomainProblem::BadUrl(
            "URL must not carry a username or password".to_string(),
        ));
    }
    let Some(_host) = url.host_str() else {
        return Err(DomainProblem::BadUrl("URL has no host".to_string()));
    };
    if url.port() == Some(0) {
        return Err(DomainProblem::BadUrl("port must not be 0".to_string()));
    }
    Ok(())
}

fn validate_request(request: &str, domain: &str) -> Result<(), RequestProblem> {
    if request.len() > REQUEST_LIMIT {
        return Err(RequestProblem::TooLarge(request.len()));
    }
    if !(request.starts_with("GET ") || request.starts_with("HEAD ")) {
        return Err(RequestProblem::NotGetOrHead);
    }

    let (head, body) = split_head(request);
    if !body.trim().is_empty() {
        return Err(RequestProblem::Body);
    }

    if let Some(target) = head.lines().next().and_then(|line| line.split_whitespace().nth(1)) {
        let target = target.to_ascii_lowercase();
        if target.starts_with("http://") || target.starts_with("https://") {
            return Err(RequestProblem::AbsoluteUri);
        }
    }

    let mut host = None;
    for line in head.lines().skip(1) {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        let name = name.trim();
        let value = value.trim();
        if name.eq_ignore_ascii_case("host") {
            host = Some(value);
        } else if name.eq_ignore_ascii_case("transfer-encoding") {
            return Err(RequestProblem::Body);
        } else if name.eq_ignore_ascii_case("content-length") {
            // A declared body is a body even when the bytes have not been
            // written yet; `0` is the only bodyless declaration.
            match value.parse::<u64>() {
                Ok(0) => {}
                _ => return Err(RequestProblem::Body),
            }
        }
    }

    let Some(host) = host else {
        return Err(RequestProblem::MissingHost);
    };
    // A suffix entry cannot know its concrete subdomain at edit time, so the
    // template may carry `{host}`. Otherwise the Host must name the entry:
    // replaying a request for a different host would be surprising and could
    // hit the wrong vhost.
    if !host.eq_ignore_ascii_case(domain) && !host.to_ascii_lowercase().contains("{host}") {
        return Err(RequestProblem::HostMismatch);
    }
    Ok(())
}

/// Splits an HTTP template at the first blank line. Missing the blank line is
/// not itself an error here: the body check is about content the caller did
/// write, and the probe layer is free to append the terminator.
fn split_head(request: &str) -> (&str, &str) {
    if let Some(pos) = request.find("\r\n\r\n") {
        (&request[..pos + 4], &request[pos + 4..])
    } else if let Some(pos) = request.find("\n\n") {
        (&request[..pos + 2], &request[pos + 2..])
    } else {
        (request, "")
    }
}
