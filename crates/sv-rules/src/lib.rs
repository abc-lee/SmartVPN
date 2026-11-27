pub mod cn;
pub mod pipeline;
pub mod policy;
pub mod runtime;

use ipnet::IpNet;
use std::net::SocketAddr;

pub type RuleId = u32;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Proto {
    Tcp,
    Udp,
    Any,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    Direct,
    Proxy(u16),
    Reject,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AppMatch {
    /// Exact executable file name, case-insensitive (`chrome.exe`).
    Name(String),
    /// Full path glob, case-insensitive (`C:\Program Files\*\app.exe`).
    Path(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DomainMatch {
    Exact(String),
    /// Matches `openai.com` and `*.openai.com`, never `evil-openai.com`.
    Suffix(String),
    Glob(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PortRange {
    pub start: u16,
    pub end: u16,
}

impl Conditions {
    /// Does this entry's domain clause match `name`? Shared by evaluation and
    /// by the forwarder's learned-IP fast path, so the two cannot drift.
    pub fn domain_hits(&self, name: &str) -> bool {
        if self.domain.is_empty() {
            return false;
        }
        let domain = name.to_ascii_lowercase();
        self.domain.iter().any(|m| match m {
            DomainMatch::Exact(d) => domain == d.to_ascii_lowercase(),
            DomainMatch::Suffix(d) => {
                let d = d.to_ascii_lowercase();
                domain == d || domain.ends_with(&format!(".{d}"))
            }
            DomainMatch::Glob(g) => glob_match(&g.to_ascii_lowercase(), &domain),
        })
    }
}

/// Coarse region test used by `GEOIP` rules. Only the one question the product
/// needs: is this address inside China?
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Geo {
    Cn,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Conditions {
    pub geo: Option<Geo>,
    pub app: Vec<AppMatch>,
    pub src_ip: Vec<IpNet>,
    pub src_port: Vec<PortRange>,
    pub dst_ip: Vec<IpNet>,
    pub dst_port: Vec<PortRange>,
    pub proto: Option<Proto>,
    pub domain: Vec<DomainMatch>,
}

impl Conditions {
    /// `proto: Some(Any)` is equivalent to no protocol constraint, so a rule
    /// carrying only that must count as a catch-all for shadow detection.
    pub fn is_empty(&self) -> bool {
        self.geo.is_none()
            && self.app.is_empty()
            && self.src_ip.is_empty()
            && self.src_port.is_empty()
            && self.dst_ip.is_empty()
            && self.dst_port.is_empty()
            && self.domain.is_empty()
            && !matches!(self.proto, Some(p) if p != Proto::Any)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rule {
    pub id: RuleId,
    pub label: String,
    pub enabled: bool,
    pub when: Conditions,
    pub action: Action,
}

#[derive(Debug, Clone, Default)]
pub struct FlowCtx {
    pub app_name: Option<String>,
    pub app_path: Option<String>,
    pub src: Option<SocketAddr>,
    pub dst: Option<SocketAddr>,
    pub proto: Proto,
    pub domain: Option<String>,
}

impl Default for Proto {
    fn default() -> Self {
        Proto::Any
    }
}

#[derive(Debug, Clone)]
pub struct CompiledRuleset {
    rules: Vec<Rule>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Match {
    pub rule_id: RuleId,
    pub action: Action,
}

impl CompiledRuleset {
    pub fn new(rules: Vec<Rule>) -> Self {
        Self { rules }
    }

    pub fn rules(&self) -> &[Rule] {
        &self.rules
    }

    /// Ordered first-match. Domain conditions never match when the domain is
    /// unknown; such flows fall through to IP rules.
    pub fn eval(&self, ctx: &FlowCtx) -> Option<Match> {
        self.rules
            .iter()
            .filter(|r| r.enabled)
            .find(|r| matches(r, ctx))
            .map(|r| Match {
                rule_id: r.id,
                action: r.action.clone(),
            })
    }

    /// Rule ids that can never fire because an earlier enabled catch-all
    /// swallows everything (spec §8.2).
    pub fn shadowed(&self) -> Vec<(RuleId, RuleId)> {
        let mut out = Vec::new();
        let mut killer: Option<RuleId> = None;
        for r in self.rules.iter().filter(|r| r.enabled) {
            if let Some(k) = killer {
                out.push((r.id, k));
                continue;
            }
            if r.when.is_empty() {
                killer = Some(r.id);
            }
        }
        out
    }
}

fn matches(rule: &Rule, ctx: &FlowCtx) -> bool {
    matches_conditions(&rule.when, ctx)
}

pub(crate) fn matches_conditions(c: &Conditions, ctx: &FlowCtx) -> bool {
    if let Some(p) = c.proto {
        // A flow with unknown protocol is matched leniently; in practice every
        // flow we evaluate has a known proto (TCP or UDP).
        let ok = p == Proto::Any || ctx.proto == Proto::Any || p == ctx.proto;
        if !ok {
            return false;
        }
    }

    if !c.app.is_empty() {
        let name = ctx.app_name.as_deref().map(|s| s.to_ascii_lowercase());
        let path = ctx.app_path.as_deref().map(|s| s.to_ascii_lowercase());
        let hit = c.app.iter().any(|m| match m {
            // The engine knows the full path; a rule normally names the
            // executable. Accept either, comparing case-insensitively.
            AppMatch::Name(want) => {
                let want = want.to_ascii_lowercase();
                name.as_deref()
                    .map(|n| {
                        n == want
                            || n.rsplit(['\\', '/']).next().map(|b| b == want).unwrap_or(false)
                    })
                    .unwrap_or(false)
            }
            AppMatch::Path(glob) => path
                .as_deref()
                .map(|p| glob_match(&glob.to_ascii_lowercase(), p))
                .unwrap_or(false),
        });
        if !hit {
            return false;
        }
    }

    if !c.domain.is_empty() {
        let Some(domain) = ctx.domain.as_deref() else {
            return false;
        };
        if !c.domain_hits(domain) {
            return false;
        }
    }

    if let Some(geo) = c.geo {
        let Some(dst) = ctx.dst else { return false };
        // An unloaded table means "cannot decide", which must not match. The
        // shipped table is dual-stack, so a domestic IPv6 destination can
        // match exactly like IPv4.
        let inside = match geo {
            Geo::Cn => cn::contains(dst.ip()).unwrap_or(false),
        };
        if !inside {
            return false;
        }
    }

    if !c.dst_ip.is_empty() || !c.dst_port.is_empty() {
        let Some(dst) = ctx.dst else { return false };
        if !c.dst_ip.is_empty() && !c.dst_ip.iter().any(|n| n.contains(&dst.ip())) {
            return false;
        }
        if !c.dst_port.is_empty() && !in_ports(&c.dst_port, dst.port()) {
            return false;
        }
    }

    if !c.src_ip.is_empty() || !c.src_port.is_empty() {
        let Some(src) = ctx.src else { return false };
        if !c.src_ip.is_empty() && !c.src_ip.iter().any(|n| n.contains(&src.ip())) {
            return false;
        }
        if !c.src_port.is_empty() && !in_ports(&c.src_port, src.port()) {
            return false;
        }
    }

    true
}

fn in_ports(ranges: &[PortRange], port: u16) -> bool {
    ranges.iter().any(|r| port >= r.start && port <= r.end)
}

/// `*` and `?` only. Case-sensitive; callers lower-case both sides.
fn glob_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star, mut mark) = (None::<usize>, 0usize);
    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star = Some(pi);
            mark = ti;
            pi += 1;
        } else if let Some(s) = star {
            pi = s + 1;
            mark += 1;
            ti = mark;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ctx(domain: Option<&str>, app: Option<&str>) -> FlowCtx {
        FlowCtx {
            app_name: app.map(str::to_string),
            domain: domain.map(str::to_string),
            dst: Some("93.184.216.34:443".parse().unwrap()),
            src: Some("203.0.113.5:50000".parse().unwrap()),
            proto: Proto::Tcp,
            ..Default::default()
        }
    }

    fn rule(id: RuleId, when: Conditions, action: Action) -> Rule {
        Rule {
            id,
            label: format!("rule {id}"),
            enabled: true,
            when,
            action,
        }
    }

    #[test]
    fn suffix_matches_subdomains_but_not_lookalikes() {
        let m = DomainMatch::Suffix("openai.com".into());
        let set = CompiledRuleset::new(vec![rule(
            1,
            Conditions { domain: vec![m], ..Default::default() },
            Action::Proxy(0),
        )]);
        assert!(set.eval(&ctx(Some("openai.com"), None)).is_some());
        assert!(set.eval(&ctx(Some("chat.openai.com"), None)).is_some());
        assert!(set.eval(&ctx(Some("evil-openai.com"), None)).is_none());
        assert!(set.eval(&ctx(Some("openai.com.evil.net"), None)).is_none());
    }

    #[test]
    fn unknown_domain_never_matches_domain_rules() {
        let set = CompiledRuleset::new(vec![
            rule(
                1,
                Conditions { domain: vec![DomainMatch::Suffix("openai.com".into())], ..Default::default() },
                Action::Proxy(0),
            ),
            rule(2, Conditions::default(), Action::Direct),
        ]);
        let m = set.eval(&ctx(None, None)).unwrap();
        assert_eq!(m.rule_id, 2, "falls through to the catch-all");
    }

    #[test]
    fn first_match_wins_in_order() {
        let set = CompiledRuleset::new(vec![
            rule(1, Conditions::default(), Action::Proxy(3)),
            rule(2, Conditions::default(), Action::Direct),
        ]);
        assert_eq!(set.eval(&ctx(None, None)).unwrap().action, Action::Proxy(3));
    }

    #[test]
    fn disabled_rules_are_skipped() {
        let mut first = rule(1, Conditions::default(), Action::Reject);
        first.enabled = false;
        let set = CompiledRuleset::new(vec![first, rule(2, Conditions::default(), Action::Direct)]);
        assert_eq!(set.eval(&ctx(None, None)).unwrap().action, Action::Direct);
    }

    #[test]
    fn catch_all_shadows_later_rules() {
        let set = CompiledRuleset::new(vec![
            rule(1, Conditions::default(), Action::Direct),
            rule(2, Conditions::default(), Action::Reject),
            rule(3, Conditions::default(), Action::Proxy(1)),
        ]);
        assert_eq!(set.shadowed(), vec![(2, 1), (3, 1)]);
    }

    #[test]
    fn app_and_ip_conditions_are_anded() {
        let when = Conditions {
            app: vec![AppMatch::Name("chrome.exe".into())],
            dst_ip: vec!["93.184.216.0/24".parse().unwrap()],
            dst_port: vec![PortRange { start: 443, end: 443 }],
            ..Default::default()
        };
        let set = CompiledRuleset::new(vec![rule(1, when, Action::Proxy(0))]);
        assert!(set.eval(&ctx(None, Some("Chrome.exe"))).is_some());
        assert!(set.eval(&ctx(None, Some("firefox.exe"))).is_none());

        let mut elsewhere = ctx(None, Some("chrome.exe"));
        elsewhere.dst = Some("1.1.1.1:443".parse().unwrap());
        assert!(set.eval(&elsewhere).is_none());
    }

    #[test]
    fn ip_cidr_matches_only_its_own_address_family() {
        let v6_when = Conditions {
            dst_ip: vec!["2001:db8::/32".parse().unwrap()],
            ..Default::default()
        };
        let v6_dst = |dst: &str| FlowCtx {
            dst: Some(dst.parse().unwrap()),
            src: Some("[2001:db8::2]:50000".parse().unwrap()),
            proto: Proto::Tcp,
            ..Default::default()
        };
        assert!(matches_conditions(&v6_when, &v6_dst("[2001:db8:1::1]:443")));
        assert!(!matches_conditions(&v6_when, &v6_dst("[2001:db9::1]:443")));
        assert!(
            !matches_conditions(&v6_when, &ctx(None, None)),
            "a v6 rule must never match a v4 destination"
        );

        let v4_when = Conditions {
            dst_ip: vec!["93.184.216.0/24".parse().unwrap()],
            ..Default::default()
        };
        assert!(matches_conditions(&v4_when, &ctx(None, None)));
        assert!(
            !matches_conditions(&v4_when, &v6_dst("[::ffff:93.184.216.34]:443")),
            "a v4-mapped v6 destination is still v6"
        );
    }

    #[test]
    fn non_address_conditions_ignore_the_address_family() {
        let mut c = FlowCtx {
            app_name: Some("chrome.exe".into()),
            domain: Some("chat.example.com".into()),
            dst: Some("[2606:4700:4700::1111]:8443".parse().unwrap()),
            proto: Proto::Tcp,
            ..Default::default()
        };
        assert!(matches_conditions(&Conditions::default(), &c), "ANY");
        assert!(matches_conditions(
            &Conditions {
                app: vec![AppMatch::Name("chrome.exe".into())],
                ..Default::default()
            },
            &c
        ));
        assert!(matches_conditions(
            &Conditions {
                domain: vec![DomainMatch::Suffix("example.com".into())],
                ..Default::default()
            },
            &c
        ));
        let by_port = Conditions {
            dst_port: vec![PortRange { start: 8443, end: 8443 }],
            ..Default::default()
        };
        assert!(matches_conditions(&by_port, &c));
        c.dst = Some("[2606:4700:4700::1111]:443".parse().unwrap());
        assert!(!matches_conditions(&by_port, &c), "port still has to match");
    }

    #[test]
    fn geoip_cn_matches_both_families() {
        let _serial = cn::TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        // Any table that another test may load instead still contains these.
        let path = std::env::temp_dir().join(format!("sv-rules-geo-{}.txt", std::process::id()));
        std::fs::write(&path, "1.0.1.0/24\n223.0.0.0/8\n240e::/18\n").unwrap();
        cn::load_file(&path).unwrap();
        std::fs::remove_file(&path).ok();

        let cn_when = Conditions { geo: Some(Geo::Cn), ..Default::default() };
        let v4 = |dst: &str| FlowCtx {
            dst: Some(dst.parse().unwrap()),
            proto: Proto::Tcp,
            ..Default::default()
        };
        assert!(matches_conditions(&cn_when, &v4("1.0.1.5:443")));
        assert!(!matches_conditions(&cn_when, &v4("8.8.8.8:443")));

        let v6 = FlowCtx {
            dst: Some("[240e::1]:443".parse().unwrap()),
            proto: Proto::Tcp,
            ..Default::default()
        };
        assert!(
            matches_conditions(&cn_when, &v6),
            "the dual-stack CN table makes domestic IPv6 match"
        );
        let foreign_v6 = FlowCtx {
            dst: Some("[2001:4860:4860::8888]:443".parse().unwrap()),
            proto: Proto::Tcp,
            ..Default::default()
        };
        assert!(!matches_conditions(&cn_when, &foreign_v6));

        // The shipped policy shape: GEOIP CN -> direct, anything else -> tunnel.
        let set = CompiledRuleset::new(vec![
            rule(1, cn_when, Action::Direct),
            rule(2, Conditions::default(), Action::Proxy(0)),
        ]);
        assert_eq!(set.eval(&v6).unwrap().rule_id, 1);
        assert_eq!(set.eval(&foreign_v6).unwrap().rule_id, 2);
        assert_eq!(set.eval(&v4("1.0.1.5:443")).unwrap().rule_id, 1);
    }

    #[test]
    fn glob_paths_and_domains() {
        assert!(glob_match(r"c:\program files\*\app.exe", r"c:\program files\vendor\app.exe"));
        assert!(!glob_match(r"c:\program files\*\app.exe", r"c:\other\app.exe"));
        assert!(glob_match("*.openai.com", "chat.openai.com"));
    }

    #[test]
    fn proto_any_only_counts_as_catch_all() {
        let when = Conditions { proto: Some(Proto::Any), ..Default::default() };
        assert!(when.is_empty());
        let set = CompiledRuleset::new(vec![
            rule(1, when, Action::Direct),
            rule(2, Conditions::default(), Action::Reject),
        ]);
        assert_eq!(set.shadowed(), vec![(2, 1)]);
    }

    #[test]
    fn proto_filter_respects_any() {
        let tcp_only = Conditions { proto: Some(Proto::Tcp), ..Default::default() };
        let set = CompiledRuleset::new(vec![
            rule(1, tcp_only, Action::Proxy(0)),
            rule(2, Conditions::default(), Action::Direct),
        ]);
        let mut udp = ctx(None, None);
        udp.proto = Proto::Udp;
        assert_eq!(set.eval(&udp).unwrap().rule_id, 2);
    }
}

#[cfg(test)]
mod process_match_tests {
    use super::*;

    fn ctx(app: &str) -> FlowCtx {
        FlowCtx {
            app_name: Some(app.to_string()),
            ..Default::default()
        }
    }

    #[test]
    fn process_rules_match_the_executable_name() {
        let c = Conditions {
            app: vec![AppMatch::Name("curl.exe".into())],
            ..Default::default()
        };
        assert!(matches_conditions(&c, &ctx(r"C:\Windows\System32\curl.exe")));
        assert!(!matches_conditions(&c, &ctx(r"C:\Windows\System32\svchost.exe")));
    }
}
