//! Flow classification: one entry, three serial stages.
//!
//! 1. gate (whitelist or blacklist)
//! 2. gate (whitelist or blacklist)
//! 3. access list that turns "allowed" into direct or tunnel
//!
//! A whitelist gate lets a matching flow continue and sends everything else to
//! its `exit` decision. A blacklist gate blocks a matching flow and lets
//! everything else continue. Because both gates carry a mode, the four orders
//! (白→白, 白→黑, 黑→白, 黑→黑) are all reachable without new code.

use crate::{Conditions, FlowCtx};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Whitelist,
    Blacklist,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decision {
    Direct,
    Tunnel(u16),
    Block,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Gate {
    pub name: String,
    pub mode: Mode,
    pub entries: Vec<(Conditions, String)>,
}



#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Decide {
    pub name: String,
    pub entries: Vec<(Conditions, Decision, String)>,
    pub default: Decision,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pipeline {
    pub first: Gate,
    pub second: Gate,
    pub decide: Decide,
    /// One global answer for "not handled by the tunnel": send it out normally
    /// or drop it. A blacklist hit always blocks regardless of this.
    pub miss: Decision,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Trace {
    pub steps: Vec<String>,
    pub decision: Decision,
    /// For each stage that ran: which entry matched, if any. The UI uses this
    /// to attribute hits, packets and bytes to a single row.
    pub visited: Vec<(usize, Option<usize>)>,
    /// Set when the smart snapshot decided the flow before the pipeline ran.
    /// Such a trace has an empty `visited`: no gate/decide stage may be
    /// attributed, so accounting keeps it out of the stage counters and the
    /// "unmatched" bucket while still showing the row.
    pub smart: Option<SmartRoute>,
    /// Set when an Agent Tick decided the flow before the pipeline ran. A tick
    /// trace has no gate/decide attribution to give: `visited` is empty and
    /// `smart` stays `None`, so accounting keeps it out of the stage counters,
    /// the "unmatched" bucket and the smart bucket while still showing the row.
    pub tick: Option<TickRoute>,
}

/// Attribution for a smart decision: the snapshot entry that matched and the
/// route it produced. The decision is carried (not re-derived) so accounting
/// buckets the flow by what the relay actually did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SmartRoute {
    pub entry: usize,
    pub decision: Decision,
}

/// Attribution for an Agent Tick decision: the mode that was installed and the
/// route it produced. A tick is not a smart hit and ran no pipeline stage, so
/// this is the only place its decision can be accounted from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TickRoute {
    pub mode: String,
    pub decision: Decision,
}

impl Gate {
    /// `Some(decision)` means the flow leaves here; `None` means continue.
    fn check(
        &self,
        ctx: &FlowCtx,
        steps: &mut Vec<String>,
        miss: &Decision,
    ) -> (Option<usize>, Option<Decision>) {
        // An empty list is not a filter: the stage is simply not in effect and
        // the flow continues. Without this an empty whitelist applied `miss`,
        // so clearing the list silently sent everything to the bypass path and
        // the decide stage never ran.
        if self.entries.is_empty() {
            steps.push(format!(
                "{}（{}）: 列表为空，不生效 → 继续",
                self.name,
                if self.mode == Mode::Whitelist { "白名单" } else { "黑名单" }
            ));
            return (None, None);
        }
        let _hit = self
            .entries
            .iter()
            .find(|(when, _)| crate::matches_conditions(when, ctx));
        let idx = self
            .entries
            .iter()
            .position(|(when, _)| crate::matches_conditions(when, ctx));
        let label = idx.map(|i| self.entries[i].1.clone());
        match (self.mode, &label) {
            (Mode::Whitelist, Some(label)) => {
                steps.push(format!("{}（白名单）: 命中 {} → 继续", self.name, label));
                (idx, None)
            }
            (Mode::Whitelist, None) => {
                steps.push(format!("{}（白名单）: 未命中 → 统一处置 {:?}", self.name, miss));
                (None, Some(miss.clone()))
            }
            (Mode::Blacklist, Some(label)) => {
                steps.push(format!("{}（黑名单）: 命中 {} → 统一处置 {:?}", self.name, label, miss));
                (idx, Some(miss.clone()))
            }
            (Mode::Blacklist, None) => {
                steps.push(format!("{}（黑名单）: 未命中 → 继续", self.name));
                (None, None)
            }
        }
    }
}

impl Pipeline {
    /// True when any entry keys on a domain. The forwarder only pays for a
    /// ClientHello peek when the answer can actually change the decision.
    pub fn uses_domains(&self) -> bool {
        let gate = |g: &Gate| g.entries.iter().any(|(c, _)| !c.domain.is_empty());
        gate(&self.first)
            || gate(&self.second)
            || self.decide.entries.iter().any(|(c, _, _)| !c.domain.is_empty())
    }

    /// Does any domain clause in this pipeline accept `name`?
    pub fn domain_rule_matches(&self, name: &str) -> bool {
        let gate = |g: &Gate| g.entries.iter().any(|(c, _)| c.domain_hits(name));
        gate(&self.first)
            || gate(&self.second)
            || self.decide.entries.iter().any(|(c, _, _)| c.domain_hits(name))
    }

    /// Same idea for processes: resolving the owning pid costs a table scan.
    pub fn uses_processes(&self) -> bool {
        let gate = |g: &Gate| g.entries.iter().any(|(c, _)| !c.app.is_empty());
        gate(&self.first)
            || gate(&self.second)
            || self.decide.entries.iter().any(|(c, _, _)| !c.app.is_empty())
    }

    pub fn eval(&self, ctx: &FlowCtx) -> Trace {
        let mut steps = Vec::new();
        let mut visited = Vec::new();

        let (i1, d1) = self.first.check(ctx, &mut steps, &self.miss);
        visited.push((0, i1));
        if let Some(d) = d1 {
            steps.push(format!("结束 → {d:?}"));
            return Trace { steps, decision: d, visited, smart: None, tick: None };
        }

        let (i2, d2) = self.second.check(ctx, &mut steps, &self.miss);
        visited.push((1, i2));
        if let Some(d) = d2 {
            steps.push(format!("结束 → {d:?}"));
            return Trace { steps, decision: d, visited, smart: None, tick: None };
        }

        let hit = self
            .decide
            .entries
            .iter()
            .position(|(when, _, _)| crate::matches_conditions(when, ctx));
        let decision = match hit.map(|i| &self.decide.entries[i]) {
            Some((_, d, label)) => {
                steps.push(format!("{}: 命中 {} → {:?}", self.decide.name, label, d));
                d.clone()
            }
            None => {
                steps.push(format!(
                    "{}: 未命中 → 默认 {:?}",
                    self.decide.name, self.decide.default
                ));
                self.decide.default.clone()
            }
        };
        visited.push((2, hit));
        steps.push(format!("结束 → {decision:?}"));
        Trace { steps, decision, visited, smart: None, tick: None }
    }

    /// Stage 3 alone: the access list and its `default`, no gate and no `miss`.
    /// A smart-routed domain has already been judged healthy enough to need the
    /// tunnel, so the two gates — which answer "is this flow allowed at all" —
    /// must not reroute it. Only the access list says direct, which group, or
    /// block. `visited` stays empty: the flow belongs to the smart bucket, not
    /// to a stage counter.
    pub fn eval_decide(&self, ctx: &FlowCtx) -> Trace {
        let mut steps = vec!["阶段三".to_string()];
        let hit = self
            .decide
            .entries
            .iter()
            .position(|(when, _, _)| crate::matches_conditions(when, ctx));
        let decision = match hit.map(|i| &self.decide.entries[i]) {
            Some((_, d, label)) => {
                steps.push(format!("{}: 命中 {} → {:?}", self.decide.name, label, d));
                d.clone()
            }
            None => {
                steps.push(format!(
                    "{}: 未命中 → 默认 {:?}",
                    self.decide.name, self.decide.default
                ));
                self.decide.default.clone()
            }
        };
        steps.push(format!("结束 → {decision:?}"));
        Trace {
            steps,
            decision,
            visited: Vec::new(),
            smart: None,
            // A tick caller fills this in after stage 3 answers; a plain
            // smart-routed flow must never look like a tick.
            tick: None,
        }
    }
}

/// Text form:
/// ```text
/// [gate] 白名单应用
/// mode: whitelist
/// PROCESS: chrome.exe
/// exit: direct
/// [decide] 分流
/// GEOIP: CN -> direct
/// ANY: -> tunnel 0
/// ```
pub fn parse_file(path: &std::path::Path) -> Option<Pipeline> {
    let text = std::fs::read_to_string(path).ok()?;
    parse(&text).ok()
}

fn decision_of(s: &str, n: usize) -> Result<Decision, String> {
    match s.trim() {
        "direct" => Ok(Decision::Direct),
        "block" => Ok(Decision::Block),
        other => match other.strip_prefix("tunnel ") {
            Some(g) => g
                .trim()
                .parse()
                .map(Decision::Tunnel)
                .map_err(|_| format!("line {n}: bad tunnel group")),
            None => Err(format!("line {n}: unknown decision {other}")),
        },
    }
}

/// Domain rules are not glob patterns: `DOMAIN` is exact and
/// `DOMAIN-SUFFIX` is a label-boundary suffix covering the apex and every
/// subdomain. Wildcards are rejected at parse time, with a line number, rather
/// than silently becoming a string that can never match a real hostname.
fn domain_rule(value: &str, suffix: bool, n: usize) -> Result<crate::DomainMatch, String> {
    let value = value.trim().to_ascii_lowercase();
    if value.contains('*') || value.contains('?') {
        return Err(format!(
            "line {n}: domain rules do not accept wildcards; use DOMAIN-SUFFIX: example.com for the apex and every subdomain"
        ));
    }
    if suffix {
        Ok(crate::DomainMatch::Suffix(value))
    } else {
        Ok(crate::DomainMatch::Exact(value))
    }
}

/// One clause of an entry: `KIND: value`.
fn merge_conditions(out: &mut Conditions, kind: &str, value: &str, n: usize) -> Result<(), String> {
    let kind = kind.trim().to_ascii_uppercase();
    match kind.as_str() {
        "ANY" => {}
        "GEOIP" => out.geo = Some(crate::Geo::Cn),
        "DST-PORT" => {
            let p: u16 = value
                .trim()
                .parse()
                .map_err(|_| format!("line {n}: bad port"))?;
            out.dst_port.push(crate::PortRange { start: p, end: p });
        }
        "DOMAIN" => out.domain.push(domain_rule(value, false, n)?),
        "DOMAIN-SUFFIX" => out.domain.push(domain_rule(value, true, n)?),
        "PROCESS" => out
            .app
            .push(crate::AppMatch::Name(value.trim().to_ascii_lowercase())),
        "IP-CIDR" => {
            // `ipnet` accepts both families; a bad prefix must fail here, while
            // the file is read, not silently never match at flow time.
            let value = value.trim();
            let net = value.parse().map_err(|_| {
                format!(
                    "line {n}: invalid IP-CIDR {value:?} \
                     (expected addr/prefix, e.g. 10.0.0.0/8 or 2001:db8::/32)"
                )
            })?;
            out.dst_ip.push(net);
        }
        other => return Err(format!("line {n}: unknown kind {other}")),
    }
    Ok(())
}

/// `PROCESS: chrome.exe + DST-PORT: 443` means both conditions must hold.
fn conditions_of(spec: &str, n: usize) -> Result<Conditions, String> {
    let mut out = Conditions::default();
    for clause in spec.split(" + ") {
        let (kind, value) = clause
            .split_once(':')
            .ok_or_else(|| format!("line {n}: expected KIND: value"))?;
        merge_conditions(&mut out, kind, value, n)?;
    }
    Ok(out)
}

pub fn parse(text: &str) -> Result<Pipeline, String> {
    let mut gates: Vec<Gate> = Vec::new();
    let mut decide: Option<Decide> = None;
    // What happens to traffic the tunnel does not take: `direct` or `block`.
    let mut miss = Decision::Direct;

    for (i, raw) in text.lines().enumerate() {
        let n = i + 1;
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(name) = line.strip_prefix("[gate]") {
            gates.push(Gate {
                name: name.trim().to_string(),
                mode: Mode::Whitelist,
                entries: Vec::new(),
            });
            continue;
        }
        if let Some(name) = line.strip_prefix("[decide]") {
            decide = Some(Decide {
                name: name.trim().to_string(),
                entries: Vec::new(),
                // Without an explicit `default:` an empty decide stage means
                // bypass (direct), not block: a stage nobody designed yet must
                // not silently swallow traffic.
                default: Decision::Direct,
            });
            continue;
        }
        if let Some(rest) = line.strip_prefix("mode:") {
            let gate = gates.last_mut().ok_or_else(|| format!("line {n}: mode before [gate]"))?;
            gate.mode = match rest.trim() {
                "whitelist" => Mode::Whitelist,
                "blacklist" => Mode::Blacklist,
                other => return Err(format!("line {n}: unknown mode {other}")),
            };
            continue;
        }
        if let Some(rest) = line.strip_prefix("default:") {
            // What the decide stage does when nothing matches. Without this the
            // only way to say "everything direct" is a catch-all entry, which
            // is not the same thing.
            let d = decide
                .as_mut()
                .ok_or_else(|| format!("line {n}: default before [decide]"))?;
            d.default = decision_of(rest, n)?;
            continue;
        }
        if let Some(rest) = line.strip_prefix("miss:") {
            miss = decision_of(rest, n)?;
            continue;
        }
        if line.starts_with("exit:") {
            return Err(format!(
                "line {n}: `exit:` is gone — a gate's outcome is fixed by its mode"
            ));
        }
        if let Some(d) = decide.as_mut() {
            let (when, target) = line
                .split_once("->")
                .ok_or_else(|| format!("line {n}: expected KIND: value -> decision"))?;
            let cond = conditions_of(when, n)?;
            let dec = if target.trim().is_empty() {
                d.default.clone()
            } else {
                decision_of(target, n)?
            };
            d.entries.push((cond, dec, line.to_string()));
            continue;
        }
        let gate = gates.last_mut().ok_or_else(|| format!("line {n}: entry before [gate]"))?;
        gate.entries
            .push((conditions_of(line, n)?, line.to_string()));
    }

    let decide = decide.ok_or("missing [decide] stage")?;
    if gates.len() != 2 {
        return Err(format!("expected two [gate] stages, found {}", gates.len()));
    }
    let mut it = gates.into_iter();
    Ok(Pipeline {
        first: it.next().unwrap(),
        second: it.next().unwrap(),
        decide,
        miss,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{AppMatch, DomainMatch, Proto};
    use std::net::SocketAddr;

    fn cond_app(v: &str) -> Conditions {
        Conditions {
            app: vec![AppMatch::Name(v.into())],
            ..Default::default()
        }
    }
    fn cond_suffix(v: &str) -> Conditions {
        Conditions {
            domain: vec![DomainMatch::Suffix(v.into())],
            ..Default::default()
        }
    }
    fn ctx(app: &str, dst: &str, domain: Option<&str>) -> FlowCtx {
        FlowCtx {
            app_name: Some(app.into()),
            dst: Some(dst.parse::<SocketAddr>().unwrap()),
            domain: domain.map(|d| d.into()),
            proto: Proto::Tcp,
            ..Default::default()
        }
    }

    fn gate(name: &str, mode: Mode, entries: Vec<Conditions>) -> Gate {
        Gate {
            name: name.into(),
            mode,
            entries: entries.into_iter().map(|c| (c, "e".into())).collect(),
        }
    }

    fn pipeline(first: Gate, second: Gate) -> Pipeline {
        Pipeline {
            first,
            second,
            decide: Decide {
                name: "分流".into(),
                entries: vec![
                    (
                        Conditions {
                            geo: Some(crate::Geo::Cn),
                            ..Default::default()
                        },
                        Decision::Direct,
                        "GEOIP CN".into(),
                    ),
                    (Conditions::default(), Decision::Tunnel(0), "ANY".into()),
                ],
                default: Decision::Block,
            },
            miss: Decision::Direct,
        }
    }

    #[test]
    fn whitelist_miss_leaves_the_tunnel() {
        let p = pipeline(
            gate("白名单应用", Mode::Whitelist, vec![cond_app("chrome.exe")]),
            gate("白名单域名", Mode::Whitelist, vec![cond_suffix("ok.example")]),
        );
        let t = p.eval(&ctx("notepad.exe", "1.2.3.4:443", Some("a.example")));
        assert_eq!(t.decision, Decision::Direct);
        assert_eq!(t.steps.len(), 2, "{:?}", t.steps);
    }

    #[test]
    fn whitelist_hit_then_decode_stage_decides_egress() {
        let p = pipeline(
            gate("白名单应用", Mode::Whitelist, vec![cond_app("chrome.exe")]),
            gate("白名单域名", Mode::Whitelist, vec![cond_app("chrome.exe")]),
        );
        let t = p.eval(&ctx("chrome.exe", "1.2.3.4:443", Some("a.example")));
        assert_eq!(t.decision, Decision::Tunnel(0));
    }

    #[test]
    fn both_gates_exit_through_the_single_policy() {
        let mut p = pipeline(
            gate("白名单应用", Mode::Whitelist, vec![cond_app("chrome.exe")]),
            gate("黑名单域名", Mode::Blacklist, vec![cond_suffix("ads.example")]),
        );
        // Default: traffic the tunnel does not take goes out directly, so a
        // blacklist hit is "do not tunnel this", not "drop it".
        assert_eq!(
            p.eval(&ctx("chrome.exe", "1.2.3.4:443", Some("ads.example"))).decision,
            Decision::Direct
        );
        p.miss = Decision::Block;
        assert_eq!(
            p.eval(&ctx("chrome.exe", "1.2.3.4:443", Some("ads.example"))).decision,
            Decision::Block
        );
        assert_eq!(
            p.eval(&ctx("notepad.exe", "1.2.3.4:443", None)).decision,
            Decision::Block,
            "a whitelist miss follows the same policy"
        );
    }

    /// A smart tunnel-state hit evaluates stage 3 only: the gates that would
    /// have ended the flow never run, and `miss` is never consulted.
    #[test]
    fn a_smart_stage3_hit_skips_gates_and_uses_the_decide_list() {
        let p = pipeline(
            gate("黑名单应用", Mode::Blacklist, vec![cond_app("chrome.exe")]),
            gate("黑名单域名", Mode::Blacklist, vec![cond_suffix("a.example")]),
        );
        let flow = ctx("chrome.exe", "1.2.3.4:443", Some("a.example"));
        assert_eq!(
            p.eval(&flow).decision,
            Decision::Direct,
            "the full pipeline exits at the first gate"
        );

        let t = p.eval_decide(&flow);
        assert_eq!(t.decision, Decision::Tunnel(0), "{:?}", t.steps);
        assert_eq!(t.steps[0], "阶段三", "{:?}", t.steps);
        assert!(
            t.steps.iter().all(|s| !s.contains("黑名单")),
            "no gate ran: {:?}",
            t.steps
        );
        assert!(
            t.steps.iter().all(|s| !s.contains("统一处置")),
            "miss was not consulted: {:?}",
            t.steps
        );
        assert!(t.visited.is_empty(), "no stage is attributed");
    }

    #[test]
    fn eval_decide_falls_back_to_the_stage_default() {
        let mut p = pipeline(
            gate("黑名单应用", Mode::Blacklist, vec![cond_app("chrome.exe")]),
            gate("黑名单域名", Mode::Blacklist, vec![cond_suffix("a.example")]),
        );
        p.decide.entries.pop(); // drop the ANY -> tunnel 0 row
        let t = p.eval_decide(&ctx("chrome.exe", "1.2.3.4:443", Some("a.example")));
        assert_eq!(t.decision, Decision::Block, "{:?}", t.steps);
    }

    #[test]
    fn blacklist_first_changes_the_outcome_for_unlisted_apps() {
        let black_first = pipeline(
            gate("黑名单应用", Mode::Blacklist, vec![cond_app("thunder.exe")]),
            gate("黑名单域名", Mode::Blacklist, vec![cond_suffix("ads.example")]),
        );
        // White first would send this straight to direct; black first lets it
        // through the gate and the decide stage picks the tunnel.
        let t = black_first.eval(&ctx("notepad.exe", "1.2.3.4:443", None));
        assert_eq!(t.decision, Decision::Tunnel(0));
        // White first stops the same flow at the first gate: it never reaches
        // the decide stage, so the order really does change the answer.
        let white_first = pipeline(
            gate("白名单应用", Mode::Whitelist, vec![cond_app("chrome.exe")]),
            gate("黑名单域名", Mode::Blacklist, vec![cond_suffix("ads.example")]),
        );
        assert_eq!(
            white_first.eval(&ctx("notepad.exe", "1.2.3.4:443", None)).decision,
            Decision::Direct
        );
    }

    #[test]
    fn text_form_round_trips_the_four_orders() {
        for (a, b) in [("whitelist","whitelist"),("whitelist","blacklist"),("blacklist","whitelist"),("blacklist","blacklist")] {
            let text = format!(
                "[gate] 一\nmode: {a}\nPROCESS: chrome.exe\n\n[gate] 二\nmode: {b}\nDOMAIN-SUFFIX: ads.example\n\n[decide] 分流\nGEOIP: CN -> direct\nANY:  -> tunnel 0\n"
            );
            let p = parse(&text).expect("parses");
            assert_eq!(p.first.mode, if a=="whitelist" {Mode::Whitelist} else {Mode::Blacklist});
            assert_eq!(p.second.mode, if b=="whitelist" {Mode::Whitelist} else {Mode::Blacklist});
            assert_eq!(p.decide.entries.len(), 2);
        }
    }

    #[test]
    fn ip_cidr_text_accepts_ipv6_prefixes() {
        let p = parse(
            "[gate] a\nmode: blacklist\n[gate] b\nmode: blacklist\n\
             [decide] c\ndefault: direct\nIP-CIDR: 2001:db8::/32 -> tunnel 0\n",
        )
        .expect("parses");
        let nets = &p.decide.entries[0].0.dst_ip;
        assert_eq!(nets.len(), 1);
        assert!(matches!(nets[0].addr(), std::net::IpAddr::V6(_)));
        assert_eq!(nets[0].prefix_len(), 32);

        let eval = |dst: &str| {
            p.eval(&FlowCtx {
                dst: Some(dst.parse().unwrap()),
                proto: Proto::Tcp,
                ..Default::default()
            })
            .decision
        };
        assert_eq!(eval("[2001:db8:1::1]:443"), Decision::Tunnel(0));
        assert_eq!(eval("10.1.2.3:443"), Decision::Direct);
    }

    #[test]
    fn malformed_cidr_is_rejected_while_parsing() {
        for bad in ["2001:db8::/129", "2001:db8::", "10.0.0.0/33", "nonsense"] {
            let err = parse(&format!(
                "[gate] a\nmode: blacklist\n[gate] b\nmode: blacklist\n\
                 [decide] c\nIP-CIDR: {bad} -> direct\n"
            ))
            .expect_err(bad);
            assert!(err.contains("IP-CIDR"), "{bad}: {err}");
            assert!(err.contains("line 6"), "{bad}: {err}");
            assert!(err.contains(bad), "{bad}: {err}");
        }
    }

    #[test]
    fn malformed_input_is_reported_not_guessed() {
        assert!(parse("[gate] 一\nmode: sideway\n").is_err());
        assert!(parse("[decide] x\nANY:  -> tunnel 9\n").is_err(), "needs two gates");
    }
}

/// Reloads the pipeline file whenever its timestamp moves, so edits apply to
/// the next flow without restarting anything.
pub struct Watcher {
    path: std::path::PathBuf,
    stamp: Option<std::time::SystemTime>,
}

impl Watcher {
    pub fn new(path: impl Into<std::path::PathBuf>) -> Self {
        let path = path.into();
        let stamp = std::fs::metadata(&path).and_then(|m| m.modified()).ok();
        Self { path, stamp }
    }

    /// `Some(pipeline)` when the file changed and parsed; `None` otherwise.
    pub fn poll(&mut self) -> Option<Pipeline> {
        let stamp = std::fs::metadata(&self.path).and_then(|m| m.modified()).ok();
        if stamp == self.stamp {
            return None;
        }
        self.stamp = stamp;
        parse_file(&self.path)
    }
}

#[cfg(test)]
mod watcher_tests {
    use super::*;

    #[test]
    fn picks_up_edits_without_a_restart() {
        let path = std::env::temp_dir().join(format!("sv-pipe-{}.txt", std::process::id()));
        let text = |mode: &str| {
            format!(
                "[gate] 一\nmode: {mode}\nPROCESS: chrome.exe\n\
                 [gate] 二\nmode: blacklist\nPROCESS: bad.exe\n\
                 [decide] 分流\nANY:  -> tunnel 0\n"
            )
        };
        std::fs::write(&path, text("whitelist")).unwrap();
        let mut w = Watcher::new(&path);
        assert!(w.poll().is_none(), "unchanged file must not reload");
        std::thread::sleep(std::time::Duration::from_millis(20));
        std::fs::write(&path, text("blacklist")).unwrap();
        let p = w.poll().expect("edit is picked up");
        assert_eq!(p.first.mode, Mode::Blacklist);
        std::fs::remove_file(&path).ok();
    }
}

#[cfg(test)]
mod visit_tests {
    use super::*;
    use crate::Proto;
    use std::net::SocketAddr;

    #[test]
    fn trace_names_the_entry_that_decided() {
        let p = parse("[gate] a\nmode: blacklist\nDST-PORT: 22\n\
                       [gate] b\nmode: blacklist\nDST-PORT: 1\n\
                       [decide] c\nDST-PORT: 8080 -> direct\nANY: -> tunnel 0\n").unwrap();
        let ctx = |port: u16| crate::FlowCtx {
            dst: Some(format!("1.2.3.4:{port}").parse::<SocketAddr>().unwrap()),
            proto: Proto::Tcp,
            ..Default::default()
        };
        let t = p.eval(&ctx(22));
        assert_eq!(t.visited, vec![(0, Some(0))], "blocked by the first entry");
        let t = p.eval(&ctx(8080));
        assert_eq!(t.visited, vec![(0, None), (1, None), (2, Some(0))]);
        let t = p.eval(&ctx(443));
        assert_eq!(t.visited, vec![(0, None), (1, None), (2, Some(1))]);
    }
}

/// Text form of a pipeline, round-tripping the labels that were parsed.
pub fn render(p: &Pipeline) -> String {
    let mut out = String::new();
    for gate in [&p.first, &p.second] {
        out.push_str(&format!(
            "[gate] {}\nmode: {}\n",
            gate.name,
            match gate.mode { Mode::Whitelist => "whitelist", Mode::Blacklist => "blacklist" }
        ));
        for (_, label) in &gate.entries {
            out.push_str(label);
            out.push('\n');
        }
    }
    out.push_str(&format!("[decide] {}\n", p.decide.name));
    // Preserve the default: without it a round trip would silently turn
    // "everything direct" into "everything blocked".
    let default = match &p.decide.default {
        Decision::Direct => "direct".to_string(),
        Decision::Block => "block".to_string(),
        Decision::Tunnel(n) => format!("tunnel {n}"),
    };
    out.push_str(&format!("default: {default}\n"));
    for (_, _, label) in &p.decide.entries {
        out.push_str(label);
        out.push('\n');
    }
    out
}

#[cfg(test)]
mod compound_tests {
    use super::*;
    use crate::Proto;
    use std::net::SocketAddr;

    #[test]
    fn conditions_joined_with_plus_must_all_hold() {
        let p = parse(
            "[gate] a\nmode: blacklist\n[gate] b\nmode: blacklist\n\
             [decide] c\nPROCESS: chrome.exe + DST-PORT: 443 -> tunnel 0\nANY: -> block\n",
        )
        .expect("parses");
        let ctx = |app: &str, port: u16| crate::FlowCtx {
            app_name: Some(app.into()),
            dst: Some(format!("1.2.3.4:{port}").parse::<SocketAddr>().unwrap()),
            proto: Proto::Tcp,
            ..Default::default()
        };
        assert_eq!(p.eval(&ctx("chrome.exe", 443)).decision, Decision::Tunnel(0));
        assert_eq!(p.eval(&ctx("chrome.exe", 80)).decision, Decision::Block);
        assert_eq!(p.eval(&ctx("other.exe", 443)).decision, Decision::Block);
    }

    #[test]
    fn a_bad_clause_is_reported() {
        let err = parse(
            "[gate] a\nmode: blacklist\n[gate] b\nmode: blacklist\n[decide] c\nPROCESS: x + NOPE: y -> tunnel 0\n",
        )
        .unwrap_err();
        assert!(err.contains("unknown kind"), "{err}");
    }
}

#[cfg(test)]
mod default_tests {
    use super::*;

    #[test]
    fn a_decide_default_survives_a_round_trip() {
        let text = "[gate] 准入
mode: blacklist
[gate] 拦截
mode: blacklist
[decide] 分流
default: direct
";
        let p = parse(text).expect("parses");
        assert_eq!(p.decide.default, Decision::Direct);
        assert!(render(&p).contains("default: direct"));
        assert_eq!(parse(&render(&p)).unwrap().decide.default, Decision::Direct);
    }

    #[test]
    fn a_default_before_decide_is_rejected() {
        assert!(parse("[gate] x
mode: blacklist
default: direct
").is_err());
    }
}

#[cfg(test)]
mod domain_wildcard_tests {
    use super::*;

    fn policy_in_gate(stage: usize, gate_line: &str) -> Pipeline {
        let text = if stage == 1 {
            format!(
                "[gate] 准入\nmode: whitelist\n{gate_line}\n[gate] 拦截\nmode: blacklist\n[decide] 分流\nmiss: direct\n"
            )
        } else {
            format!(
                "[gate] 准入\nmode: blacklist\n[gate] 拦截\nmode: whitelist\n{gate_line}\n[decide] 分流\nmiss: direct\n"
            )
        };
        parse(&text).expect("parses")
    }

    #[test]
    fn a_suffix_without_a_wildcard_still_matches_apex_and_subdomains() {
        let p = policy_in_gate(1, "DOMAIN-SUFFIX: example.com");
        assert!(p.domain_rule_matches("example.com"));
        assert!(p.domain_rule_matches("a.example.com"));
        assert!(!p.domain_rule_matches("evil-example.com"));
    }

    #[test]
    fn wildcards_in_domain_rules_are_rejected_with_a_line() {
        for line in ["DOMAIN: *.example.com", "DOMAIN-SUFFIX: *.example.com"] {
            let text = format!(
                "[gate] 准入\nmode: whitelist\n{line}\n[gate] 拦截\nmode: blacklist\n[decide] 分流\nmiss: direct\n"
            );
            let err = parse(&text).expect_err(line);
            assert!(err.contains("line 3"), "{line}: {err}");
            assert!(err.contains("wildcards"), "{line}: {err}");
        }
    }

    #[test]
    fn a_plain_domain_is_still_exact() {
        let p = policy_in_gate(1, "DOMAIN: example.com");
        assert!(p.domain_rule_matches("example.com"));
        assert!(!p.domain_rule_matches("a.example.com"));
    }

    /// The real Google policy shape: a stage-1 whitelist with `miss: direct`,
    /// and stage 3 answering `ANY -> tunnel 0`. This exercises the gate and the
    /// decide stage together, not just `domain_rule_matches`.
    fn google_pipeline(gate_line: &str) -> Pipeline {
        let text = format!(
            "[gate] 准入\nmode: whitelist\n{gate_line}\n\
             [gate] 拦截\nmode: blacklist\n\
             [decide] 分流\nmiss: direct\nGEOIP: CN -> direct\nANY:  -> tunnel 0\n"
        );
        parse(&text).expect("parses")
    }

    fn google_decision(p: &Pipeline, domain: &str) -> Decision {
        p.eval(&FlowCtx { domain: Some(domain.into()), ..Default::default() }).decision
    }

    fn google_steps(p: &Pipeline, domain: &str) -> Vec<String> {
        p.eval(&FlowCtx { domain: Some(domain.into()), ..Default::default() }).steps
    }

    #[test]
    fn a_plain_suffix_in_the_whitelist_sends_apex_and_subdomains_to_stage_three() {
        let p = google_pipeline("DOMAIN-SUFFIX: google.com");
        for domain in ["google.com", "translate.google.com", "www.google.com"] {
            assert_eq!(google_decision(&p, domain), Decision::Tunnel(0), "{domain}");
            assert!(google_steps(&p, domain)[0].contains("命中"), "{domain}");
        }
        // Not under google.com: the suffix must not broaden into a lookalike.
        for domain in [
            "translate.googleapis.com",
            "translate.google.cn",
            "evil-google.com",
        ] {
            assert_eq!(google_decision(&p, domain), Decision::Direct, "{domain}");
        }
    }

    #[test]
    fn stage_three_geoip_still_runs_after_a_google_gate_hit() {
        let _serial = crate::cn::TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let path = std::env::temp_dir().join(format!("sv-rules-google-geo-{}.txt", std::process::id()));
        std::fs::write(&path, "198.51.100.0/24\n").unwrap();
        crate::cn::load_file(&path).unwrap();
        std::fs::remove_file(&path).ok();

        let p = google_pipeline("DOMAIN-SUFFIX: google.com");
        let eval = |dst: &str| {
            p.eval(&FlowCtx {
                domain: Some("translate.google.com".into()),
                dst: Some(dst.parse::<std::net::SocketAddr>().unwrap()),
                ..Default::default()
            })
        };
        let outside = eval("8.8.8.8:443");
        assert_eq!(outside.decision, Decision::Tunnel(0), "{:?}", outside.steps);
        assert!(outside.steps.iter().any(|s| s.contains("ANY")), "{:?}", outside.steps);
        let inside = eval("198.51.100.9:443");
        assert_eq!(inside.decision, Decision::Direct, "{:?}", inside.steps);
        assert!(inside.steps.iter().any(|s| s.contains("GEOIP")), "{:?}", inside.steps);
    }

    #[test]
    fn an_exact_domain_in_the_whitelist_skips_subdomains() {
        let p = google_pipeline("DOMAIN: google.com");
        assert_eq!(google_decision(&p, "google.com"), Decision::Tunnel(0));
        assert_eq!(google_decision(&p, "translate.google.com"), Decision::Direct);
        assert!(google_steps(&p, "translate.google.com")[0].contains("未命中"));
    }
}

#[cfg(test)]
mod empty_gate_tests {
    use super::*;

    #[test]
    fn an_empty_whitelist_is_not_a_filter() {
        // Reported from the product: clearing the gate must not turn into "miss"
        // and bypass the decide stage.
        let text = "[gate] 准入\nmode: whitelist\n[gate] 拦截\nmode: whitelist\n\
                    [decide] 分流\nmiss: direct\nANY: -> tunnel 0\n";
        let p = parse(text).expect("parses");
        let ctx = FlowCtx { domain: Some("api.app.example.com".into()), ..Default::default() };
        let t = p.eval(&ctx);
        assert_eq!(t.decision, Decision::Tunnel(0), "empty gates must not stop the flow");
        assert!(t.steps.iter().any(|s| s.contains("列表为空")), "{:?}", t.steps);
    }
}

#[cfg(test)]
mod empty_decide_tests {
    use super::*;

    #[test]
    fn an_empty_decide_bypasses() {
        let text = "[gate] 准入\nmode: whitelist\nDOMAIN-SUFFIX: google.com\n[gate] 拦截\nmode: blacklist\n[decide] 分流\n";
        let p = parse(text).expect("parses");
        assert_eq!(p.decide.default, Decision::Direct);
        let ctx = FlowCtx { domain: Some("www.google.com".into()), ..Default::default() };
        assert_eq!(p.eval(&ctx).decision, Decision::Direct);
    }
}
