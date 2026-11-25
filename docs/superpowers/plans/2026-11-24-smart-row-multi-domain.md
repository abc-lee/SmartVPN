# Smart-Row Multi-Domain Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Let one smart-routing row carry several hostnames, probe only the first, publish every name to the row's chosen address, and accept a user-supplied probe URL verbatim.

**Architecture:** A row stays one `Domain`: `domain` is the probed name, `aliases` are extra names that borrow its state and pin. `Smart::matches` accepts aliases so the relay decision applies to them. hosts synchronization expands `domain + aliases` into one `PinRequest`. The probe never compares a custom URL's host with the row name. The panel splits the name field into first name plus aliases and states the rule in visible copy.

**Tech Stack:** Rust 2021 workspace (`sv-smart`, `sv-net`, `sv-control`), serde, axum control API, Node-based static panel (`ui/public/policy.html`), Windows hosts file.

**Spec:** This plan, section “Fixed semantics”; background in `docs/STATUS.md` §十八 and the smart-routing sections of `skill/SKILL.md`.

## Fixed semantics

- One row = one record. The first name is `domain`; every other name is an alias.
- Only `domain` is probed. TCP, TLS, ICMP-equivalent (empty request) and default HTTP all use the first name.
- A custom probe URL is used exactly as typed. Its host may differ from the row name; no validation and no rewriting.
- The row's decision (`tunnel` / `direct` / forced family) applies to the first name **and every alias**.
- The hosts block publishes the first name and every alias to the same address from that row's pin.
- Row count limit stays `MAX_DOMAINS = 64`. There is no separate alias cap; each name is validated as a host.
- DNS consequences of publishing aliases to one address are accepted by product decision; the Skill must still tell an agent to test address equality before using aliases.
- UI copy: always show `一行可填多个域名；只使用第一个做探测。`; for method `http` show `一行可填多个域名；HTTP 探测使用第一个域名，或你填写的自定义 URL（原样使用，不校验主机）。`

## Global constraints

- Do not add wildcard/subdomain matching; `matches` stays exact after trimming one trailing dot and case-folding.
- `smart.json` remains user-editable; `from_json` stays lenient, `prepare_for_write` stays strict.
- Probe templates (`GET ...` raw requests) keep the existing `Host` rule: the template's `Host` must be the entry domain or contain `{host}`. Only URL targets lose the host check.
- Do not change `smart-baseline.json`, flow gating, node selection, or the hosts file format.
- Every Rust change is test-first: write the test, run it and see it fail, implement, rerun.
- Mid-task: do not run the full workspace suite or rebuild the release binary; run only the named test targets. The final task runs the full suite once.
- Commits: use the `eval` `commit` namespace in this repository (`const d = await commit.draft(); await d.commit(...)`); the `git add`/`git commit` lines show the exact file set and message.
- Engine restarts: `POST /api/quit`, wait until the process is gone, build, then start `target/release/smartvpn.exe`.

---

### Task 1: Model carries aliases and matches them

**Files:**
- Modify: `crates/sv-smart/src/model.rs:56-110`
- Test: `crates/sv-smart/tests/model.rs` (append after `matching_is_exact_and_case_insensitive`)

**Interfaces:**
- Consumes: `Domain::new`, `Smart::matches`, `Smart::decide`.
- Produces: `Domain.aliases: Vec<String>`; `Smart::matches` returns the row index for `domain` or any alias.

- [ ] **Step 1: Write the failing test**

Append to `crates/sv-smart/tests/model.rs`:

```rust
#[test]
fn aliases_share_the_row_identity_and_decision() {
    let mut row = Domain::new("example.com");
    row.aliases = vec!["www.example.com".into(), "m.example.com".into()];
    row.state = State::Tunnel;
    let smart = smart_with(vec![row]);

    assert_eq!(smart.matches("example.com"), Some(0));
    assert_eq!(smart.matches("WWW.Example.COM."), Some(0));
    assert_eq!(smart.matches("m.example.com"), Some(0));
    assert_eq!(smart.matches("other.example.com"), None);
    assert_eq!(smart.matches("m.example.com.evil"), None);
    assert_eq!(
        smart.decide("www.example.com"),
        Some(Decision::Tunnel("A".into()))
    );
}

#[test]
fn changing_the_probe_target_drops_the_old_pin() {
    let mut old = Domain::new("example.com");
    old.request = "https://a.example.net/".into();
    old.pin = Some(Pin {
        family: Family::V4,
        ips: vec!["203.0.113.9".into()],
        source: "probe".into(),
        at_ms: 1,
    });

    let mut same = old.clone();
    same.carry_hysteresis_from(&old);
    assert!(same.pin.is_some(), "an unchanged target keeps its pin");

    let mut changed = old.clone();
    changed.request = "https://b.example.net/".into();
    changed.carry_hysteresis_from(&old);
    assert!(changed.pin.is_none(), "a new target must not reuse the old address");
}
```

- [ ] **Step 2: Run the test and verify it fails**

Run: `cargo test -p sv-smart --test model aliases_share_the_row_identity_and_decision
cargo test -p sv-smart --test model changing_the_probe_target_drops_the_old_pin`
Expected: compile error `no field aliases on type Domain` (or the assertion fails after adding the field without matching).

- [ ] **Step 3: Add the field and the match**

In `crates/sv-smart/src/model.rs`, add the field and constructor value:

```rust
pub struct Domain {
    /// The name that is probed and carries the state. Every other name in the
    /// row is an alias published to the same address by the hosts block.
    pub domain: String,
    /// Additional names sharing this row's probe and decision. They are never
    /// probed themselves: the row has one measurement, made on `domain`.
    #[serde(default)]
    pub aliases: Vec<String>,
    #[serde(default)]
    pub method: Method,
```

```rust
    pub fn new(domain: impl Into<String>) -> Self {
        Domain {
            domain: domain.into(),
            aliases: Vec::new(),
            method: Method::Tcp,
```

Replace the `position` closure in `Smart::matches`:

```rust
        self.domains.iter().position(|entry| {
            entry.domain.trim_end_matches('.').eq_ignore_ascii_case(query)
                || entry
                    .aliases
                    .iter()
                    .any(|alias| alias.trim_end_matches('.').eq_ignore_ascii_case(query))
        })
```

In `carry_hysteresis_from`, clear the pin when the target changes, before deciding whether hysteresis carries over:

```rust
    pub fn carry_hysteresis_from(&mut self, old: &Domain) {
        if self.domain != old.domain || self.request != old.request || self.method != old.method {
            // A pin belongs to the address of the old target. Publishing it
            // for a new URL or method would send traffic to the wrong host.
            self.pin = None;
        }
        let same_user_fields = self.domain.eq_ignore_ascii_case(&old.domain)
```

Update the doc comment above `matches` to say “exact match against the entry's name or one of its aliases”.

- [ ] **Step 4: Run the test and verify it passes**

Run:
```bash
cargo test -p sv-smart --test model aliases_share_the_row_identity_and_decision
cargo test -p sv-smart --test model changing_the_probe_target_drops_the_old_pin
```
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add crates/sv-smart/src/model.rs crates/sv-smart/tests/model.rs
git commit -m "feat(smart): let a domain row carry alias names and match them"
```

---

### Task 2: Validation normalizes aliases and drops the URL host rule

**Files:**
- Modify: `crates/sv-smart/src/validate.rs:55-70`, `:90-120`, `:180-230`, `:239-260`, `:388-418`
- Test: `crates/sv-smart/tests/model.rs:555-730`

**Interfaces:**
- Consumes: `Domain.aliases` from Task 1.
- Produces: normalized, deduplicated aliases on load and write; `DomainProblem` no longer has `UrlHostMismatch`; `validate_http_request(url, domain)` accepts any http(s) host.

- [ ] **Step 1: Write the failing tests**

In `crates/sv-smart/tests/model.rs`, add:

```rust
#[test]
fn write_normalizes_aliases_and_rejects_collisions() {
    let mut row = Domain::new("example.com");
    row.aliases = vec!["WWW.Example.COM.".into(), "www.example.com".into()];
    let saved = smart_with(vec![row]).prepare_for_write().unwrap();
    assert_eq!(saved.domains[0].aliases, vec!["www.example.com".to_string()]);

    let mut first = Domain::new("example.com");
    first.aliases = vec!["shared.example.com".into()];
    let mut second = Domain::new("other.example.com");
    second.aliases = vec!["shared.example.com".into()];
    let problems = smart_with(vec![first, second])
        .prepare_for_write()
        .unwrap_err();
    assert!(
        problems
            .iter()
            .any(|p| p.contains("alias") && p.contains("already used")),
        "{problems:?}"
    );
}

#[test]
fn loader_drops_a_malformed_alias_instead_of_quarantining_the_file() {
    let text = r#"{
        "version": 1,
        "group_id": "A",
        "domains": [{"domain": "example.com", "aliases": ["*.bad", "www.example.com"]}]
    }"#;
    let smart = Smart::from_json(text).unwrap();
    assert_eq!(smart.domains[0].aliases, vec!["www.example.com".to_string()]);
}

#[test]
fn loader_normalizes_aliases() {
    let text = r#"{
        "version": 1,
        "group_id": "A",
        "domains": [{"domain": "Example.COM.", "aliases": ["WWW.Example.COM."]}]
    }"#;
    let smart = Smart::from_json(text).unwrap();
    assert_eq!(smart.domains[0].domain, "example.com");
    assert_eq!(smart.domains[0].aliases, vec!["www.example.com".to_string()]);
}
```

In the existing `write_checks_the_http_request_rules` test, replace the “URL for another host is refused” block with:

```rust
    // A URL for another host is stored and used verbatim.
    let other_host = http_entry("example.com", "https://m.example.com/path");
    let saved = smart_with(vec![other_host]).prepare_for_write().unwrap();
    assert!(saved.domains[0].auto_http, "a URL derives URL mode");
    assert_eq!(saved.domains[0].request, "https://m.example.com/path");
```

- [ ] **Step 2: Run the tests and verify they fail**

Run: `cargo test -p sv-smart --test model write_normalizes_aliases_and_rejects_collisions
cargo test -p sv-smart --test model loader_drops_a_malformed_alias_instead_of_quarantining_the_file
cargo test -p sv-smart --test model write_checks_the_http_request_rules`
Expected: FAIL — aliases are not normalized, no collision error, and the other-host URL is still refused with `must be the entry domain`.

- [ ] **Step 3: Normalize and validate aliases**

In `normalize_names` (`crates/sv-smart/src/validate.rs`), extend the per-domain loop:

```rust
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
```

Keep invalid aliases intact here: the write path must reject them with a 400 instead of silently dropping the user's input. In `normalize()` — the load-only path called by `from_json` — add this immediately after `self.normalize_names();`:

```rust
        for domain in &mut self.domains {
            // A hand-edited typo must not quarantine the whole file and turn
            // smart routing off; the write path still rejects it loudly.
            domain.aliases.retain(|alias| validate_name(alias).is_ok());
        }
```

`prepare_for_write` calls `normalize_names` only, so malformed aliases submitted by the panel reach `write_host_problem` and are reported.

In `prepare_for_write`, after the primary-name duplicate check, validate aliases against the same `seen` map:

```rust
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
```

Leave `Domain::validate` validating only the primary name. Load-time filtering happens in `normalize()` as above; the write path below still rejects malformed aliases with a problem instead of dropping them.

- [ ] **Step 4: Remove the URL host check**

In `validate_url`, delete the `host` binding and the comparison; keep syntax checks:

```rust
    let Some(_host) = url.host_str() else {
        return Err(DomainProblem::BadUrl("URL has no host".to_string()));
    };
    if url.port() == Some(0) {
        return Err(DomainProblem::BadUrl("port must not be 0".to_string()));
    }
    Ok(())
```

Delete the `UrlHostMismatch` variant from `DomainProblem` and change the signature to `fn validate_url(text: &str, _domain: &str) -> Result<(), DomainProblem>`. Update the doc comment: the URL is used verbatim; the entry name is published from whatever address the probe confirmed.

- [ ] **Step 5: Run the tests and verify they pass**

Run: `cargo test -p sv-smart --test model`
Expected: PASS, including the existing duplicate/name/interval tests.

- [ ] **Step 6: Commit**

```bash
git add crates/sv-smart/src/validate.rs crates/sv-smart/tests/model.rs
git commit -m "feat(smart): normalize alias names and relax URL host validation"
```

---

### Task 3: Probe resolves and dials the custom URL's host

**Files:**
- Modify: `crates/sv-net/src/probe.rs:255-270` (`TestReport`), `:300-440` (`Target`/`target_of`), `:1535-1610` (`probe_family`/`family_attempt`), `:1452-1486` and `:1954-1985` (`probe_test`)
- Test: `crates/sv-net/src/probe.rs` (`mod tests`, outer module)

**Interfaces:**
- Consumes: `target_of(domain, request, method)`.
- Produces: `TestReport.host: String`. `probe::resolve_name(domain, target) -> String` already exists from Task 1 and returns the normalized target host (falling back to the row name); do not add a second one.

- [ ] **Step 1: Write the failing tests**

In `crates/sv-net/src/probe.rs` `mod tests`, add:

```rust
    #[test]
    fn a_custom_url_resolves_its_own_host() {
        let url = target_of("example.com", "https://m.example.com/x", Method::Http);
        assert_eq!(resolve_name("example.com", &url), "m.example.com");

        let default = target_of("example.com", "", Method::Http);
        assert_eq!(resolve_name("example.com", &default), "example.com");

        let tcp = target_of("example.com", "https://m.example.com/x", Method::Tcp);
        assert_eq!(resolve_name("example.com", &tcp), "example.com");
    }
```

Rewrite `a_url_for_another_host_is_invalid_and_never_dials` (or its replacement) to assert the target:

```rust
    #[test]
    fn a_url_for_another_host_is_used_verbatim() {
        let target = target_of("example.com", "https://m.example.com/x", Method::Http);
        assert_eq!(target.kind, Kind::Url);
        assert_eq!(target.host, "m.example.com");
        assert_eq!(target.port, 443);
        assert_eq!(target.path_and_query, "/x");
    }
```

In `a_url_keeps_scheme_port_path_and_query`, replace the `v6` expectations with:

```rust
        let v6 = target_of("example.com", "https://[::1]:8443/x", Method::Http);
        assert_eq!(v6.kind, Kind::Url);
        assert_eq!(v6.host, "::1");
        assert_eq!(v6.port, 8443);
        assert_eq!(v6.host_header, "[::1]:8443");
```

- [ ] **Step 2: Run the tests and verify they fail**

Run:
```bash
cargo test -p sv-net --lib probe::tests::a_custom_url_resolves_its_own_host
cargo test -p sv-net --lib probe::tests::a_url_for_another_host_is_used_verbatim
cargo test -p sv-net --lib probe::tests::a_url_keeps_scheme_port_path_and_query
```
Expected: first fails to compile (`resolve_name` missing); the other two report `Kind::Invalid("URL 主机 … 与条目域名 … 不一致")`.

- [ ] **Step 3: Delete the host comparison**

In `target_of`, remove this block entirely:

```rust
            let entry = domain.trim().trim_end_matches('.').to_ascii_lowercase();
            if host != entry {
                return Target::invalid(
                    domain,
                    format!("URL 主机 {host} 与条目域名 {entry} 不一致"),
                );
            }
```

Add one line where the block was: `// The user's URL is the probe target, host included; the row name is only what hosts publishes.`

Do **not** add `resolve_name`: Task 1 already added it in `crates/sv-net/src/probe.rs` as `pub fn resolve_name(domain: &str, target: &Target) -> String` (normalized host, falling back to the row name). Before Task 3 it always equals the row name because the deleted guard rejects any mismatch; after this step it returns the URL host.

- [ ] **Step 4: Use it for resolve and the two-strike cache**

In `probe_family`:

```rust
        let name = resolve_name(&spec.domain, &spec.target);
        attempt_with_two_strikes(
            &name,
            family,
            spec.target.port,
            || family_attempt(spec, family, if_index),
            || crate::resolve::invalidate(&name, family),
        )
        .await
```

In `family_attempt`, resolve the same name:

```rust
        let name = resolve_name(&spec.domain, &spec.target);
        let resolved =
            match crate::resolve::resolve(&name, family, &spec.resolvers, if_index).await {
```

Use `name` in the `tracing::debug!` lines in that function instead of `spec.domain`. Keep `spec.domain` for `record_last_probe`, state transitions, pin keys, and persistence.

- [ ] **Step 5: Put the target host in the test report**

Add the field to `TestReport`:

```rust
    pub domain: String,
    /// The name actually resolved and dialled: the URL's host for a custom
    /// URL, otherwise the row name.
    pub host: String,
    /// What the probe actually aimed at, so a "success" cannot hide a silent
    /// 443/TLS fallback: the panel shows both values.
    pub port: u16,
```

Populate it in both `probe_test` implementations:

```rust
            domain: domain.to_string(),
            host: resolve_name(domain, &spec.target),
```

and in the non-Windows fake:

```rust
            domain: domain.to_string(),
            host: resolve_name(domain, &target),
```

- [ ] **Step 6: Run the tests and verify they pass**

Run:
```bash
cargo test -p sv-net --lib probe::tests
```
Expected: PASS.

- [ ] **Step 7: Commit**

```bash
git add crates/sv-net/src/probe.rs
git commit -m "feat(probe): resolve and dial a custom URL's own host"
```

### Task 4: Hosts publishes every usable name of a row

**Files:**
- Modify: `crates/sv-net/src/hosts_file.rs:18-22`, `:198-230`, `:588-645`
- Modify: `crates/sv-net/src/hosts_sync.rs:88-120`, `:725-735`
- Test: `crates/sv-net/src/hosts_file.rs` (`mod tests`), `crates/sv-net/src/hosts_sync.rs` (`mod tests`)
- Test: `crates/sv-net/tests/hosts_file_public.rs:59-62`

**Interfaces:**
- Consumes: `Domain.aliases` from Task 1.
- Produces: `PinRequest { names: Vec<String>, ips: Vec<String> }`; plan requests carry `[domain, aliases…]`, later duplicate names removed with a warning.

- [ ] **Step 1: Write the failing tests**

In `crates/sv-net/src/hosts_file.rs` `mod tests`, add:

```rust
    #[test]
    fn one_request_publishes_every_name() {
        let path = temp_path("aliases");
        std::fs::write(&path, "").unwrap();
        let request = PinRequest {
            names: vec!["example.com".to_string(), "www.example.com".to_string()],
            ips: vec!["203.0.113.9".to_string()],
        };
        let outcome = apply_at(&path, &[request], no_flush);
        assert!(outcome.applied, "{outcome:?}");
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(text.contains("203.0.113.9\texample.com"), "{text}");
        assert!(text.contains("203.0.113.9\twww.example.com"), "{text}");
        assert_eq!(outcome.written_pins.len(), 2);
    }

    #[test]
    fn a_conflicting_alias_does_not_drop_the_primary_name() {
        let path = temp_path("alias-conflict");
        std::fs::write(&path, "203.0.113.5 www.example.com\n").unwrap();
        let request = PinRequest {
            names: vec!["example.com".to_string(), "www.example.com".to_string()],
            ips: vec!["203.0.113.9".to_string()],
        };
        let outcome = apply_at(&path, &[request], no_flush);
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(text.contains("203.0.113.9\texample.com"), "{text}");
        assert!(!text.contains("203.0.113.9\twww.example.com"), "{text}");
        assert!(outcome.skipped.iter().any(|s| s.domain == "www.example.com"));
    }
```

In `crates/sv-net/src/hosts_sync.rs` `mod tests`, add:

```rust
    #[test]
    fn aliases_are_published_with_the_canonical_name() {
        let mut entry = domain(State::Free, false, Some("203.0.113.9"));
        entry.aliases = vec!["www.example.com".into()];
        let plan = plan(Some(&snapshot(vec![entry])), |_| None);
        assert_eq!(
            plan.requests[0].names,
            vec!["example.com".to_string(), "www.example.com".to_string()]
        );
    }

    #[test]
    fn a_name_claimed_by_an_earlier_row_is_not_published_twice() {
        let mut first = domain(State::Free, false, Some("203.0.113.9"));
        first.aliases = vec!["other.example.com".into()];
        let mut second = domain(State::Free, false, Some("203.0.113.10"));
        second.domain = "other.example.com".into();
        let plan = plan(Some(&snapshot(vec![first, second])), |_| None);
        assert_eq!(plan.requests.len(), 1, "{plan:?}");
        assert_eq!(plan.requests[0].names[1], "other.example.com");
        assert!(plan.warnings.iter().any(|w| w.domain == "other.example.com"));
    }
```

- [ ] **Step 2: Run the tests and verify they fail**

Run:
```bash
cargo test -p sv-net --lib hosts_file::tests
cargo test -p sv-net --lib hosts_sync::tests
```
Expected: compile error — `PinRequest` has no `names` field.

- [ ] **Step 3: Change `PinRequest` and its writer**

In `crates/sv-net/src/hosts_file.rs`:

```rust
pub struct PinRequest {
    /// First name is the probed one; the rest are aliases of the same row.
    pub names: Vec<String>,
    pub ips: Vec<String>,
}
```

In `apply_at`, collect all names:

```rust
    let names: Vec<String> = requests.iter().flat_map(|r| r.names.iter().cloned()).collect();
```

Replace the per-request loop with per-name conflict filtering:

```rust
    for request in requests {
        let Some(domain) = request.names.first().cloned() else {
            continue;
        };
        let mut usable = Vec::with_capacity(request.names.len());
        for name in &request.names {
            if conflicts.iter().any(|c| c.eq_ignore_ascii_case(name)) {
                skipped.push(SkippedPin {
                    domain: name.clone(),
                    reason: "用户 hosts 已有同名记录".to_string(),
                });
            } else {
                usable.push(name.clone());
            }
        }
        if usable.is_empty() {
            continue;
        }
        for text in &request.ips {
            match text.trim().parse::<IpAddr>() {
                Ok(ip) => {
                    entries.push(Entry {
                        ip,
                        names: usable.clone(),
                    });
                }
                Err(_) => skipped.push(SkippedPin {
                    domain: domain.clone(),
                    reason: format!("地址无效: {text}"),
                }),
            }
        }
    }
```

Update the `pin` test helper, the direct literal in the no-op test, and the literal in `crates/sv-net/tests/hosts_file_public.rs` to `names: vec![…]`. **Also update `crates/sv-net/src/hosts_sync.rs:727-733`** (`fn request` test helper) — the plan’s earlier draft left it as `name:` and the test module would not compile.

- [ ] **Step 4: Send aliases from the planner and deduplicate across rows**

In `crates/sv-net/src/hosts_sync.rs` `plan`, start a case-folded set before the loop:

```rust
    let mut published: std::collections::HashSet<String> = std::collections::HashSet::new();
```

After `choose` returns an IP and before validation:

```rust
        let mut names = Vec::with_capacity(1 + domain.aliases.len());
        names.push(domain.domain.clone());
        names.extend(domain.aliases.iter().cloned());
        let before = names.len();
        names.retain(|name| published.insert(name.trim_end_matches('.').to_ascii_lowercase()));
        if names.len() != before {
            plan.warnings.push(crate::hosts_file::PinWarning {
                domain: domain.domain.clone(),
                reason: "同名记录已在前面行发布，本轮跳过重复项".to_string(),
            });
        }
        if names.is_empty() {
            skip(&mut plan, &domain.domain, INVALID_NAME);
            continue;
        }
        if sv_smart::validate_names(&names).is_err() {
            skip(&mut plan, &domain.domain, INVALID_NAME);
            continue;
        }
        plan.requests.push(PinRequest {
            names,
            ips: vec![ip.trim().to_string()],
        });
```

- [ ] **Step 5: Run the tests and verify they pass**

Run:
```bash
cargo test -p sv-net --lib hosts_file::tests
cargo test -p sv-net --lib hosts_sync::tests
cargo test -p sv-net --test hosts_file_public
```
Expected: PASS.

- [ ] **Step 6: Commit**

```bash
git add crates/sv-net/src/hosts_file.rs crates/sv-net/src/hosts_sync.rs crates/sv-net/tests/hosts_file_public.rs
git commit -m "feat(hosts): publish every usable alias name of a smart row"
```

### Task 5: Panel edits several names per row and states the probe rule

**Files:**
- Modify: `ui/public/policy.html:355-365` (CSS), `:1030-1070` (draft), `:1130-1175` (URL helpers), `:1177-1280` (row editor), `:1340-1360` (test), `:1490-1530` (save)
- Verify: `scripts/check-page.mjs`, `crates/sv-control/ui-dist/policy.html`

**Interfaces:**
- Consumes: `GET /api/smart` (`domain`, `aliases`), `PUT /api/smart`, `POST /api/smart/test`.
- Produces: name field accepts comma/whitespace/semicolon-separated names; save sends `{domain, aliases}`; the test request uses the first name.

- [ ] **Step 1: Add name parsing helpers**

After `smartNewDomain`, add `aliases: []` to the returned object and append:

```js
const SMART_NAME_SEP=/[\s,;，；]+/;
function smartNames(value){
  return String(value||"").split(SMART_NAME_SEP).map(n=>n.trim()).filter(Boolean);
}
function smartNamesText(d){
  const names=[d.domain,...(Array.isArray(d.aliases)?d.aliases:[])];
  return names.filter(n=>typeof n==="string"&&n).join(", ");
}
```

In `smartDraftFrom`, copy aliases:

```js
      domain: typeof d.domain==="string"?d.domain:"",
      aliases: (Array.isArray(d.aliases)?d.aliases:[])
        .filter(a=>typeof a==="string").map(a=>a.trim()).filter(Boolean),
```

- [ ] **Step 2: Delete the host-mismatch UI and relax the URL helper**

Delete `smartUrlHostMismatch` entirely and the `const mismatch=…; if(mismatch){…}` block in `appendSmartRow`. In `smartProbeRequest`, delete:

```js
  const host=parsed.hostname.replace(/\.$/,"").toLowerCase();
  const entry=(domain||"").replace(/\.$/,"").toLowerCase();
  if(host!==entry)return {error:"网址主机 "+host+" 必须等于该行域名 "+(entry||"（空）")};
```

Keep the scheme, credentials, and port-0 checks. Update its comment to: `/* 网址原样作为探测目标；主机不要求等于行域名。 */`

Delete the now-unused `.smreq .sm-warn{…}` CSS rule at `ui/public/policy.html:357`.

- [ ] **Step 3: Show and edit all names**

In `appendSmartRow`:

```js
  name.type="text";name.className="sm-domain";name.value=smartNamesText(d);
  name.placeholder="example.com, www.example.com";name.spellcheck=false;name.autocomplete="off";
  name.setAttribute("aria-label","域名（可多个，仅第一个用于探测）");
```

Add the hint node after `reqWrap` is built, and keep one instance per row:

```js
  const hint=document.createElement("div");
  hint.className="sm-hint";
  row._smHint=hint;
```

Inside `syncReq` (which currently toggles `reqWrap`), set the copy:

```js
    hint.textContent = http
      ? "一行可填多个域名；HTTP 探测使用第一个域名，或你填写的自定义 URL（原样使用，不校验主机）。"
      : "一行可填多个域名；只使用第一个做探测。";
```

Append the hint after `reqWrap` in the container:

```js
  rows.append(row,testWrap,reqWrap,hint);
```

Add CSS next to `.smreq`:

```css
.sm-hint{padding:0 16px 8px 16px;font-size:11.5px;line-height:1.5;color:var(--tx3)}
```

In the `sm-remove` handler (`ui/public/policy.html:2478-2488`), include the hint in the trailing-sibling sweep, otherwise it stays behind after the row is deleted:

```js
      let next=row.nextElementSibling;
      while(next&&(next.classList.contains("smreq")||next.classList.contains("smtest")||next.classList.contains("sm-hint"))){
        const after=next.nextElementSibling;next.remove();next=after;
      }
```

- [ ] **Step 4: Probe and save only the first name**

In `startSmartRowTest`, replace the domain extraction with:

```js
  const names=smartNames(nameEl?nameEl.value:"");
  const domain=names[0]||"";
  if(!domain){smartTestError(box,"请先填写域名");return}
```

In `collectSmartDraft`, parse before building the probe:

```js
    const names=smartNames(name.value);
    const domain=names[0]||"";
    if(!domain){
      localProblems.push("（未命名域名）：请填写域名");
      continue;
    }
    const probe=smartProbeRequest(
      row._smUrl?row._smUrl.value:"",
      row._smRaw?row._smRaw.value:"",
      domain,
      method.value,
    );
```

Use `domain` for the problem prefix and probe call, and build the item with aliases:

```js
    const item={
      domain,
      aliases:names.slice(1),
      method:method.value,
      // …unchanged fields…
```

- [ ] **Step 5: Check syntax and rebuild the embedded page**

Run: `scripts/check-page.mjs ui/public/policy.html` (or `node scripts/check-page.mjs ui/public/policy.html`)
Expected: `check-page: 1 inline script(s) parse in ui/public/policy.html`.

Run:

```bash
cd ui && node build.mjs && cd ..
node scripts/check-page.mjs crates/sv-control/ui-dist/policy.html
cmp ui/public/policy.html crates/sv-control/ui-dist/policy.html
```

Expected: build prints the copied path; check-page passes; `cmp` prints nothing.

- [ ] **Step 6: Commit**

```bash
git add ui/public/policy.html crates/sv-control/ui-dist/policy.html
git commit -m "feat(ui): accept several names per smart row and explain first-name probing"
```

---

### Task 6: Document the semantics and the agent pre-check

**Files:**
- Modify: `skill/SKILL.md` (smart-routing sections around lines 94-135 and 320-350)
- Modify: `README.md` (smart-routing row and `smart.json` example notes)

**Interfaces:**
- Consumes: behavior from Tasks 1-5.
- Produces: agent-facing rules; no code.

- [ ] **Step 1: Update the smart entry field table in the Skill**

In the table that documents each smart entry, add the `aliases` row **at the top of the table** (the current table has no `domain` row to anchor after):

```markdown
| `aliases` | additional exact hostnames sharing this row's probe, state and pin; the first `domain` is the only name probed |
```

Also correct the three stale statements, verbatim:

- `skill/SKILL.md:50-51`: replace “each subdomain needs its own entry” with “matching is exact for the row's `domain` and every `aliases` name; wildcards and implicit subdomains do not match”.
- `skill/SKILL.md:338-339`: state that uniqueness is across **all** names of all rows (`domain` plus `aliases`), not just `domain`.
- `skill/SKILL.md:352-355`: replace “the URL host must equal the entry `domain`” with “a custom URL's host may differ; it is resolved and dialled verbatim, and the row name is what hosts publishes”.

- [ ] **Step 2: Add the authoritative subsection**

Insert this section in the smart-routing chapter of `skill/SKILL.md`:

```markdown
### 一行多个域名（aliases）

- 一行只有一次探测：`domain`（第一个名字）。`aliases` 不探测、不独立定时、不独立换族。
- 该行的状态（自动/强制 v4/强制 v6/隧道）和 hosts 地址同时作用于 `domain` 与所有 `aliases`。
- hosts 托管段会把这一行的所有名字写成同一个 IP。DNS 允许这种覆盖，但**只有在这些名字确实指向同一组地址时才成立**。
- 自定义 HTTP 探测 URL 原样使用：主机不要求等于行域名，也不改写。探测、测速和 hosts 钉住的是 URL 主机解析出的地址。
- 空白/逗号/分号分隔都算多个名字；第一个是探测名。

**添加前必须实测**（不要只相信配置）：

1. 对每个名字实际解析 A 和 AAAA，比较地址集合/地址族：
   `Resolve-DnsName <name> -Type A,AAAA`（或等价的 Agent 工具）。
2. 至少要求每个名字都有同一地址族的可用地址；若集合明显不同，**不要合并成一行**，分别建行，或让用户确认。
3. 用真实连接验证候选地址可达；必要时先 `POST /api/smart/test` 只测第一个名字。
4. 保存后确认 `GET /api/smart` 的 `hosts.written_pins` 覆盖所有名字，且 relay 对别名命中同一状态。
```

- [ ] **Step 3: Add baseline and resolver guidance to the Skill**

Append these subsections to the smart-routing chapter (keep them this short):

```markdown
### 基线（baseline）与解析器

基线是**这台机器上该域名的直连实测曲线**，不是固定阈值：

- 初始 800ms 水平线；只吃“直连拨号/直连流”的 `connect_ms`/`dial_ms`，隧道握手不进。
- 曲线对每个成功样本按 α=0.05 学习，夹在 50–4000ms；当前值 = 曲线在该时刻的取值。
- 每 5 分钟一个桶，桶内用短 EWMA（α=0.4）对比当前曲线；慢判定 = `max(150ms, 曲线 × 1.5)`。
- 连续 2 个桶超阈值或失败 → 触发一次真实探测；探测结果交给两票状态机，不因一次探测直接改路由（自动行连续两票后仍会切换状态）。
- 所以用户看到“上来就 700ms”不是写死的，而是该域名在这条线路上的实测基线；新域名先按 800ms 起算。

解析器建议配置 **2–3 个不同来源**的 DNS（例如 223.5.5.5、1.1.1.1、8.8.8.8，有 IPv6 再加一个）。

原理：引擎**并行查询所有解析器**，合并全部 A/AAAA 候选，再对候选逐个测速、择优录取；不是像系统解析器那样“问到一个就返回”。多个不同源能同时降低单点故障和单一 DNS 污染的影响。

### 出口排队 / 满长包卡死（程序不处理，只向 Agent 解释）

现象：建连/握手很快，但满长包或持续传输会越来越慢、甚至卡死。原因通常是国内到外网的出口网关做内容过滤；拥塞时是**排队**，包排进去就回不来。这是运营商/网关侧问题，本程序解决不了，也**不测这个东西**——智能路由只测建连/握手。

Agent 应这样解释和排查：

- **必须模拟真实访问**：ICMP 不进入内容过滤，ping 通不能说明问题；用真实 TCP/TLS/HTTP 请求，发送一个接近 MSS 的数据（约 1400 字节负载）并只等一个响应，短超时。重复 3 次即可。
- 判据只看“真实请求是否按时回来”，不看总量/速率；拥塞时请求排进过滤队列就回不来。
- 小请求正常、满 MSS 真实请求不回 → 过滤排队；小请求也失败 → 先查本地/节点。不要用 ICMP 判断内容过滤；只有单独怀疑路径 MTU 时才用不分片 ping。
- 这是路径/网关问题，不是智能路由缺陷，也不要承诺程序会修复或自动绕开。
- 找到更快的路径后，按下面两种方式落地，并明确告诉用户“手工 hosts 不会自动更新”：
  1. 首选智能路由里把该行设为**强制 IPv4 / 强制 IPv6**（如 OpenDesign 选 IPv4，因为 IPv6 联通网关太慢）；探测和 hosts 由引擎自动维护。
  2. 也可在 **hosts 托管段之外**手工加 `IP 域名`。引擎检测到同名用户记录会跳过它（不覆盖），但这条记录固定不变、不会随探测更新，必须由用户自己维护；改完执行 `ipconfig /flushdns`。
  - 不要直接改托管段：下一次探测会覆盖。
```

- [ ] **Step 4: Update README**

Change the smart-routing table row from “每个域名一条记录” to:

```markdown
| 智能路由 | 每行一条记录，可带多个域名：只探测第一个，别名共享状态与 hosts 地址；自定义探测 URL 原样使用 |
```

In the `smart.json` example section, add one sentence:

```markdown
`domains[].aliases` 是同一行的附加主机名，不单独探测；hosts 会把它们与 `domain` 写成同一个地址。
```

- [ ] **Step 5: Verify the docs mention every rule**

Run:

```bash
rg -n "aliases|只使用第一个|原样" skill/SKILL.md README.md
```

Expected: at least one hit per rule — alias field, first-name-only probing, verbatim URL.

- [ ] **Step 6: Commit**

```bash
git add skill/SKILL.md README.md
git commit -m "docs: explain multi-name smart rows, baselines, resolvers and the address pre-check"
```

---

### Task 7: Integration verification and release build

**Files:**
- No source changes.
- Evidence: terminal output, browser check, `/api/smart`, `/api/state`.

**Interfaces:**
- Consumes: all previous tasks.
- Produces: green suite and a running engine with evidence.

- [ ] **Step 1: Run the full workspace suite once**

Run: `cargo test --workspace`
Expected: all targets PASS; no ignored/filtered failures.

- [ ] **Step 2: Build the release binary**

Run: `cargo build --release -p sv-cli`
Expected: `Finished release`.

- [ ] **Step 3: Restart the engine cleanly**

```bash
p=$(jq -r .port /c/ProgramData/SmartVPN/engine.json)
t=$(jq -r .token /c/ProgramData/SmartVPN/engine.json)
curl -s -m 5 -X POST "http://127.0.0.1:$p/api/quit" -H "Origin: http://127.0.0.1:$p" -H "Authorization: Bearer $t"
# wait until Get-Process smartvpn returns nothing, then:
powershell -NoProfile -Command "Start-Process -FilePath 'C:\path\to\smartVPN\target\release\smartvpn.exe'"
```

Expected: new pid; `/api/state` has `tun=true` within 60 s.

- [ ] **Step 4: Prove the panel behavior in the browser**

Open the panel, click 智能路由 → 添加域名, enter `example.com, www.example.com`, choose HTTP and leave the URL empty. Verify the hint reads `HTTP 探测使用第一个域名，或你填写的自定义 URL（原样使用，不校验主机）。` Save, then:

```bash
p=$(jq -r .port /c/ProgramData/SmartVPN/engine.json)
t=$(jq -r .token /c/ProgramData/SmartVPN/engine.json)
curl -s "http://127.0.0.1:$p/api/smart" -H "Origin: http://127.0.0.1:$p" -H "Authorization: Bearer $t" \
  | jq -c '.smart.domains[] | select(.domain=="example.com") | {domain,aliases}'
```

Expected: `{"domain":"example.com","aliases":["www.example.com"]}`.

- [ ] **Step 5: Prove URL and hosts behavior**

Set that row's custom URL to `https://example.net/` and save. Run the row's 测试 button; the result must show target host `example.net`, not a host-mismatch error. Also call the API directly and assert the host field:

```bash
curl -s -X POST "http://127.0.0.1:$p/api/smart/test" -H "Origin: http://127.0.0.1:$p" \
  -H "Authorization: Bearer $t" -H "Content-Type: application/json" \
  -d '{"domain":"example.com","method":"http","request":"https://example.net/","auto_http":true}' \
  | jq -c '{host,port,chosen4:.v4.chosen}'
```

Expected: `host` is `example.net` and `chosen4` is one of the addresses `Resolve-DnsName example.net -Type A` returns. Then wait for one probe round (≤60 s) and check:

```bash
curl -s "http://127.0.0.1:$p/api/smart" -H "Origin: http://127.0.0.1:$p" -H "Authorization: Bearer $t" \
  | jq -c '.hosts.written_pins[] | select(.domain=="example.com" or .domain=="www.example.com")'
```

Expected: both `example.com` and `www.example.com` appear with the same IP, and that IP is in `example.net`'s A set, or the warning explains why no address was available (the URL host is unreachable).

- [ ] **Step 6: Restore the user's configuration**

Delete the test row through the panel and save, or restore the previous `smart.json` backup. Confirm `/api/smart` shows exactly the entries it had before the test (currently four: `github.com`, `app.example.com`, `api.app.example.com`, `release-assets.githubusercontent.com`).

- [ ] **Step 7: Commit evidence only if files changed**

```bash
git status --porcelain
```

Expected: no files. If a doc/status update was made, commit it with:

```bash
git add docs/STATUS.md
git commit -m "docs: record multi-name smart-row verification"
```
