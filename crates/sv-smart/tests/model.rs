//! Integration tests: everything below uses only the public API, which is
//! also the surface the relay and the control plane will consume.

use sv_smart::{
    classify, Decision, Domain, DomainProblem, Exits, Family, LastSamples, LoadError, Method, Pin,
    Profile, RequestProblem, Sample, Smart, SmartFile, State, Thresholds, TunnelSample,
    DEFAULT_INTERVAL_S,
    MAX_DOMAINS, MIN_INTERVAL_S, TUNNEL_RETRY_S, VERSION,
};

fn full_domain() -> Domain {
    let mut d = Domain::new("api.app.example.com");
    d.method = Method::Http;
    d.request =
        "GET /v1/models HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n".to_string();
    d.auto_http = true;
    d.interval_s = 300;
    d.thresholds = Thresholds { slow_ms: 900 };
    d.state = State::ForceV4;
    d.generation = 7;
    d.state_since_ms = 1_700_000_000_000;
    d.next_check_ms = 1_700_000_300_000;
    d.pin = Some(Pin {
        family: Family::V4,
        ips: vec!["203.0.113.9".to_string()],
        source: "probe-direct".to_string(),
        at_ms: 1_700_000_000_000,
        target: String::new(),
        rev_stamp: 0,
    });
    d.last = LastSamples {
        v4: Sample::Fast,
        v6: Sample::Slow,
    };
    d
}

fn full_smart() -> Smart {
    Smart {
        version: VERSION,
        resolvers: vec![
            "223.5.5.5".to_string(),
            "1.1.1.1".to_string(),
            "2400:3200::1".to_string(),
        ],
        domains: vec![full_domain()],
    }
}

fn smart_with(domains: Vec<Domain>) -> Smart {
    Smart {
        version: VERSION,
        resolvers: Vec::new(),
        domains,
    }
}

fn http_entry(domain: &str, request: &str) -> Domain {
    let mut d = Domain::new(domain);
    d.method = Method::Http;
    d.request = request.to_string();
    d
}

fn check_http(domain: &str, request: &str) -> Result<(), LoadError> {
    smart_with(vec![http_entry(domain, request)]).validate()
}

#[test]
fn classify_uses_only_selected_families() {
    use Sample::{Absent, Failed, Fast, NotMeasured, Slow};
    let v4_only = Exits::new(vec![Family::V4], true);
    let both = Exits::new(vec![Family::V4, Family::V6], true);
    let no_tunnel = Exits::new(vec![Family::V4], false);

    assert_eq!(classify(&v4_only, Fast, NotMeasured, TunnelSample::NotMeasured), Some(State::ForceV4));
    // Only a family that failed to answer votes for the tunnel. A `Slow`
    // success keeps the row direct, even where the tunnel is allowed.
    assert_eq!(classify(&v4_only, Failed, Fast, TunnelSample::Validated), Some(State::Tunnel));
    assert_eq!(classify(&v4_only, Slow, Fast, TunnelSample::NotMeasured), Some(State::ForceV4));
    assert_eq!(classify(&both, Fast, Fast, TunnelSample::NotMeasured), Some(State::Free));
    assert_eq!(classify(&both, Fast, Slow, TunnelSample::NotMeasured), Some(State::Free));
    assert_eq!(classify(&both, Slow, Failed, TunnelSample::NotMeasured), Some(State::ForceV4));
    assert_eq!(classify(&no_tunnel, Failed, Fast, TunnelSample::NotMeasured), Some(State::Free));
    assert_eq!(classify(&v4_only, Absent, Fast, TunnelSample::Validated), Some(State::Tunnel));
}

// ---- §3.3: the tunnel is evidence, not the default fallback (Task 13) ----

/// §3.3 with §16 and §24 test 10: every selected direct family failed and the
/// same round validated the tunnel. That pair still commits `Tunnel`.
#[test]
fn a_direct_failure_with_a_validated_tunnel_reaches_the_tunnel() {
    let exits = Exits::new(vec![Family::V4, Family::V6], true);
    assert_eq!(
        classify(&exits, Sample::Failed, Sample::Failed, TunnelSample::Validated),
        Some(State::Tunnel),
        "direct failed + tunnel answered = the switch §16 allows"
    );

    let mut row = Domain::new("tunnel-validated.example.com");
    row.exits = Some(exits);
    row.state_since_ms = 0;
    assert_eq!(
        row.apply(Sample::Failed, Sample::Failed, TunnelSample::Validated, 0),
        Some(State::Tunnel),
        "test 10: direct fail plus a successful tunnel probe moves the row"
    );
}

/// A direct failure with a tunnel exit moves to stage three even when the
/// tunnel leg was not validated: the leg no longer vetoes the switch. The row
/// still keeps its direct route when the tunnel exit is not allowed.
#[test]
fn an_unvalidated_tunnel_leg_does_not_block_stage_three() {
    let exits = Exits::new(vec![Family::V4, Family::V6], true);
    for tunnel in [
        TunnelSample::NotMeasured,
        TunnelSample::Failed,
        TunnelSample::Inconclusive,
    ] {
        assert_eq!(
            classify(&exits, Sample::Failed, Sample::Failed, tunnel),
            Some(State::Tunnel),
            "{tunnel:?} must not veto the switch when the tunnel exit is allowed"
        );
    }

    // A row with no tunnel exit still answers the direct failure with "direct, no
    // family choice" (§24 test 8): there is nothing to switch to.
    assert_eq!(
        classify(
            &Exits::new(vec![Family::V4], false),
            Sample::Failed,
            Sample::NotMeasured,
            TunnelSample::NotMeasured,
        ),
        Some(State::Free)
    );

    let mut row = Domain::new("tunnel-unvalidated.example.com");
    row.exits = Some(exits);
    row.state = State::ForceV4;
    row.state_since_ms = 0;
    row.pin = Some(Pin {
        family: Family::V4,
        ips: vec!["203.0.113.9".to_string()],
        source: "probe-direct".to_string(),
        at_ms: 0,
        target: "203.0.113.9".to_string(),
        rev_stamp: 4,
    });
    assert_eq!(
        row.apply(Sample::Failed, Sample::Failed, TunnelSample::Failed, 0),
        Some(State::Tunnel),
        "a direct failure with an allowed tunnel commits Tunnel regardless of the leg"
    );
    assert_eq!(row.state, State::Tunnel);
    assert!(row.pin.is_none(), "the stale direct pin is dropped on the switch");
}

#[test]
fn direct_failure_with_tunnel_exit_switches_to_tunnel_without_validated_leg() {
    let exits = Exits::new(vec![Family::V4], true);
    for leg in [
        TunnelSample::NotMeasured,
        TunnelSample::Failed,
        TunnelSample::Inconclusive,
        TunnelSample::Validated,
    ] {
        assert_eq!(
            classify(&exits, Sample::Failed, Sample::NotMeasured, leg),
            Some(State::Tunnel),
            "direct failure + tunnel exit must switch regardless of tunnel leg: {leg:?}"
        );
    }
    let no_tunnel = Exits::new(vec![Family::V4], false);
    assert_eq!(
        classify(&no_tunnel, Sample::Failed, Sample::NotMeasured, TunnelSample::NotMeasured),
        Some(State::Free)
    );
    // Inconclusive from a non-resolution source still casts no vote.
    assert_eq!(
        classify(&exits, Sample::Inconclusive, Sample::NotMeasured, TunnelSample::Validated),
        None
    );
}

#[test]
fn one_failed_probe_moves_immediately_to_tunnel() {
    let mut domain = Domain::new("example.com");
    domain.exits = Some(Exits::new(vec![Family::V4, Family::V6], true));
    domain.state_since_ms = 0;

    assert_eq!(
        domain.apply(Sample::Failed, Sample::Failed, TunnelSample::Validated, 0),
        Some(State::Tunnel)
    );
    assert_eq!(domain.state, State::Tunnel);
}

#[test]
fn one_successful_probe_returns_immediately_to_free() {
    let mut domain = Domain::new("example.com");
    domain.state = State::Tunnel;
    domain.state_since_ms = 0;

    assert_eq!(
        domain.apply(Sample::Fast, Sample::Fast, TunnelSample::NotMeasured, 0),
        Some(State::Free)
    );
    assert_eq!(domain.state, State::Free);
}

#[test]
fn a_single_fast_family_recovers_from_tunnel() {
    let mut domain = Domain::new("example.com");
    domain.exits = Some(Exits::new(vec![Family::V4, Family::V6], true));
    domain.state = State::Tunnel;
    domain.state_since_ms = 0;

    // v6 is inconclusive, but v4 is a selected family and measured fast, so the
    // row goes direct through v4 rather than waiting for both.
    assert_eq!(
        domain.apply(Sample::Fast, Sample::Inconclusive, TunnelSample::NotMeasured, 0),
        Some(State::ForceV4)
    );
}

#[test]
fn a_double_absent_probe_tunnels() {
    let mut domain = Domain::new("example.com");
    domain.exits = Some(Exits::new(vec![Family::V4, Family::V6], true));
    domain.state_since_ms = 0;

    assert_eq!(
        domain.apply(Sample::Absent, Sample::Absent, TunnelSample::Validated, 0),
        Some(State::Tunnel)
    );
}

#[test]
fn inconclusive_never_moves_the_state() {
    let mut domain = Domain::new("example.com");
    domain.state_since_ms = 0;

    // One family failed, the other is untrustworthy: there is no verdict, so
    // nothing moves.
    assert_eq!(domain.apply(Sample::Inconclusive, Sample::Failed, TunnelSample::NotMeasured, 0), None);
    assert_eq!(domain.state, State::Free);
}

/// The point of the `Slow` verdict: a working address that answers slower than
/// the row's `slow_ms` is a success, not a failure vote. It never becomes a
/// tunnel transition and never loses its direct route.
#[test]
fn a_slow_success_stays_direct_and_never_votes_as_a_failure() {
    let exits = Exits::new(vec![Family::V4], true);
    assert_eq!(classify(&exits, Sample::Slow, Sample::NotMeasured, TunnelSample::NotMeasured), Some(State::ForceV4));

    let mut row = Domain::new("slow-direct.example.com");
    row.exits = Some(Exits::new(vec![Family::V4], true));
    row.state = State::ForceV4;
    row.state_since_ms = 0;
    row.thresholds = Thresholds { slow_ms: 800 };
    assert_eq!(
        row.apply(Sample::Slow, Sample::NotMeasured, TunnelSample::NotMeasured, 900),
        None,
        "900 ms with slow_ms=800 is Slow: already direct, so no transition"
    );
    assert_eq!(row.state, State::ForceV4);
    assert_eq!(row.last.v4, Sample::Slow, "the sample still says Slow");
}

#[test]
fn ipv4_plus_tunnel_falls_back_then_recovers() {
    let mut row = Domain::new("v4-fallback.example.com");
    row.exits = Some(Exits::new(vec![Family::V4], true));
    row.state = State::Free;
    row.state_since_ms = 0;

    assert_eq!(
        row.apply(Sample::Failed, Sample::NotMeasured, TunnelSample::Validated, 0),
        Some(State::Tunnel)
    );
    assert_eq!(
        row.apply(Sample::Fast, Sample::NotMeasured, TunnelSample::NotMeasured, 1),
        Some(State::ForceV4)
    );
}

#[test]
fn no_tunnel_never_enters_stage_three() {
    let mut row = Domain::new("no-tunnel.example.com");
    row.exits = Some(Exits::new(vec![Family::V4], false));
    row.state = State::ForceV4;
    row.state_since_ms = 0;

    assert_eq!(
        row.apply(Sample::Failed, Sample::NotMeasured, TunnelSample::NotMeasured, 0),
        Some(State::Free)
    );
    assert_eq!(row.state, State::Free);
    let smart = smart_with(vec![row]);
    assert_eq!(
        smart.decide("no-tunnel.example.com"),
        Some(Decision::Direct)
    );
}

#[test]
fn stale_tunnel_state_without_tunnel_decides_direct() {
    let mut row = Domain::new("stale-tunnel.example.com");
    row.exits = Some(Exits::new(vec![Family::V4], false));
    row.state = State::Tunnel;
    let smart = smart_with(vec![row]);

    // A leftover Tunnel state from an old file must not reach stage 3 when the
    // user never selected the tunnel.
    assert_eq!(
        smart.decide("stale-tunnel.example.com"),
        Some(Decision::Direct)
    );
}

#[test]
fn tunnel_only_is_always_stage_three() {
    let mut row = Domain::new("tunnel-only.example.com");
    row.exits = Some(Exits::new(vec![], true));
    row.state = State::Tunnel;
    let smart = smart_with(vec![row]);
    assert_eq!(
        smart.decide("tunnel-only.example.com"),
        Some(Decision::Stage3)
    );
}

#[test]
fn unselected_family_is_not_evidence() {
    let mut row = Domain::new("v4-only.example.com");
    row.exits = Some(Exits::new(vec![Family::V4], true));
    row.state = State::Tunnel;
    row.state_since_ms = 0;

    // v6 is not selected: its sample must not force a tunnel or a recovery.
    assert_eq!(
        row.apply(Sample::Fast, Sample::Inconclusive, TunnelSample::NotMeasured, 0),
        Some(State::ForceV4)
    );
}

#[test]
fn both_selected_fast_families_stay_direct() {
    let mut row = Domain::new("dual.example.com");
    row.exits = Some(Exits::new(vec![Family::V4, Family::V6], true));
    row.state = State::Tunnel;
    row.state_since_ms = 0;
    assert_eq!(row.apply(Sample::Fast, Sample::Fast, TunnelSample::NotMeasured, 0), Some(State::Free));
}

#[test]
fn matching_is_exact_and_case_insensitive() {
    let smart = smart_with(vec![
        Domain::new("app.example.com"),
        Domain::new("example.com"),
    ]);

    assert_eq!(smart.matches("app.example.com"), Some(0));
    assert_eq!(smart.matches("APP.EXAMPLE.COM."), Some(0));
    assert_eq!(smart.matches("example.com"), Some(1));
    assert_eq!(smart.matches("Example.Com"), Some(1));
    // A configured name owns only itself: a hosts record for the apex would
    // hijack a different host that merely ends in the same labels.
    assert_eq!(smart.matches("api.app.example.com"), None);
    assert_eq!(smart.matches("deep.sub.example.com"), None);
    // Lookalikes and other suffixes do not match either.
    assert_eq!(smart.matches("notapp.example.com"), None);
    assert_eq!(smart.matches("app.example.com.evil"), None);
    assert_eq!(smart.matches(""), None);
    assert_eq!(smart.matches("   "), None);
}

#[test]
fn aliases_share_the_row_identity_and_decision() {
    let mut row = Domain::new("example.com");
    row.aliases = vec!["www.example.com".into(), "m.example.com".into()];
    row.state = State::Tunnel;
    row.exits = Some(Exits::new(vec![Family::V4, Family::V6], true));
    let smart = smart_with(vec![row]);

    assert_eq!(smart.matches("example.com"), Some(0));
    assert_eq!(smart.matches("WWW.Example.COM."), Some(0));
    assert_eq!(smart.matches("m.example.com"), Some(0));
    assert_eq!(smart.matches("other.example.com"), None);
    assert_eq!(smart.matches("m.example.com.evil"), None);
    assert_eq!(
        smart.decide("www.example.com"),
        Some(Decision::Stage3)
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
        target: String::new(),
        rev_stamp: 0,
    });

    let mut same = old.clone();
    same.carry_hysteresis_from(&old);
    assert!(same.pin.is_some(), "an unchanged target keeps its pin");

    let mut changed = old.clone();
    changed.request = "https://b.example.net/".into();
    changed.carry_hysteresis_from(&old);
    assert!(changed.pin.is_none(), "a new target must not reuse the old address");
}

#[test]
fn carry_hysteresis_drops_a_pin_for_a_deselected_family() {
    let mut old = Domain::new("example.com");
    old.exits = Some(Exits::new(vec![Family::V4, Family::V6], true));
    old.pin = Some(Pin {
        family: Family::V6,
        ips: vec!["2400:3200::1".into()],
        source: "probe".into(),
        at_ms: 1,
        target: String::new(),
        rev_stamp: 0,
    });

    let mut narrowed = old.clone();
    narrowed.exits = Some(Exits::new(vec![Family::V4], true));
    narrowed.carry_hysteresis_from(&old);
    assert!(
        narrowed.pin.is_none(),
        "a pin in a dropped family must not survive"
    );

    let mut kept = old.clone();
    kept.carry_hysteresis_from(&old);
    assert!(kept.pin.is_some(), "a still-selected family keeps its pin");
}

#[test]
fn decide_maps_states_to_pipeline_decisions() {
    let free = Domain::new("free.example.com");
    let mut forced = Domain::new("forced.example.com");
    forced.state = State::ForceV4;
    let mut tunneled = Domain::new("tunnel.example.com");
    tunneled.state = State::Tunnel;
    tunneled.exits = Some(Exits::new(vec![Family::V4, Family::V6], true));
    let smart = smart_with(vec![free, forced, tunneled]);

    assert_eq!(
        smart.decide("free.example.com"),
        Some(Decision::Direct)
    );
    assert_eq!(
        smart.decide("forced.example.com"),
        Some(Decision::Direct)
    );
    assert_eq!(
        smart.decide("tunnel.example.com"),
        Some(Decision::Stage3)
    );
    assert_eq!(smart.decide("unknown.example.com"), None);
    assert!(smart.has_entries());
    assert!(!smart_with(Vec::new()).has_entries());
}

#[test]
fn tunnel_state_requests_stage_three() {
    let mut d = Domain::new("example.com");
    d.state = State::Tunnel;
    d.exits = Some(Exits::new(vec![Family::V4, Family::V6], true));
    let smart = smart_with(vec![d]);
    assert_eq!(smart.decide("example.com"), Some(Decision::Stage3));
}

#[test]
fn post_request_is_rejected() {
    let err = check_http(
        "example.com",
        "POST /v1/models HTTP/1.1\r\nHost: example.com\r\n\r\n",
    )
    .unwrap_err();
    assert!(
        matches!(
            err,
            LoadError::Domain {
                problem: DomainProblem::Request(RequestProblem::NotGetOrHead),
                ..
            }
        ),
        "{err:?}"
    );
}

#[test]
fn missing_host_is_rejected() {
    let err = check_http(
        "example.com",
        "GET /v1/models HTTP/1.1\r\nUser-Agent: probe\r\n\r\n",
    )
    .unwrap_err();
    assert!(
        matches!(
            err,
            LoadError::Domain {
                problem: DomainProblem::Request(RequestProblem::MissingHost),
                ..
            }
        ),
        "{err:?}"
    );
}

#[test]
fn oversized_request_is_rejected() {
    let request = format!(
        "GET / HTTP/1.1\r\nHost: example.com\r\nX-Pad: {}\r\n\r\n",
        "a".repeat(9000)
    );
    let err = check_http("example.com", &request).unwrap_err();
    assert!(
        matches!(
            err,
            LoadError::Domain {
                problem: DomainProblem::Request(RequestProblem::TooLarge(_)),
                ..
            }
        ),
        "{err:?}"
    );
}

#[test]
fn request_with_body_is_rejected() {
    let after_blank_line = check_http(
        "example.com",
        "GET / HTTP/1.1\r\nHost: example.com\r\n\r\nhello",
    )
    .unwrap_err();
    assert!(
        matches!(
            after_blank_line,
            LoadError::Domain {
                problem: DomainProblem::Request(RequestProblem::Body),
                ..
            }
        ),
        "{after_blank_line:?}"
    );

    let declared = check_http(
        "example.com",
        "GET / HTTP/1.1\r\nHost: example.com\r\nContent-Length: 4\r\n\r\n",
    )
    .unwrap_err();
    assert!(
        matches!(
            declared,
            LoadError::Domain {
                problem: DomainProblem::Request(RequestProblem::Body),
                ..
            }
        ),
        "{declared:?}"
    );
}

#[test]
fn host_must_match_or_use_the_placeholder() {
    let wrong = check_http(
        "example.com",
        "GET / HTTP/1.1\r\nHost: other.example.com\r\n\r\n",
    )
    .unwrap_err();
    assert!(
        matches!(
            wrong,
            LoadError::Domain {
                problem: DomainProblem::Request(RequestProblem::HostMismatch),
                ..
            }
        ),
        "{wrong:?}"
    );

    assert!(check_http(
        "example.com",
        "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"
    )
    .is_ok());
    // A suffix entry cannot carry its concrete subdomain, so the placeholder
    // is the supported spelling.
    assert!(check_http(
        "app.example.com",
        "GET /v1/models HTTP/1.1\r\nHost: {host}\r\n\r\n"
    )
    .is_ok());
}

#[test]
fn absolute_uri_is_rejected() {
    let err = check_http(
        "example.com",
        "GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\n\r\n",
    )
    .unwrap_err();
    assert!(
        matches!(
            err,
            LoadError::Domain {
                problem: DomainProblem::Request(RequestProblem::AbsoluteUri),
                ..
            }
        ),
        "{err:?}"
    );
}

#[test]
fn resolvers_must_be_ip_addresses() {
    let mut smart = smart_with(vec![Domain::new("example.com")]);
    smart.resolvers = vec![
        "1.1.1.1".to_string(),
        "2400:3200::1".to_string(),
        "::1".to_string(),
    ];
    assert!(smart.validate().is_ok());
    smart.resolvers = Vec::new();
    assert!(smart.validate().is_ok(), "empty means the system resolver");

    smart.resolvers = vec!["1.1.1.1".to_string(), "dns.example.com".to_string()];
    let err = smart.validate().unwrap_err();
    assert!(
        matches!(err, LoadError::Resolver(ref resolver) if resolver == "dns.example.com"),
        "{err:?}"
    );
}

#[test]
fn interval_is_clamped_on_load() {
    let text = r#"{
        "version": 1,
        "group_id": "A",
        "domains": [{ "domain": "Example.COM.", "interval_s": 5 }]
    }"#;
    let smart = Smart::from_json(text).unwrap();
    assert_eq!(smart.domains[0].domain, "example.com");
    assert_eq!(smart.domains[0].interval_s, MIN_INTERVAL_S);
    assert_eq!(smart.domains[0].method, Method::Tls);
    assert_eq!(smart.domains[0].thresholds, Thresholds::default());

    let mut domain = Domain::new("example.com");
    domain.interval_s = MIN_INTERVAL_S - 1;
    assert!(matches!(
        domain.validate(),
        Err(DomainProblem::IntervalTooSmall(59))
    ));
}

#[test]
fn domain_names_are_validated() {
    for bad in [
        "",
        "localhost",
        "*.example.com",
        ".example.com",
        "Example.com",
        "exa mple.com",
        "example..com",
        "example.com:443",
        "http://example.com",
    ] {
        let mut domain = Domain::new("example.com");
        domain.domain = bad.to_string();
        assert!(domain.validate().is_err(), "{bad:?} should be rejected");
    }

    for good in ["a-b.example.com", "_svc.example.com", "x.1"] {
        assert!(
            Domain::new(good).validate().is_ok(),
            "{good:?} should be accepted"
        );
    }
}

#[test]
fn domain_count_is_capped() {
    let domains = (0..=MAX_DOMAINS)
        .map(|i| Domain::new(format!("d{i}.example.com")))
        .collect();
    let err = smart_with(domains).validate().unwrap_err();
    assert!(
        matches!(err, LoadError::TooManyDomains(n) if n == MAX_DOMAINS + 1),
        "{err:?}"
    );
}

#[test]
fn version_is_validated() {
    let mut smart = full_smart();
    smart.version = 2;
    assert!(matches!(
        smart.validate(),
        Err(LoadError::Version {
            found: 2,
            expected: 1
        })
    ));
}

#[test]
fn json_round_trip_preserves_every_field() {
    let original = full_smart();
    let text = serde_json::to_string_pretty(&original).unwrap();
    let back = Smart::from_json(&text).unwrap();
    assert_eq!(back, original);

    let value: serde_json::Value = serde_json::from_str(&text).unwrap();
    assert_eq!(value["version"].as_u64(), Some(1));
    assert!(value.get("group_id").is_none(), "no node group is written");
    assert_eq!(value["domains"][0]["method"].as_str(), Some("http"));
    assert_eq!(value["domains"][0]["state"].as_str(), Some("force_v4"));
    assert_eq!(value["domains"][0]["pin"]["family"].as_str(), Some("v4"));
    assert_eq!(value["domains"][0]["last"]["v4"].as_str(), Some("fast"));
    assert_eq!(value["domains"][0]["last"]["v6"].as_str(), Some("slow"));
    assert!(value["domains"][0].get("pending").is_none());
    assert!(value["domains"][0].get("streak").is_none());
}

/// `failed` is its own verdict on disk. A method that never completed inside
/// the budget is not a slow measurement, and a restart must not blur the two.
#[test]
fn a_failed_sample_survives_a_json_round_trip() {
    let mut smart = full_smart();
    smart.domains[0].last = LastSamples {
        v4: Sample::Failed,
        v6: Sample::Absent,
    };
    let text = serde_json::to_string_pretty(&smart).unwrap();
    let value: serde_json::Value = serde_json::from_str(&text).unwrap();
    assert_eq!(value["domains"][0]["last"]["v4"].as_str(), Some("failed"));
    assert_eq!(Smart::from_json(&text).unwrap(), smart);
}

/// §6: the selection identity has to survive a save. A row that lost its rev on
/// a restart would turn every live decision into a legacy one, and the planner
/// would stop trusting the rounds its own engine recorded.
#[test]
fn the_selection_identity_survives_a_save_and_a_reload() {
    let mut smart = full_smart();
    smart.domains[0].selection_rev = 4;
    smart.domains[0].pin.as_mut().unwrap().rev_stamp = 3;
    let text = serde_json::to_string_pretty(&smart).unwrap();
    let value: serde_json::Value = serde_json::from_str(&text).unwrap();
    assert_eq!(value["domains"][0]["selection_rev"].as_u64(), Some(4));
    assert_eq!(
        value["domains"][0]["pin"]["rev_stamp"].as_u64(),
        Some(3),
        "the pin carries which move installed it"
    );
    assert_eq!(Smart::from_json(&text).unwrap(), smart);
}

/// A file written before the rev exists still loads: both numbers default to 0,
/// which is the legacy marker. The first move after an upgrade re-stamps the
/// installed pin, and that is what lets the planner trust the row again (§8).
#[test]
fn a_row_written_before_the_selection_rev_loads_as_legacy() {
    let text = r#"{"version":1,"domains":[{"domain":"old.example.com","pin":{"family":"v4","ips":["203.0.113.9"],"source":"probe-direct","at_ms":1700000000000}}]}"#;
    let smart = Smart::from_json(text).expect("a pre-rev file still loads");
    assert_eq!(smart.domains[0].selection_rev, 0);
    assert_eq!(smart.domains[0].pin.as_ref().unwrap().rev_stamp, 0);
    let written = serde_json::to_string(&smart).unwrap();
    let value: serde_json::Value = serde_json::from_str(&written).unwrap();
    assert_eq!(
        value["domains"][0]["selection_rev"].as_u64(),
        Some(0),
        "the loader invents no number, and the writer records the legacy zero"
    );
}

/// The passive thresholds are gone from the schema. A file written before their
/// removal still loads — the extra fields are simply not part of the model —
/// and the writer never puts them back.
#[test]
fn the_removed_threshold_fields_are_ignored_and_never_written() {
    let text = r#"{"version":1,"domains":[{"domain":"old.example.com","thresholds":{"slow_ms":900,"stall_pct":25,"min_samples":4}}]}"#;
    let smart = Smart::from_json(text).expect("an old file still loads");
    assert_eq!(smart.domains[0].thresholds, Thresholds { slow_ms: 900 });

    let written = serde_json::to_string(&smart).unwrap();
    let value: serde_json::Value = serde_json::from_str(&written).unwrap();
    assert_eq!(
        value["domains"][0]["thresholds"]["slow_ms"].as_u64(),
        Some(900),
        "the one remaining threshold is still written"
    );
    assert!(
        value["domains"][0]["thresholds"].get("stall_pct").is_none(),
        "no passive stall field comes back"
    );
    assert!(
        value["domains"][0]["thresholds"].get("min_samples").is_none(),
        "no passive sample-count field comes back"
    );
}

// ---------------------------------------------------------------------------
// Write-path validation (`prepare_for_write`): what the control API may store.

#[test]
fn write_rejects_duplicates_after_normalization() {
    let smart = smart_with(vec![
        Domain::new("Example.COM."),
        Domain::new("example.com"),
    ]);
    let problems = smart.prepare_for_write().unwrap_err();
    assert!(
        problems.iter().any(|p| p.contains("duplicate of domain #0")),
        "{problems:?}"
    );
}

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
        "domains": [{"domain": "example.com", "aliases": ["*.bad", "www.example.com"]}]
    }"#;
    let smart = Smart::from_json(text).unwrap();
    assert_eq!(smart.domains[0].aliases, vec!["www.example.com".to_string()]);
}

#[test]
fn loader_drops_an_alias_the_hosts_writer_would_reject() {
    // `foo-.example.com` passes the model's name check (a trailing '-' is a
    // legal character there) but the hosts writer refuses it, so keeping it
    // would make the row un-publishable. The load filter uses the writer's
    // rule; the write path still rejects it loudly.
    let text = r#"{
        "version": 1,
        "domains": [{"domain": "example.com", "aliases": ["foo-.example.com", "www.example.com"]}]
    }"#;
    let smart = Smart::from_json(text).unwrap();
    assert_eq!(smart.domains[0].aliases, vec!["www.example.com".to_string()]);
}

#[test]
fn loader_normalizes_aliases() {
    let text = r#"{
        "version": 1,
        "domains": [{"domain": "Example.COM.", "aliases": ["WWW.Example.COM."]}]
    }"#;
    let smart = Smart::from_json(text).unwrap();
    assert_eq!(smart.domains[0].domain, "example.com");
    assert_eq!(smart.domains[0].aliases, vec!["www.example.com".to_string()]);
}

#[test]
fn write_rejects_a_version_this_build_cannot_read() {
    let mut smart = smart_with(Vec::new());
    smart.version = VERSION + 1;
    let problems = smart.prepare_for_write().unwrap_err();
    assert!(
        problems.iter().any(|p| p.contains("version") && p.contains("writes")),
        "{problems:?}"
    );
}

#[test]
fn write_requires_a_bare_host_name() {
    for bad in [
        "",
        "localhost",
        ".example.com",
        "example..com",
        "*.example.com",
        "exa mple.com",
        "exa_mple.com",
        "example.com:443",
        "http://example.com",
        "https://example.com/path",
        "-bad.example.com",
        "bad-.example.com",
    ] {
        let mut domain = Domain::new("example.com");
        domain.domain = bad.to_string();
        let problems = smart_with(vec![domain]).prepare_for_write().unwrap_err();
        assert!(
            problems.iter().any(|p| p.starts_with("domain #0")),
            "{bad:?} should be rejected: {problems:?}"
        );
    }

    let mut too_long = Domain::new("example.com");
    too_long.domain = format!("{}.com", "a".repeat(64));
    assert!(smart_with(vec![too_long]).prepare_for_write().is_err());

    for good in ["a-b.example.com", "x.1", " Example.COM. "] {
        let mut domain = Domain::new("example.com");
        domain.domain = good.to_string();
        assert!(
            smart_with(vec![domain]).prepare_for_write().is_ok(),
            "{good:?} should be accepted"
        );
    }
}

#[test]
fn write_rejects_an_interval_below_the_floor_instead_of_clamping() {
    let mut domain = Domain::new("example.com");
    domain.interval_s = MIN_INTERVAL_S - 1;
    let problems = smart_with(vec![domain]).prepare_for_write().unwrap_err();
    assert!(
        problems.iter().any(|p| p.contains("minimum is 60")),
        "{problems:?}"
    );

    let mut ok = Domain::new("example.com");
    ok.interval_s = MIN_INTERVAL_S;
    assert!(smart_with(vec![ok]).prepare_for_write().is_ok());
}

#[test]
fn write_accepts_a_forced_family_the_classifier_derived() {
    // classify() returns ForceV4/ForceV6 on its own, so a round-tripped config
    // can legitimately hold one with manual: false. Rejecting it would make
    // the engine refuse to save a state it just wrote.
    let mut domain = Domain::new("forced.example.com");
    domain.state = State::ForceV4;
    assert!(smart_with(vec![domain.clone()]).prepare_for_write().is_ok());
    domain.manual = true;
    assert!(smart_with(vec![domain]).prepare_for_write().is_ok());
}

#[test]
fn write_accepts_resolvers_with_an_optional_port() {
    let mut smart = smart_with(Vec::new());
    smart.resolvers = vec![
        "1.1.1.1".into(),
        " 1.1.1.1:5353 ".into(),
        "2400:3200::1".into(),
        "[2400:3200::2]:53".into(),
    ];
    assert!(smart.prepare_for_write().is_ok());

    let mut bad = smart_with(Vec::new());
    bad.resolvers = vec!["dns.example.com".into()];
    let problems = bad.prepare_for_write().unwrap_err();
    assert!(
        problems.iter().any(|p| p.contains("not an IP address or IP:port")),
        "{problems:?}"
    );
}

#[test]
fn write_checks_the_http_request_rules() {
    let mut automatic = http_entry("example.com", "");
    automatic.auto_http = true;
    assert!(smart_with(vec![automatic.clone()]).prepare_for_write().is_ok());
    assert!(smart_with(vec![automatic.clone()]).validate().is_ok());

    automatic.request = "https://example.com/health".into();
    assert!(smart_with(vec![automatic.clone()]).prepare_for_write().is_ok());
    assert!(
        smart_with(vec![automatic.clone()]).validate().is_ok(),
        "the loader must accept what the editor stores"
    );

    // Ports and paths are part of a standard URL, not a reason to refuse it.
    automatic.request = "https://example.com:8443/v1/models?x=1".into();
    let saved = smart_with(vec![automatic.clone()]).prepare_for_write().unwrap();
    assert!(saved.domains[0].auto_http, "a URL derives URL mode");

    // The repo's normal form is a raw request the probe replays.
    automatic.request = "GET /health HTTP/1.1\r\nHost: {host}\r\n\r\n".into();
    let saved = smart_with(vec![automatic.clone()]).prepare_for_write().unwrap();
    assert!(!saved.domains[0].auto_http, "a template derives template mode");
    assert!(
        smart_with(vec![automatic.clone()]).validate().is_ok(),
        "a valid GET template must stay loadable"
    );

    // An empty request means the default `https://<domain>/`, whatever the
    // stored `auto_http` said: the old "requires a request" rule is gone.
    let mut pinned = http_entry("example.com", "");
    pinned.auto_http = false;
    assert!(smart_with(vec![pinned.clone()]).prepare_for_write().is_ok());
    assert!(smart_with(vec![pinned]).validate().is_ok());

    // A URL for another host is stored and used verbatim.
    let other_host = http_entry("example.com", "https://m.example.com/path");
    let saved = smart_with(vec![other_host]).prepare_for_write().unwrap();
    assert!(saved.domains[0].auto_http, "a URL derives URL mode");
    assert_eq!(saved.domains[0].request, "https://m.example.com/path");

    // Credentials and port 0 are not valid probe targets.
    for bad in ["https://user:pw@example.com/", "https://example.com:0/"] {
        let problems = smart_with(vec![http_entry("example.com", bad)])
            .prepare_for_write()
            .unwrap_err();
        assert!(!problems.is_empty(), "{bad} must be refused: {problems:?}");
    }

    let post = http_entry(
        "example.com",
        "POST / HTTP/1.1\r\nHost: example.com\r\n\r\n",
    );
    let problems = smart_with(vec![post]).prepare_for_write().unwrap_err();
    assert!(problems.iter().any(|p| p.contains("GET or HEAD")), "{problems:?}");

    // A URL under a non-HTTP method is dropped instead of being stored inert.
    let mut tls = http_entry("example.com", "https://example.com:8443/x");
    tls.method = sv_smart::Method::Tls;
    let saved = smart_with(vec![tls]).prepare_for_write().unwrap();
    assert_eq!(saved.domains[0].request, "");
    assert!(!saved.domains[0].auto_http);
}

#[test]
fn write_normalizes_and_round_trips_through_the_loader() {
    let mut domain = Domain::new(" Example.COM. ");
    domain.state = State::ForceV6;
    domain.manual = true;
    let mut smart = smart_with(vec![domain]);
    smart.resolvers = vec![
        " 1.1.1.1 ".into(),
        String::new(),
        " 1.1.1.1:5353 ".into(),
    ];

    let out = smart.prepare_for_write().unwrap();
    assert_eq!(out.resolvers, vec!["1.1.1.1", "1.1.1.1:5353"]);
    assert_eq!(out.domains[0].domain, "example.com");
    assert_eq!(out.domains[0].interval_s, DEFAULT_INTERVAL_S);

    let text = serde_json::to_string(&out).unwrap();
    assert_eq!(Smart::from_json(&text).unwrap(), out);
}

#[test]
fn write_caps_the_domain_count() {
    let domains = (0..=MAX_DOMAINS)
        .map(|i| Domain::new(format!("d{i}.example.com")))
        .collect();
    let problems = smart_with(domains).prepare_for_write().unwrap_err();
    assert!(
        problems.iter().any(|p| p.contains("too many domains")),
        "{problems:?}"
    );
}

#[test]
fn one_measured_fast_family_recovers_when_the_other_is_unmeasured() {
    let both = Exits::new(vec![Family::V4, Family::V6], true);
    assert_eq!(
        classify(&both, Sample::NotMeasured, Sample::Fast, TunnelSample::NotMeasured),
        Some(State::ForceV6)
    );
    assert_eq!(
        classify(&both, Sample::Fast, Sample::NotMeasured, TunnelSample::NotMeasured),
        Some(State::ForceV4)
    );

    let mut domain = Domain::new("a.example.com");
    domain.exits = Some(both);
    domain.state = State::Tunnel;
    domain.state_since_ms = 0;
    assert_eq!(
        domain.apply(Sample::NotMeasured, Sample::Fast, TunnelSample::NotMeasured, 0),
        Some(State::ForceV6)
    );
}

#[test]
fn a_reload_does_not_require_a_second_vote_to_recover() {
    let mut live = Domain::new("a.example.com");
    live.state = State::Tunnel;
    live.state_since_ms = 0;
    assert_eq!(live.apply(Sample::Fast, Sample::Fast, TunnelSample::NotMeasured, 0), Some(State::Free));

    let mut reloaded = live.clone();
    reloaded.state = State::Tunnel;
    reloaded.state_since_ms = 0;
    reloaded.carry_hysteresis_from(&live);
    assert_eq!(
        reloaded.apply(Sample::Fast, Sample::Fast, TunnelSample::NotMeasured, 100_000),
        Some(State::Free)
    );
}

#[test]
fn legacy_request_shapes_still_load() {
    for (request, auto_http, method) in [
        ("", false, Method::Http),
        ("https://m.example.com/x", false, Method::Http),
        ("https://example.com:8443/x", true, Method::Http),
        ("https://example.com/x", false, Method::Tls),
        ("", true, Method::Http),
    ] {
        let mut entry = http_entry("example.com", request);
        entry.auto_http = auto_http;
        entry.method = method;
        let text = serde_json::to_string(&smart_with(vec![entry.clone()])).expect("serialize");
        assert!(
            Smart::from_json(&text).is_ok(),
            "{request:?} ({auto_http}, {method:?}) must keep loading"
        );
        assert!(entry.validate().is_ok(), "{request:?} must validate on load");
    }
}

/// RFC 3986 §3.1: the scheme is case-insensitive. `HTTPS://` must take the
/// URL path in the writers and the loader, not fall into the GET/HEAD template
/// branch (which would reject it and quarantine the file on reload).
#[test]
fn an_uppercase_scheme_is_still_a_url() {
    let mut entry = http_entry("example.com", "HTTPS://example.com/path");
    entry.auto_http = false;
    assert!(
        smart_with(vec![entry.clone()]).prepare_for_write().is_ok(),
        "the write path must accept a case-insensitive scheme"
    );
    let text = serde_json::to_string(&smart_with(vec![entry])).expect("serialize");
    assert!(
        Smart::from_json(&text).is_ok(),
        "the loader must not quarantine an uppercase scheme"
    );
}

// ---------------------------------------------------------------------------
// `smart.json` v2: one profile per policy group.

#[test]
fn v2_file_selects_profiles_by_group() {
    let text = r#"{"version":2,"profiles":[
        {"group":"默认","resolvers":[],"domains":[]},
        {"group":"工作","resolvers":["1.1.1.1"],
         "domains":[{"domain":"example.com"}]}
    ]}"#;
    let file = sv_smart::SmartFile::from_json(text).unwrap();
    assert_eq!(file.for_group("默认").unwrap().group, "默认");
    let active = file.profile_smart("默认").unwrap();
    assert!(active.domains.is_empty(), "an empty profile is valid");
    let work = file.profile_smart("工作").unwrap();
    assert_eq!(work.resolvers, vec!["1.1.1.1".to_string()]);
    assert_eq!(work.domains[0].domain, "example.com");
    assert!(file.for_group("missing").is_none());
    assert!(file.profile_smart("missing").is_err());
}

#[test]
fn v1_migrates_to_the_named_active_group() {
    let text = r#"{"version":1,"group_id":"A","resolvers":["8.8.8.8"],
        "domains":[{"domain":"example.com"}]}"#;
    let file = sv_smart::SmartFile::migrate_v1(text, "默认").unwrap();
    assert_eq!(file.version, 2);
    assert_eq!(file.profiles.len(), 1);
    let p = file.profile_smart("默认").unwrap();
    assert_eq!(p.resolvers, vec!["8.8.8.8".to_string()]);
    assert_eq!(p.domains.len(), 1);
    // The old flat file's node group is dead schema: the migrated body has no
    // place for it.
    assert!(
        file.for_group("默认").unwrap().body.get("group_id").is_none(),
        "{}",
        file.for_group("默认").unwrap().body
    );
}

#[test]
fn an_invalid_inactive_profile_does_not_break_the_file() {
    let text = r#"{"version":2,"profiles":[
        {"group":"好组","resolvers":[],"domains":[]},
        {"group":"坏组","resolvers":[],
         "domains":[{"domain":"localhost"}]}
    ]}"#;
    let file = sv_smart::SmartFile::from_json(text).unwrap();
    assert!(file.profile_smart("好组").is_ok());
    assert!(file.profile_smart("坏组").is_err());
}

#[test]
fn a_profile_routes_without_any_node_group() {
    let empty = Smart {
        version: VERSION,
        resolvers: Vec::new(),
        domains: Vec::new(),
    };
    assert!(empty.validate().is_ok());

    let mut with_domain = empty;
    with_domain.domains.push(Domain::new("example.com"));
    assert!(
        with_domain.validate().is_ok(),
        "the model no longer needs a group to be valid"
    );
}

#[test]
fn duplicate_or_empty_group_names_are_rejected() {
    let dup = r#"{"version":2,"profiles":[
        {"group":"A","resolvers":[],"domains":[]},
        {"group":" A ","resolvers":[],"domains":[]}
    ]}"#;
    assert!(matches!(
        sv_smart::SmartFile::from_json(dup),
        Err(LoadError::Group(g)) if g == "A"
    ));

    let blank = r#"{"version":2,"profiles":[{"group":"  "}]}"#;
    assert!(matches!(
        sv_smart::SmartFile::from_json(blank),
        Err(LoadError::Group(g)) if g.is_empty()
    ));

    let old = r#"{"version":1,"group_id":"A","resolvers":[],"domains":[]}"#;
    assert!(matches!(
        sv_smart::SmartFile::from_json(old),
        Err(LoadError::Version {
            found: 1,
            expected: 2
        })
    ));
}

#[test]
fn a_schema_invalid_inactive_profile_does_not_quarantine_the_file() {
    // `"interval_s":"60"` is a type error, not a cosmetic one: it must poison
    // only its own profile. The file still loads and the good group still works.
    let text = r#"{"version":2,"profiles":[
        {"group":"好组","resolvers":[],"domains":[]},
        {"group":"坏组","resolvers":[],
         "domains":[{"domain":"example.com","interval_s":"60"}]}
    ]}"#;
    let file = sv_smart::SmartFile::from_json(text).unwrap();
    assert!(file.for_group("坏组").is_some(), "the slot must still be listed");
    assert!(file.profile_smart("好组").is_ok());
    assert!(file.profile_smart("坏组").is_err());
}

#[test]
fn upsert_writes_one_profile_without_touching_the_others() {
    let text = r#"{"version":2,"profiles":[
        {"group":"A","resolvers":[],"domains":[]},
        {"group":"B","resolvers":[],
         "domains":[{"domain":"example.com"}]}
    ]}"#;
    let mut file = sv_smart::SmartFile::from_json(text).unwrap();
    file.upsert(sv_smart::Profile {
        group: "A".to_string(),
        resolvers: vec!["1.1.1.1".to_string()],
        domains: Vec::new(),
    });
    let text = serde_json::to_string(&file).unwrap();
    let back = sv_smart::SmartFile::from_json(&text).unwrap();
    assert_eq!(
        back.profile_smart("A").unwrap().resolvers,
        vec!["1.1.1.1".to_string()]
    );
    assert_eq!(back.profile_smart("B").unwrap().domains[0].domain, "example.com");

    let removed = {
        let mut f = back.clone();
        f.remove("A");
        f
    };
    assert!(removed.for_group("A").is_none());
    assert!(removed.for_group("B").is_some());
}

#[test]
fn the_write_path_keeps_an_empty_profile_valid() {
    let empty = Smart {
        version: VERSION,
        resolvers: Vec::new(),
        domains: Vec::new(),
    };
    assert!(
        empty.clone().prepare_for_write().is_ok(),
        "an empty profile is a valid profile"
    );

    let mut with_domain = empty;
    with_domain.domains.push(Domain::new("example.com"));
    assert!(
        with_domain.prepare_for_write().is_ok(),
        "a profile no longer needs a node group to route"
    );
}

#[test]
fn old_group_id_is_ignored_and_dropped_on_write() {
    let text = r#"{"version":2,"profiles":[
        {"group":"A","group_id":"legacy","resolvers":[],
         "domains":[{"domain":"example.com"}]}
    ]}"#;
    let file = SmartFile::from_json(text).unwrap();
    let smart = file.profile_smart("A").unwrap();
    assert_eq!(smart.domains.len(), 1);
    let mut file = file;
    file.upsert(Profile {
        group: "A".into(),
        resolvers: vec![],
        domains: smart.domains,
    });
    assert!(!serde_json::to_string(&file).unwrap().contains("group_id"));
}

#[test]
fn an_automatic_tunnel_retries_the_direct_path_every_minute() {
    let mut domain = Domain::new("example.com");
    domain.exits = Some(Exits::new(vec![Family::V4, Family::V6], true));
    domain.interval_s = 600;
    domain.state = State::Tunnel;
    assert_eq!(domain.retry_interval_s(), TUNNEL_RETRY_S);

    domain.interval_s = 30;
    assert_eq!(domain.retry_interval_s(), 30);

    domain.state = State::Free;
    assert_eq!(domain.retry_interval_s(), 30);

    // No tunnel selection: the row keeps the user's interval even while its
    // derived state is Tunnel (which can only be a leftover from an old file).
    domain.exits = Some(Exits::new(vec![Family::V4, Family::V6], false));
    domain.interval_s = 600;
    domain.state = State::Tunnel;
    assert_eq!(domain.retry_interval_s(), 600);
}

#[test]
fn legacy_auto_rows_become_both_families_plus_tunnel() {
    for state in [State::Free, State::ForceV4, State::ForceV6, State::Tunnel] {
        let mut row = Domain::new("auto.example.com");
        row.exits = None;
        row.manual = false;
        row.state = state;
        let text = serde_json::to_string(&smart_with(vec![row])).unwrap();
        let loaded = Smart::from_json(&text).unwrap();
        assert_eq!(
            loaded.domains[0].exit_set(),
            Exits::new(vec![Family::V4, Family::V6], true),
            "manual:false must not migrate by {state:?}"
        );
        assert!(!loaded.domains[0].manual);
    }
}

#[test]
fn legacy_manual_rows_migrate_by_state() {
    let cases = [
        (State::Free, vec![Family::V4, Family::V6], false),
        (State::ForceV4, vec![Family::V4], false),
        (State::ForceV6, vec![Family::V6], false),
        (State::Tunnel, vec![], true),
    ];
    for (state, families, tunnel) in cases {
        let mut row = Domain::new("manual.example.com");
        row.exits = None;
        row.manual = true;
        row.state = state;
        let text = serde_json::to_string(&smart_with(vec![row])).unwrap();
        let loaded = Smart::from_json(&text).unwrap();
        assert_eq!(
            loaded.domains[0].exit_set(),
            Exits::new(families, tunnel),
            "manual:true with {state:?}"
        );
    }
}

#[test]
fn new_rows_default_to_both_families_without_tunnel() {
    let row = Domain::new("new.example.com");
    assert_eq!(
        row.exit_set(),
        Exits::new(vec![Family::V4, Family::V6], false)
    );
    assert_eq!(row.state, State::Free);
}

#[test]
fn empty_families_without_tunnel_is_rejected() {
    let mut row = Domain::new("bad.example.com");
    row.exits = Some(Exits::new(vec![], false));
    let problems = smart_with(vec![row]).prepare_for_write().unwrap_err();
    assert!(problems.iter().any(|p| p.contains("at least one")), "{problems:?}");
}

#[test]
fn exits_round_trip_and_manual_is_not_serialized_as_a_lock() {
    let mut row = Domain::new("round.example.com");
    row.exits = Some(Exits::new(vec![Family::V4], true));
    row.manual = true; // legacy value must not survive a write
    let out = smart_with(vec![row]).prepare_for_write().unwrap();
    assert_eq!(
        out.domains[0].exit_set(),
        Exits::new(vec![Family::V4], true)
    );
    assert!(!out.domains[0].manual);
    let text = serde_json::to_string(&out).unwrap();
    assert!(text.contains("\"exits\""));
    let back = Smart::from_json(&text).unwrap();
    assert_eq!(back.domains[0].exit_set(), out.domains[0].exit_set());
}

#[test]
fn write_reconciles_a_state_the_exit_set_no_longer_allows() {
    // A payload may pair a state with an exit set that forbids it — the panel
    // sends both fields at once, and an old client has no exits field at all.
    // The stored row must show a state its own exits can actually reach.
    let mut row = Domain::new("narrow.example.com");
    row.exits = Some(Exits::new(vec![Family::V4], false));
    row.state = State::Tunnel;
    row.pin = Some(Pin {
        family: Family::V6,
        ips: vec!["2001:db8::1".into()],
        source: "probe".into(),
        at_ms: 5,
        target: String::new(),
        rev_stamp: 0,
    });
    let saved = smart_with(vec![row]).prepare_for_write().unwrap();
    assert_eq!(saved.domains[0].state, State::Free, "no tunnel, no v6");
    assert!(saved.domains[0].pin.is_none(), "the v6 pin lost its family");

    // The other direction: a tunnel-only set promotes a stale direct state,
    // which is what makes a group copy immediately stage-3.
    let mut only = Domain::new("tunnel-only.example.com");
    only.exits = Some(Exits::new(vec![], true));
    only.state = State::Free;
    let saved = smart_with(vec![only]).prepare_for_write().unwrap();
    assert_eq!(saved.domains[0].state, State::Tunnel);
}
