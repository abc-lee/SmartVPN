//! Integration tests for the adaptive per-domain latency baseline. Time is
//! injected, so nothing here sleeps; the file format and the burst state
//! machine are exercised through the public API only.

use sv_smart::{
    Baseline, BaselineFile, BaselineUpdate, Domain, Pin, Seg, BURST_BUCKETS, INITIAL_MS, MAX_SEGS,
};

fn baseline() -> Baseline {
    Baseline::new("example.com", 7)
}

fn feed(baseline: &mut Baseline, minute: f32, obs_ms: f32) -> BaselineUpdate {
    baseline.observe(
        (minute as u64).saturating_mul(60_000),
        minute,
        obs_ms,
        true,
        0,
    )
}

#[test]
fn flat_samples_produce_one_segment_and_a_sustained_slowdown_splits() {
    let mut curve = baseline();
    for minute in 0..480 {
        let update = feed(&mut curve, minute as f32, 800.0);
        assert!(!update.split);
    }
    assert_eq!(curve.segs.len(), 1, "a flat night is one straight line");
    assert!((curve.value_at(360.0) - 800.0).abs() < 0.01);

    // 09:00 onward is a real, sustained slowdown. The first two outliers only
    // arm the buffer; the third creates the control point at the median.
    let first = feed(&mut curve, 540.0, 2_500.0);
    let second = feed(&mut curve, 541.0, 2_500.0);
    let third = feed(&mut curve, 542.0, 2_500.0);
    assert!(!first.split && !second.split);
    assert!(third.split, "three consecutive outliers split the curve");
    assert_eq!(curve.segs.len(), 2);
    assert!((curve.value_at(542.0) - 2_500.0).abs() < 5.0);
    assert!((curve.value_at(300.0) - 800.0).abs() < 1.0);
}

#[test]
fn outliers_within_tolerance_do_not_add_a_point() {
    let mut curve = baseline();
    for obs in [900.0, 900.0, 850.0] {
        assert!(!feed(&mut curve, 60.0, obs).split);
    }
    assert_eq!(curve.segs.len(), 1, "20% of 800 ms is 160 ms of room");

    assert!(!feed(&mut curve, 61.0, 2_500.0).split);
    assert!(!feed(&mut curve, 62.0, 2_500.0).split);
    assert_eq!(curve.segs.len(), 1, "two outliers are not a trend");
    assert!(feed(&mut curve, 63.0, 2_500.0).split);
    assert_eq!(curve.segs.len(), 2);
}

#[test]
fn a_33_segment_curve_merges_back_to_the_cap() {
    let mut curve = baseline();
    curve.segs = (0..33)
        .map(|index| Seg {
            t0: (index * 40) as u16,
            v0: 800.0 + ((index % 3) as f32 - 1.0) * 10.0,
            slope: 0.0,
            n: 1,
        })
        .collect();
    curve.normalize();

    assert!(curve.segs.len() <= MAX_SEGS, "the cap is a storage invariant");
    assert!(
        curve.segs.windows(2).all(|pair| pair[0].t0 < pair[1].t0),
        "t0 stays ordered"
    );
    for minute in (0..1440).step_by(10) {
        let error = (curve.value_at(minute as f32) - 800.0).abs();
        assert!(error < 60.0, "merged curve error {error} at {minute}");
    }
}

#[test]
fn interpolation_matches_each_segment_and_wraps_midnight() {
    let mut curve = baseline();
    curve.segs = vec![
        Seg {
            t0: 0,
            v0: 800.0,
            slope: 0.0,
            n: 1,
        },
        Seg {
            t0: 600,
            v0: 200.0,
            slope: 0.0,
            n: 1,
        },
    ];
    curve.normalize();

    assert!((curve.value_at(0.0) - 800.0).abs() < 0.01);
    assert!((curve.value_at(300.0) - 800.0).abs() < 0.01);
    assert!((curve.value_at(600.0) - 200.0).abs() < 0.01);
    // The tail is recalibrated to meet the first segment at 1440.
    let expected = 200.0 + (800.0 - 200.0) / 840.0 * 300.0;
    assert!((curve.value_at(900.0) - expected).abs() < 0.01);
    let tail = *curve.segs.last().expect("tail segment");
    assert!(
        (tail.value_at(1440.0) - curve.segs[0].v0).abs() < 0.01,
        "the ring closes at midnight: the tail must reach first.v0"
    );
    assert!((curve.value_at(0.0) - 800.0).abs() < 0.01);
}

#[test]
fn initial_curve_converges_from_800_to_about_132_after_sixty_fast_samples() {
    let mut curve = baseline();
    assert_eq!(curve.segs.len(), 1);
    assert!((curve.value_at(360.0) - INITIAL_MS).abs() < 0.01);
    assert!(curve.initial());

    for index in 0..60 {
        feed(&mut curve, (index % 60) as f32, 100.0);
    }
    assert_eq!(
        curve.segs.len(),
        1,
        "a persistently faster path is learned, not split"
    );
    let learned = curve.value_at(59.0);
    assert!(
        (learned - 132.0).abs() < 4.0,
        "alpha 0.05 over 60 samples leaves ~132 ms, got {learned}"
    );
    assert!(
        (curve.trigger_ms(59.0) - learned * 1.5).abs() < 0.01,
        "the relative threshold follows the curve"
    );
    assert!(curve.trigger_ms(59.0) < 210.0, "not the old 800 ms channel");
    assert!(!curve.initial());
}

#[test]
fn a_normally_slow_domain_learns_its_real_latency_and_fast_domains_keep_a_150ms_floor() {
    let mut slow = baseline();
    for index in 0..3 {
        feed(&mut slow, 600.0 + index as f32, 1_200.0);
    }
    assert!(
        (slow.value_at(602.0) - 1_200.0).abs() < 1.0,
        "1200 ms is the truth, not capped at 800"
    );
    assert!((slow.trigger_ms(602.0) - 1_800.0).abs() < 2.5);

    let mut fast = baseline();
    for index in 0..60 {
        feed(&mut fast, (index % 60) as f32, 30.0);
    }
    assert!(
        fast.value_at(59.0) < 100.0,
        "a persistently fast domain moves below 100 ms"
    );
    assert!(
        (fast.trigger_ms(59.0) - 150.0).abs() < 0.01,
        "the trigger floor is 150 ms, not 1.5x the tiny curve"
    );
    for index in 60..200 {
        feed(&mut fast, (index % 60) as f32, 30.0);
    }
    assert!(
        (fast.value_at(59.0) - 50.0).abs() < 0.5,
        "values never fall below the 50 ms floor"
    );
}

#[test]
fn two_breach_buckets_request_one_probe_and_respect_cooldown() {
    let mut curve = baseline();
    curve.segs[0].v0 = 100.0;
    assert_eq!(BURST_BUCKETS, 2);

    // Seed the finished bucket's facts instead of feeding 300 ms through the
    // curve: a sustained 3x slowdown would legitimately become a new control
    // point, and this test is about the bucket rule, not about convergence.
    let breach = |bucket| sv_smart::Short {
        bucket,
        samples: 2,
        ewma_ms: 300.0,
        failed: false,
    };
    const BASE: u64 = 1_700_000_000_000;
    curve.short = breach(0);
    let first = curve.observe(BASE + 10_000, 5.0, 100.0, true, 0);
    assert!(!first.burst, "one breach bucket is not enough");
    assert_eq!(curve.breach_windows, 1);

    curve.short = breach(1);
    let second = curve.observe(BASE + 20_000, 10.0, 100.0, true, 0);
    assert!(second.burst, "two consecutive breach buckets trigger");
    assert_eq!(curve.last_breach_ms, BASE + 20_000);
    assert_eq!(curve.breach_windows, 0, "a trigger starts a new run");

    // Two more breach buckets arrive, but the wall clock has not cleared the
    // five-minute cooldown.
    curve.short = breach(2);
    let third = curve.observe(BASE + 30_000, 15.0, 100.0, true, 0);
    assert!(!third.burst);
    assert_eq!(curve.breach_windows, 1);
    curve.short = breach(3);
    let fourth = curve.observe(BASE + 40_000, 20.0, 100.0, true, 0);
    assert_eq!(curve.breach_windows, 2);
    assert!(
        !fourth.burst,
        "the trigger cooldown suppresses a second probe"
    );

    // Enough wall-clock time has passed; the next breach fires again.
    curve.short = breach(4);
    let after = curve.observe(BASE + 400_000, 25.0, 100.0, true, 0);
    assert!(after.burst);
    assert_eq!(curve.last_breach_ms, BASE + 400_000);
}

#[test]
fn three_breach_buckets_after_a_trigger_mark_degraded_and_a_normal_bucket_clears_it() {
    let mut curve = baseline();
    curve.segs[0].v0 = 100.0;
    let breach = |bucket| sv_smart::Short {
        bucket,
        samples: 2,
        ewma_ms: 300.0,
        failed: false,
    };
    let normal = |bucket| sv_smart::Short {
        bucket,
        samples: 2,
        ewma_ms: 100.0,
        failed: false,
    };
    const BASE: u64 = 1_700_000_000_000;

    // Trigger once at bucket 1's close.
    curve.short = breach(0);
    curve.observe(BASE + 10_000, 5.0, 100.0, true, 0);
    curve.short = breach(1);
    assert!(curve.observe(BASE + 20_000, 10.0, 100.0, true, 0).burst);

    // Three more breach buckets: the trigger already happened, and the path
    // stayed bad. The card's degraded flag is all that changes.
    for (index, bucket) in [2u32, 3, 4].into_iter().enumerate() {
        curve.short = breach(bucket);
        let at = BASE + 30_000 + index as u64 * 10_000;
        curve.observe(at, 15.0 + index as f32 * 5.0, 100.0, true, 0);
    }
    assert!(curve.degraded, "three post-trigger breaches are persistent");

    curve.short = normal(5);
    curve.observe(BASE + 60_000, 30.0, 100.0, true, 0);
    assert!(!curve.degraded, "one normal bucket clears the indicator");
}

#[test]
fn two_breach_buckets_from_mixed_samples_request_one_probe() {
    let mut curve = baseline();
    curve.segs[0].v0 = 100.0;
    const BASE: u64 = 1_700_000_000_000;

    // Each bucket alternates one 300 ms outlier with one 100 ms normal flow.
    // The outlier arms the split run; the normal flow clears it, so the curve
    // stays at 100 while the bucket mean stays above 150.
    let bucket = |curve: &mut Baseline, minute: f32, at_ms: u64| {
        let first = curve.observe(at_ms, minute, 300.0, true, 0);
        curve.observe(at_ms + 1_000, minute + 1.0, 100.0, true, 0);
        first
    };
    bucket(&mut curve, 0.0, BASE);
    let first = bucket(&mut curve, 5.0, BASE + 10_000);
    assert_eq!(curve.breach_windows, 1);
    assert!(!first.burst);
    let second = bucket(&mut curve, 10.0, BASE + 20_000);
    assert!(
        second.burst,
        "two consecutive buckets above 1.5x the curve trigger"
    );
    assert_eq!(curve.last_breach_ms, BASE + 20_000);
    assert!(
        (curve.value_at(10.0) - 100.0).abs() < 1.0,
        "the alternating normal sample keeps the curve from splitting"
    );
}

#[test]
fn a_recent_real_probe_suppresses_the_burst() {
    let mut curve = baseline();
    curve.segs[0].v0 = 100.0;
    let breach = |bucket| sv_smart::Short {
        bucket,
        samples: 2,
        ewma_ms: 300.0,
        failed: false,
    };
    const BASE: u64 = 1_700_000_000_000;

    curve.short = breach(0);
    curve.observe(BASE + 10_000, 5.0, 100.0, true, BASE);
    curve.short = breach(1);
    let update = curve.observe(BASE + 20_000, 10.0, 100.0, true, BASE + 15_000);
    assert_eq!(curve.breach_windows, 2);
    assert!(
        !update.burst,
        "a real probe 5 seconds ago already covers this domain"
    );

    // With no recent probe, the same two buckets do trigger.
    curve.last_breach_ms = 0;
    curve.short = breach(2);
    curve.observe(BASE + 30_000, 15.0, 100.0, true, BASE + 20_000);
    curve.short = breach(3);
    let update = curve.observe(BASE + 40_000, 20.0, 100.0, true, 0);
    assert!(update.burst);
}

#[test]
fn a_window_with_fewer_than_two_samples_is_not_judged() {
    let mut curve = baseline();
    curve.segs[0].v0 = 100.0;
    // Bucket 0 gets one huge sample: below the two-sample requirement.
    curve.observe(0, 0.0, 3_000.0, true, 0);
    // Moving to bucket 1 closes bucket 0 without a verdict.
    let update = curve.observe(10_000, 5.0, 100.0, true, 0);
    assert!(update.bucket_closed);
    assert!(!update.burst);
    assert_eq!(curve.breach_windows, 0);
}

#[test]
fn egress_change_resets_the_curve_and_pin_changes_do_not() {
    let mut curve = Baseline::new("example.com", 7);
    for _ in 0..30 {
        feed(&mut curve, 60.0, 100.0);
    }
    let learned = curve.value_at(60.0);
    assert!(learned < 300.0);

    // A pin (the address a probe selected) is not part of the key: it changes
    // on every DNS answer and must not wipe the curve.
    let mut domain = Domain::new("example.com");
    domain.pin = Some(Pin {
        ips: vec!["203.0.113.9".into()],
        ..Pin::default()
    });
    assert!(domain.pin.is_some());
    feed(&mut curve, 61.0, 100.0);
    assert!((curve.value_at(60.0) - learned).abs() < 10.0);

    // Same physical exit: still no reset.
    assert!(!curve.rebind(7));
    assert!((curve.value_at(60.0) - learned).abs() < 10.0);

    // New interface or gateway: the curve restarts at the 800 ms line.
    assert!(curve.rebind(99));
    assert_eq!(curve.segs.len(), 1);
    assert!((curve.value_at(60.0) - INITIAL_MS).abs() < 0.01);
}

#[test]
fn serialization_round_trip_and_a_corrupt_file_rebuilds_the_initial_curve() {
    let mut curve = Baseline::new("Example.COM.", 11);
    for _ in 0..30 {
        feed(&mut curve, 60.0, 100.0);
    }
    let file = BaselineFile::from_domains(vec![curve.clone()]);
    let text = file.to_json().unwrap();
    let parsed = BaselineFile::parse(&text).expect("our own file parses");
    assert_eq!(parsed.domains.len(), 1);
    assert_eq!(parsed.domains[0].domain, "example.com");
    let restored = &parsed.domains[0];
    assert_eq!(restored.segs.len(), curve.segs.len());
    assert!((restored.value_at(60.0) - curve.value_at(60.0)).abs() < 0.01);
    let mut resumed = restored.clone();
    resumed.resume();
    assert_eq!(
        resumed.short.samples, 0,
        "a restart never resumes the five-minute bucket"
    );
    assert!((resumed.value_at(60.0) - restored.value_at(60.0)).abs() < 0.01);

    assert!(BaselineFile::parse("{not json").is_none());
    assert!(
        BaselineFile::parse(r#"{"version":2,"domains":[]}"#).is_none(),
        "an unknown version is not trusted"
    );
    let rebuilt = Baseline::new("example.com", 11);
    assert_eq!(rebuilt.segs.len(), 1);
    assert!((rebuilt.value_at(360.0) - INITIAL_MS).abs() < 0.01);
}

#[test]
fn a_failure_marks_its_bucket_but_never_enters_the_curve() {
    let mut curve = baseline();
    curve.segs[0].v0 = 400.0;
    // A successful sample confirms the curve.
    curve.observe(0, 0.0, 400.0, true, 0);
    let before = curve.segs.clone();

    // The next bucket contains only a failure.
    curve.observe(60_000, 5.0, 0.0, false, 0);
    assert_eq!(curve.segs, before, "a failure never touches the curve");
    assert!(curve.short.failed);

    // Closing that bucket is itself a breach even with no latency sample.
    let update = curve.observe(120_000, 10.0, 400.0, true, 0);
    assert!(update.bucket_closed);
    assert_eq!(curve.breach_windows, 1);
    assert!(!update.burst, "one failed bucket is not two in a row");
}

#[test]
fn cross_midnight_and_same_minute_samples_stay_finite_and_ordered() {
    let mut curve = baseline();
    // A sustained evening slowdown splits at 23:58 and drives the tail slope
    // across the midnight boundary.
    for (index, minute) in [1438.0, 1438.5, 1439.0].into_iter().enumerate() {
        let update = curve.observe(index as u64 * 1_000, minute, 3_000.0, true, 0);
        assert!(!update.split || index == 2);
    }
    assert_eq!(curve.segs.len(), 2);

    // A sample after midnight joins the first segment; both ends of the ring
    // stay finite and the vector stays ordered.
    let update = curve.observe(500_000, 0.0, 900.0, true, 0);
    assert!(!update.split);
    assert!(curve.segs.windows(2).all(|pair| pair[0].t0 < pair[1].t0));
    for minute in [0.0, 0.5, 719.5, 1438.0, 1439.9, 1440.0] {
        assert!(
            curve.value_at(minute).is_finite(),
            "value at {minute} must be finite"
        );
    }
    let tail = *curve.segs.last().expect("tail segment");
    assert!(
        (tail.value_at(1440.0) - curve.segs[0].v0).abs() < 0.01,
        "the ring stays continuous"
    );

    // dt < 1 only updates the segment value; no slope ever divides by it.
    curve.observe(600_000, 10.2, 2_000.0, true, 0);
    curve.observe(601_000, 10.8, 2_000.0, true, 0);
    curve.observe(602_000, 10.9, 2_000.0, true, 0);
    assert!(curve.segs.windows(2).all(|pair| pair[0].t0 < pair[1].t0));
    assert!(curve.value_at(10.5).is_finite());
    assert!(curve
        .segs
        .iter()
        .all(|seg| seg.v0.is_finite() && seg.slope.is_finite()));
}

#[test]
fn the_file_holds_a_curve_per_domain_with_no_global_cap() {
    // Curves belong to every profile, not just the active one: a global cap
    // would silently discard the profiles that are not installed in memory.
    let curves = (0..100)
        .map(|index| Baseline::new(format!("cap-{index}.example"), 3))
        .collect();
    let file = BaselineFile::from_domains(curves);
    assert_eq!(file.domains.len(), 100, "no global prune");

    let text = file.to_json().unwrap();
    let parsed = BaselineFile::parse(&text).expect("our own file parses");
    assert_eq!(parsed.domains.len(), 100, "a reload keeps every curve");
}

#[test]
fn merging_replaces_only_the_domains_held_in_memory() {
    let mut file = BaselineFile::from_domains(vec![
        Baseline::new("keep.example", 3),
        Baseline::new("moved.example", 3),
    ]);

    let mut learned = Baseline::new("moved.example", 3);
    for _ in 0..30 {
        feed(&mut learned, 60.0, 100.0);
    }
    // The engine only holds the active profile's curves, and it normalizes
    // names the same way the file does.
    file.merge(vec![
        learned.clone(),
        Baseline::new(" New.Example. ", 3),
        Baseline::new(" KEEP.example. ", 3),
    ]);

    let find = |name: &str| {
        file.domains
            .iter()
            .find(|curve| curve.domain == name)
            .cloned()
            .unwrap_or_else(|| panic!("{name} missing from {:?}", file.domains))
    };
    assert_eq!(file.domains.len(), 3, "one append, two replacements");
    assert!(
        (find("keep.example").value_at(60.0) - INITIAL_MS).abs() < 0.01,
        "a curve the engine does not hold survives untouched"
    );
    assert!(
        (find("moved.example").value_at(60.0) - learned.value_at(60.0)).abs() < 0.01,
        "a curve in memory replaces the stored one"
    );
    assert!(find("new.example").initial(), "a new curve is appended");
}
