//! Integration tests for the passive five-minute window. Like the rest of
//! sv-smart, the clock is injected; nothing here sleeps.

use sv_smart::{Observation, Outcome, Sample, Thresholds, Window};

const T0: u64 = 1_700_000_000_000;
const FIVE_MIN: u64 = 300_000;

fn observation(dial_ms: u32, outcome: Outcome) -> Observation {
    Observation {
        dial_ms,
        total_ms: dial_ms.saturating_add(50),
        bytes_in: 512,
        bytes_out: 128,
        outcome,
    }
}

fn ok(dial_ms: u32) -> Observation {
    observation(dial_ms, Outcome::Ok)
}

fn closed(dial_ms: u32, bytes_in: u64) -> Observation {
    Observation {
        bytes_in,
        ..observation(dial_ms, Outcome::Closed)
    }
}

fn limits() -> Thresholds {
    // 800 ms / 20% / 3 samples, matching the spec defaults.
    Thresholds::default()
}

#[test]
fn an_empty_window_answers_without_panicking() {
    let window = Window::default();

    let summary = window.summary(&limits(), T0);
    assert_eq!(summary.samples, 0);
    assert_eq!(summary.slow_pct, 0);
    assert_eq!(summary.median_ms, 0);
    assert_eq!(window.len(T0), 0);
    assert_eq!(window.verdict(&limits(), T0), None);
}

#[test]
fn a_sample_exactly_five_minutes_old_is_kept() {
    let mut window = Window::default();
    window.push(T0, ok(120));

    let at_boundary = window.summary(&limits(), T0 + FIVE_MIN);
    assert_eq!(at_boundary.samples, 1);
    assert_eq!(at_boundary.median_ms, 120);
    assert_eq!(window.len(T0 + FIVE_MIN), 1);

    let past_boundary = window.summary(&limits(), T0 + FIVE_MIN + 1);
    assert_eq!(past_boundary.samples, 0);
    assert_eq!(past_boundary.slow_pct, 0);
    assert_eq!(past_boundary.median_ms, 0);
    assert_eq!(window.len(T0 + FIVE_MIN + 1), 0);
}

#[test]
fn a_push_drops_samples_past_the_window() {
    let mut window = Window::default();
    window.push(T0, ok(1_000));
    window.push(T0 + FIVE_MIN + 1, ok(100));

    assert_eq!(
        window.len(T0 + FIVE_MIN + 1),
        1,
        "the aged-out sample is gone"
    );
    let summary = window.summary(&limits(), T0 + FIVE_MIN + 1);
    assert_eq!(summary.samples, 1);
    assert_eq!(summary.median_ms, 100);
}

#[test]
fn summary_only_measures_samples_inside_the_window() {
    let mut window = Window::default();
    window.push(T0, ok(1_000));
    window.push(T0 + 200_000, ok(200));
    window.push(T0 + 250_000, ok(300));

    // At T0 + 300_001 the first sample is just past five minutes old.
    let summary = window.summary(&limits(), T0 + 300_001);
    assert_eq!(summary.samples, 2);
    assert_eq!(summary.median_ms, 200, "lower middle of [200, 300]");
    assert_eq!(window.len(T0 + 300_001), 2);
}

#[test]
fn the_window_never_holds_more_than_sixty_four_samples() {
    let mut window = Window::default();
    for dial in 0..65u32 {
        window.push(T0, ok(dial));
    }

    assert_eq!(window.len(T0), 64);
    let summary = window.summary(&limits(), T0);
    assert_eq!(summary.samples, 64);
    // The oldest sample (dial 0) was dropped; the survivors are 1..=64 and the
    // lower middle of those is 32.
    assert_eq!(summary.median_ms, 32);
}

#[test]
fn median_is_the_middle_dial_for_an_odd_sample_count() {
    let mut window = Window::default();
    for dial in [300, 100, 200] {
        window.push(T0, ok(dial));
    }

    assert_eq!(window.summary(&limits(), T0).median_ms, 200);
}

#[test]
fn median_is_the_lower_middle_dial_for_an_even_sample_count() {
    let mut window = Window::default();
    for dial in [400, 100, 300, 200] {
        window.push(T0, ok(dial));
    }

    assert_eq!(
        window.summary(&limits(), T0).median_ms,
        200,
        "sorted dials are [100, 200, 300, 400]; the lower middle is 200, not 250"
    );

    let mut pair = Window::default();
    pair.push(T0, ok(900));
    pair.push(T0 + 1, ok(100));
    assert_eq!(pair.summary(&limits(), T0 + 1).median_ms, 100);
}

#[test]
fn rejected_and_zero_byte_flows_count_as_slow() {
    let thresholds = limits();
    let mut window = Window::default();
    window.push(T0, observation(60, Outcome::Rejected));
    window.push(T0 + 1, observation(70, Outcome::ZeroByte));
    window.push(T0 + 2, ok(100));

    let summary = window.summary(&limits(), T0 + 2);
    assert_eq!(summary.samples, 3);
    assert_eq!(summary.slow_pct, 66, "two of three samples failed");
    assert_eq!(summary.median_ms, 70);
    assert!(
        summary.looks_slow(&thresholds),
        "66% failures is above the 20% share even though the median dial is fast"
    );
    assert_eq!(window.verdict(&thresholds, T0 + 2), Some(Sample::Slow));
}

#[test]
fn a_closed_flow_without_response_bytes_is_a_failure() {
    let thresholds = limits();
    let mut window = Window::default();
    window.push(T0, closed(90, 0));
    window.push(T0 + 1, ok(100));
    window.push(T0 + 2, ok(110));

    let summary = window.summary(&limits(), T0 + 2);
    assert_eq!(summary.slow_pct, 33);
    assert_eq!(window.verdict(&thresholds, T0 + 2), Some(Sample::Slow));
}

#[test]
fn a_closed_flow_with_response_bytes_is_normal() {
    let thresholds = limits();
    let mut window = Window::default();
    window.push(T0, closed(100, 1_024));
    window.push(T0 + 1, closed(110, 1_024));
    window.push(T0 + 2, closed(120, 4_096));

    let summary = window.summary(&limits(), T0 + 2);
    assert_eq!(summary.slow_pct, 0);
    assert_eq!(summary.median_ms, 110);
    assert_eq!(window.verdict(&thresholds, T0 + 2), Some(Sample::Fast));
}

#[test]
fn verdict_is_none_below_min_samples() {
    let thresholds = limits();
    let mut window = Window::default();
    window.push(T0, observation(2_000, Outcome::Rejected));
    window.push(T0 + 1, observation(2_000, Outcome::Rejected));

    assert_eq!(window.len(T0 + 1), 2);
    assert_eq!(
        window.verdict(&thresholds, T0 + 1),
        None,
        "two failures are not enough evidence at min_samples = 3"
    );

    window.push(T0 + 2, observation(2_000, Outcome::Rejected));
    assert_eq!(window.verdict(&thresholds, T0 + 2), Some(Sample::Slow));
}

#[test]
fn a_mixed_window_crosses_the_threshold_on_its_median() {
    // A high stall share threshold keeps the median as the only signal.
    let thresholds = Thresholds {
        slow_ms: 800,
        stall_pct: 90,
        min_samples: 3,
    };
    let mut window = Window::default();
    for dial in [120, 400, 900, 5_000] {
        window.push(T0, ok(dial));
    }
    // Sorted: [120, 400, 900, 5000]; the lower middle is 400, so still fast.
    let fast = window.summary(&limits(), T0);
    assert_eq!(fast.median_ms, 400);
    assert_eq!(window.verdict(&thresholds, T0), Some(Sample::Fast));

    window.push(T0 + 1, ok(1_200));
    let slow = window.summary(&limits(), T0 + 1);
    assert_eq!(slow.samples, 5);
    assert_eq!(slow.median_ms, 900);
    assert_eq!(slow.slow_pct, 60, "three of five dials are above slow_ms");
    assert_eq!(window.verdict(&thresholds, T0 + 1), Some(Sample::Slow));
}

#[test]
fn a_mixed_window_crosses_the_threshold_on_its_stall_share() {
    let thresholds = limits();
    let mut window = Window::default();
    for dial in [100, 120, 140, 160, 180] {
        window.push(T0, ok(dial));
    }
    assert_eq!(window.verdict(&thresholds, T0), Some(Sample::Fast));

    // One failure out of six is 16%, still under the 20% share.
    window.push(T0 + 1, observation(90, Outcome::Rejected));
    let one = window.summary(&limits(), T0 + 1);
    assert_eq!(one.samples, 6);
    assert_eq!(one.slow_pct, 16);
    assert_eq!(window.verdict(&thresholds, T0 + 1), Some(Sample::Fast));

    // A second failure is 28%, over the share while the median dial stays fast.
    window.push(T0 + 2, closed(80, 0));
    let two = window.summary(&limits(), T0 + 2);
    assert_eq!(two.samples, 7);
    assert_eq!(two.slow_pct, 28);
    assert!(two.median_ms <= thresholds.slow_ms);
    assert_eq!(window.verdict(&thresholds, T0 + 2), Some(Sample::Slow));
}

#[test]
fn verdict_counts_dial_slow_samples_toward_the_stall_share() {
    let thresholds = limits();
    let mut window = Window::default();
    window.push(T0, ok(100));
    window.push(T0 + 1, ok(100));
    window.push(T0 + 2, ok(900));

    // A slow dial counts toward the stall share even though the median is
    // fast: one of three (33%) is above the 20% share, and the verdict must
    // agree with the summary the panel shows.
    let summary = window.summary(&thresholds, T0 + 2);
    assert_eq!(summary.slow_pct, 33);
    assert_eq!(summary.median_ms, 100);
    assert!(summary.looks_slow(&thresholds));
    assert_eq!(window.verdict(&thresholds, T0 + 2), Some(Sample::Slow));
}
