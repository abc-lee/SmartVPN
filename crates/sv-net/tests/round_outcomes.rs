//! The round-outcome slot, driven through the public API the way Task 13's
//! scheduler and Task 14's failure pass will drive it (design §14.2, §14.3,
//! §14.4, §15.2): a round is opened by the first flow that asks, it is stamped
//! from the live row rather than from any intent, publication mutates one slot
//! in place, and a waiter only accepts a publication that postdates its own
//! intent.
//!
//! These tests live outside the crate on purpose. The routing slot, the prompt
//! queue and the probe scheduler are process-wide, and `sv-net`'s unit tests
//! install profiles into that slot without a shared lock — an extra installer in
//! that process makes their timing-sensitive assertions collide. A round slot is
//! only ever read through `probe`, so this binary can own the state it needs.
#![cfg(windows)]

use std::sync::{Arc, Mutex};

/// The slot map and the published snapshot are one process-wide pair, so the
/// tests here serialize among themselves.
static SLOT_LOCK: Mutex<()> = Mutex::new(());

fn guard() -> std::sync::MutexGuard<'static, ()> {
    SLOT_LOCK.lock().unwrap_or_else(|e| e.into_inner())
}

/// Publishes rows under their own profile name so `begin_round`/`join_round` have
/// a live `selection_rev` to stamp a round against. The rows are never due, so
/// the background scheduler has no reason to touch them: these tests drive the
/// round by hand.
fn install_round_row(profile: &str, names: &[&str], rev: u64) {
    let mut model = sv_smart::Smart::default();
    model.domains = names
        .iter()
        .map(|name| {
            let mut row = sv_smart::Domain::new(*name);
            row.selection_rev = rev;
            row.next_check_ms = u64::MAX;
            row
        })
        .collect();
    sv_net::install_routing(sv_net::RoutingUpdate::Smart {
        profile,
        smart: Arc::new(model),
    });
}

#[test]
fn the_first_join_opens_the_slot_at_the_live_row_rev() {
    let _guard = guard();
    let (profile, name) = ("round-open", "round-open.example");
    install_round_row(profile, &[name], 5);

    let slot = sv_net::probe::join_round(profile, name, 11).expect("a live row opens a slot");
    assert_eq!(slot.base_rev, 5, "the live row's rev, never an intent's");
    assert!(slot.running() && !slot.published(), "nobody has finished it");
    assert_eq!(slot.join_set.len(), 1);

    // A second joiner only adds its id: the round's base rev is stamped once.
    let slot = sv_net::probe::join_round(profile, name, 12).unwrap();
    assert_eq!(slot.base_rev, 5);
    assert!(slot.join_set.contains(&11) && slot.join_set.contains(&12));

    // A reload that moves the row does not restamp a running round. §14.3's
    // coverage rule, not a forgotten id, is what sorts out the joiners whose
    // route no longer matches.
    install_round_row(profile, &[name], 9);
    let slot = sv_net::probe::join_round(profile, name, 13).unwrap();
    assert_eq!(slot.base_rev, 5, "a running round keeps the rev it opened at");
    assert_eq!(slot.join_set.len(), 3);

    // No live row, no slot and nothing to await (§18's target-only flow).
    assert!(sv_net::probe::join_round(profile, "round-open-none.example", 14).is_none());
    assert!(sv_net::probe::begin_round(profile, "round-open-none.example").is_none());
    assert!(sv_net::probe::round_outcome(profile, "round-open-none.example").is_none());
    // Another profile never sees this slot: the name alone is not a key.
    assert!(sv_net::probe::round_outcome("round-open-other", name).is_none());
}

#[test]
fn publication_mutates_the_slot_in_place_and_keeps_the_join_set() {
    let _guard = guard();
    let (profile, name) = ("round-publish", "round-publish.example");
    install_round_row(profile, &[name], 3);
    sv_net::probe::join_round(profile, name, 21);
    sv_net::probe::join_round(profile, name, 22);
    let opened = sv_net::probe::round_outcome(profile, name).expect("opened by the join");

    let published = sv_net::probe::publish_round_outcome(
        profile,
        name,
        sv_net::probe::Outcome::Alternative {
            route: sv_net::RouteId { state: sv_smart::State::Free, pin_fp: 4 },
        },
        3,
    )
    .expect("published");
    assert!(published.published() && !published.running());
    assert_eq!(
        published.join_set, opened.join_set,
        "the ids that joined before the round started stay covered"
    );
    assert_eq!(published.base_rev, 3, "the round's own base rev survives");
    assert_eq!(published.validated_rev, 3, "the §7 receipt rev");
    assert!(published.at_ms >= opened.at_ms, "publication restamps the clock");
    assert_eq!(
        sv_net::probe::round_outcome(profile, name).unwrap(),
        published,
        "one slot per domain, mutated in place (§14.2)"
    );
}

#[test]
fn a_new_round_rewrites_the_slot_and_keeps_the_join_set() {
    let _guard = guard();
    let (profile, name) = ("round-restart", "round-restart.example");
    install_round_row(profile, &[name], 4);
    sv_net::probe::join_round(profile, name, 31);
    sv_net::probe::publish_round_outcome(profile, name, sv_net::probe::Outcome::NoAlternative, 4);
    let finished = sv_net::probe::round_outcome(profile, name).unwrap();
    assert!(finished.published());

    // The next prompt starts a round in the same slot: the verdict and the
    // receipt are cleared, the joiners are not forgotten.
    install_round_row(profile, &[name], 6);
    sv_net::probe::begin_round(profile, name).expect("a live row");
    let slot = sv_net::probe::round_outcome(profile, name).unwrap();
    assert!(slot.running(), "a new round has no outcome yet");
    assert_eq!(slot.validated_rev, 0);
    assert_eq!(slot.base_rev, 6, "and it starts against the row as it is now");
    assert_eq!(slot.join_set, finished.join_set);
    // §14.3: that id dialled under rev 4, so it is not covered by a round based
    // on rev 6 — coverage, not memory, decides.
    assert!(!sv_net::watchdog::ProbeIdentity {
        id: 31,
        profile: profile.into(),
        domain: name.into(),
        selection_rev: 4,
        ..sv_net::watchdog::ProbeIdentity::unmanaged(
            profile,
            "203.0.113.40:443".parse().unwrap(),
            None,
            0,
        )
    }
    .covered_by(&slot));
}

#[tokio::test]
async fn a_running_round_publishes_no_outcome() {
    let _guard = guard();
    let (profile, name) = ("round-running", "round-running.example");
    install_round_row(profile, &[name], 2);
    sv_net::probe::join_round(profile, name, 41);
    let slot = sv_net::probe::round_outcome(profile, name).unwrap();
    assert!(slot.outcome.is_none());
    // §14.4: an in-flight round is never the answer, whatever the waiter hoped
    // it would say. A spent budget is not a verdict either.
    assert!(
        sv_net::probe::await_round_outcome(
            profile,
            name,
            2,
            slot.at_ms.saturating_sub(1),
            std::time::Duration::ZERO,
        )
        .await
        .is_none(),
        "a running round is not a `NoAlternative` verdict"
    );
}

#[tokio::test]
async fn the_await_needs_a_round_at_the_intent_rev_or_later() {
    let _guard = guard();
    let (profile, name) = ("round-rev", "round-rev.example");
    install_round_row(profile, &[name], 7);
    sv_net::probe::join_round(profile, name, 51);
    sv_net::probe::publish_round_outcome(profile, name, sv_net::probe::Outcome::NoAlternative, 7);
    let slot = sv_net::probe::round_outcome(profile, name).unwrap();
    let before = slot.at_ms.saturating_sub(1);
    let zero = std::time::Duration::ZERO;
    assert!(
        sv_net::probe::await_round_outcome(profile, name, 7, before, zero).await.is_some(),
        "same rev, published after the intent"
    );
    assert!(
        sv_net::probe::await_round_outcome(profile, name, 8, before, zero).await.is_none(),
        "a round that started below the intent's rev answers an older request"
    );
}

#[tokio::test]
async fn the_await_refuses_a_publication_that_predates_the_intent() {
    let _guard = guard();
    let (profile, name) = ("round-await", "round-await.example");
    install_round_row(profile, &[name], 5);
    sv_net::probe::join_round(profile, name, 61);
    sv_net::probe::publish_round_outcome(profile, name, sv_net::probe::Outcome::NoAlternative, 5);

    // An intent stamped *after* that publication is a new intent: what sits in
    // the map is another round's answer, and its remaining TTL does not make it
    // this one's result (§15.2, P3).
    let intent_at = sv_net::probe::now_ms() + 1_000;
    assert!(
        sv_net::probe::await_round_outcome(
            profile,
            name,
            5,
            intent_at,
            std::time::Duration::from_millis(120)
        )
        .await
        .is_none(),
        "the budget expiring is not a verdict either (§14.4)"
    );
    assert!(
        sv_net::probe::round_outcome(profile, name).unwrap().published(),
        "the slot itself stayed put"
    );

    // The same wait does take a publication that lands after the intent.
    let intent_at = sv_net::probe::now_ms();
    let publisher = tokio::spawn(async move {
        tokio::time::sleep(std::time::Duration::from_millis(40)).await;
        sv_net::probe::publish_round_outcome(
            "round-await",
            "round-await.example",
            sv_net::probe::Outcome::Alternative {
                route: sv_net::RouteId { state: sv_smart::State::Free, pin_fp: 6 },
            },
            5,
        );
    });
    let hit = sv_net::probe::await_round_outcome(
        profile,
        name,
        5,
        intent_at,
        std::time::Duration::from_millis(2_000),
    )
    .await
    .expect("the publication the intent is entitled to");
    assert_eq!(
        hit.outcome,
        Some(sv_net::probe::Outcome::Alternative {
            route: sv_net::RouteId { state: sv_smart::State::Free, pin_fp: 6 }
        })
    );
    publisher.await.unwrap();
}

#[test]
fn a_flow_leaving_prunes_every_join_set() {
    let _guard = guard();
    let profile = "round-leave";
    install_round_row(profile, &["round-leave-a.example", "round-leave-b.example"], 1);
    sv_net::probe::join_round(profile, "round-leave-a.example", 61);
    sv_net::probe::join_round(profile, "round-leave-b.example", 61);
    sv_net::probe::join_round(profile, "round-leave-a.example", 62);
    assert_eq!(sv_net::probe::leave_rounds(61), 2, "the closed flow held a join in each domain");
    let a = sv_net::probe::round_outcome(profile, "round-leave-a.example").unwrap();
    assert!(a.join_set.contains(&62) && !a.join_set.contains(&61));
    assert_eq!(sv_net::probe::leave_rounds(61), 0, "a second leave is a no-op");
}

#[tokio::test]
async fn a_publication_with_no_joiners_is_stamped_at_the_live_rev() {
    let _guard = guard();
    let (profile, name) = ("round-seed", "round-seed.example");
    install_round_row(profile, &[name], 6);

    // Task 13's scheduler publishes a round no flow asked about. That slot has to
    // carry the live row's rev, not the rev the pass happened to validate: a flow
    // that arrives afterwards is asking about **this** round, and §14.3's
    // coverage and §15.2's `base_rev >= from_rev` are both decided by base_rev.
    let published = sv_net::probe::publish_round_outcome(
        profile,
        name,
        sv_net::probe::Outcome::NoAlternative,
        0,
    )
    .expect("a live row seeds a slot even with no joiner");
    assert_eq!(published.base_rev, 6, "the live row's rev, the stamp a joiner would set");
    assert_eq!(published.validated_rev, 0, "the §7 receipt stays the receipt");

    let joined = sv_net::probe::join_round(profile, name, 71).expect("the slot exists");
    assert!(joined.join_set.contains(&71));
    let identity = sv_net::watchdog::ProbeIdentity {
        id: 71,
        profile: profile.into(),
        domain: name.into(),
        selection_rev: 6,
        ..sv_net::watchdog::ProbeIdentity::unmanaged(
            profile,
            "203.0.113.42:443".parse().unwrap(),
            None,
            0,
        )
    };
    assert!(identity.covered_by(&joined), "a joiner after the publication is covered by it");
    assert!(
        sv_net::probe::await_round_outcome(
            profile,
            name,
            6,
            joined.at_ms.saturating_sub(1),
            std::time::Duration::ZERO,
        )
        .await
        .is_some(),
        "and the await takes it as the answer to a rev-6 intent (§15.2)"
    );
}
