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
    assert!(sv_net::probe::begin_round(profile, "round-open-none.example", sv_net::probe::RoundOrigin::Normal).is_none());
    assert!(sv_net::probe::round_outcome(profile, "round-open-none.example").is_none());
    // Another profile never sees this slot: the name alone is not a key.
    assert!(sv_net::probe::round_outcome("round-open-other", name).is_none());
}

#[test]
fn a_reclaimed_slot_is_reopened_at_the_live_rev_by_its_first_joiner() {
    // §14.2's stamping rule needs the reclaim pass to be able to take the slot the
    // caller is about to write. A round nobody joined owes nothing to anyone, so it
    // ages out and is capacity-evicted exactly like a published answer — and that
    // is what lets the flow that finally asks about the domain reopen the round
    // against the row as it is now. The reclaim used to exempt the caller's own
    // key, which is precisely the slot a joiner was about to reopen: the stale
    // `base_rev` survived its own pass and covered the new flow at a rev no round
    // is running at any more, and §14.3's coverage is decided by that stamp.
    let _guard = guard();
    let profile = "round-stale";
    let stale = "stale-slot.example";
    // The reclaim is capacity-driven here: the map holds at most `MAX_DOMAINS`
    // slots and evicts the oldest reclaimable one, so the round under test has to
    // be the oldest entry of a full map. Every filler is another row of the same
    // profile, opened after the round under test.
    let fillers: Vec<String> =
        (1..=sv_smart::MAX_DOMAINS).map(|i| format!("stale-filler-{i}.example")).collect();
    let mut names: Vec<&str> = vec![stale];
    names.extend(fillers.iter().map(String::as_str));
    install_round_row(profile, &names, 3);

    let opened = sv_net::probe::begin_round(profile, stale, sv_net::probe::RoundOrigin::Normal).expect("the round opens at rev 3");
    assert_eq!(opened.base_rev, 3, "scheduled, and nobody has joined it yet");
    assert!(opened.join_set.is_empty());
    // Strictly the oldest `at_ms` in the map: the eviction picks the oldest
    // reclaimable slot, and this clock measures milliseconds.
    std::thread::sleep(std::time::Duration::from_millis(5));
    for name in &fillers {
        sv_net::probe::begin_round(profile, name, sv_net::probe::RoundOrigin::Normal).expect("a live row opens the filler");
    }

    // The row moved on while that round was in flight.
    install_round_row(profile, &names, 9);
    let joined = sv_net::probe::join_round(profile, stale, 81).expect("a live row opens a slot");
    assert_eq!(joined.base_rev, 9, "the reclaimed slot is reopened against the row as it is now");
    assert!(joined.running(), "and it is a round this flow is now waiting on");
    assert_eq!(
        joined.join_set,
        std::collections::HashSet::from([81u64]),
        "the reopened round owes only the flow that reopened it"
    );
    assert_eq!(
        sv_net::probe::round_outcome(profile, stale).unwrap(),
        joined,
        "the stale slot was replaced, not stamped in place"
    );

    let joiner = sv_net::watchdog::ProbeIdentity {
        id: 81,
        profile: profile.into(),
        domain: stale.into(),
        selection_rev: 9,
        ..sv_net::watchdog::ProbeIdentity::unmanaged(
            profile,
            "203.0.113.44:443".parse().unwrap(),
            None,
            0,
        )
    };
    assert!(joiner.covered_by(&joined), "the round answers the rev the joiner was dialled under");
    let stale_rev = sv_net::watchdog::ProbeIdentity { selection_rev: 3, ..joiner.clone() };
    assert!(!stale_rev.covered_by(&joined), "and not the rev the reclaimed slot remembered");
}

#[test]
fn only_begin_round_advances_the_round_token() {
    // §14.2 with Task 13's owner token: the slot always names the round that owns
    // it, and only `begin_round` — a round *starting* — moves that ownership. A
    // joiner, a reload, or a publication all leave it alone, which is what makes
    // `publish_round_outcome`'s refusal mean "a newer round owns this slot"
    // instead of "the row moved".
    let _guard = guard();
    let (profile, name) = ("round-token", "token.example");
    install_round_row(profile, &[name], 5);
    let opened = sv_net::probe::begin_round(profile, name, sv_net::probe::RoundOrigin::Normal).expect("a live row opens the round");
    assert!(opened.round_gen > 0, "a started round carries a token");

    let joined = sv_net::probe::join_round(profile, name, 41).expect("the round is there to join");
    assert_eq!(
        joined.round_gen, opened.round_gen,
        "a join joins the round that is running; it never takes the slot over"
    );
    assert_eq!(joined.base_rev, opened.base_rev, "and it never restamps it");

    // The row moves and a NEW round starts against it: that is the only thing that
    // moves ownership, and the older round's token is now behind it.
    install_round_row(profile, &[name], 7);
    let next = sv_net::probe::begin_round(profile, name, sv_net::probe::RoundOrigin::Normal).expect("a live row opens the new round");
    assert_eq!(next.base_rev, 7, "a started round stamps the live rev");
    assert!(
        next.round_gen > opened.round_gen,
        "the token is a per-domain counter, not a copy of the rev"
    );
    let joined = sv_net::probe::join_round(profile, name, 42).unwrap();
    assert_eq!(joined.round_gen, next.round_gen, "the new round owns the slot");

    // A publication is not a claim on the slot either.
    let published = sv_net::probe::publish_round_outcome(
        profile,
        name,
        sv_net::probe::Outcome::NoAlternative,
        7,
        next.token(),
    )
    .expect("the owner publishes");
    assert_eq!(published.round_gen, next.round_gen);
    assert_eq!(published.token(), next.token(), "the token is the round's identity");
}

#[test]
fn a_join_that_reopens_a_reclaimed_slot_leaves_its_round_the_owner() {
    // The Task 11 residual, now pinned. `join_round` legitimately reopens a slot
    // the reclaim pass took, at the rev the row carries **now** — that is what
    // §14.3's coverage then decides on. The round that is still measuring and was
    // opened against the older rev still owns the key, so its verdict publishes.
    // Keying the refusal on `base_rev` alone dropped it: the flow sat
    // `ProbePending` until §19.3's sweep for a verdict that existed.
    let _guard = guard();
    let profile = "round-reclaim-token";
    let name = "reclaim-token.example";
    let fillers: Vec<String> =
        (1..=sv_smart::MAX_DOMAINS).map(|i| format!("reclaim-filler-{i}.example")).collect();
    let mut names: Vec<&str> = vec![name];
    names.extend(fillers.iter().map(String::as_str));
    install_round_row(profile, &names, 3);

    let opened = sv_net::probe::begin_round(profile, name, sv_net::probe::RoundOrigin::Normal).expect("the round opens at rev 3");
    assert!(opened.join_set.is_empty(), "an unclaimed round can be reclaimed");
    std::thread::sleep(std::time::Duration::from_millis(5));
    for filler in &fillers {
        sv_net::probe::begin_round(profile, filler, sv_net::probe::RoundOrigin::Normal).expect("a live row opens the filler");
    }

    // The row moved, and the slot is gone: the flow that finally asks reopens it
    // against the live rev.
    install_round_row(profile, &names, 9);
    let reopened = sv_net::probe::join_round(profile, name, 95).expect("a live row reopens it");
    assert_eq!(reopened.base_rev, 9, "reopened at the live rev (§14.2)");
    assert_eq!(
        reopened.round_gen, opened.round_gen,
        "and still owned by the round that started"
    );

    let published = sv_net::probe::publish_round_outcome(
        profile,
        name,
        sv_net::probe::Outcome::NoAlternative,
        0,
        opened.token(),
    )
    .expect("the round that owns the key publishes");
    assert!(published.published(), "its verdict is the answer this slot owes");
    assert_eq!(published.round_gen, opened.round_gen, "the owner is unchanged");
    assert_eq!(
        published.base_rev, 9,
        "the reopen's stamp survives: coverage stays the joiner's rev"
    );
    assert!(
        published.join_set.contains(&95),
        "the flow that reopened the slot is the one the verdict answers"
    );
}

#[test]
fn a_lost_slot_is_recreated_at_the_token_and_rev_the_round_carried() {
    // A running round can lose its slot to the reclaim pass (unclaimed, oldest
    // under the cap). Its publication recreates the entry, and the entry has to
    // come back as **that** round's: the rev it measured and the token it holds.
    // Reopening at the live rev or re-issuing a token would let a verdict measured
    // against an older row answer a joiner that never asked it.
    let _guard = guard();
    let profile = "round-lost-token";
    let name = "lost-token.example";
    let fillers: Vec<String> =
        (1..=sv_smart::MAX_DOMAINS).map(|i| format!("lost-filler-{i}.example")).collect();
    let mut names: Vec<&str> = vec![name];
    names.extend(fillers.iter().map(String::as_str));
    install_round_row(profile, &names, 4);

    let opened = sv_net::probe::begin_round(profile, name, sv_net::probe::RoundOrigin::Normal).expect("the round opens at rev 4");
    std::thread::sleep(std::time::Duration::from_millis(5));
    for filler in &fillers {
        sv_net::probe::begin_round(profile, filler, sv_net::probe::RoundOrigin::Normal).expect("a live row opens the filler");
    }
    assert!(
        sv_net::probe::round_outcome(profile, name).is_none(),
        "the slot the round opened is gone"
    );

    // The row moved on to rev 11 while it was measuring, and no newer round ever
    // started for the key: the entry the publication recreates is the round's own.
    install_round_row(profile, &names, 11);
    let published = sv_net::probe::publish_round_outcome(
        profile,
        name,
        sv_net::probe::Outcome::NoAlternative,
        0,
        opened.token(),
    )
    .expect("the older round still owns its own token");
    assert_eq!(published.base_rev, 4, "measured against rev 4, stamped as rev 4");
    assert_eq!(published.round_gen, opened.round_gen, "as the round that measured it");
    assert!(
        sv_net::probe::publish_round_outcome(
            profile,
            name,
            sv_net::probe::Outcome::NoAlternative,
            0,
            opened.token(),
        )
        .is_some(),
        "the owner may publish again into its own slot"
    );
    assert!(
        sv_net::probe::publish_round_outcome(
            profile,
            name,
            sv_net::probe::Outcome::NoAlternative,
            0,
            sv_net::probe::RoundToken { gen: opened.round_gen - 1, base_rev: 4, origin: sv_net::probe::RoundOrigin::Normal },
        )
        .is_none(),
        "a round that fell behind the slot's owner cannot write it"
    );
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
        opened.token(),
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
    let owner = sv_net::probe::round_outcome(profile, name).unwrap().token();
    sv_net::probe::publish_round_outcome(
        profile,
        name,
        sv_net::probe::Outcome::NoAlternative,
        4,
        owner,
    );
    let finished = sv_net::probe::round_outcome(profile, name).unwrap();
    assert!(finished.published());

    // The next prompt starts a round in the same slot: the verdict and the receipt
    // are cleared and the joiners survive — because *this* slot is one the reclaim
    // pass may not take. The preservation is conditional (`begin_round`'s doc
    // contract): the same call runs the reclaim over the whole map first, and a
    // published answer past its TTL or an open slot nobody joined — either of which
    // is reclaimable — would be dropped here and re-opened with an empty join set.
    // Nothing was owed to those ids: the §3.1 wake settled the flows that joined the
    // published round when its verdict landed.
    install_round_row(profile, &[name], 6);
    sv_net::probe::begin_round(profile, name, sv_net::probe::RoundOrigin::Normal).expect("a live row");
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
async fn a_superseded_round_cannot_publish_into_a_newer_rounds_slot() {
    // §14.2 with §14.3/§14.4: a round that is still measuring can lose the slot it
    // opened. The scheduler starts a newer round against a reloaded row and
    // `begin_round` rewrites the slot in place at the new `base_rev`; then the old
    // round's verdict lands. Writing it into the newer round's slot would let §14.3's
    // coverage rule settle flows that joined *that* round with a measurement none of
    // them asked for, so the publication is refused instead.
    let _guard = guard();
    let (profile, name) = ("round-superseded", "superseded.example");
    install_round_row(profile, &[name], 3);
    let old = sv_net::probe::join_round(profile, name, 91).expect("opens at rev 3");
    assert_eq!(old.base_rev, 3, "the round that will be superseded");

    // The row moves, a newer round opens against it, and a second flow joins that one.
    install_round_row(profile, &[name], 9);
    sv_net::probe::begin_round(profile, name, sv_net::probe::RoundOrigin::Normal).expect("a live row opens the newer round");
    let opened = sv_net::probe::join_round(profile, name, 92).expect("a live row opens a slot");
    assert_eq!(opened.base_rev, 9, "the slot now belongs to the newer round");

    // The old round's verdict arrives: refused, and nothing about the slot moves.
    // The refusal is the **token**'s doing, not the rev's: `begin_round` moved the
    // owner, so this measurement is a superseded round's whatever its `base_rev`
    // happens to say.
    assert!(old.round_gen < opened.round_gen, "begin_round is what advanced the owner");
    assert!(
        sv_net::probe::publish_round_outcome(
            profile,
            name,
            sv_net::probe::Outcome::NoAlternative,
            3,
            old.token(),
        )
        .is_none(),
        "a superseded round no longer owns the slot"
    );
    let slot = sv_net::probe::round_outcome(profile, name).unwrap();
    assert_eq!(slot.base_rev, 9, "the refused publication did not re-stamp it");
    assert_eq!(slot.outcome, None, "the old verdict never became the answer");
    assert_eq!(slot.validated_rev, 0, "and its receipt was not recorded either");
    assert!(slot.running(), "the newer round is still the round in flight");

    // §15.2: the rev-9 intent still has nothing to take. Had the write gone through,
    // this same wait would have returned `NoAlternative` to a flow that never asked
    // the rev-3 round anything, and §14.3's `covered_by` would have handed it the
    // latch.
    let zero = std::time::Duration::ZERO;
    let intent_at = slot.at_ms.saturating_sub(1);
    assert!(
        sv_net::probe::await_round_outcome(profile, name, 9, intent_at, zero).await.is_none(),
        "a running round is not a verdict (§14.4)"
    );
    let joiner = sv_net::watchdog::ProbeIdentity {
        id: 92,
        profile: profile.into(),
        domain: name.into(),
        selection_rev: 9,
        ..sv_net::watchdog::ProbeIdentity::unmanaged(
            profile,
            "203.0.113.45:443".parse().unwrap(),
            None,
            0,
        )
    };
    // The refusal is not a wedge: the newer round still publishes into its own slot,
    // and that is the answer the rev-9 intent takes.
    let published = sv_net::probe::publish_round_outcome(
        profile,
        name,
        sv_net::probe::Outcome::NoAlternative,
        9,
        opened.token(),
    )
    .expect("the current round publishes");
    assert!(published.published(), "the slot is published at last");
    assert!(published.join_set.contains(&92), "the newer round's joiner stays covered");
    assert!(
        joiner.covered_by(&published),
        "coverage is decided on the real published slot, not a synthetic refused write"
    );
    assert_eq!(
        published.outcome,
        Some(sv_net::probe::Outcome::NoAlternative),
        "with this round's verdict, not the superseded one"
    );
    assert!(
        sv_net::probe::await_round_outcome(profile, name, 9, intent_at, zero).await.is_some(),
        "the rev-9 intent is answered by its own round"
    );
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
    let owner = sv_net::probe::join_round(profile, name, 51).unwrap().token();
    sv_net::probe::publish_round_outcome(
        profile,
        name,
        sv_net::probe::Outcome::NoAlternative,
        7,
        owner,
    );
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
    let owner = sv_net::probe::join_round(profile, name, 61).unwrap().token();
    sv_net::probe::publish_round_outcome(
        profile,
        name,
        sv_net::probe::Outcome::NoAlternative,
        5,
        owner,
    );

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
            owner,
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
    // Ids 161/162 and nothing else: `leave_rounds` sweeps every slot in the
    // process-wide map, so a shared id would prune another test's join set and
    // this count would depend on which cell ran first.
    sv_net::probe::join_round(profile, "round-leave-a.example", 161);
    sv_net::probe::join_round(profile, "round-leave-b.example", 161);
    sv_net::probe::join_round(profile, "round-leave-a.example", 162);
    assert_eq!(sv_net::probe::leave_rounds(161), 2, "the closed flow held a join in each domain");
    let a = sv_net::probe::round_outcome(profile, "round-leave-a.example").unwrap();
    assert!(a.join_set.contains(&162) && !a.join_set.contains(&161));
    assert_eq!(sv_net::probe::leave_rounds(161), 0, "a second leave is a no-op");
}

#[tokio::test]
async fn a_scheduled_round_publishes_the_rev_it_started_at() {
    let _guard = guard();
    let (profile, name) = ("round-seed", "round-seed.example");
    install_round_row(profile, &[name], 6);

    // Task 13's scheduler opens a round no flow asked about, then publishes it
    // carrying that opening stamp. A flow that arrives afterwards is asking about
    // **this** round, and §14.3's coverage and §15.2's `base_rev >= from_rev` are
    // both decided by `base_rev` — so it has to be the rev the round started at,
    // not the rev the pass happened to validate and not the row as it is now.
    let opened = sv_net::probe::begin_round(profile, name, sv_net::probe::RoundOrigin::Normal).expect("a live row opens the round");
    assert_eq!(opened.base_rev, 6, "the round starts against the live row");
    let published = sv_net::probe::publish_round_outcome(
        profile,
        name,
        sv_net::probe::Outcome::NoAlternative,
        0,
        opened.token(),
    )
    .expect("a round with no joiner still publishes");
    assert_eq!(published.base_rev, 6, "the stamp a joiner would have set");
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

/// A row as a **committed** round leaves it: state, pin and the bumped rev, with
/// the pin stamped at that same rev (§6).
fn install_pinned_row(profile: &str, name: &str, rev: u64, addr: &str) {
    let mut row = sv_smart::Domain::new(name);
    row.selection_rev = rev;
    row.next_check_ms = u64::MAX;
    row.state = sv_smart::State::Free;
    row.pin = Some(sv_smart::Pin {
        family: sv_smart::Family::V4,
        ips: vec![addr.into()],
        source: "probe".into(),
        at_ms: 1_000,
        target: String::new(),
        rev_stamp: rev,
    });
    let mut model = sv_smart::Smart::default();
    model.domains = vec![row];
    sv_net::install_routing(sv_net::RoutingUpdate::Smart {
        profile,
        smart: Arc::new(model),
    });
}

/// Publishes a round the way the scheduler does, against the row as it is live
/// right now — which is what `base_rev` and the verification both read.
fn published(
    profile: &str,
    name: &str,
    validated_rev: u64,
    outcome: sv_net::probe::Outcome,
) -> sv_net::probe::RoundOutcome {
    let opened = sv_net::probe::begin_round(profile, name, sv_net::probe::RoundOrigin::Normal).expect("a live row opens the round");
    sv_net::probe::publish_round_outcome(profile, name, outcome, validated_rev, opened.token())
        .expect("the round's own publication")
}

/// §15.4 (tests 22/43): what the failure pass closes on is not "the route moved"
/// but "the live selection **is** the one this round validated": the published
/// rev, the published route and the live row have to agree.
#[test]
fn a_round_answers_only_with_a_commit_the_live_row_still_carries() {
    let _guard = guard();
    let (profile, name) = ("pass-verify", "pass-verify.example");
    install_pinned_row(profile, name, 9, "203.0.113.50");
    let route = sv_net::route_id(name).expect("a pinned row has a route");

    let slot = published(profile, name, 9, sv_net::probe::Outcome::Alternative { route });
    assert_eq!(
        sv_net::probe::round_commit(profile, name, &slot),
        Some(9),
        "the rev the receipt published, and nothing else about the row moved"
    );
    // A pin installed after the validated rev: the rev moved **and** the address
    // did (test 19's third pin).
    install_pinned_row(profile, name, 10, "203.0.113.51");
    assert_eq!(
        sv_net::probe::round_commit(profile, name, &slot),
        None,
        "the row the round validated is no longer the live one"
    );

    // The same rev, a different address: the route identity moved on its own.
    install_pinned_row(profile, name, 9, "203.0.113.52");
    assert_eq!(
        sv_net::probe::round_commit(profile, name, &slot),
        None,
        "a third pin after the validated rev is not this round's alternative"
    );

    // A pin cleared at the same rev: pin_fp 0, so the route the round named is gone.
    install_round_row(profile, &[name], 9);
    assert_eq!(sv_net::probe::round_commit(profile, name, &slot), None, "the pin was withdrawn");

    // A name this profile stopped managing has no configured row to verify at all.
    install_round_row(profile, &["pass-verify-gone.example"], 9);
    assert_eq!(sv_net::probe::round_commit(profile, name, &slot), None, "no live row");
    assert_eq!(
        sv_net::probe::round_commit("pass-verify-other", name, &slot),
        None,
        "and another profile never sees this answer"
    );
}

/// The tunnel answer verifies the same way, against the tunnel route: state
/// `Tunnel`, no pin, the receipt's rev.
#[test]
fn a_tunnel_answer_verifies_against_the_published_tunnel_route() {
    let _guard = guard();
    let (profile, name) = ("pass-tunnel", "pass-tunnel.example");
    let mut row = sv_smart::Domain::new(name);
    row.selection_rev = 12;
    row.next_check_ms = u64::MAX;
    row.state = sv_smart::State::Tunnel;
    let mut model = sv_smart::Smart::default();
    model.domains = vec![row];
    sv_net::install_routing(sv_net::RoutingUpdate::Smart { profile, smart: Arc::new(model) });
    let route = sv_net::route_id(name).expect("a stage-three row has a route");

    let slot = published(profile, name, 12, sv_net::probe::Outcome::Tunnel {
        group: 3,
        node: "hk".into(),
        route,
    });
    assert_eq!(sv_net::probe::round_commit(profile, name, &slot), Some(12));

    // A round that finished with nothing usable has no rev to close on, and a
    // route-named outcome with no §7 receipt is not a promise (§7, test 13).
    let empty = published(profile, name, 0, sv_net::probe::Outcome::NoAlternative);
    assert_eq!(sv_net::probe::round_commit(profile, name, &empty), None);
    // An inconclusive round finished with a receipt but no commit candidate: the
    // rev is real, yet §15.4 closes on nothing (§3.1).
    let inconclusive = published(profile, name, 12, sv_net::probe::Outcome::Inconclusive);
    assert_eq!(
        sv_net::probe::round_commit(profile, name, &inconclusive),
        None,
        "an Inconclusive verdict has no commit whatever the receipt says"
    );
    let unreceipted = sv_net::probe::RoundOutcome {
        validated_rev: 0,
        ..slot.clone()
    };
    assert_eq!(
        sv_net::probe::round_commit(profile, name, &unreceipted),
        None,
        "no receipt, no close, whatever the published route says"
    );
}
