//! The one routing snapshot: the policy pipeline and the smart model, swapped
//! together.
//!
//! A flow and a probe round each read this module **once**, so the rules and the
//! model they act on are always the pair that was installed together. There is
//! no second place where a profile name or a policy lives: the profile the
//! engine owns is a field of this snapshot, and the probe's persistence path
//! reads it from here.
//!
//! Every install bumps `epoch`. A probe round captures the snapshot at round
//! start and carries its `profile` + `epoch` into [`crate::probe`]'s apply step;
//! a round whose identity has moved can no longer commit, which is what keeps a
//! slow round for group A from rewriting group B after an activation.

use std::path::Path;
use std::sync::{Arc, OnceLock, RwLock};
use sv_rules::pipeline::Pipeline;
use sv_smart::Smart;

/// The live routing decision: both halves plus the identity that binds them.
/// Only [`install_routing`] and [`update_smart`] ever publish one, so a snapshot
/// is always a pair that was decided together.
#[derive(Debug)]
pub struct RoutingSnapshot {
    /// Bumped by every install. A probe round is bound to the epoch it captured;
    /// the value a caller puts here is ignored, [`install_routing`] assigns it.
    pub epoch: u64,
    /// The policy group whose profile is installed, trimmed. Empty means the
    /// engine owns **no** profile: a blank name is not a profile, and a writer
    /// that acted on one would produce a store this build refuses to read back.
    pub profile: String,
    pub smart: Arc<Smart>,
    pub pipeline: Arc<Pipeline>,
}

/// One routing change, named by the half that moved. The half it does not name is
/// read **inside the slot write lock**, so two installs that overlap can never
/// silently revert each other: whoever writes last still carries the other
/// half's newest value.
#[derive(Debug)]
pub enum RoutingUpdate<'a> {
    /// Installs this model and the policy group it came from; the running
    /// pipeline stays. `profile` is trimmed — empty means the engine owns no
    /// profile, and a blank name carries no hysteresis and no persistence slot.
    Smart { profile: &'a str, smart: Arc<Smart> },
    /// Installs this policy pipeline; the profile, the model, its pending votes
    /// and its failure counters stay exactly as they were.
    Pipeline(Arc<Pipeline>),
    /// One confirmed activation: the profile and the pipeline move in the **same**
    /// write, so no reader can catch the new profile under the group it is
    /// replacing, or the new rules under the old profile. One epoch bump, one
    /// hysteresis carry, one prune.
    Activate {
        profile: &'a str,
        smart: Arc<Smart>,
        pipeline: Arc<Pipeline>,
    },
}

static CURRENT: OnceLock<RwLock<Arc<RoutingSnapshot>>> = OnceLock::new();

fn slot() -> &'static RwLock<Arc<RoutingSnapshot>> {
    CURRENT.get_or_init(|| {
        let seeded = sv_rules::policy::Policy::seeded()
            .active_pipeline()
            .cloned()
            .expect("seeded policy always has a group");
        RwLock::new(Arc::new(RoutingSnapshot {
            epoch: 0,
            profile: String::new(),
            smart: Arc::new(Smart::default()),
            pipeline: Arc::new(seeded),
        }))
    })
}

/// The live routing. Callers keep the `Arc` for the life of one flow or one
/// probe round; the snapshot itself is never cloned.
pub fn routing_snapshot() -> Arc<RoutingSnapshot> {
    Arc::clone(&slot().read().unwrap_or_else(|e| e.into_inner()))
}

/// Applies one routing change in a single write and returns the new epoch.
///
/// The half the update does not name is read under the same write lock, so an
/// install can never publish a snapshot that quietly reverts a concurrent one.
/// The model half is only re-prepared when it actually moved (a different
/// `Arc`): [`crate::smart`] carries the two-vote hysteresis **within one
/// profile** and prunes the passive failure counters to the domains the new
/// profile manages. A pipeline swap therefore leaves the model, its pending
/// votes and its counters exactly as they were.
///
/// The prune runs **after** the new snapshot is live. [`crate::smart::observe`]
/// reads this slot while it holds the counter lock, so once the swap is published
/// an in-flight flow either sees the new model and never records a domain the new
/// profile does not manage, or recorded it under the old one and is then pruned
/// by this call — the two sides serialize on the counter lock. Pruning before the
/// write left the third ordering open: insert after the retain, against a model
/// that was already gone.
pub fn install_routing(update: RoutingUpdate<'_>) -> u64 {
    let mut guard = slot().write().unwrap_or_else(|e| e.into_inner());
    let epoch = guard.epoch + 1;
    let (profile, smart, pipeline, moved) = match update {
        RoutingUpdate::Pipeline(pipeline) => (
            guard.profile.clone(),
            Arc::clone(&guard.smart),
            pipeline,
            false,
        ),
        RoutingUpdate::Smart { profile, smart } => {
            let (profile, smart, moved) = prepare_profile(&guard, profile, smart);
            (profile, smart, Arc::clone(&guard.pipeline), moved)
        }
        RoutingUpdate::Activate {
            profile,
            smart,
            pipeline,
        } => {
            let (profile, smart, moved) = prepare_profile(&guard, profile, smart);
            (profile, smart, pipeline, moved)
        }
    };
    let live = Arc::new(RoutingSnapshot { epoch, profile, smart, pipeline });
    *guard = Arc::clone(&live);
    drop(guard);
    if moved {
        crate::smart::prune_to(&live.smart);
    }
    epoch
}

/// Like [`update_smart`], but runs `mutate` under the slot write lock and
/// only replaces the snapshot when `mutate` reports a change. Returns `None`
/// when `expected` is already stale (CAS failure), `Some(result)` otherwise.
/// Used by the quarantine path so the bad-address insertion and the pin
/// withdrawal happen atomically against a probe commit that holds the same
/// write lock.
pub(crate) fn update_smart_if<R>(
    expected: &Arc<Smart>,
    mutate: impl FnOnce(&mut Smart) -> (bool, R),
) -> Option<R> {
    let mut guard = slot().write().unwrap_or_else(|e| e.into_inner());
    if !Arc::ptr_eq(&guard.smart, expected) {
        return None;
    }
    let mut next = (*guard.smart).clone();
    let (changed, result) = mutate(&mut next);
    if changed {
        let epoch = guard.epoch;
        let profile = guard.profile.clone();
        let pipeline = Arc::clone(&guard.pipeline);
        *guard = Arc::new(RoutingSnapshot {
            epoch,
            profile,
            smart: Arc::new(next),
            pipeline,
        });
    }
    Some(result)
}

/// Invalidate probes already in flight without replacing the smart snapshot.
/// The model is unchanged; only the routing epoch moves, so `update_live` drops
/// a result measured against the previous configuration. A save from the
/// control plane uses this before the watcher reloads the file.
pub fn invalidate_probes() -> u64 {
    let mut guard = slot().write().unwrap_or_else(|e| e.into_inner());
    let epoch = guard.epoch.saturating_add(1);
    let next = Arc::new(RoutingSnapshot {
        epoch,
        profile: guard.profile.clone(),
        smart: Arc::clone(&guard.smart),
        pipeline: Arc::clone(&guard.pipeline),
    });
    *guard = next;
    epoch
}

/// The model half of an install, run under the slot write lock: the profile name
/// is trimmed, and the two-vote hysteresis is carried across the change unless
/// the very same model is being re-installed under the very same name.
fn prepare_profile(
    live: &Arc<RoutingSnapshot>,
    profile: &str,
    smart: Arc<Smart>,
) -> (String, Arc<Smart>, bool) {
    let profile = profile.trim().to_string();
    let same = Arc::ptr_eq(&live.smart, &smart) && live.profile == profile;
    let smart = if same {
        smart
    } else {
        crate::smart::carry_hysteresis(&live.smart, &live.profile, &profile, smart)
    };
    (profile, smart, !same)
}

/// One confirmed activation of a policy group: the pair swap, plus the hosts
/// work that has to happen around it, in the order that leaves no interval
/// where the new group's rules run against the old group's domains.
///
/// The caller holds `sv_model::config_lock::with_config_lock` across the whole
/// call — the lock is not reentrant, so this function never takes it — and has
/// already written the new `active:` line. `profile_file` is the store as read
/// inside that same lock, and `smart_path` comes from the caller because the
/// store is the host's file, not this crate's.
///
/// Everything before the swap is a refusal: an unusable target profile returns
/// `Err` and leaves the live pair, the epoch and the files exactly as they were,
/// which is what lets the caller restore `active:` and answer 400. After the
/// swap the new group is live: a hosts failure is logged and left to the
/// existing retry schedule, never rolled back.
pub fn activate(
    pipeline: Pipeline,
    profile_file: &sv_smart::SmartFile,
    group: &str,
    smart_path: &Path,
) -> Result<u64, String> {
    let group = group.trim();
    if group.is_empty() {
        return Err("no group to activate".to_string());
    }
    // A group with no slot is smart routing off for that group — the same empty
    // profile the card shows. A slot that does not validate is the user's to
    // fix: installing it would publish a model the probe's writer refuses to
    // read back.
    let smart = match profile_file.profile_smart(group) {
        Ok(smart) => Arc::new(smart),
        Err(sv_smart::LoadError::Group(_)) => Arc::new(sv_smart::Smart::default()),
        Err(e) => {
            return Err(format!(
                "profile {group:?} in {} is unusable ({e})",
                smart_path.display()
            ))
        }
    };
    let entries = smart.domains.len();
    // Profile and pipeline in one write, one epoch: there is no instant between
    // them for a flow to decide with the new group's rules against the old
    // group's domains, or the other way around.
    let epoch = install_routing(RoutingUpdate::Activate {
        profile: group,
        smart: Arc::clone(&smart),
        pipeline: Arc::new(pipeline),
    });
    // The managed hosts block follows the new profile now, not on the next probe
    // round: the replaced group's records have to be gone with its routing.
    crate::hosts_sync::sync_now();
    tracing::info!(
        "activate: profile {group:?} live with {entries} domain(s) (epoch {epoch})"
    );
    Ok(epoch)
}

/// Compare-and-swap on the model half of the live routing, used by the probe
/// scheduler so two concurrent samples cannot lose each other's display fields
/// and a sample computed against an older model cannot overwrite a user reload.
///
/// `mutate` runs under the slot write lock only while the current model is still
/// `expected`; on `false` the caller should re-read and retry. The epoch does
/// **not** move: refreshing a row of the profile the engine already owns is not
/// a routing change, and the round that measured it stays current.
pub fn update_smart(expected: &Arc<Smart>, mutate: impl FnOnce(&mut Smart)) -> bool {
    let mut guard = slot().write().unwrap_or_else(|e| e.into_inner());
    if !Arc::ptr_eq(&guard.smart, expected) {
        return false;
    }
    let mut next = (*guard.smart).clone();
    mutate(&mut next);
    let epoch = guard.epoch;
    let profile = guard.profile.clone();
    let pipeline = Arc::clone(&guard.pipeline);
    *guard = Arc::new(RoutingSnapshot {
        epoch,
        profile,
        smart: Arc::new(next),
        pipeline,
    });
    true
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;
    use crate::probe::{update_live, ProbeFamily, ProbeSpec};
    use crate::smart::{Observation, Outcome};
    use sv_smart::{Domain, Method, Sample, State, TunnelSample};

    /// Installs and excludes the probe/smart tests: they share the process-wide
    /// snapshot, the failure counter and the prompt set.
    fn lock() -> (
        std::sync::MutexGuard<'static, ()>,
        std::sync::MutexGuard<'static, ()>,
    ) {
        let prompt = crate::probe::PROMPT_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let smart = crate::smart::TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        (prompt, smart)
    }

    fn model(domains: &[&str]) -> Arc<Smart> {
        let mut model = Smart::default();
        model.domains = domains
            .iter()
            .map(|name| {
                let mut entry = Domain::new(*name);
                // The automatic-vote tests must be able to reach the tunnel;
                // a row with both families selected exercises the full table.
                entry.exits = Some(sv_smart::Exits::new(
                    vec![sv_smart::Family::V4, sv_smart::Family::V6],
                    true,
                ));
                entry
            })
            .collect();
        Arc::new(model)
    }

    /// Installs a profile model; the epoch is the slot's business, not the
    /// caller's.
    fn install(profile: &str, domains: &[&str]) -> u64 {
        install_routing(RoutingUpdate::Smart { profile, smart: model(domains) })
    }

    fn pipeline() -> Arc<Pipeline> {
        Arc::new(
            sv_rules::policy::Policy::seeded()
                .active_pipeline()
                .cloned()
                .unwrap(),
        )
    }

    /// A round captured from the live routing, exactly as the scheduler fills it.
    fn spec_for(domain: &str) -> ProbeSpec {
        let routing = routing_snapshot();
        let entry = routing
            .smart
            .domains
            .iter()
            .find(|entry| entry.domain == domain);
        ProbeSpec {
            domain: domain.to_string(),
            method: Method::Tls,
            request: String::new(),
            auto_http: false,
            target: crate::probe::target_of(domain, "", Method::Tls),
            resolvers: Vec::new(),
            slow_ms: 800,
            generation: entry.map(|entry| entry.generation).unwrap_or(0),
            profile: routing.profile.clone(),
            epoch: routing.epoch,
            families: entry
                .map(|entry| entry.exit_set().families)
                .unwrap_or_else(|| vec![sv_smart::Family::V4, sv_smart::Family::V6]),
            tunnel: false,
        }
    }

    fn ok_probes() -> (ProbeFamily, ProbeFamily) {
        let family = ProbeFamily {
            sample: Sample::Fast,
            addr: Some("203.0.113.9".into()),
            method_ms: Some(9),
            tcp_ms: Some(9),
            ok: true,
        };
        (family.clone(), family)
    }

    fn failed_probes() -> (ProbeFamily, ProbeFamily) {
        let family = ProbeFamily {
            sample: Sample::Failed,
            addr: Some("203.0.113.9".into()),
            method_ms: None,
            tcp_ms: Some(900),
            ok: false,
        };
        (family.clone(), family)
    }

    #[test]
    fn a_round_from_the_old_snapshot_cannot_move_the_new_profile() {
        let _lock = lock();
        install("A", &["example.com"]);
        let old = spec_for("example.com");
        install("B", &["example.com"]);
        assert!(
            update_live(&old, Sample::Fast, Sample::Fast, TunnelSample::NotMeasured, ok_probes(), 10, 0).is_none(),
            "a round for profile A must not touch profile B, same domain or not"
        );
        install("", &[]);
    }

    #[test]
    fn a_round_for_the_same_profile_stays_current_across_its_own_epoch() {
        let _lock = lock();
        install("A", &["epoch-current.example"]);
        let spec = spec_for("epoch-current.example");
        assert!(
            update_live(&spec, Sample::Fast, Sample::Fast, TunnelSample::NotMeasured, ok_probes(), 10, 0).is_some(),
            "a pin refresh is a change worth committing"
        );
        // The probe updated its own row: the epoch it captured is still live.
        assert_eq!(routing_snapshot().epoch, spec.epoch);
        let epoch = install_routing(RoutingUpdate::Pipeline(pipeline()));
        assert!(epoch > spec.epoch);
        assert!(
            update_live(&spec, Sample::Fast, Sample::Fast, TunnelSample::NotMeasured, ok_probes(), 20, 0).is_none(),
            "any routing swap makes an in-flight round stale"
        );
        install("", &[]);
    }

    /// §3.3 with §16: the same failed direct pair, and the tunnel was never
    /// measured, measured broken, or measured untrustworthily. Nothing moves — no
    /// state, so no selection rev, so no receipt, so no flow is told its route
    /// changed and nothing is closed. This is the guard the old fall-through
    /// lacked: a direct failure alone used to be enough to land a row on stage three
    /// and then reset the flow onto a node that was broken too.
    #[test]
    fn an_unvalidated_tunnel_cannot_move_a_row_to_stage_three() {
        let _lock = lock();
        let name = "unvalidated-tunnel.example";
        install("A", &[name]);
        for sample in [
            TunnelSample::NotMeasured,
            TunnelSample::Failed,
            TunnelSample::Inconclusive,
        ] {
            assert_eq!(
                update_live(
                    &spec_for(name),
                    Sample::Failed,
                    Sample::Failed,
                    sample,
                    failed_probes(),
                    1_000,
                    0,
                )
                .map(|entry| entry.state),
                None,
                "{sample:?} is not a measured tunnel"
            );
        }
        install("", &[]);
    }

    #[test]
    fn one_automatic_vote_moves_each_profile_independently() {
        let _lock = lock();
        let name = "carry.example";

        install("A", &[name]);
        let first = spec_for(name);
        assert_eq!(
            // §3.3: the move to stage three needs the tunnel measured in the same
            // round, so this is a failed direct pair **and** a validated tunnel.
            update_live(&first, Sample::Failed, Sample::Failed, TunnelSample::Validated, failed_probes(), 1_000, 0)
                .map(|entry| entry.state),
            Some(State::Tunnel),
            "one failed probe moves directly to the tunnel"
        );
        assert_eq!(
            update_live(&spec_for(name), Sample::Fast, Sample::Fast, TunnelSample::NotMeasured, ok_probes(), 2_000, 0)
                .map(|entry| entry.state),
            Some(State::Free),
            "one successful probe moves back to direct"
        );

        // Another profile starts from its own state, not A's.
        install("B", &[name]);
        assert_eq!(routing_snapshot().profile, "B");
        assert_eq!(
            update_live(&spec_for(name), Sample::Failed, Sample::Failed, TunnelSample::Validated, failed_probes(), 3_000, 0)
                .map(|entry| entry.state),
            Some(State::Tunnel)
        );
        install("", &[]);
    }

    /// The swap has to be live **before** the failure counter is pruned:
    /// `observe` reads the slot while it holds the counter lock, so publishing
    /// first is what makes an in-flight flow's insert serialize behind the
    /// retain. Holding the counter lock here forces that ordering open — if the
    /// prune ran first, it would block here and the profile would still be the
    /// old one.
    #[test]
    fn the_new_profile_is_live_before_the_failure_counter_is_pruned() {
        let _lock = lock();
        let name = "prune-order.example";
        install("A", &[name]);
        let sample = Observation {
            dial_ms: 10,
            total_ms: 20,
            bytes_in: 0,
            bytes_out: 10,
            outcome: Outcome::ZeroByte,
        };
        assert!(
            !crate::smart::observe(name, 1_000, sample),
            "one failure is not a streak, but it opens the counter"
        );
        assert_eq!(crate::smart::fail_streak(name).map(|s| s.fails), Some(1));

        let streaks = crate::smart::lock_streaks();
        let handle = std::thread::spawn(|| install("B", &[]));
        // The install thread reaches its prune only by way of the publish, and
        // the prune blocks on the counter lock held here. So the new profile has
        // to become visible while the install has not returned; if the retain ran
        // before the write, that thread would still be blocked and the profile
        // would still be A.
        let mut live = routing_snapshot();
        for _ in 0..500 {
            if live.profile == "B" {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(1));
            live = routing_snapshot();
        }
        assert_eq!(
            live.profile, "B",
            "the swap is published while its prune is still waiting for the counter lock"
        );
        let epoch = live.epoch;
        drop(streaks);
        assert_eq!(handle.join().unwrap(), epoch, "the install finished after the publish");
        assert_eq!(
            crate::smart::fail_streak(name),
            None,
            "a domain the new profile does not manage loses its counter on reload"
        );
        install("", &[]);
    }

    /// The carried half has to be read under the write lock. Two threads swap the
    /// policy pipeline non-stop while this test reloads a profile model over and
    /// over — the re-prepare (carry + prune) is exactly the window a concurrent
    /// swap used to slip into, because the old shape read the carried half before
    /// it and wrote after it. Whatever a publish leaves live must be what that
    /// publish installed.
    #[test]
    fn a_concurrent_pipeline_swap_never_reverts_the_installed_model() {
        let _lock = lock();
        let pipeline = pipeline();
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let writers: Vec<_> = (0..2)
            .map(|_| {
                let pipeline = Arc::clone(&pipeline);
                let stop = Arc::clone(&stop);
                std::thread::spawn(move || {
                    while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                        install_routing(RoutingUpdate::Pipeline(Arc::clone(&pipeline)));
                    }
                })
            })
            .collect();

        for phase in 0..200u64 {
            let marker = format!("phase-{phase}");
            let mut model = Smart::default();
            model.resolvers = vec![marker.clone()];
            model.domains =
                (0..64).map(|i| Domain::new(format!("overlap-{i}.example"))).collect();
            install_routing(RoutingUpdate::Smart { profile: "A", smart: Arc::new(model) });
            let live = routing_snapshot();
            assert_eq!(
                live.smart.resolvers, vec![marker],
                "phase {phase}: a concurrent pipeline swap published the model it had read earlier"
            );
            assert_eq!(
                live.profile, "A",
                "phase {phase}: the profile vanished under a pipeline swap"
            );
        }

        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        for handle in writers {
            handle.join().unwrap();
        }
        install("", &[]);
    }

    /// A store with one profile per group, the shape activation reads.
    const TWO_PROFILES: &str = r#"{"version":2,"profiles":[
        {"group":"A","resolvers":[],"domains":[{"domain":"a.example.com"}]},
        {"group":"B","resolvers":[],"domains":[{"domain":"b.example.com"}]}
    ]}"#;

    /// Activation runs the hosts sync, whose writer, counters and stored outcome
    /// are process-wide. These tests take the hosts test lock and answer the
    /// writer themselves, so neither the real hosts file nor the hosts tests'
    /// state is touched.
    fn hosts_seam() -> std::sync::MutexGuard<'static, ()> {
        let guard = crate::hosts_sync::TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        crate::hosts_sync::set_writer(|_| crate::hosts_file::Outcome::default());
        guard
    }

    fn activate_dir(tag: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("sv-activate-{}-{tag}", std::process::id()));
        std::fs::remove_dir_all(&dir).ok();
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// A pipeline that is not the seeded one, so a swap of the policy half is
    /// visible in the live snapshot.
    fn marked_pipeline() -> sv_rules::pipeline::Pipeline {
        let mut p = (*pipeline()).clone();
        p.decide.name = "激活".into();
        p
    }

    #[test]
    fn activating_b_moves_both_halves_in_one_epoch() {
        let _lock = lock();
        let _hosts = hosts_seam();
        let dir = activate_dir("round-trip");
        let store = dir.join("smart.json");
        std::fs::write(&store, TWO_PROFILES).unwrap();
        let file = sv_smart::SmartFile::from_json(TWO_PROFILES).expect("a v2 store");

        // Startup state: group A is live.
        install("A", &["a.example.com"]);
        let epoch_before = routing_snapshot().epoch;

        let epoch = activate(marked_pipeline(), &file, "B", &store).expect("B activates");
        let live = routing_snapshot();
        assert_eq!(live.epoch, epoch, "the returned epoch is the live one");
        assert_eq!(
            epoch,
            epoch_before + 1,
            "one activation is one epoch bump, not one per half"
        );
        assert_eq!(live.profile, "B", "the profile half moved");
        assert_eq!(live.pipeline.decide.name, "激活", "the policy half moved with it");
        assert_eq!(
            live.smart
                .domains
                .iter()
                .map(|entry| entry.domain.as_str())
                .collect::<Vec<_>>(),
            vec!["b.example.com"],
            "the live model is B's, not A's"
        );
        assert!(
            !dir.join("smart-baseline.json").exists(),
            "an activation writes no legacy curve file"
        );

        // And back to A: the same single write moves both halves again.
        activate(marked_pipeline(), &file, "A", &store).expect("A activates");
        let back = routing_snapshot();
        assert_eq!(back.profile, "A");
        assert_eq!(
            back.smart
                .domains
                .iter()
                .map(|entry| entry.domain.as_str())
                .collect::<Vec<_>>(),
            vec!["a.example.com"],
            "A's domains came back with the profile"
        );

        install("", &[]);
        std::fs::remove_dir_all(&dir).ok();
    }

    /// The pair moves as one write: a reader that samples the live slot while an
    /// activation runs never catches the new profile under the group it replaces,
    /// nor the new rules under the old profile, and the epoch moves once.
    #[test]
    fn a_reader_never_catches_a_half_swapped_pair() {
        let _lock = lock();
        let _hosts = hosts_seam();
        let dir = activate_dir("pair");
        let store = dir.join("smart.json");
        std::fs::write(&store, TWO_PROFILES).unwrap();
        let file = sv_smart::SmartFile::from_json(TWO_PROFILES).expect("a v2 store");
        install("A", &["a.example.com"]);
        let epoch_before = routing_snapshot().epoch;

        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let samples = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let mixed = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let (started_tx, started_rx) = std::sync::mpsc::channel();
        let (go_tx, go_rx) = std::sync::mpsc::channel();
        let reader = {
            let (stop, samples, mixed) = (
                Arc::clone(&stop),
                Arc::clone(&samples),
                Arc::clone(&mixed),
            );
            std::thread::spawn(move || {
                // Let the test place the reader on the CPU before activation
                // starts, so a fast activation cannot finish with zero samples.
                started_tx.send(()).unwrap();
                go_rx.recv().unwrap();
                while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                    let live = routing_snapshot();
                    samples.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    // The activated pipeline is the only one named 激活, so the
                    // name says which policy half is live; the profile name says
                    // the other. A matched pair agrees.
                    let activated = live.pipeline.decide.name == "激活";
                    if (live.profile == "B") != activated {
                        mixed.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    }
                }
            })
        };
        started_rx.recv().unwrap();
        go_tx.send(()).unwrap();
        while samples.load(std::sync::atomic::Ordering::Relaxed) == 0 {
            std::thread::yield_now();
        }
        let before_activation = samples.load(std::sync::atomic::Ordering::Relaxed);
        let epoch = activate(marked_pipeline(), &file, "B", &store)
            .expect("B activates while the reader samples");
        while samples.load(std::sync::atomic::Ordering::Relaxed) <= before_activation {
            std::thread::yield_now();
        }
        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        reader.join().unwrap();

        assert_eq!(epoch, epoch_before + 1, "one activation, one bump");
        assert!(
            samples.load(std::sync::atomic::Ordering::Relaxed) > 0,
            "the reader must have sampled the slot during the activation"
        );
        assert_eq!(
            mixed.load(std::sync::atomic::Ordering::Relaxed),
            0,
            "no sample may hold half of the swap"
        );
        install("", &[]);
        std::fs::remove_dir_all(&dir).ok();
    }

    /// A target whose stored profile does not validate is refused **before**
    /// anything moves: the live pair, the epoch and the legacy curve file all
    /// stay as they were, which is what lets the caller restore `active:` and
    /// answer 400.
    #[test]
    fn an_unusable_target_profile_refuses_the_activation_and_leaves_the_pair_alone() {
        let _lock = lock();
        let _hosts = hosts_seam();
        let dir = activate_dir("refuse");
        let store = dir.join("smart.json");
        std::fs::write(
            &store,
            r#"{"version":2,"profiles":[
                {"group":"A","domains":[{"domain":"a.example.com"}]},
                {"group":"B","domains":[{"domain":"localhost"}]}
            ]}"#,
        )
        .unwrap();
        let file = sv_smart::SmartFile::from_json(&std::fs::read_to_string(&store).unwrap())
            .expect("the store itself reads");
        install("A", &["a.example.com"]);
        let epoch = routing_snapshot().epoch;

        let err = activate(marked_pipeline(), &file, "B", &store)
            .expect_err("a broken profile must not become live");
        assert!(err.contains("B"), "the refusal names the group: {err}");
        let live = routing_snapshot();
        assert_eq!(live.profile, "A", "the refusal leaves the live group alone");
        assert_eq!(live.epoch, epoch, "a refusal is not an install");
        assert!(
            !dir.join("smart-baseline.json").exists(),
            "a refusal writes no legacy curve file"
        );

        install("", &[]);
        std::fs::remove_dir_all(&dir).ok();
    }
}
