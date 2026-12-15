# Superseded-flow reaper: also close pooled flows in CLOSE_WAIT

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** make the superseded-flow reaper close a pooled flow whose upstream socket is in `CLOSE_WAIT` (peer sent FIN, this side never closed), instead of skipping it forever because `established()` is false.

**Architecture:** the per-flow tick already samples the upstream socket's `TcpSample` every second; today it writes only a boolean (`state == 4`). Change the liveness mirror on `FlowControl` to record the raw TCP state, add `tcp_reapable(state)` = ESTABLISHED or CLOSE_WAIT (platform constants in `tcpinfo.rs`), and switch the reaper's step-3 condition from `established()` to `reapable()`. Shared code, no platform gate on the watchdog change.

**Tech Stack:** Rust workspace, `crates/sv-net` (`tcpinfo.rs`, `watchdog.rs`).

**Spec:** `docs/STATUS.md` (§10.3 superseded-flow pool and reaper, §19.3 residency sweep). Evidence of the defect on the live 0.4.13 engine (2026-12-15): `/api/smart` diagnostics `superseded_pool: {entries: 4, oldest_silence_ms: 577766}` with `deferred_by_cap: 0`, and `/api/connections` rows `avatars.githubusercontent.com [2606:50c0:8001::154]:443 state=CloseWait flow_state=open reset_reason=no-response`. `reap_superseded` requires `control.established()` (`state == 4`); `CLOSE_WAIT` is 5 on Darwin and 7 on Windows, so those flows are skipped on every scan; `sweep_latched` also skips pooled flows, so they stay open forever and the client never reconnects to the new pin.

## Global Constraints

- Shared code only: both `windows` and `target_os = "macos"` compile this module. Never gate the watchdog change with `cfg(target_os = "macos")`. The only state numbers the two enums share are `ESTABLISHED = 4` and `CLOSED = 0`; `CLOSE_WAIT` (Darwin 5, Windows 7) and `FIN_WAIT_1` (Darwin 6, Windows 5) live behind `#[cfg]` constants in `tcpinfo.rs` and are never spelled as literals elsewhere.
- Only `ESTABLISHED` and `CLOSE_WAIT` are reapable. `FIN_WAIT_*`, `CLOSED`, `TIME_WAIT`, … keep their current "left to the copy loop" behaviour (the existing `the_liveness_test_is_the_tcp_state_and_not_the_rtt` contract).
- Do not change the 20 s grace clock (`SUPERSEDED_GRACE_MS`), the 32-flow cap (`RESET_CAP`), the payload-silence rule, or the reset-gate ladder.
- `established()` keeps its meaning (`state == 4`) because the blame path and `tcp_established` tests name it.
- Repo is not rustfmt-clean: never run `cargo fmt --all`.
- Git identity is empty: commit with `git -c user.name=lilei -c user.email= -q -F <msgfile>`.
- Branch: `feat/macos-port`, base `69ceb5b` (already synced with `origin/master`).

## Review Focus

- A pooled flow whose socket reports `FIN_WAIT_1` (or `CLOSED`, or any other state) must NOT be closed by the reaper; it stays pooled until the registry forgets it.
- An unreadable TCP_INFO (`sample()` returns `Err`) must keep the previous state — the flow must stay closable; the mirror must not fall back to 0.
- A freshly registered `FlowControl` (no sample yet) must stay liveness-true (`established()` and `reapable()` both true), as today.
- Windows' non-ESTABLISHED numbering differs from Darwin's (`CLOSE_WAIT` 7 vs 5, `FIN_WAIT_1` 5 vs 6): the rule may only test against 0 and 4 or the gated constants, never a literal 5/6/7 in the predicate.
- A pooled flow that carries application payload keeps being deferred even when its socket is in `CLOSE_WAIT` (the silence clock rule outranks the state rule).

---

### Task 1: Platform constants and `tcp_reapable(state)`

**Files:**
- Modify: `crates/sv-net/src/tcpinfo.rs`
- Test: `crates/sv-net/src/tcpinfo.rs` (its existing `#[cfg(test)] mod tests`)

**Interfaces:**
- Consumes: nothing.
- Produces:
  - `pub const TCPSTATE_CLOSE_WAIT: u32` (macOS 5, Windows 7, other `u32::MAX`)
  - `pub const TCPSTATE_FIN_WAIT_1: u32` (macOS 6, Windows 5, other `u32::MAX - 1`)
  - `pub fn tcp_reapable(state: u32) -> bool` — `state == 4 || state == TCPSTATE_CLOSE_WAIT`.

- [ ] **Step 1: Write the failing test** — done (`reapable_is_established_or_close_wait`):

```rust
    #[test]
    fn reapable_is_established_or_close_wait() {
        assert!(tcp_reapable(4), "ESTABLISHED is always reapable");
        assert!(tcp_reapable(TCPSTATE_CLOSE_WAIT), "the peer-closed state is the defect's shape");
        assert!(!tcp_reapable(0), "CLOSED has no socket to close");
        assert!(
            !tcp_reapable(TCPSTATE_FIN_WAIT_1),
            "a half-closed-by-us socket is left to its own copy loop",
        );
        assert!(!tcp_reapable(1) && !tcp_reapable(10), "other states are not reapable");
    }
```

- [ ] **Step 2: Verify it fails** — run `cargo test -p sv-net tcpinfo::tests::reapable_is_established_or_close_wait`; fails to compile until Step 3.
- [ ] **Step 3: Implement** the two `#[cfg]`-gated constants and `tcp_reapable` in `crates/sv-net/src/tcpinfo.rs` right after `tcp_established`. (Values verified against Darwin `tcp_fsm.h` and Windows `WinSock` `TCPSTATE_*` in windows-sys.)
- [ ] **Step 4: Verify it passes** — `cargo test -p sv-net tcpinfo` → 7 passed.
- [ ] **Step 5: Commit** — `git add crates/sv-net/src/tcpinfo.rs`; commit "net: tcp_reapable(state) — ESTABLISHED or CLOSE_WAIT, with per-platform state constants".

---

### Task 2: FlowControl mirrors the raw TCP state; reaper closes CLOSE_WAIT

**Files:**
- Modify: `crates/sv-net/src/watchdog.rs`
- Test: `crates/sv-net/src/watchdog.rs` (existing `mod shared` tests)

**Interfaces:**
- Consumes: `crate::tcpinfo::{tcp_reapable, TCPSTATE_CLOSE_WAIT, TCPSTATE_FIN_WAIT_1}`.
- Produces on `FlowControl`:
  - `pub fn note_tcp_state(&self, state: u32)`
  - `pub fn tcp_state(&self) -> u32`
  - `pub fn reapable(&self) -> bool`
  - `established()` still means "last state == 4"; `note_established(bool)` kept for old tests (writes 4 / `TCPSTATE_FIN_WAIT_1`).

- [ ] **Step 1: Tests** (added):
  - `reapable_is_established_or_close_wait_only`: fresh flow is established+reapable; `TCPSTATE_CLOSE_WAIT` → not established, reapable; `TCPSTATE_FIN_WAIT_1` → not reapable; `0` → not reapable.
  - `a_pooled_flow_in_close_wait_closes_on_the_grace_clock`: pooled flow with `TCPSTATE_CLOSE_WAIT` is closed by `reap_superseded` at `SUPERSEDED_GRACE_MS` and leaves the pool.
  - `a_pooled_flow_whose_socket_is_closed_is_left_alone`: state 0 → reaper returns 0, entry stays.
  - `payload_progress_defers_a_close_wait_flow`: CLOSE_WAIT + payload at `t0 + grace/2` → no close at `t0 + grace`, closed at `spoke + grace`.
  - `the_tick_mirrors_the_payload_clock_and_the_tcp_state` now also asserts `control.tcp_state() == 5` (raw state mirrored).
  - `the_liveness_test_is_the_tcp_state_and_not_the_rtt` now uses `TCPSTATE_FIN_WAIT_1` instead of a hardcoded 5.
- [ ] **Step 2: Verify failure** — with `reapable()` missing / reaper still on `established()`, the CLOSE_WAIT tests fail.
- [ ] **Step 3: Implement:**
  1. import `AtomicU32`;
  2. replace `established: AtomicBool` field with `tcp_state: AtomicU32`, init `AtomicU32::new(4)`;
  3. `established()` = `tcp_state == 4`; add `note_tcp_state`, `tcp_state()`, `reapable()`; `note_established(on)` writes 4 or `TCPSTATE_FIN_WAIT_1`;
  4. Debug field `"tcp_state"`;
  5. copy tick: `control.note_tcp_state(sample.state);` (replaces `control.note_established(tcp_established(&sample))`);
  6. `reap_superseded` step 3: `entry.control.established()` → `entry.control.reapable()`;
  7. drop the now-unused `tcp_established` import from `use crate::tcpinfo::{…}`.
- [ ] **Step 4: Verify** — `cargo test -p sv-net` (485 passed) then `cargo test --workspace -- --test-threads=1` (996 passed / 0 failed / 10 ignored).
- [ ] **Step 5: Commit** — `git add crates/sv-net/src/watchdog.rs`; commit "net(watchdog): reap pooled flows whose upstream socket is in CLOSE_WAIT".
- [ ] **Step 6: Push** — `git push origin feat/macos-port` (retry on `SSL_ERROR_SYSCALL` / HTTP2 framing).

---

## Post-merge verification (owner: main repo, not this plan's executor)

After the main repo builds and deploys the change, on the running engine:

- `/api/smart` diagnostics `superseded_pool.entries` returns to 0 and `oldest_silence_ms` stays under `SUPERSEDED_GRACE_MS` + one scan, instead of growing without bound.
- No `/api/connections` row stays at `flow_state: "open"` with `reset_reason: "no-response"` and `state: "CloseWait"` beyond the grace window.
