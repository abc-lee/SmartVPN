# macOS Port Merge Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Merge the reviewed macOS port into `master` in independently testable slices, without regressing the Windows product or changing live behavior.

**Architecture:** Port the branch exactly as reviewed: shared policy/smart/decision code stays common; `sv-os-mac` and `relay_mac` are macOS-only forwarding; the Mac menu-bar app and packaging stay behind `cfg(target_os = "macos")`. Do **not** merge `feat/macos-port` as one commit. Each slice is taken from branch `c615135` into a separate integration worktree, gated on Windows, then committed.

**Tech Stack:** Rust workspace, `cargo test`, `cargo build --release`, Node panel build for the final gate, GitHub branch `feat/macos-port`.

**Spec:** `docs/STATUS.md` §45 (macOS branch) and `origin/feat/macos-port@c615135` (reviewed head). The branch is based on `master@2023559`.

## Global Constraints

- Do not merge the whole branch; only the files named in each task.
- Do not touch the live engine, `repair`, policy, hosts, routes, or `%ProgramData%\SmartVPN`.
- Windows is the blocking platform: every task must pass its Windows gate before the next task.
- macOS runtime validation belongs to the Mac owner; this plan only guarantees Windows compile/test behavior and code boundaries.
- Do not run `cargo fmt --all`.
- Keep CRLF line endings on files that are CRLF on `master`.
- Never use a real subscription URL, node, password, email, or machine path in tests.
- No behavior change on Windows is acceptable without a failing test first and a reviewed fix.
- If `origin/feat/macos-port` is not exactly `c615135`, stop and ask; do not integrate a moving target.

## File Structure

| Area | Files | Responsibility |
|---|---|---|
| Integration branch | new worktree `E:/tools/smartVPN-integrate` | Isolated landing area; `master` and live stay untouched |
| Portable foundations | `crates/sv-model/src/{paths,atomic_file,file_lock}.rs`, `crates/sv-rules/src/{policy,cn,lib,pipeline}.rs`, `crates/sv-sub/src/cache.rs`, `crates/sv-probe/src/lib.rs`, `crates/sv-out/src/lib.rs`, `crates/sv-update/src/tests/staging.rs` | Shared paths, policy, probe and tunnel client; no Mac shell |
| Shared decision | `crates/sv-net/src/{decision,flow_identity}.rs`, `relay.rs`, `probe.rs`, `watchdog.rs`, `lib.rs` | One decision path for Windows and Mac; remove the non-Windows `relay` shim |
| Mac platform primitives | `crates/sv-os-mac/**`, `crates/sv-net/src/{tun,os,route_journal}.rs`, `crates/sv-netinfo/src/lib.rs`, `crates/sv-net/src/{hosts_file,hosts_sync,resolve,tcpinfo}.rs` | utun, PF_ROUTE, DNS, process attribution, hosts, TCP info |
| Mac data path | `crates/sv-net/src/relay_mac.rs` | utun → netstack → direct/tunnel/reject; uses shared decision |
| Mac shell/control | `crates/sv-cli/src/{main,platform_mac,engine_lock,app_state,app_launch_mac,tray_mac}.rs`, `crates/sv-control/src/lib.rs` | Menu bar, helper launch, keychain/setuid, path plumbing |
| Packaging/docs | `scripts/package-mac.sh`, `docs/STATUS.md`, `README.md` | Build/sign/package and user-facing scope |
| Later, separate plan | `sv-engine` extraction | Not part of this merge; do after Windows stays green |

---

### Task 1: Establish the integration worktree and baseline

**Files:**
- Create: `E:/tools/smartVPN-integrate` (worktree only; no repo files)
- Read: `docs/STATUS.md` §45, `AGENTS.md`, `.agent-local/AGENTS.md`

**Interfaces:**
- Consumes: nothing.
- Produces: branch `integrate/mac-port-c615135` at `master@2023559`; recorded baseline test/build results.

- [ ] **Step 1: Confirm the remote head**

Run:
```bash
cd E:/tools/smartVPN
git fetch origin feat/macos-port
test "$(git rev-parse origin/feat/macos-port)" = "c615135929b193ecd59c2c9efcd6cf25cda453f3"
```
Expected: exit 0. If the SHA differs, stop and ask the Mac owner; do not continue.

- [ ] **Step 2: Create the isolated worktree**

Run:
```bash
git worktree add -b integrate/mac-port-c615135 E:/tools/smartVPN-integrate 2023559
cd E:/tools/smartVPN-integrate
```
Expected: new branch and directory; `git worktree list` shows the live checkout plus this one.

- [ ] **Step 3: Run the Windows baseline**

Run:
```bash
cargo test --workspace
cargo build --release -p sv-cli
```
Expected: both exit 0. Record the exact commands and results. Do not proceed if either fails.

- [ ] **Step 4: Confirm the branch head used for every slice**

Run:
```bash
git rev-parse origin/feat/macos-port
git status --short
```
Expected: `c615135...`; integration worktree clean.

- [ ] **Step 5: Commit nothing**

No repository change in this task. The worktree and baseline are the deliverable.

---

### Task 2: Land portable foundations

**Files:**
- Modify: `Cargo.lock`
- Modify: `crates/sv-model/Cargo.toml`, `crates/sv-model/src/{lib,paths,atomic_file,file_lock}.rs`
- Modify: `crates/sv-rules/Cargo.toml`, `crates/sv-rules/src/{lib,policy,cn,pipeline}.rs`
- Modify: `crates/sv-sub/Cargo.toml`, `crates/sv-sub/src/cache.rs`
- Modify: `crates/sv-probe/Cargo.toml`, `crates/sv-probe/src/lib.rs`
- Modify: `crates/sv-out/Cargo.toml`, `crates/sv-out/src/lib.rs`
- Modify: `crates/sv-update/src/tests/staging.rs`
- Test: existing crate test modules

**Interfaces:**
- Consumes: `master@2023559` layout.
- Produces: `sv_model::paths` Mac/Windows path selection, policy path accessors, cache path behavior shared by both platforms.

- [ ] **Step 1: Take only the portable files**

Run:
```bash
cd E:/tools/smartVPN-integrate
git checkout c615135929b193ecd59c2c9efcd6cf25cda453f3 -- \
  Cargo.lock crates/sv-model/Cargo.toml crates/sv-model/src/lib.rs \
  crates/sv-model/src/paths.rs crates/sv-model/src/atomic_file.rs \
  crates/sv-model/src/file_lock.rs \
  crates/sv-rules/Cargo.toml crates/sv-rules/src/lib.rs \
  crates/sv-rules/src/policy.rs crates/sv-rules/src/cn.rs \
  crates/sv-rules/src/pipeline.rs \
  crates/sv-sub/Cargo.toml crates/sv-sub/src/cache.rs \
  crates/sv-probe/Cargo.toml crates/sv-probe/src/lib.rs \
  crates/sv-out/Cargo.toml crates/sv-out/src/lib.rs \
  crates/sv-update/src/tests/staging.rs
```

- [ ] **Step 2: Run the focused portable gate**

Run:
```bash
cargo test -p sv-model -p sv-rules -p sv-sub -p sv-probe -p sv-out -p sv-update
```
Expected: all pass. If a path API change breaks a caller, stop; add only the caller file named by the compiler to this task, rerun, and record it in the commit message.

- [ ] **Step 3: Run the workspace gate**

Run:
```bash
cargo test --workspace
```
Expected: exit 0, zero failures.

- [ ] **Step 4: Confirm no Mac-only code leaked into Windows**

Run:
```bash
rg -n "target_os = \"macos\"|utun|PF_ROUTE|scutil|osascript" crates/sv-model crates/sv-rules crates/sv-sub crates/sv-probe crates/sv-out
```
Expected: no unconditional macOS calls; matches are only comments or cfg-gated code.

- [ ] **Step 5: Commit**

```bash
git add Cargo.lock crates/sv-model crates/sv-rules crates/sv-sub crates/sv-probe crates/sv-out crates/sv-update
git commit -m "merge(mac): portable paths and policy foundations"
```

---

### Task 3: Land the shared decision path

**Files:**
- Modify: `crates/sv-net/src/lib.rs`
- Add: `crates/sv-net/src/decision.rs`
- Add: `crates/sv-net/src/flow_identity.rs`
- Modify: `crates/sv-net/src/relay.rs`
- Modify: `crates/sv-net/src/probe.rs`
- Modify: `crates/sv-net/src/watchdog.rs`
- Test: `crates/sv-net` unit tests, `crates/sv-net/tests/round_outcomes.rs`

**Interfaces:**
- Consumes: portable foundations from Task 2.
- Produces:
  - `decision::{resolve_action, route_flow, degrade_to_direct, dial_nodes, direct_threshold, flow_verdict, node_blames_endpoint, MAX_CONCURRENT_FLOWS, MAX_FLOW_NODE_ATTEMPTS}`
  - `flow_identity::{Prefixed, sni_of, http_host_of, node_meta}`
  - Windows `relay.rs` imports from `crate::decision`; no `super::copy_verdict` or non-Windows `relay` shim.

- [ ] **Step 1: Take the decision files and their callers**

Run:
```bash
cd E:/tools/smartVPN-integrate
git checkout c615135929b193ecd59c2c9efcd6cf25cda453f3 -- \
  crates/sv-net/src/lib.rs \
  crates/sv-net/src/decision.rs \
  crates/sv-net/src/flow_identity.rs \
  crates/sv-net/src/relay.rs \
  crates/sv-net/src/probe.rs \
  crates/sv-net/src/watchdog.rs
```

- [ ] **Step 2: Run the failing-first Windows check**

Run:
```bash
cargo test -p sv-net --lib
```
Expected: compiles and passes; if it fails on a moved helper, the error must name a symbol already listed in the Interfaces block. Fix only that import/call and rerun.

- [ ] **Step 3: Run the round-outcome contract tests**

Run:
```bash
cargo test -p sv-net --test round_outcomes
```
Expected: all pass; no test may be deleted or weakened.

- [ ] **Step 4: Verify one decision path**

Run:
```bash
rg -n "pub\(crate\) mod relay|super::copy_verdict|crate::relay::(resolve_action|route_flow|dial_nodes|direct_threshold|flow_verdict|node_blames_endpoint)" crates/sv-net/src
```
Expected: no output. `decision.rs` is the only definition site for those helpers.

- [ ] **Step 5: Commit**

```bash
git add crates/sv-net/src/lib.rs crates/sv-net/src/decision.rs crates/sv-net/src/flow_identity.rs crates/sv-net/src/relay.rs crates/sv-net/src/probe.rs crates/sv-net/src/watchdog.rs
git commit -m "merge(mac): one shared decision path"
```

---

### Task 4: Land macOS platform primitives

**Files:**
- Add: `crates/sv-os-mac/Cargo.toml`, `crates/sv-os-mac/src/{lib,tun,route,dns}.rs`
- Modify: `Cargo.toml`, `Cargo.lock`
- Add: `crates/sv-net/src/tun.rs`
- Add: `crates/sv-net/src/os.rs`
- Add: `crates/sv-net/src/route_journal.rs`
- Modify: `crates/sv-net/Cargo.toml`
- Modify: `crates/sv-net/src/{lib,hosts_file,hosts_sync,resolve,tcpinfo}.rs`
- Modify: `crates/sv-netinfo/Cargo.toml`, `crates/sv-netinfo/src/lib.rs`
- Test: `cargo test -p sv-net --lib`, `cargo test -p sv-netinfo`

**Interfaces:**
- Consumes: shared decision path from Task 3.
- Produces: `sv_os_mac::{tun,route,dns}` behind `cfg(target_os = "macos")`; `sv_net::tun::TunDevice`; route journal and Mac hosts/resolver adapters.

- [ ] **Step 1: Add the platform crate and primitive files**

Run:
```bash
cd E:/tools/smartVPN-integrate
git checkout c615135929b193ecd59c2c9efcd6cf25cda453f3 -- \
  Cargo.toml Cargo.lock crates/sv-os-mac \
  crates/sv-net/Cargo.toml \
  crates/sv-net/src/tun.rs crates/sv-net/src/os.rs \
  crates/sv-net/src/route_journal.rs \
  crates/sv-net/src/lib.rs \
  crates/sv-net/src/hosts_file.rs \
  crates/sv-net/src/hosts_sync.rs \
  crates/sv-net/src/resolve.rs \
  crates/sv-net/src/tcpinfo.rs \
  crates/sv-netinfo/Cargo.toml crates/sv-netinfo/src/lib.rs
```

- [ ] **Step 2: Verify Windows does not compile Mac primitives**

Run:
```bash
cargo test -p sv-net --lib
cargo test -p sv-netinfo
```
Expected: both pass on Windows. `sv-os-mac` contributes no items on Windows via its crate-level cfg.

- [ ] **Step 3: Verify no unconditional macOS imports**

Run:
```bash
rg -n "use (libc|objc|sv_os_mac)|std::os::darwin|PF_ROUTE|utun" crates/sv-net/src crates/sv-netinfo/src
```
Expected: every hit is under `#[cfg(target_os = "macos")]` or inside `sv-os-mac` itself.

- [ ] **Step 4: Run the full workspace gate**

Run:
```bash
cargo test --workspace
```
Expected: exit 0.

- [ ] **Step 5: Commit**

```bash
git add Cargo.toml Cargo.lock crates/sv-os-mac crates/sv-net/Cargo.toml crates/sv-net/src crates/sv-netinfo
git commit -m "merge(mac): utun, route journal and DNS primitives"
```

---

### Task 5: Land the macOS data path

**Files:**
- Add: `crates/sv-net/src/relay_mac.rs`
- Modify: `crates/sv-net/src/lib.rs`
- Modify: `crates/sv-net/Cargo.toml`
- Test: `cargo test -p sv-net --lib`, `cargo test --workspace`, `cargo build --release -p sv-cli`

**Interfaces:**
- Consumes:
  - `decision::{resolve_action, route_flow, degrade_to_direct, dial_nodes, flow_verdict, MAX_CONCURRENT_FLOWS}`
  - `flow_identity::{Prefixed, sni_of, http_host_of, node_meta}`
  - `sv_os_mac::{tun,route,dns}`
- Produces: `relay_mac::run` behind `cfg(target_os = "macos")`; Windows never links it.

- [ ] **Step 1: Take the Mac relay and its lib wiring**

Run:
```bash
cd E:/tools/smartVPN-integrate
git checkout c615135929b193ecd59c2c9efcd6cf25cda453f3 -- \
  crates/sv-net/src/relay_mac.rs \
  crates/sv-net/src/lib.rs \
  crates/sv-net/Cargo.toml
```

- [ ] **Step 2: Run the Windows compile gate**

Run:
```bash
cargo test -p sv-net --lib
```
Expected: exit 0; `relay_mac` is excluded on Windows.

- [ ] **Step 3: Verify Mac relay uses shared decisions only**

Run:
```bash
rg -n "fn (sni_of|http_host_of|direct_threshold|flow_verdict|node_blames_endpoint|node_meta)|MAX_CONCURRENT_FLOWS\s*[:=]" crates/sv-net/src/relay_mac.rs
```
Expected: no local definitions of those helpers; only calls to `crate::decision` / `crate::flow_identity` and shared constants.

- [ ] **Step 4: Run the full Windows gate**

Run:
```bash
cargo test --workspace
cargo build --release -p sv-cli
```
Expected: both exit 0.

- [ ] **Step 5: Commit**

```bash
git add crates/sv-net/src/relay_mac.rs crates/sv-net/src/lib.rs crates/sv-net/Cargo.toml
git commit -m "merge(mac): macOS utun data path"
```

---

### Task 6: Land Mac shell, control plumbing and packaging

**Files:**
- Modify: `crates/sv-cli/Cargo.toml` (Mac deps only; `libc` already landed in Task 2)
- Do not modify `crates/sv-cli/src/main.rs`; Task 2 already landed the whole tip file plus Windows fixes `f52c039`
- Add: `crates/sv-cli/src/{platform_mac,engine_lock,app_state,app_launch_mac,tray_mac}.rs`
- Modify: `crates/sv-control/Cargo.toml`, `crates/sv-control/src/lib.rs`
- Add: `scripts/package-mac.sh`
- Modify: `docs/STATUS.md`, `README.md`
- Test: `cargo test -p sv-cli`, `cargo test -p sv-control`, `cargo test --workspace`

**Interfaces:**
- Consumes: all earlier tasks.
- Produces: one binary with `cfg(target_os = "macos")` menu bar, privileged engine helper, Mac launch/stop, packaging script.

- [ ] **Step 1: Take the shell and control files**

Run:
```bash
cd E:/tools/smartVPN-integrate
git checkout c615135929b193ecd59c2c9efcd6cf25cda453f3 -- \
  crates/sv-cli/Cargo.toml \
  crates/sv-cli/src/platform_mac.rs \
  crates/sv-cli/src/engine_lock.rs \
  crates/sv-cli/src/app_state.rs \
  crates/sv-cli/src/app_launch_mac.rs \
  crates/sv-cli/src/tray_mac.rs \
  crates/sv-control/Cargo.toml crates/sv-control/src/lib.rs \
  scripts/package-mac.sh docs/STATUS.md README.md
```

After the checkout, verify `libc` is still present under `[target.'cfg(unix)'.dependencies]`; it is in both `f52c039` and c615135.

- [ ] **Step 2: Run the focused Windows CLI/control gate**

Run:
```bash
cargo test -p sv-cli
cargo test -p sv-control
```
Expected: both exit 0. The Mac-only tests are gated; no macOS test runs on Windows.

- [ ] **Step 3: Verify cfg boundaries**

Run:
```bash
rg -n "control: http://127.0.0.1|decide_no_arg_start|spawn_parent_watch|PARENT_POLL|platform_mac|relay_counters" crates/sv-cli/src/main.rs
```
Expected: Windows banner still prints `#t={token}`, the decision-table test is present, every macOS-only definition is `cfg(target_os = "macos")`, and Windows `relay_counters` is `(u64, u64)`.

- [ ] **Step 4: Run the final Windows gate**

Run:
```bash
cargo test --workspace
cargo build --release -p sv-cli
```
Expected: both exit 0. Record counts.

- [ ] **Step 5: Commit**

```bash
git add crates/sv-cli crates/sv-control scripts/package-mac.sh docs/STATUS.md README.md
git commit -m "merge(mac): app shell, helper launch and packaging"
```

---

### Task 7: Final acceptance and Windows smoke

**Files:**
- No new source files.
- Verify: `crates/sv-control/ui-dist/policy.html`, `ui/public/policy.html`, release binary.

**Interfaces:**
- Consumes: all previous tasks.
- Produces: reviewed integration branch ready to merge; Windows binary unchanged in behavior.

- [ ] **Step 1: Re-run the complete Windows gate**

Run:
```bash
cd E:/tools/smartVPN-integrate
cargo test --workspace
cargo build --release -p sv-cli
```
Expected: exit 0; no failures. Save the output to `target/mac-merge-final.log`.

- [ ] **Step 2: Verify the panel is unchanged**

Run:
```bash
cd ui && node build.mjs && cd ..
node scripts/check-page.mjs crates/sv-control/ui-dist/policy.html
cmp ui/public/policy.html crates/sv-control/ui-dist/policy.html
```
Expected: `UI_OK` from the checker; `cmp` exit 0.

- [ ] **Step 3: Windows smoke without replacing live**

Run the release binary only with `--version` and `--help` from a temporary directory; do not start a second `serve`, do not stop the live PID, do not run `repair`.

```powershell
.\target\release\smartvpn.exe --version
.\target\release\smartvpn.exe --help
```
Expected: exits 0; no TUN/route changes.

- [ ] **Step 4: Mac owner acceptance**

The Mac owner must run on the real Mac:

```bash
cargo test --workspace
cargo build --release -p sv-cli
```

and record:

- full takeover: 9 routes, `tun:true`
- a domain with a fake/poisoned DNS answer still reaches the node by `Target::Domain`
- direct and tunnel flows both work
- quit removes routes, hosts block, and processes

Expected: all pass. This is the only macOS runtime gate; do not claim it from Windows.

- [ ] **Step 5: Ask for merge approval**

Do not merge to `master` yet. Present the integration branch, the final Windows log, and the Mac owner's result. Merge only with explicit approval.

---

## Plan Self-Review

- **Spec coverage:** portable foundations, one decision path, Mac platform primitives, Mac data path, Mac shell, packaging, Windows gate, Mac acceptance are all mapped to tasks.
- **Placeholder scan:** every task has exact paths, commands, expected results, and a commit command; no TBD/TODO.
- **Type consistency:** `MAX_CONCURRENT_FLOWS`, `MAX_FLOW_NODE_ATTEMPTS`, `Target::Domain`, `(u64, u64)` counters, and `cfg(target_os = "macos")` are named consistently across tasks.
- **Out of scope:** the `sv-engine` crate extraction. Do it as a separate plan after this merge is stable; this plan only removes duplicated decision logic and lands the platform boundary.
