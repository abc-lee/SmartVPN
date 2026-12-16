---
name: smartvpn
description: Use when the SmartVPN engine is running and (a) the user asks why a site/app is slow or blocked, which node is in use, what connections exist, which policy group is active, wants per-app/per-domain routing changes, or needs temporary access for one domain (开启临时访问权限（Agent Tick）), or (b) the agent's own network operation fails (git push/fetch, curl, package install, browser/API timeout, TLS reset) — inspect the engine before blaming the upstream network.
metadata:
  version: "0.6.29"
  draft: true
---

# SmartVPN

## Overview

SmartVPN is a whole-machine **flow-based TUN client**, not a packet router or
proxy. Every flow is captured at the IP layer and decided by an ordered rules pipeline; the pipeline's third stage
(the decide stage, 阶段三「策略路由」) picks which node group a tunneled flow dials. A separate
**smart routing** layer probes individual domains and, when needed, pins the best
address in the **hosts file**. Each row carries an **exit set** — which address
families (`v4`/`v6`) and whether the tunnel it may use. Smart routing owns no
node group: a row reaches stage 3 only when its exit set allows the tunnel —
tunnel-only rows always; rows with selected families when the row's committed
`state` is `tunnel`, which is the last probe round's verdict and keeps routing
there until the next probe round re-derives it. Stage 3 answers direct / node
group / block. Each **policy group** owns its own smart profile; exactly one group (the
active one) is live, and only its profile is probed, published to hosts and
consulted for decisions.

### Switching is per-flow, with detection latency

A flow is decided when it starts and keeps that path until it ends or is
reaped. The engine does **not** rewrite packets mid-flow and is not a
millisecond packet-level router. Recovery is deliberate and takes time:

- a probe method has a 4 s budget; a failed live flow quarantines its address;
  a retransmit on a monitored-domain direct flow triggers one path probe;
- the recovery pass waits up to `PROBE_PASS_BUDGET_MS` = 19.25 s for that
  round's verified answer before moving anything;
- a superseded direct flow is closed only after **20 s of silence** by the 1 s
  reaper; a flow still carrying data keeps running;
- the half-dead watchdog closes a stuck direct flow after `NO_PROGRESS` = 60 s.

So a user may see a flow fail or a page stall for seconds while the engine
measures and confirms the next path. Do not describe this as router-style
millisecond failover. New connections use the new pin; existing connections
keep their original path until they end or are reaped.

Core principle: the engine is the single source of truth for **its own routing
state and measurements**; that is not the same as the user's full application
experience. Read state, explain it, then change config through the API and
re-read to confirm.

## Trigger on your own network failures

If SmartVPN is running on this machine and **your own tool call fails** — `git
push`/`fetch`, `curl`, package install, browser navigation, API request, DNS/TLS
timeout or reset — do not conclude “the network is down” and do not just retry.
Read this Skill and check the engine first: `/api/policy`, `/api/smart`,
`/api/state`, `/api/selection`, `/api/runtime` traces for the failing process and
destination, and its actual `decision`/`smart`/pin. Then say whether the failure
is direct, tunnel, smart-route transition, node path, DNS, or genuinely upstream.
This applies to the agent's own shell/tools, not only to a user asking a question.

### Scope limits (say these out loud)

- The relay forwards **TCP only**. UDP is not forwarded, so QUIC/HTTP3 can stall
  or fail independently of smart routing. If a browser site is slow, check
  whether it is using HTTP/3 and whether it falls back to TCP; do not diagnose a
  UDP path as a smart-route problem.
- Smart rows match **exact hostnames**. A page usually loads several hosts
  (HTML, API, CDN, images); one host's probe is not a page-level verdict. List
  the actual hosts before judging.
- Probes are **snapshots**. `packet-test` stops at the first body byte and the
  engine does not measure sustained throughput; it cannot see browser cache,
  extensions, CPU, Wi-Fi, CDN internals, or server-side queueing.
- A probe can show that the engine's path works at that moment; it cannot prove
  the user's full experience is good.

## Decision order: smart hit runs before the three stages

Read this before concluding that a `tunnel N` rule applies.

0. **Smart hit (pre-stage).** If the destination IP is learned for a configured
   smart domain, or the TLS SNI matches one, the smart row decides first:
   - `families:[] && tunnel:true` -> stage 3;
   - `state == "tunnel" && tunnel:true` -> stage 3;
   - otherwise -> **direct; stages 1, 2, 3 and `ANY:`/`default:` never run.**
1. **Stage 1 / gate 1** (whitelist or blacklist, first matching entry).
2. **Stage 2 / gate 2** (same).
3. **Stage 3 / decide** (first matching entry, then `default:`).

The pipeline's three stages are 1/2/3; smart routing is a layer **before** them,
not a fourth stage. Stages 1 and 2 are **admission gates only**; stage 3 is the
only stage that chooses direct/tunnel/block.

`default:` is stage 3's final catch-all. Its **textual position is irrelevant**:
the parser lifts it out of the entry list, and every decide entry is evaluated
before it. An `ANY:` entry matches every flow, so it makes every decide entry
after it and `default:` unreachable. Do not add `ANY:` just to repeat the
default: use ordered entries for exceptions and `default:` for the general case.

This is the most common misread:

> A policy has `ANY: -> tunnel 0`, yet the site still uses direct.
> `ANY` is a stage-3 entry. If a smart row for that exact host exists, the smart
> hit bypasses gates and stage 3, so `ANY` is never evaluated. A smart row without
> `tunnel:true` stays direct even when every probe failed. Do **not** say "it
> should already be on the tunnel" from `ANY` alone.

For a blocked site, inspect `GET /api/smart` before trusting a stage-3 rule. If
the host (or an alias) is present, remove the row, then let the `tunnel N` rule
decide every flow. Confirm with the connection's `steps`: a smart hit starts with
`智能路由: 命中 ...`, while a stage-3 flow starts with `阶段一`.

## VPN vs smart routing (choose before editing)

These are different mechanisms. Do not replace one with the other.

| Mechanism | What it does | Use it when |
| --- | --- | --- |
| **VPN / tunnel** | A stage-3 `tunnel N` decision sends matching flows through a node group. Deterministic. | The direct (domestic) egress **cannot reach the destination at all**: TCP/TLS reset, timeout, SNI reset, DNS poisoning, HTTP 451/geo/region denial. Examples: Google, Hugging Face. |
| **Smart routing** | Per-exact-hostname probes of the **direct path**, then a hosts pin to the usable address; owns no node group. | The direct path **is reachable but slow/unstable**, typically because the egress gateway queues or filters content. Examples: GitHub, OpenDesign. |

Decision test for a site the user says is "slow/blocked":

1. Use the engine's read-only direct probe, not a curl/browser test:
   `POST /api/smart/test {domain,method,request}`. With TUN active, a browser or
   curl follows the policy (or an existing smart hit), so its success proves
   nothing about the direct path. For a request that stalls after the response
   head, use `POST /api/smart/packet-test {url,timeout_ms?}`.
2. Denied/reset/timeout/451/region-blocked → **VPN rule**, even if the site is
   sometimes reachable.
3. Reachable but slow, jittery, or intermittently queued → **smart routing**.
4. Unsure → test direct first; do not add a smart row and hope its probes will
   fall back to a tunnel: a row without the tunnel exit can never enter stage 3.

For a blocked site, **remove any existing smart row first**, then add a
**stage-3 decide rule** (not a smart row):

```text
[decide] split
DOMAIN-SUFFIX: google.com -> tunnel 0
DOMAIN-SUFFIX: huggingface.co -> tunnel 0
default: direct
```

- A smart hit is evaluated before the gates and stage 3, so a leftover row
  shadows the new rule. Without the tunnel exit its flows always take the
  blocked direct path. With the tunnel selected, the row reaches stage 3
  whenever its committed `state` is `tunnel`, and that state is decided by the
  probe schedule: a row already parked in `tunnel` hits the new rule from the
  first flow, while a direct row waits for a probe round to move it there.
  Either way the exit follows state and probing, not the rule text: remove the
  row so the `tunnel N` rule decides every matching flow.
- Remove the host (and any alias) from `domains[]`; check the active profile
  (`GET /api/smart`) and every profile that could be activated
  (`GET /api/smart?group=X`), then `PUT` the inner `smart` object back. Re-read
  `GET /api/smart`: the host must be gone from both `domains` and
  `hosts.written_pins`, or a stale pin can still keep the app on the blocked path.
- `tunnel N` uses the **index** in `/api/nodegroups.groups`, not the group id.
- Put the rule before the fallback (`GEOIP: CN -> direct`, `default:`). An
  unconditional `ANY:` is itself a catch-all and makes `default:` unreachable.
- `DOMAIN-SUFFIX` covers the apex and subdomains; add related hosts separately
  (`googleapis.com`, `gstatic.com`, `youtube.com`; `hf.co`, `cdn-lfs.huggingface.co`).
- If the node group has no dialable node, `tunnel N` degrades to **direct**. Fix
  the node group; do not "solve" it by adding a smart row.

For a slow-but-reachable site, add an **exact-host smart row**:

```json
{"domain":"github.com","method":"tls","interval_s":600,
 "exits":{"families":["v4","v6"],"tunnel":false}}
```

- Smart matching is exact; add each host the app actually uses as its own row or
  a deliberate alias only when the names resolve to the same address set.
- Do not select the row's `tunnel` exit as a substitute for a VPN rule. A tunnel
  exit only delegates to stage 3, so it still needs a `tunnel N` rule and a
  dialable node group; with families still selected it adds probe noise, and a
  tunnel-only row is not probed at all.
- A blocked domain's probes run over the blocked direct path. They cannot produce
  a usable direct candidate, and may add noise/leak attempts.

Do not confuse "VPN" with **policy-group activation**: a policy group is a
scenario profile (rules + smart profile). Activating one switches the whole
scenario; it is not a per-site tunnel switch.

## Mental model (needed to advise, not just operate)

Expanded decision order for a new flow (same 0/1/2/3 scheme as above):

0. **Smart hit?** If the destination IP is in the learned domain→IP table, or the
   TLS SNI matches a configured smart domain, the smart entry decides — and the
   two gates never run for a hit. The implemented rule
   (`crates/sv-smart/src/model.rs:629-643`):
   - `families:[] && tunnel:true` → **stage 3**;
   - `state == "tunnel" && tunnel:true` → **stage 3**: the decide stage's own
     entries and `default:` answer direct / `tunnel N` /
     block. The gates and `miss:` are never consulted
     (`crates/sv-rules/src/pipeline.rs`, `crates/sv-net/src/relay.rs`);
   - otherwise → **direct**; no stage is evaluated at all (the family choice
     rides on the hosts pin). A row without `tunnel:true` stays direct even
     when every probe failed.
   The `state` leg carries the last committed probe verdict. Writing a profile
   reconciles it against the exit set (`Domain::reconcile_state`), so a
   `tunnel` state holds while `tunnel:true` and keeps routing to stage 3 until
   the next probe round replaces it. Editing the exit set queues an immediate
   probe on the prompt channel; a state that no edit touched waits for that row's
   timed round, which runs on the row's `interval_s` (`is_due`,
   `crates/sv-net/src/probe.rs`). A row parked in `tunnel` can therefore keep
   routing to stage 3 until its next round answers.
1. **Stage 1 / gate 1** (whitelist or blacklist, first matching entry) — only for
   a smart miss.
2. **Stage 2 / gate 2** (same).
3. **Stage 3 / decide**: first matching entry wins; no match uses `default:`.

Facts that explain most user questions:

- **A policy group is a scenario profile, and viewing is not activating.** Use one
  group per working context (office, home, travel): each stores its own three-stage
  policy plus its own smart profile (`smart.json` v2 `profiles[]`, keyed by the exact
  policy group name). Activating a group switches the whole scenario — policy and
  smart routing — in one confirmed action; subscription and node groups stay global.
  Selecting a group in the panel only changes what is *shown and edited*; the live pair
  (pipeline + smart profile) changes only through `POST /api/activate {group}`.
  Inactive profiles keep their config but get no scheduled probes, no hits, no pins
  and no hosts records.
- **A hosts pin is not a routing decision.** The pin only changes what the
  *application* resolves; the decision still comes from the row's exit set plus
  its derived state (direct exits → direct, stage-3 exit → stage 3) or the rules
  pipeline.
- **Browser Secure DNS / DoH can bypass a hosts pin.** Chromium-based browsers
  may resolve through their own encrypted resolver instead of the OS hosts
  file, so the smart row can report a pin while the flow dials a different
  address. Before blaming the probe, compare `/api/smart`'s `pin` with the
  flow's actual `dst` in `/api/connections` or `/api/runtime`. The engine
  cannot override a browser's Secure DNS; disable Secure DNS for that browser
  (or use a flow-level path that does not depend on hosts) and re-test. A
  matching target plus `智能路由: 命中` means the pin is effective; a different
  target means the browser bypassed it.
- **A tunnel-only row, or a row currently in `tunnel` state, never gets a
  pin.** Stage 3 owns its exit, so "this tunnel domain is missing from hosts"
  is normal, not a sync failure (`crates/sv-net/src/hosts_sync.rs:111-114`).
- **A proxy decision with nothing to dial is direct.** When stage 3 answers
  `tunnel N` — from a smart tunnel hit or from the ordinary pipeline — the relay
  checks the live node list before dialling: no subscription nodes, a group index
  that does not exist, or an empty dial order for that group (every node parked,
  or its `members`/`only` match no subscription node — parked is the only state
  the order drops, so slow/dead/unverified/penalized are still dialable, with
  penalized last) sends the flow out **directly**. The trace gains
  `选定的组没有可拨节点 → 直连` and the flow is counted as direct, not tunnel
  (`crates/sv-net/src/relay.rs:4098-4141`, `crates/sv-net/src/select.rs:410-423`).
- **Selection ranks by the full request time.** One round runs the row's
  configured TLS/HTTP method on **every** address the resolvers returned, for
  every selected family, concurrently, and waits for all of them before it
  chooses: the HTTP method reads the **complete response body** (Content-Length,
  chunked terminator or EOF; 5xx fails) so `method_ms` is the full request
  time; the lowest `method_ms` wins, the TCP connect time (`tcp_ms`) breaks a
  tie, then the stable family order decides (`free_pick`,
  `crates/sv-net/src/probe.rs`; the hosts block sorts by the same two numbers).
  `tcp_ms` is a tie-break and a diagnostic — it never gates a candidate and
  never decides a verdict. One method budget (`METHOD_BUDGET_MS` = 4000 ms)
  separates an answer from no answer: a method that completes inside it is a
  success, one that does not is `Failed`. Per-family verdicts are
  `Fast`/`Slow`/`Failed`/`Absent`/`Inconclusive`/`NotMeasured`, and `Fast`/`Slow`
  are the two shapes of **success** — the row's `thresholds.slow_ms` only says
  which side of the user's latency line the answer landed on. So a 900 ms
  success on a row with `slow_ms: 800` is still selected and still carries
  traffic, while 4.2 s is `Failed`
  (`crates/sv-smart/src/model.rs::classify`).
  A complete HTTP response proves the path only for non-5xx status: 5xx counts
  as a failed service; 401/403/404 still prove it. Do not compare a probe's
  `method_ms` with a direct row's `dial_ms`; they measure different legs.
- **A new address lands on new connections.** Every round writes the winning
  address into the row's `pin` and the managed hosts block, so the next
  connection the application opens resolves to it; a connection that is already
  running keeps the path it dialled. When a row replaces its selection, the
  direct flows still sitting on the superseded path are watched by a 1-second
  reaper: a flow that has been silent for 20 seconds or more is closed so the
  application reopens it on the new address, and a flow that is still carrying
  data keeps running untouched. Only flows whose route was replaced by a
  **verified** commit enter that pool, and only flows that dialled direct; a
  flow already running through a tunnel stays on its tunnel while it works. The
  pool and the reaper publish their own counters on the smart card
  (`diagnostics.superseded_pool` / `diagnostics.reaper`).
- **A recovery pass probes first, then commits, then closes.** A live flow's
  failure quarantines the address it used and opens a round on the prompt
  channel (the retransmit rule requests its probe through the failure channel,
  with no time throttle); the pass then waits for **that round's published answer**
  (`PROBE_PASS_BUDGET_MS` = 19.25 s, `crates/sv-net/src/probe.rs`) and confirms
  it against the installed row before acting (`probe::round_commit` — the
  answer's rev, the route it named and the live row have to agree). Only then
  does it pool the superseded direct flows and ask the ladder to close the flows
  the watchdog blamed; the gate backs off 60 s → 300 s per scope and one verified
  move charges at most one rung (`smart_reset_pass`, `crates/sv-cli/src/main.rs`).
- **Direct failure with the tunnel exit moves the row to `tunnel`.** When every
  selected direct family failed or is absent — including a DNS resolution
  failure when the row allows the tunnel (`resolve_family_error_sample` promotes
  the resolver's `Inconclusive` to `Failed` only when `tunnel:true`) — a row with
  `tunnel:true` commits `tunnel` immediately; the tunnel leg is still measured
  with **the row's own configured request** (`tunnel_method`, 13 s cap) for
  display and diagnostics, but its verdict no longer gates the switch. A row
  without `tunnel:true` keeps its previous behavior.
- **Waiting flows follow the tunnel switch.** A finished round for a row in
  `tunnel` state publishes `Outcome::Tunnel` with its receipt regardless of
  whether the tunnel leg validated; a direct-origin flow that triggered the round
  is closed through the normal committed path instead of latching `no-alternative`.
  A node-origin flow still requires the node-order check. If the round produced
  no commit at all, the running flow keeps its path until the application or TCP
  times it out and the covered flows latch `no-alternative`.
  A round still running when the pass budget expires closes nothing, latches
  nothing and charges nothing — the flows waiting on it go back to their
  pre-emit latch. A new direct choice updates new connections while existing
  tunnel connections continue for as long as their tunnel keeps working.
- **A real flow's failure quarantines the address it used.** The quarantine
  lasts `QUARANTINE_TTL_MS` = 15 minutes and is FIFO: a quarantined address is
  never a probe candidate. When every resolved address is quarantined, only the
  earliest-quarantined one is released as the single candidate (success clears
  it, failure restamps it to the back); a row with the tunnel selected goes to
  the tunnel instead of dialing a quarantined address. A quarantined address is
  never published as the row's pin/hosts entry, and a success on another address
  does not clear other addresses' quarantine. Quarantine records the row's pin
  and the actual peer of the failed flow, so a healthy IPv4 pin cannot mask a
  broken IPv6 connection. When a post-switch 20 s window ends with no new
  retransmit, the episode's quarantined address is released again.
- **Retransmit rule (monitored-domain direct flows).** `TcpSample.bytes_retrans`
  is cumulative per socket; when it grows over the previous 1 s sample, the flow
  is judged faulty immediately (no time gate) and a path probe is requested
  (`request_failure`; no interval throttle). Before probing, the flow's IP is
  checked against the row's selected pin: an address that is not selected and
  not in the tunnel is closed immediately. After a verified switch the affected
  old-route direct flows are observed for 20 s; if `bytes_retrans` grows past
  the pre-probe baseline the flow is cancelled immediately (`retrans-loss`), if
  not the flow is kept. No new path → the flow keeps its route. A row in
  `tunnel` state stops this rule; its 60 s direct re-test is unchanged. Node /
  `IpDirect` / target-only flows keep the previous criteria. `NoResponse` 60 s
  stays only as the unreadable-TCP_INFO fallback for smart-direct flows.
- **The half-dead detector closes a stuck direct flow.** Cumulative retransmitted
  bytes ≥ `RETRANS_STALL_BYTES` (1024) while no upstream application payload
  arrives for `NO_PROGRESS` (60 s) closes the flow and quarantines its pin; the
  retransmit total may already be flat, the missing upstream payload is what
  makes it a stall. The RTT line a smart-direct flow is
  judged against is that row's own `thresholds.slow_ms`, floored at
  `IP_ONLY_RTT_MS` (300 ms) — the same configured number that labels a probe
  sample `Slow`, so a flow is never suspect by one rule and acceptable by
  another (`direct_threshold`, `crates/sv-net/src/relay.rs`).
- Smart entries match **exact hostnames**. `app.example.com` does not cover
  `api.app.example.com`; matching is exact for the row's `domain` and every
  `aliases` name; wildcards and implicit subdomains do not match. hosts has no
  wildcards, and DNS cannot enumerate a zone (verified: random subdomain →
  NXDOMAIN, AXFR refused).
- When a smart row has at least one selected family and its derived state is
  direct (`free`/`force_v4`/`force_v6`), it may write `IP <exact-host>` into the
  managed hosts block. Only a **selected** family's address is ever published;
  dropping a family from the exit set clears a pin that pointed at it. That only
  fixes the **application's** lookup; the engine probes with the configured
  resolvers, so a polluted resolver can still pin a bad IP.
- A pinned address has no port: the URL port only affects probing, not routing.
- Node selection is derived, never remembered: `rank()` orders nodes by tier
  `Alive < Slow < Unverified < Dead < Penalized < Parked` (the Alive and
  Penalized tiers use the group's Cost/Latency/Config order; the lower tiers
  keep prefer/config order), and `selected` is the **first non-Parked row** —
  whatever its color (Alive/Slow/Unverified/Dead/Penalized). `RankRow.usable`
  still means Alive only (the panel's red/green dot); `flow_order` drops only
  Parked and keeps that same order; `next_to_try` is unused (always `null`)
  (`crates/sv-net/src/select.rs`, `crates/sv-net/src/health.rs`).
- **Node health: one 10-minute automatic probe; a failure writes a 4 s penalty.**
  The only automatic node-side probe is a full round every
  `NODE_PROBE_INTERVAL_S` = 600 s with `force=true` over every node name, so
  Parked and Penalized nodes are measured too. A node's tunnel flow that stalls
  on retransmission (`RetransStall`) or gets no reply for 60 s (`NoResponse`)
  never triggers a probe: it writes a persistent 4 s latency penalty
  (`PENALTY_MS` = 4000, state `Penalized`, sorted last before Parked) so new
  flows take the next row. `NoResponse` also closes the affected old flows
  immediately; `InFlightStall`/`RttSustained` write nothing and close nothing.
  Only a probe result clears the penalty: success clears it and `parked_at`
  (out of the Parked pool); failure clears it, records the failure and writes
  `parked_at` (the node enters Parked and new flows skip it until the next
  10-minute probe succeeds). A real-traffic success (`note_ok` /
  `Health::succeed`) never clears a penalty or `parked_at`. There is no cooldown
  204 re-probe loop, no trouble watcher, and no failure-triggered candidate/node
  probe; explicit probe triggers (the startup/refresh full round, the panel's
  probe window, and `POST /api/probe`) still exist, and `names` in
  `POST /api/probe` forces a measurement including Parked nodes.
- **Rounds are driven by the row's own clock and by real failures.** Each row is
  re-measured on its `interval_s` (≥ 60 s, default 600). A row parked in
  `tunnel` that still has probeable families re-tests the direct path every
  `TUNNEL_RETRY_S` = 60 s; a tunnel-only row is measured by the flows that use
  it. Two consecutive failed flows for the same domain inside
  `FAILURE_STREAK_HORIZON_MS` = 300 s ask for one extra round
  (`FAILURE_STREAK`, `crates/sv-net/src/smart.rs`), and a failed live flow
  prompts one straight away. The scheduler looks at due rows every 500 ms, runs
  at most `CONCURRENCY` = 4 rows at a time, and keeps at least `MIN_GAP_MS` = 60 s
  between two rounds of one domain, so a busy moment delays a round by that gap.
  Every row that selects a family is measured **on that schedule whatever its
  traffic looks like**: a live, healthy flow never holds its row's turn back
  (`due_domains`, `crates/sv-net/src/probe.rs`), which is what lets a verdict
  that lands a second later label the flows a pass reset. Every successful round
  republishes its winner; a round that completes the method on some address and
  fails on others publishes the fastest success it measured; a round with no
  winner keeps the pin and hosts record it already had.
- Exits are configuration, state is a measurement — and state routes.
  `exits:{families,tunnel}` is the user's choice; `state`
  (`free`/`force_v4`/`force_v6`/`tunnel`) is committed by probe rounds
  (`CONSECUTIVE_EVALS` = 1: one completed round moves it), and a `tunnel` state
  keeps the row on stage 3 while `tunnel:true` — a new probe verdict or an edit
  that drops the tunnel (`reconcile_state`) replaces it. Any family the row did
  not select is never measured and never votes.
- Diagnose pollution from the reported sources: the probe (`ok`, `addr` inside
  the provider's announced range) plus the managed `hosts` block reported by
  `/api/smart` are what a DNS-pollution claim rests on; the engine reads names
  through the `resolvers` it reports, so compare against those.
- Subscription cache is refetched when older than one hour; the manual refresh
  button is asynchronous and obeys that same one-hour gate
  (`crates/sv-sub/src/source.rs:20,144-150`; `crates/sv-cli/src/main.rs:2484-2488`).
  See Subscription.

## Connect

The engine publishes its endpoint and its credential; only their location differs
per platform.

```powershell
# Windows: engine.json carries the token.
$e = Get-Content "$env:ProgramData\SmartVPN\engine.json" | ConvertFrom-Json
$H = @{ Authorization = "Bearer $($e.token)" }
Invoke-RestMethod "http://127.0.0.1:$($e.port)/api/state" -Headers $H
```

```sh
# macOS: engine.json is world-readable and carries no token; the credential is
# the 0600 file beside it, owned by the console user.
STATE="/Library/Application Support/SmartVPN"
TOKEN=$(cat "$STATE/token")
PORT=$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["port"])' "$STATE/engine.json")
curl -s -H "Authorization: Bearer $TOKEN" "http://127.0.0.1:$PORT/api/state"
```

Scripts do not need `Origin`; the `Host` header must be `127.0.0.1:<port>`.
401 → re-read the credential (`engine.json` on Windows, the `token` file on
macOS); a stale file is common. 403 → wrong `Host`/`Origin`.

`GET /api/state` carries the running build in its `version` field, and the live
netstack TCP socket count in `resident_sockets`, including half-open and draining
sockets;
it is not the accepted-flow count. The fork caps it at 288 and reaps
`LISTEN`/`SYN-RECEIVED` at 120 s. A count climbing toward that cap means repeated
or half-open connection load, not that a restart is the first answer. Auto-update is staged only: the
engine checks every 24 hours, verifies the signed manifest and zip, writes
`updates/<version>/` plus `pending.json` next to the executable, and the **next
start** swaps the files on its own; leave `pending.json` and `updates/` alone
while diagnosing. `SMARTVPN_UPDATE=0` turns
the updater off. `v0.2.0+` installs `SKILL.md` into `~/.agents/skills/smartvpn`
from the embedded copy when its `metadata.version` is newer.

Before relying on auto-update in a network where GitHub is unstable, check the
exact host chain: the feed is `github.com`, and the asset download follows an
HTTPS redirect to `release-assets.githubusercontent.com` (sometimes
`objects.githubusercontent.com`). Add those exact hosts to smart routing with
both families selected and no tunnel
(`exits:{"families":["v4","v6"],"tunnel":false}`); GitHub does not need the
tunnel exit. Otherwise the check or download errors and
no `pending.json` is written. Each smart-routing row matches exact host names,
so add separate rows (or deliberate aliases) rather than assuming a
`github.com` row covers the asset host.

## Data shapes (don't guess these)

`GET /api/smart` (no query) reads the **active group's** profile; `?group=X` reads
group X's profile — `live:true` with the full overlay when X **is** the group the
engine routes, `live:false` (stored config only) for an inactive one. Root:
`{version, resolvers, domains[] (live),
`smart:{version,resolvers,domains[]}, group, live, enabled, hits, passive, hosts,
diagnostics (live only)}`.
A profile carries three fields — `group`, `resolvers`, `domains` — and names no
node group: the group a tunneled domain dials comes from that policy group's
stage-3 rules (`crates/sv-control/src/lib.rs`).
`group` is the policy group this answer belongs to (`null` when nothing is active);
`live` says whether the engine is routing it. Only when `live:true` do `domains[]`
carry the engine's live `state/pin/last/generation/next_check_at/probe/selection_rev/receipt/round`,
the root carries `diagnostics` (the superseded-flow pool and the reaper counters),
`hits` counts smart hits by exit (`total`/`direct`/`tunnel`), and `passive` reports the
consecutive-failure counter's work — failed flows counted and rounds they asked
for. `diagnostics` and the per-row `receipt`/`round` are live engine state: they are
never part of the `smart` edit base, and a `PUT` that echoes them back writes nothing
(`crates/sv-control/src/lib.rs`). An inactive profile reads back as stored config, and the root
`hosts` block always reports the last sync of the **active** profile, never a
stored one.
`smart_problem` (a string) appears **only** when `smart.json` cannot be read or the
requested profile exists but fails validation — that is why the config looks empty;
fix the file, do not "re-add" domains. A group with no profile slot is an empty
profile (`domains:[]`, no problem), not an error.
`hosts` is the managed-block report: `{applied, written, written_pins:[{domain,ip}],
conflicts, error, pending, skipped:[{domain,reason}], warnings:[{domain,reason}]}`
— use `written_pins` (not `written`) to say which names are pinned, and quote
`warnings`/`skipped` before claiming a pin is in effect
(`crates/sv-control/src/lib.rs:691-822`).

Each smart entry:

| Field | Meaning |
| --- | --- |
| `aliases` | additional exact hostnames sharing this row's probe, state and pin; the first `domain` is the only name probed |
| `exits` | `{families:["v4","v6"],tunnel:bool}` — the exits the user selected: only selected families are probed and pinned; `tunnel:true` allows stage 3 when no selected family is usable. At least one family or the tunnel must be selected (`families:[] + tunnel:false` is a 400) |
| `state` | one of `free`, `force_v4`, `force_v6`, `tunnel` (literal strings): the last committed probe verdict, and it is **consulted at decision time** — a `tunnel` state with `tunnel:true` routes to stage 3 until the next probe round replaces it; the write path reconciles it against `exits` |
| `generation` | counts the row's committed transitions: a state change moves it, a pin refresh does not, so a moved value marks a real change under you |
| `selection_rev` | the row's selection identity: bumped once per real move (a state transition or a pin family/address change), never by a timestamp-only refresh. A published answer and a live flow both carry the rev they started against, so this is how you tell the row's current choice from a stale round |
| `receipt` | one word for the last **finished** round of that domain: `verified` (it published a route with a confirmed commit), `inconclusive` (it finished with nothing it could confirm — a move whose commit failed verification, or a round that measured nothing), `none` (a round is still running, or this name never had one). It never claims a refusal it cannot see |
| `round` | the round that owns this name's slot; `null` when none ever opened. `{outcome ∈ running/alternative/tunnel/no-alternative/inconclusive, base_rev (the rev the round opened against), validated_rev (the rev it published a route under; 0 = none), joined (how many flows its answer covers), age_ms (how old the slot is on the probe clock)}` |
| `next_check_at` | milliseconds on the model's clock when the next round is due; `0` means the row has not been scheduled yet |
| `probe` | `{at_ms, target, v4:{sample, addr?, method_ms?, tcp_ms?, ok}, v6:{…}}`; `sample` ∈ `fast/slow/failed/absent/inconclusive/not_measured`. `method_ms` is the full TLS/HTTP request time of the address the round chose — the number it ranked by; `tcp_ms` is that address's TCP connect time, kept for the tie-break and for diagnosis. `addr` can be present with `ok:false`: TCP answered there and the method did not. The answer is the **last completed round for that domain**, served from a cache an exit-set change does not clear — it can predate the current exit set or profile, so check `at_ms`, `state` and `exits` before trusting it; a tunnel-only row is never re-probed, so its cache stays as it was |
| `pin` | `{family, ips[], source, at_ms, target}` — what the managed hosts block writes; `target` is the exact resolution name the pin was measured for |
| `thresholds` | `{slow_ms}` — the row's latency line. A method that completes inside the 4 s budget is a success; at or below `slow_ms` the sample is `fast`, above it `slow`, and both sides carry traffic. The same number is the RTT line a smart-direct flow's watchdog judges that row against, floored at 300 ms |

Exit-set contract (this is the part an agent must get right before switching a
domain):

```text
exits.families = selected direct families (v4/v6)
exits.tunnel   = allow stage 3 when no selected family is usable
state          = committed by probe rounds, consulted at decision time (the tunnel leg)
```

- Only `exits.families` are probed (`probe_scope`/`probing_enabled`,
  `crates/sv-net/src/probe.rs`); the committed state never widens or
  narrows the scope, and unselected families never vote. The 60-second tunnel
  retry and the configured interval are **timed** rounds, and two rounds of one
  domain keep at least `MIN_GAP_MS` = 60 s between them, so a busy moment pushes
  recovery back by that gap.
- `families:[] + tunnel:true` is **tunnel-only**: not probed at all, every flow
  goes to stage 3.
- A row without the tunnel exit can never enter stage 3. When every selected
  family fails it stays direct: stage 3 and `block` stay out of the picture, and
  the row keeps publishing the address it last confirmed — a failed round writes
  a new pin only when it measured a better address
  (`crates/sv-smart/src/model.rs::decide`, `classify`).
- The classifier reads the selected families' samples only: any selected family
  with a success (`Fast` or `Slow`) → direct, `free` when both answered and
  `force_v4`/`force_v6` when only one did; every selected family `Failed` or
  `Absent`, with nothing `Inconclusive`/`NotMeasured`, → `tunnel` when
  `tunnel:true`, otherwise `free`. When the row allows the tunnel, a DNS
  resolution failure is recorded as `Failed` (not `Inconclusive`), so a name
  that cannot be resolved still votes for the tunnel.
- `state` is **consulted**, not just displayed: while `tunnel:true`, a
  `tunnel` state — kept by `reconcile_state` across an exit-set edit — sends
  flows to stage 3 until the next probe verdict replaces it. The edit itself
  queues that probe (`crates/sv-net::smart`, prompt channel), so re-read
  `GET /api/smart` after a probe round before concluding where the row routes.
- Editing the exit set prompts an immediate probe on the prompt channel, and a
  write never stores a state the exit set disallows — `reconcile_state` fixes it
  and clears the pin that pointed at a dropped family
  (`crates/sv-smart/src/validate.rs`).

So "make it use the tunnel" means one of two things:
`exits:{families:[],tunnel:true}` never probes and always hands flows to stage 3;
`exits:{families:[...],tunnel:true}` keeps probing and falls back to stage 3 only
when every selected family fails. Say which one you are applying. Either way the
tunnel exit only hands the flow to **stage 3**: which node group it dials comes
from that policy group's `[decide]` rules (`-> tunnel N`), not from smart routing — smart owns no
node group — and if that group has nothing to dial the flow goes direct. A
tunnel exit also stops appearing in the managed hosts block.

`/api/connections` rows always carry `age/conns/io/local/remote/proto/state/pid`
and always carry `process` — as a full path **or `null`** (kernel rows,
short-lived flows), never omitted. `cn`, `name`, `via`, `dial_ms`, `outcome`,
`ttfb_ms` are the ones that are **omitted** when unknown (flows not yet decided;
`cn` only when the remote address parses) — `crates/sv-cli/src/main.rs:459-468,540-563`.
`via` ∈ `direct` | `node` | `reject` (`crates/sv-net/src/relay.rs:1967,2133,2225`).
A missing `via`
does not mean direct: read `/api/runtime`'s `decision`/`traces` for that.
`process` is a full path and may be `null` — not a bug. `io` is a
**per-process cumulative** counter, so several rows share one number; rank
processes, not rows.

`/api/selection` root: `{revision, nodes_rev, health_rev, groups_rev, phase, groups[]}`
— **`phase` is at the root, not per group** (`crates/sv-net/src/select.rs:487-494`).
Each group: `{id, index, order, max_ms, basis(none|partial|measured), selected,
next_to_try, reason, rows[]}`; each row
`{name, state, usable, latency_ms, multiplier, rank, reason}`. `state` is one of
`alive`/`slow`/`unverified`/`dead`/`penalized`/`parked`; `usable` is still true
only for `alive` (the panel's red/green dot). `selected` is the name of the first
non-`parked` row, or `null` only when the group has no rows or every row is
parked; `next_to_try` is always `null`. Order is tier first
(`Alive < Slow < Unverified < Dead < Penalized < Parked`); inside the Alive and
Penalized tiers it is the group's mode key: `cost` = (multiplier, latency), so a
3x node with lower latency still ranks behind a 2x node. A group's `reason` is
non-null **only when it has no rows at all** (`select.rs:327-335`); otherwise
explain a null `selected` from root `phase` and `basis` (all rows parked).

`/api/nodes` (GET, array): `{name, server, port, multiplier, state, latency_ms,
groups:[{id,state,usable}]}` (`select.rs:425-446`, route `crates/sv-control/src/lib.rs:183`).
This is the only place to read **exact node names** before writing
`nodegroups.members`.

`/api/runtime` (diagnostics): `kinds {direct,tunnel,block}`, `totals`,
`unmatched`, `entries` (per rule hit counts), `stages`, `live` bytes,
(`stages` is zero-based: 0 = gate 1, 1 = gate 2, 2 = decide; `entries` keys are
`"<stage>:<entry>"`, and a flow left to `default:` counts in `unmatched`),
`smart_hits {total,direct,tunnel,domain_unknown}`, and a 200-row `traces` ring
(`at`, `app`, `dst`, `refs`, `steps`, `decision`, `smart`, and **`bytesIn`/`bytesOut`**,
`crates/sv-cli/src/main.rs:933-945`). `domain_unknown` counts
flows where smart routing is active but **no name could be learned at all**:
no entry in the learned domain→IP table and the ClientHello/Host peek produced
nothing (IP literal, non-HTTP protocol). Ordinary unmanaged domains that do have
a name are not counted. Every counter starts at the process start, so corroborate
a zero with `run.log` or `probe.at_ms`. The API is UTF-8; set the
console encoding (`[Console]::OutputEncoding=[Text.Encoding]::UTF8`) before
printing Chinese `steps`, or they look like mojibake.
For a smart hit the first `steps` line is `智能路由: 命中 <domain> → 直连` (with
`直连 v4` / `直连 v6` when the derived state forces one family) or
`智能路由: 命中 <domain> → 交给阶段三` (`crates/sv-net/src/smart.rs:576-591`). A
tunnel-exit hit then shows only stage 3 — `阶段三「策略路由」`, then
`<decide name>: 命中 <entry> → Tunnel(N)` or `<decide name>: 未命中 → 默认 <decision>`
(`crates/sv-rules/src/pipeline.rs:199-215`) — never a gate line, and a degraded
tunnel ends with `选定的组没有可拨节点 → 直连` with `decision` and `smart` both
reading Direct (`crates/sv-net/src/relay.rs:4098-4113`).

The last completed round for each domain lives in the probe scheduler's own
cache (`record_last_probe` / `last_probe`, `crates/sv-net/src/probe.rs`) and is
what `GET /api/smart` overlays onto the live rows; `probe.at_ms` says when it
ran. Use it to answer "what did the engine measure, and against which address".
The raw per-address TCP_INFO samples behind a flow's RTT, retransmit and
in-flight numbers (`crates/sv-net/src/tcpinfo.rs`, read by the watchdog) are not
part of the API: quote the flow's own `rtt_ms`/`retrans`/`in_flight` chips from
`/api/connections`, and ask for `info` logging when a case needs the samples
themselves.

## Diagnose first

| Symptom | First call | What to look for |
| --- | --- | --- |
| "VPN not working" | `/api/state` | `tun=false` + `tun_note` says why; `ipv6.up`; `next_refresh_s` |
| "Wrong/current node" | `/api/selection` | `selected` (first non-`parked` row, normally `rows[0]`); `state` (incl. `penalized`/`parked`), `usable`, `reason` |
| "Slow site" | `/api/smart` + `/api/connections` | entry `exits`/`state`, the probe **method** actually configured (`tls` vs a `http` request), `probe.v4/v6` (`sample`, `method_ms`, `tcp_ms`, `addr` — the cache can predate the current exits or profile, so check `probe.at_ms` first), `thresholds.slow_ms`, `next_check_at`; the user's real path from `connections.dial_ms`/`ttfb_ms`/`rtt_ms`/`retrans` and the traces; `hosts.error/pending`. A `slow` sample with `ok:true` is a working path that still carries the traffic — say the request time, then name the alternative the next round published |
| "I configured that domain, why is nothing pinned" | `GET /api/smart` | `group`/`live`: the domain may live in another group's profile — `GET /api/smart?group=X` for that inactive group answers `live:false` with no probes. A tunnel-only row, or a row currently in `tunnel` state, also never writes a pin: stage 3 owns its exit |
| "Domain is `tunnel` but flows still go direct" | `/api/runtime` + `/api/selection` | the trace's stage-3 line and `选定的组没有可拨节点 → 直连`: no subscription nodes, a `tunnel N` index with no such group, every node in that group parked, or its `members`/`only` match no subscription node — the dial order drops only parked nodes, so slow/dead/unverified/penalized are still dialable (penalized last); `selected` is the first non-parked row; `phase`/`basis` say why |
| "Where is traffic going" | `/api/connections` | `process`, `name`, `via` (`direct`/`node`/`reject` **or absent = unknown**), `io` |
| "Which rule caught it" | `/api/runtime` | `traces[].steps`, `decision`, `refs` |
| "A flow looks dead and nothing closes it" | `/api/connections` | `state` (`open`/`stalled`/`stopped`/`closed`) and, for a closed flow, `reset_reason` (`no-response`, `in-flight-stall`, `rtt-sustained`, `retrans-stall`, `retrans-loss`, `reset-requested`); `rtt_ms`/`retrans`/`in_flight` are absent until the watchdog has read a sample. A direct flow the row replaced keeps running while it carries data and is closed once it has been silent for 20 s |
| "Only some connections moved to the new address" | `/api/smart` + `/api/connections` | expected behavior: each round republishes `pin`/`hosts.written_pins` and new connections dial it, existing ones keep their path. Check `probe.at_ms`, `hosts.written_pins`, then the flow's `age` and `io` |
| "Probe ran and nothing moved" | `/api/smart` row `receipt` + `round` | `running` (still measuring), `no-alternative` (finished, nothing usable — no pin, no hosts change, nothing closed, correct outcome), `inconclusive` (finished with nothing confirmable), or the row's `selection_rev` having moved past `round.base_rev` (another selection is live, so this answer changes nothing). See “Reading one selection round” before touching config |
| "Old connections still on the retired address" | `/api/smart` root `diagnostics` | `superseded_pool.entries` / `oldest_silence_ms` plus `reaper.closed` / `deferred_by_cap`: a superseded direct flow carrying data is never closed, one silent for ≥ 20 s is closed by the next 1 s scan |
| "Quota/expiry" | `/api/state` + `/api/subscription` | `rx_dropped` (frames the capture path dropped), then `traffic.left/total/reset_day/expires_in_days` |
| "New connections hang, existing ones work" | `/api/state` | `syn_dropped` (new-flow SYNs refused at the 256-flow gate **before** netstack, one log line/second); `rx_dropped` non-zero instead means the stack could not keep up; `resident_sockets` near 288 means the netstack socket cap, not the 256 flow gate |
| "Memory keeps growing" | `/api/state` | `resident_sockets` first; it includes half-open/draining sockets and is capped at 288. The API does not expose private bytes; enable `log.cfg` = `info` (`%ProgramData%\SmartVPN` on Windows, `/Library/Application Support/SmartVPN` on macOS) only for a bounded diagnostic run |
| "Network died after the app was closed" | `Get-NetRoute` (Windows) / `netstat -rn -f inet` (macOS) + `smartvpn repair` | half-default routes (`0.0.0.0/1`, `128.0.0.0/1`, `::/1`, `8000::/1`) still on a SmartVPN adapter (Windows) or a `utun` default route (macOS); `repair` works with no engine running and creates no TUN, and on macOS a start also sweeps what its route journal still names |

Reading `/api/connections`: `process` may be `null` for short-lived or kernel
rows; that is not evidence of a bug. `io` is a per-process counter, not per flow.

## Safe change workflow

Read → show the exact diff to the user → write → read again.

| Goal | Call |
| --- | --- |
| Allow stage 3 as a fallback (keep probing) | `GET /api/smart`, set the row's `exits` to `{"families":["v4","v6"],"tunnel":true}`, `PUT /api/smart` — both families are probed; only when both are unusable does stage 3 answer direct / node group / block |
| Send a domain to stage 3 only (stop probing) | same row, `exits:{"families":[],"tunnel":true}` — say out loud that this row is never probed |
| Restrict a direct row to one family | `exits:{"families":["v4"],"tunnel":false}` (or `["v6"]`) — only that family is probed; a failure stays direct with no stage-3 fallback |
| Full direct probing, never VPN | `exits:{"families":["v4","v6"],"tunnel":false}` |
| Choose which node group a tunneled domain dials | the policy's `[decide]` rules (`-> tunnel N`), not smart: `GET /api/policy` → edit → `POST /api/reload` |
| Add a smart domain | append to `domains[]` (≤64) with an `exits` set, `interval_s ≥ 60` seconds — the panel edits **minutes** (default 10 = 600) |
| Remove a domain / stop smart routing | drop it from `domains[]`; an **empty list** is what turns the feature off (`crates/sv-net/src/smart.rs:65-72`) |
| Edit another group's smart profile (without activating) | `GET`/`PUT /api/smart?group=X` — X must be named by `policy.cfg` or `smart.json`; writing a stored profile never makes it live |
| Change rules (write + apply) | `GET /api/policy` for `revision`; `POST /api/reload {text, base_revision}`. A 409 means someone wrote first: re-read and reapply |
| Save rules without applying yet | `PUT /api/policy {text, base_revision}` (`crates/sv-control/src/lib.rs:414-429`) |
| Switch the active policy group | `POST /api/activate {group}` — the **only** activation path; 400 on an unknown group or an unusable target profile, 404 with no policy file |
| Create a group (empty or copied) | `POST /api/groups {name, copy_from?}` — writes `policy.cfg` + `smart.json`, never moves `active:` |
| Delete a group | `DELETE /api/groups?name=X` — removes the group and its profile (an orphan profile with no group is removed the same way); the **active** group is refused; 404 only when neither half exists |
| Node group order/threshold | `GET`/`PUT /api/nodegroups` (group key is `id`: A/B/C) |
| Exact node names for `members` | `GET /api/nodes` |
| Probe one domain now | `POST /api/smart/test` |
| Probe nodes now | `POST /api/probe` |
| Quit | `POST /api/quit` — explicit user confirmation only |

Every smart edit changes **`exits`**: `state` is committed by probe rounds, so
editing it directly is not how you route. The write *reconciles* `state` against
the exit set — a `tunnel` state holds while `tunnel:true` and keeps routing to
stage 3 until a probe verdict replaces it — and clears a pin that pointed at a
family the new exit set drops.

`PUT /api/smart` replaces **one profile slot** (the scoped group's); every other
profile in `smart.json` is copied through byte-for-value. Within the slot,
preserve fields you did not mean to change (`thresholds`, `last`, `pin`,
`generation`, `state_since_ms`, `next_check_ms`), and see the write prerequisites
under Smart routing — a fresh `GET` body does **not** round-trip.

`POST /api/activate` switches policy **and** smart routing together and may
interrupt live connections; treat it like `/api/quit` — state what will change and
get the user's confirmation first.

## Common tasks

Top talkers (group first: `io` repeats on every row of the same process):

```powershell
$c = Invoke-RestMethod "http://127.0.0.1:$($e.port)/api/connections" -Headers $H
$c | Group-Object pid,process | Sort-Object { ($_.Group | Select-Object -First 1).io } -Descending |
     Select-Object -First 5 @{n='process';e={ $_.Name }}, @{n='io';e={ ($_.Group | Select-Object -First 1).io }}
```

Explain the current node:

```powershell
$s = Invoke-RestMethod "http://127.0.0.1:$($e.port)/api/selection" -Headers $H
$s.groups[0].selected
$s.groups[0].rows | Select-Object -First 5 name,state,usable,latency_ms,multiplier,reason
```

If `selected` is `null`, the group has no rows or every row is `parked` — say
so from the root `phase`/the group's `basis` and `reason`; a null does not mean
"no alive node" (a first non-parked Slow/Dead/Unverified/Penalized row is still
selected). `next_to_try` is always null now. Never invent a node.

## Configuration reference (everything the panel can change)

The panel is a thin client over these payloads; an agent can do all of it.

### Policy (`GET`/`PUT /api/policy`, `POST /api/reload`, `POST /api/activate`)

`GET /api/policy` → `{path,text,revision,seeded}`. On a fresh install, a missing
policy is seeded and written once; an existing file is never overwritten, and a
legacy `policy.txt` is adopted first. The seeded policy is a working split:

```text
[gate] (empty, blacklist)
[gate] (empty, blacklist)
[decide] 分流
GEOIP: CN -> direct
ANY: -> tunnel 0
default: tunnel 0
```

`GEOIP: CN -> direct` keeps domestic destinations direct; everything else,
including non-CN traffic, goes to `tunnel 0`. The seed is not a minimal blank
file: if `GEOIP` is unavailable the `ANY` catch-all sends all traffic to the
tunnel, so keep the CN table present. A user policy with `ANY: -> tunnel 0`
behaves the same way and shadows `default:`; use explicit `DOMAIN-SUFFIX` /
`GEOIP` entries plus `default: direct` when only selected traffic should tunnel.

Keep `revision`; every write
must send it as `base_revision`. `PUT /api/policy {text,base_revision}` parses
then writes (no reload step); `POST /api/reload {text,base_revision}` writes
**and** installs atomically under the config lock; `POST /api/reload {}`
re-applies the file. A stale revision is
`409 Conflict` with the current `revision` and writes nothing: re-read the
policy, reapply the intended change, then retry. Omitting `base_revision`
performs an unguarded write for non-panel clients, so always send it in an agent
write.
Neither endpoint may move `active:`: submitted text whose `active:` names a
different group than the live one is a 400 that names `POST /api/activate`. A
name-only activation request answers **410** and points at
`/api/activate`.

`POST /api/activate {group}` is the only path that changes which group the engine
runs. One config-lock region writes the new `active:` and swaps the routing pair
(pipeline + smart profile) together, then recomputes hosts from the new profile:
the old group's managed hosts records disappear. 200 →
`{"ok":true,"active":"B","epoch":N}`; 400 on an unknown group, an unusable target
profile, or a failure before the swap (the previous policy text is written back);
404 with no policy file. A group with no `smart.json` slot activates with smart
routing off, which is not an error.

```text
active: Work              # which named group is in force
miss: direct              # gate-miss outcome: direct | block | tunnel N

group: Work
[gate] gate-one           # exactly two [gate] per group
mode: whitelist           # whitelist: hit→continue, miss→miss:
PROCESS: chrome.exe       # gate entries are conditions only
[gate] gate-two
mode: blacklist           # blacklist: hit→miss:, miss→continue
DOMAIN-SUFFIX: ads.example
[decide] split
GEOIP: CN -> direct
default: tunnel 0         # no decide entry matched: direct | block | tunnel N
```

### Gates vs decide: do not duplicate a condition

Stages 1 and 2 only **admit or reject**; they never choose a tunnel. Stage 3 is
the only stage that picks direct/tunnel/block. Therefore:

- A gate condition and a decide condition serve different jobs. Putting the same
  domain in both is usually redundant.
- If a whitelist gate already selects exactly the domains you want and
  `miss: direct` sends everything else direct, stage 3 only needs the fallback,
  e.g. `default: tunnel 0`. Do not add the same domains again.
- If you are not using a gate as an allow-list, skip the gate and use stage 3
  entries (`DOMAIN-SUFFIX: ... -> tunnel N`) plus `default: direct`.
- `default:` is the final catch-all. An unconditional `ANY:` entry shadows every
  later decide entry and `default:`; do not add it just to repeat the default.

- Conditions are ANDed with ` + `; **repeating the same kind is an OR**
  (`DST-PORT: 443 + DST-PORT: 8443` matches either) — `pipeline.rs:261-270`
  collects into one list, `crates/sv-rules/src/lib.rs:180-235` requires each
  non-empty kind. Kinds: `ANY`, `GEOIP` (CN only, IPv4 and IPv6), `DST-PORT: 443`,
  `DOMAIN: example.com`, `DOMAIN-SUFFIX: example.com`, `PROCESS: chrome.exe`,
  `IP-CIDR: 10.0.0.0/8`.
- `DOMAIN:` is exact. `DOMAIN-SUFFIX:` matches the apex and subdomains on a
  label boundary; it is not a glob. Do not write `*` or `?` in either rule:
  `DOMAIN-SUFFIX: example.com` already covers `example.com`, `a.example.com`
  and `a.b.example.com`, while `*.example.com` is not valid. Both the rule form
  and the policy parser reject `*`/`?` with a line-numbered error, so a wildcard
  never reaches matching. Both gate stages and the decide stage use the same parser.
- Decisions (`miss:`, `default:`, `-> ...`): `direct`, `block`, `tunnel N`
  (N is the **index** in `/api/nodegroups.groups`, not the group id — `tunnel A`
  is a 400 `bad tunnel group`, `pipeline.rs:209-222`, `policy.rs:141-151`).
  A `tunnel N` with nothing to dial (no subscription nodes, or that group's dial
  order is empty) degrades to **direct** at flow time — the same rule a smart
  tunnel hit follows, because a smart hit is decided by this stage alone.
- A group needs exactly two `[gate]` and one `[decide]`; `exit:` is rejected
  (`pipeline.rs:326-352`).
- **An empty gate is OFF**: the flow continues and `miss:` is *not* applied.
  Adding the first entry turns that gate ON immediately; removing the last
  entry turns it OFF again. Once ON:
  - non-empty **whitelist**: hit → continue; miss → the global `miss:`;
  - non-empty **blacklist**: hit → the global `miss:`; miss → continue.
  Both gates share the same `miss:`. Adding one whitelist entry can therefore
  send every non-matching flow to `miss:` (often direct); it does not merely
  “filter later.” Clearing a whitelist does not block everything
  (`pipeline.rs:88-95`).
- Multiple `group:` sections are allowed; `active:` picks one by name, and a name
  that matches nothing **silently falls back to the first group** (`policy.rs:169-171`)
  — switch groups with `POST /api/activate` instead of editing the line, and never
  duplicate a group name (parse and save both refuse it).
- On 400 nothing was written (both write paths parse first).

### Group profiles (`POST`/`DELETE /api/groups`)

A policy group is two documents: its stage set in `policy.cfg` and its smart
profile slot in `smart.json`. `POST /api/groups {"name":"C","copy_from":"Work"}`
creates both; `copy_from` omitted (or blank) builds an empty group.

- 200 → `{"ok":true,"group":"C","copy_from":…,"active":false}` — the new group is
  **never** activated. 400: a blank or control-character name, a name already used
  by a policy group **or** a `smart.json` profile, an unknown `copy_from`, a
  profile that fails validation; 404: no policy file; 500: a write failed and the
  `smart.json` bytes were restored first. Every refusal writes nothing.
- **Copy semantics.** Policy: both gates (mode + entries), the decide stage
  **including its `default:`**, and the file's `miss`. Smart: `resolvers`,
  and per domain `aliases`, `method`, `request`, `interval_s`, `thresholds`,
  `exits` (`auto_http` is re-derived from the request string; the exit set is
  configuration, so it is copied, not reset — `crates/sv-control/src/lib.rs:877-892`).
  Runtime state is **reset and re-derived**, not copied: `pin:null`, `last`
  back to `absent/absent`, `generation:0`, `state_since_ms:0`, `next_check_ms:0`,
  `state` reconciled to the copied exit set (a tunnel-only
  source lands in `tunnel` at once). The copied row is measured on its own
  clock: the next round publishes its address.
  Subscription and node groups are never copied.
- **Empty group:** gates with no entries, a decide stage with no entries and
  `default: direct`, profile `{resolvers:[], domains:[]}` — no domains means no
  smart routing for that group, which is a legal state, not a missing file.
- `DELETE /api/groups?name=X` removes the policy group **and** its profile slot.
  The **active** group is refused (400, the message names `POST /api/activate`):
  activate another group first. A name the policy has no group for but `smart.json`
  still has a slot for (an orphan left by a half-finished create or a hand-edited
  policy) is deletable too: the slot goes and the call succeeds — that delete is the
  only way to free such a name, because `POST /api/groups` refuses it while the slot
  exists. 404 only when neither half names it. Renaming a group is not supported —
  the name is the profile's identity.

### Node groups (`GET`/`PUT /api/nodegroups`)

`PUT` requires **exactly three group objects** — a one-group body is a 400
(`crates/sv-control/src/lib.rs:561-589`). Send all three every time:

```json
{"version":2,"groups":[
  {"id":"A","members":[],"only":[],"order":["cost"],"max_ms":500,"on_fail":"next","prefer":null},
  {"id":"B","members":["🇯🇵 JP 01"],"only":[],"order":["latency"],"max_ms":300,"on_fail":"next","prefer":null},
  {"id":"C","members":[],"only":["IEPL"],"order":[],"max_ms":500,"on_fail":"next","prefer":null}
]}
```

- `id` is how the panel API and the CLI address a group (`POST /api/probe
  {"group":"A"}` accepts id **or** numeric index); policy `tunnel N` uses the
  array index, so `id` never appears in a policy file. Smart routing references
  neither — it owns no node group.
- `members: []` = every node; otherwise **exact node names** from `GET /api/nodes`
  (a name not in the subscription is reported in `warnings`, not rejected).
- `GET` emits `all: true` when `members` is empty, and `PUT` with `"all": true`
  **clears `members`** (`lib.rs:618-622`). A GET→edit→PUT round-trip must send
  `members` (never `all`) for a group that has an explicit list, or the list is
  silently replaced by "every node".
- `prefer` is a tie-break only; **omitting it clears it** (`lib.rs:630`,
  `groups.rs:119-137`) — the panel always sends it back (`ui/public/policy.html:724-725`).
- `only` is a **case-sensitive substring** filter on node names (`groups.rs:168-170`).
- `order`: `[]` (config order), `["cost"]`, `["latency"]`; unknown keys are dropped
  with a warning, `cost` wins if both are present (`groups.rs:85-107`).
- `max_ms` separates `alive` from `slow` (above it ⇒ `slow`); a `slow` node is
  still selectable as the first non-parked row, it just sorts after the Alive
  tier; `0` means 500, the floor is 50 (`groups.rs:114-118`). `on_fail` only `next`.
- Response also carries `resolved_members`/`warnings`.

### Smart routing (`GET`/`PUT /api/smart`, `?group=`)

`smart.json` is **v2**: one profile per policy group, keyed by the exact group
name. The `version:1` field in the `GET /api/smart` wrapper is the **API schema**
version; the file's own shape is `{version:2, profiles:[…]}`.

```json
{"version":2,"profiles":[
  {"group":"Work","resolvers":["114.114.114.114"],
   "domains":[{"domain":"github.com","method":"http",
               "request":"https://github.com/",
               "interval_s":600,"exits":{"families":["v4","v6"],"tunnel":false}},
              {"domain":"google.com","interval_s":600,
               "exits":{"families":[],"tunnel":true}}]}
]}
```

`exits` is the row's user-chosen exit set; the second row above is tunnel-only
(never probed, always stage 3). Write `exits` on every row: a payload that omits
it is filled in from the state the row carries (`Domain::ensure_exits`), so a
hand-built body can end up with a narrower exit set than intended.

A profile's fields are `group`, `resolvers` and `domains`; the node group a
tunneled domain dials is chosen by that policy group's stage-3 rules, so the
profile names none.

- Only the profile named by `policy.cfg`'s `active:` is probed, published to hosts
  and consulted for decisions. The others are stored bytes: a hand-broken
  **inactive** profile is preserved and cannot disable routing or quarantine the
  file; only a broken **root** JSON moves the file to `smart.json.bad` (smart off),
  and an invalid **active** profile turns smart off while the file stays.
- `GET /api/smart` (no query) reads the active profile; `?group=X` reads X's
  profile — `live:true` (with probe/hits overlay) when X is the routed group,
  `live:false` (stored config only) for an inactive one. A name in neither
  `policy.cfg` nor `smart.json` is a 400; a policy group with no slot reads as an
  empty profile.
- `PUT /api/smart` takes **one profile payload** `{group, resolvers,
  domains}` — not the file. No query writes the active profile (400 when nothing
  is active); `?group=X` writes X's slot, creating it when X is a real policy
  group. A payload without `group` belongs to the group the request is scoped to;
  a stray `version` is ignored — the store's version is not the caller's business.
  Writing a stored profile never makes it live.

**Write prerequisites** (`prepare_for_write`, `crates/sv-smart/src/validate.rs`):
- A profile carries `group`, `resolvers` and `domains`; the node group a tunneled
  domain dials is decided by that policy group's stage 3 at flow time.
- `resolvers` entries must be literal `IP` or `IP:port` (a hostname is a 400);
  empty means "use the system resolver".
- `domain` is an **exact hostname**, written bare (not a URL, not `host:port`);
  uniqueness is across **all** names of all rows (`domain` plus `aliases`), not
  just `domain`; ≤64 entries per profile. `interval_s` is **seconds**: `≥ 60` (1 minute),
  and a missing value defaults to `600` (10 minutes) — the panel's column is minutes.
- An empty `domains[]` is valid and **turns smart routing off for that group**
  (`smart.rs:65-72`).
- `method`: `tls` | `http`; `tls` is the default; `http` is for a custom request/template.
  `exits` follows the exit-set contract above: at least one family or the tunnel
  must be selected — `families:[] + tunnel:false` is a 400 whose message says
  `at least one of IPv4, IPv6 or tunnel must be selected`. Any `state` the
  payload carries is reconciled against the exit set before writing.
- `thresholds` carries `slow_ms` (default 800): the row's own latency line, which
  labels a successful sample `fast`/`slow` and sets the RTT line that row's
  direct flows are watched against. Raising it relaxes both at once; it never
  turns a success into a failure — only the 4 s method budget does.
- PUT replaces that one slot; every other profile keeps its bytes. Within the
  slot, read first and preserve `thresholds`, `pin`, `last`, `generation`,
  `state_since_ms`, `next_check_ms`. On a row whose **exit set you changed**,
  drop the carried `pin` and any forced `state`: the engine re-derives the
  state and queues an immediate probe.
- `GET /api/smart` returns a wrapper `{smart, domains, hosts, group, live, …}`;
  **PUT the inner `smart` object**. The wrapper also deserializes (no
  `deny_unknown_fields`), but it drops the engine-owned
  `probe`/`next_check_at` and discards `hits`/`passive`/`hosts`, so it
  is the lossy choice, not a 400.
- `POST /api/smart/test {domain,method,request}` probes once (no write) through
  the **active** profile's resolvers — it takes no group — and runs the same
  strict validation; the cheap way to check a `request` before a PUT
  (`lib.rs:887-949`).

`request` mode is decided by the **string**, never by the submitted `auto_http`,
which the write path recomputes and ignores (`validate.rs:207-228`):
- empty or an `http(s)` URL → URL mode: scheme http/https, **no userinfo**, port ≠ 0;
  a custom URL's host may differ from the entry `domain` — it is resolved and
  dialled verbatim, and the row name is what hosts publishes (`validate.rs:419-438`).
- otherwise → template mode: must start `GET `/`HEAD `, no body (no non-zero
  `Content-Length`, no `Transfer-Encoding`), origin-form target (no absolute URI),
  and a `Host:` header equal to the entry domain or containing `{host}`
  (`validate.rs:440-490`). ≤ 8192 bytes.
- `method` ≠ `http` clears `request` and `auto_http`.

### Several domains on one row (aliases)

- One row is probed once: `domain` (the first name). `aliases` are not probed,
  not scheduled on their own, and do not switch family on their own.
- The row's exit set, derived state and hosts address apply to `domain` and to
  every `aliases` name at the same time.
- The managed hosts block writes every name on this row to the same IP — except
  a tunnel-only row, or a row currently in `tunnel` state, which writes none at
  all (stage 3 decides its exit). DNS
  allows this override, but **it is only valid when those names really point at
  the same set of addresses**.
- A custom HTTP probe URL is used verbatim: its host is not required to equal the
  row's domain and is never rewritten. Probing, latency measurement and the hosts
  pin all use the address the URL host resolves to.
- Whitespace, commas and semicolons all separate multiple names; the first is the
  probed name.

**Measure before adding** (do not trust the configuration alone):

1. Actually resolve A and AAAA for every name and compare the address sets and
   address families: `Resolve-DnsName <name> -Type A,AAAA` (or an equivalent
   Agent tool).
2. Require every name to have a usable address in the same address family; if the
   sets clearly differ, **do not merge them into one row** — keep separate rows,
   or have the user confirm.
3. Verify the candidate address is reachable with a real connection; if needed,
   run `POST /api/smart/test` first, which only tests the first name.
4. After saving, confirm that `hosts.written_pins` from `GET /api/smart` covers
   every name, and that the relay hits the same state for an alias.

### Latency line, rounds, and resolvers

A row's `thresholds.slow_ms` (default 800) is the engine's latency line for that
domain, and it is one number used twice:

- A method that completes inside the 4 s budget succeeded; at or below `slow_ms`
  the sample is `fast`, above it `slow`. Both sides win the round when they are
  the fastest answer, and both carry traffic: a 900 ms success on a row with
  `slow_ms: 800` keeps serving the domain, and a later round that measures a
  faster address replaces it.
- The same number, floored at `IP_ONLY_RTT_MS` (300 ms), is the RTT line the
  watchdog watches that row's direct flows against (`direct_threshold`,
  `crates/sv-net/src/relay.rs`). The flow's suspicion line and the probe's
  latency line are one configured value, so a row the user allowed to answer in
  900 ms never has its flows declared suspect at 300 ms.
- The line is configuration: the panel column and `PUT /api/smart` set it per
  row, and the row keeps it across a reload and across a group copy.

One round per row runs on the row's `interval_s` (≥ 60 s, default 600). A row
committed to `tunnel` that still has probeable families re-tests the direct path
every 60 s; a tunnel-only row is judged by the flows it carries. Every finished
flow feeds the domain's consecutive-failure counter, and the second consecutive
failure inside 300 s asks for one round; a failed live flow prompts one straight
away. The scheduler looks at due rows every 500 ms, runs at most
`CONCURRENCY` = 4 rows at a time, and keeps at least `MIN_GAP_MS` = 60 s between
two rounds of one domain, so a busy stretch delays a round by that gap. One
completed round commits the state (`CONSECUTIVE_EVALS` = 1): any selected family
answers → direct (`free`, or `force_v4`/`force_v6` when only one family
answered); every selected family fails → `tunnel` when the exit set allows it,
otherwise the row keeps serving direct on the address it last published.

Configure 2–3 **IPv4** DNS servers from different providers (for example
223.5.5.5, 1.1.1.1, 8.8.8.8); `resolvers` is **one set per group profile**, and
whichever group is active uses its own set. While the engine is pinned to the
physical interface, IPv6 **DNS server addresses** are skipped: the code only
has a proven IPv4 source-address pin. This does **not** disable AAAA queries:
an IPv4 resolver can return IPv6 addresses, and selected IPv6 destinations are
still probed. Use IPv4 DNS server addresses in `resolvers`.

How one round measures: the engine **queries every resolver in parallel**, merges
unique candidates per selected address family, and **runs the configured TLS/HTTP
method on every candidate concurrently** — no candidate cap, and the round waits
for all of them before it ranks, so a fast answer cannot hide a better address.
Each candidate carries two numbers: `method_ms`, the full TLS/HTTP request time,
is the ranking key, and `tcp_ms`, the TCP connect time, is the tie-break and the
diagnostic. The lowest `method_ms` wins, then `tcp_ms`, then family order, and
only a method that completes inside the 4 s budget is a candidate at all — a fast
TCP connect that drops TLS never wins. That winner goes into the row's `pin` and
the managed hosts block, so the next connection the application opens dials it.
A connection already running keeps the path it dialled; the direct flows left on
the superseded path are closed once they have been silent for 20 s, while any
flow still carrying data keeps running.

An address a live flow proved bad is quarantined and excluded from the next
round for 15 minutes (FIFO); when all resolved addresses are quarantined only the
earliest is released (tunnel-selected rows go to the tunnel instead), and a
success on one address does not clear another's quarantine. A long-lived flow
with cumulative retransmits ≥ 1024 bytes while no upstream application payload
arrives for 60 s is half-dead: it is closed, its pin quarantined, and a fresh
round prompted — the cumulative count may already be flat, the missing upstream
payload is what makes it a stall. A smart-direct row also rejects a destination
family it did not select (a v4-only row rejects an IPv6 direct flow), and
quarantine records the actual peer together with the persisted pin.

A manual `POST /api/smart/test` answers
`{ok, domain, host, port, tls, kind, v4, v6, elapsed_ms}`; each family side
carries `{family, sample, chosen, method_ok, tcp_ms, method_ms, candidates[],
attempts[]}` and each attempt `{addr, source, ok, chosen, tested, tcp_ms?,
method_ms?, reason?}` — every address the round attempted, the one it chose, and
why the others did not make it (`kind` plus `port`/`tls` say what the probe
really aimed at). The manual test measures and reports: it leaves the row's
`state`, `pin`, hosts records and counters exactly as they were. It probes only
the matching row's selected families; an ad-hoc name that matches no row is the
case that measures both families.
Several independent providers reduce single-point failure and the impact of a
single polluted DNS at the same time.

### Reading one selection round (receipt, round, pool, latch)

"The probe ran — why did nothing move?" is answered by the row's `receipt` and
`round`, not by another config write:

- `round.outcome: "running"` with `receipt: "none"` — the round is still
  measuring. A round runs the configured method on every resolved address and
  waits for all of them inside the 4 s budget, so `age_ms` of a few seconds is
  normal; re-read after it finishes.
- `"no-alternative"` (with `receipt: "none"`) — the round finished and found
  nothing usable: no pin written, no hosts change, nothing closed, no ladder
  step. The row keeps serving on the address it already had, and the flows that
  joined that round latch `no-alternative` instead of re-asking.
- `"alternative"` with `receipt: "verified"` and `validated_rev != 0` — the new
  route is committed and the row's `selection_rev` equals `validated_rev`. Flows
  dialled after it use the new address; direct flows left on the old one are in
  the pool and the reaper closes them once they have been silent for 20 s.
- `"tunnel"` with `receipt: "verified"` — the row moved to stage three because
  every selected direct family failed (including an unresolvable name), so no
  direct pin is written for it; the tunnel leg is measured for diagnostics but its
  verdict does not gate the switch.
- `"inconclusive"` / `receipt: "inconclusive"` — the round finished with nothing
  it could confirm, and that one word covers two different finishes (a move whose
  commit failed verification, a round that measured nothing). Say which one the row's own samples support
  before proposing a fix.
- `base_rev` behind the row's `selection_rev` while `validated_rev` is `0` or a
  different rev — the row moved on while this round was measuring, so its answer
  is not the live selection: the flows it covered latch `stale-generation` and
  nothing moves.

The card root's `diagnostics` says what the recovery machinery is holding:
`superseded_pool {entries, oldest_silence_ms}` counts the superseded direct
flows waiting out their silence deadline, and `reaper {scans, closed,
deferred_by_cap, dropped_ended, panics}` is that 1-second loop's own tally. A
growing `entries` with a large `oldest_silence_ms` means flows are still
carrying data on a retired route — expected while they are busy, not a defect;
`deferred_by_cap` counts due flows the 32-per-scan bound pushed to the next
second.

The per-flow latch (`normal`, `probe-pending`, `superseded`, `no-alternative`,
`committed`, `gate-refused`, `hosts-failed`, `stale-generation`, `abandoned`) is
flow state with no API field: read it from `run.log` with
`%ProgramData%\SmartVPN\log.cfg` = `info`, where the pass lines name how many
flows they latched and why. Never infer it from a flow's `state` chip.

### Egress queueing / stalled full-size transfers

The engine offers a **one-packet diagnostic**, not a throughput test: `POST /api/smart/packet-test {url, timeout_ms?}` resolves and dials the URL through the pinned direct path, sends the request, consumes the response head, then waits for the **first body data** and stops immediately (read buffer capped at 1500 bytes; fewer than 1500 still counts as success). The deadline starts before DNS and covers resolve + dial + TLS + request + head + first body; on timeout the report has `stalled: true` and names the phase (`resolve`/`dial`/`tls`/`head`/`body`). HEAD/204/304/`Content-Length: 0` or EOF before body is not a valid test (`reason: "no body"`). The diagnostic measures and reports; it writes nothing to smart state, pins or hosts.

The engine does **not** measure sustained throughput and does not fix gateway filtering. The Agent must supply a free, long-response URL (for example a provider's `/v1/models`) or run its own large-transfer test. ICMP does not pass through content filtering, so a ping is not evidence. One returned packet means the queue is moving at that moment, not that sustained transfer is healthy.

- Small requests fine but a full-size real request that never comes back → the
  filtering queue; small requests fail too → check the local stack and the node
  first. Never use ICMP to judge content filtering; use a do-not-fragment ping only
  when path MTU is suspected on its own.
- This is a path/gateway problem, not a smart-routing defect; do not promise the
  program fixes it or routes around it automatically.
- Once a faster path is found, land it one of two ways, and tell the user out loud
  that a manual hosts entry is never updated automatically:
  1. Preferred: keep only the usable family checked in the row's **exit set**
     (for OpenDesign keep IPv4, uncheck IPv6, because the IPv6 Unicom gateway is
     too slow); leave 隧道 unchecked unless the user accepts stage 3 as the
     fallback. Probing and hosts are maintained by the engine.
  2. Or add `IP <domain>` by hand **outside the managed hosts block**. The engine
     detects a user record with the same name and skips it (never overwrites), but
     that entry is fixed, never refreshed by probes, and the user must maintain it;
     run `ipconfig /flushdns` afterwards.
     - Never edit the managed block itself: the next probe overwrites it.

### Subscription

- `GET /api/subscription` → `{has_url,url(masked),state,nodes,probes,traffic{left,total,reset_day,expires_in_days}}`;
  `url` is **masked** (the address carries the account token), so never PUT what you
  read back; `traffic` is `null` until a subscription has loaded
  (`crates/sv-cli/src/main.rs:1190-1227`). `state` is a human-readable Chinese
  string (fetching…, updated: N nodes, cooling down: N seconds before the next
  fetch is allowed) — read it to learn what the last refresh did.
- `PUT /api/subscription {"url":"https://…"}` saves the address; it must start
  `http://` or `https://` (`main.rs:1229-1233`), and saving **resets the fetch gate**
  (`main.rs:1240-1247`). Nothing is fetched by the PUT itself.
- `POST /api/subscription/refresh` is **asynchronous**: it only raises a flag and
  answers `{ok:true}` immediately (`main.rs:1177-1188`); the loop then honours the
  same one-hour success gate as the automatic path — after a success the next fetch
  is `now + 1h`, so a click inside that window reports a cooling-down message and
  hits no network
  (`main.rs:2484-2488`, `crates/sv-sub/src/source.rs:144-150`, `http.rs:95-99`).
  Poll `GET /api/subscription`
  `state` for the result; with no saved URL the call returns `{ok:false,error}`.

### Node probe

`POST /api/probe` body: `{}` (all), `{"group":"A"}` (id **or** numeric index,
`select.rs:393-401`), `{"only":["IEPL"]}`, or `{"names":["…"]}`. Returns
`{rows,stale,revision,selection}`; it never changes config.

`{}`, `group` and `only` **skip `parked` nodes**; `names` forces a measurement
of them (an explicit user action, so a named parked node is probed and a success
clears `parked_at`, out of the pool). The only automatic node-side probe is a
full round every 10 minutes (`NODE_PROBE_INTERVAL_S` = 600, `force=true`, all
nodes including Parked/Penalized); a node problem never triggers a probe —
retransmission (`RetransStall`) or `NoResponse` writes only the 4 s persistent
penalty and `NoResponse` closes the affected flows directly. Probe success
clears penalty and `parked_at`; probe failure clears penalty, records failure
and writes `parked_at` (Parked, skipped by new flows until the next 10-minute
probe succeeds). An unknown `group` is a 400 whose message says there is no such
node group; a group that resolves to no nodes returns empty rows, not a full
round (`crates/sv-control/src/lib.rs:988-1008`).

### Agent Tick (temporary access: `POST`/`GET`/`DELETE /api/tick`)

A **Tick** opens **temporary access** for one exact hostname for a bounded time —
开启临时访问权限 without touching the user's config. It is memory-only: no policy
file, smart profile or panel setting changes, every tick is gone when the engine
stops, and the next start's hosts rebuild clears any pin a killed run left
behind. Expiry is automatic — one 1 s loop per process drops dead ticks and
rebuilds hosts when any expired; there is no cleanup call to remember
(`crates/sv-net/src/tick.rs`, `crates/sv-control/src/lib.rs:2091-2240`).

- `POST /api/tick` body `{domain, mode, ip?, ttl_s?}` — the engine consults a
  live tick **before smart routing and before both gates**: a matching flow
  never runs a smart pin or a gate (`crates/sv-net/src/decision.rs:84-120`).
  - `mode:"ip"` **requires** `ip` — one public unicast address (loopback,
    private, TEST-NET and other reserved ranges are refused). The engine
    pins that address for the domain in the **hosts file**, and the flow is
    forced **Direct to that address** — stage 3 does not run. The POST only
    commits when the hosts write actually published the pin; a 409 means
    the registry entry was rolled back.
  - `mode:"tunnel"` **forbids** `ip`: it forces **stage 3 only** — the
    flow's route is whatever stage 3's rules decide for that name (direct,
    a node group, or block), gates and smart routing having been skipped on
    the way in. If the group stage 3 picks has no dialable node, the flow
    degrades to direct and the runtime feed reports the tick as direct. No
    hosts write.
  - `ttl_s` is **1–180 seconds, default 60**. Reply:
    `{domain,mode,ip,ttl_s,expires_at_ms,replaced}` — first install 201
    (`replaced:false`), re-POST of the same domain replaces it with 200.
- `GET /api/tick` → `{ticks:[{domain,mode,ip,expires_in_s,expires_at_ms}]}` in
  stable domain order, so two reads diff without noise.
- `DELETE /api/tick?domain=X` → 200 `{ok:true,domain}`; for an `ip` tick the
  hosts block is rebuilt right away, so the pin never outlives the route. An
  unknown domain is 404.

Two limits to state before relying on a tick:

- A tick matches only a flow whose **name the engine knows** — TLS SNI or HTTP
  Host. A raw-IP connection or TLS without SNI never matches, and the match is
  the exact hostname: a tick for `api.example.com` says nothing about
  `example.com`.
- The `ip` pin lands in the **hosts file**, which is machine-global: every
  process on the machine resolves that name to the pinned address while the
  tick lives, not only the agent's flows. Delete it, or let the TTL lapse, when
  done. Live flows are traced in the runtime feed's own `tick` bucket.

Examples (credentials from [Connect](#connect)):

```powershell
# Windows: pin a domain to a real address for two minutes. No cleanup call:
# the TTL lapses on its own and the expiry loop pulls the hosts pin with it.
Invoke-RestMethod -Method Post "http://127.0.0.1:$($e.port)/api/tick" -Headers $H `
  -ContentType "application/json" `
  -Body '{"domain":"example.com","mode":"ip","ip":"8.8.8.8","ttl_s":120}'
Invoke-RestMethod "http://127.0.0.1:$($e.port)/api/tick" -Headers $H   # watch it lapse
```

```sh
# macOS: force the tunnel for one name for the default 60 s, and check what is live.
curl -s -X POST -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"domain":"example.com","mode":"tunnel"}' "http://127.0.0.1:$PORT/api/tick"
curl -s -H "Authorization: Bearer $TOKEN" "http://127.0.0.1:$PORT/api/tick"
```

### Panel-only (no API, no config effect)

The panel's pause-refresh control, the feed's app/destination filters, folding a
group, dragging the feed height, and the rail's **viewing** selection (`VIEW`) —
which group the panel is showing is view state; the server only knows `active:`.
A rail click changes
nothing, so never assume a viewed group is live: read `live` from `/api/smart`.
Do not try to script these; they are view state.

## Common mistakes

- Editing the config files directly: the engine **does** hot-reload them
  (policy ~1 s, nodegroups ~2 s, smart ~2 s — `crates/sv-net/src/relay.rs:1240-1265`,
  `relay.rs:1315-1337`, `crates/sv-cli/src/main.rs:1493-1515`), but there is **no
  validation**: a broken policy silently keeps the previous one; a broken
  **root** of `smart.json` is renamed to `smart.json.bad` with smart routing turned
  off, while a broken **inactive profile** is preserved untouched and a broken
  **active profile** only turns smart off (`main.rs:1428-1452`). Use the API, which
  reports every problem before writing.
- `PUT /api/nodegroups` with one group (400), or GET→edit→PUT that sends
  `"all":true` / omits `prefer` and silently wipes a member list or a tie-break.
- `GET /api/smart` → append a domain → `PUT`: the body is **one profile**
  (`{group, resolvers, domains}`), not the file; a no-query save needs an
  active group, `?group=X` needs X named by `policy.cfg` or `smart.json`, and
  every row you send carries its own `exits`.
- Assuming a domain configured in another group is being probed or pinned: only the
  active group's profile runs. `GET /api/smart?group=X` answers `live:false` for an
  inactive X (no probe samples, hits, or hosts of its own); the same route answers
  `live:true` when X is the routed group.
- Trying to switch groups by editing `active:` (`PUT /api/policy` / `POST
  /api/reload` → 400) or by calling any activation endpoint other than
  `POST /api/activate {group}`, which is the only path.
- Deleting a group with `DELETE /api/groups?name=` while it is active (400), or
  expecting a rename to carry its profile (renaming is not supported).
- Assuming a smart entry covers subdomains.
- Reporting "node X is current" from `/api/state` (it only has `selection_rev`).
- Thinking a smart row's tunnel exit names a node group: smart owns none. The row only
  hands the flow to stage 3; the group comes from that policy group's
  `-> tunnel N` rules, and with nothing to dial the flow goes direct.
- Expecting a tunnel-only row, or a row currently in `tunnel` state, to show up
  in `hosts.written_pins`: it never writes a pin.
- Expecting a row without `tunnel:true` to fall back to stage 3 when its direct
  probes fail — it stays direct and keeps serving on the address it last
  published.
- Editing `state` to change routing: `exits` is the user's choice and `state` is
  committed by probe rounds. A `tunnel` state does route to stage 3 while
  `tunnel:true`, but the next completed round replaces it, so it is not a stable
  control.
- Reporting five rows with the same `io` as five busy connections (it is one
  process counter).
- Treating a missing `via` as "direct": it means the flow has no decision
  recorded yet; check `/api/runtime` traces before concluding.
- Calling a `slow` sample a failure: `slow` with `ok:true` is a working path that
  keeps serving the domain. Quote the measured `method_ms`, the row's `slow_ms`,
  and the 4 s budget, then say what the next round published.
- Reading `tcp_ms` as the routing score: a round ranks by `method_ms`, and the
  TCP time only breaks a tie and explains a handshake that died later.
- Promising an existing connection will move when the pin changes: new
  connections dial the new address, a superseded direct flow closes after 20 s of
  silence, and a flow still carrying data keeps its path until it ends.
- Treating `probe` as the current round: it is the last completed one — check
  `probe.at_ms` against `state`, `exits` and `next_check_at` before explaining
  where a row routes.
- Reading `receipt: "none"` as the engine refusing: it means a round is still
  running or the name never had a slot. The measured “nothing better” answer is
  `round.outcome: "no-alternative"`, and the engine deliberately closes nothing
  in that case.
- Promising a connection will move because `round.outcome` says `alternative`:
  only a `verified` receipt with a non-zero `validated_rev` moved the route, and
  even then new connections dial it while a superseded direct flow waits out 20
  seconds of silence.
- Expecting a row to stop being probed because it currently has healthy
  traffic: every row that selects a family is measured on its own interval
  whatever its flows look like.
- Writing `receipt`, `round` or `diagnostics` back with `PUT /api/smart`: they
  are live engine display fields and never belong in the edit base or the file.
- Explaining a flow's recovery state from its `state` chip: the latch is
  log-only (`log.cfg` = `info`), and `stalled`/`open` says what the watchdog saw
  this second, not what a pass decided.
- Treating `process=null` rows as broken.
- Changing `max_ms` expecting a re-sort only: it flips Alive/Slow state, so the
  order and the selected node can move.
- Calling `/api/quit`, `POST /api/activate`, or `DELETE /api/groups` without
  confirmation — activation interrupts live connections, and a delete removes a
  group's rules **and** its smart profile.

## Safety

- Loopback only; never expose or tunnel the control port.
- Never print the token into chat, issues or commits.
- Same-machine processes can read `engine.json`; treat the token as local-only
  capability, not a secret from the machine.
- Recovery for a wedged or force-killed engine is `smartvpn repair` — never
  `taskkill /IM smartvpn.exe`. `repair` identifies the stalled engine by the pid
  in `engine.json` **and** its image path before ending it, and refuses to kill
  anything it cannot prove is ours. "Wedged" is decided by sending a real request
  to the control port: a port that accepts but never answers is stalled, a port
  that answers any status is alive.
- A force-killed process runs no teardown, so its half-default routes can linger
  until a reboot — but those routes are volatile (`route add` without `-p`, v6
  `store=active`), so a reboot clears them by itself; the only persistent
  artifact is the managed hosts block, cleaned at the next engine start or by
  `repair`. `repair` is the manual emergency tool for a wedged engine when the
  user does not want to reboot; the routes stay volatile, so nothing else has to
  clean them up at boot.
