---
name: smartvpn
description: Use when the SmartVPN engine is running and (a) the user asks why a site/app is slow or blocked, which node is in use, what connections exist, which policy group is active, or wants per-app/per-domain routing changes, or (b) the agent's own network operation fails (git push/fetch, curl, package install, browser/API timeout, TLS reset) — inspect the engine before blaming the upstream network.
metadata:
  version: "0.6.18"
  draft: true
---

# SmartVPN

## Overview

SmartVPN is a whole-machine **TUN router**, not a proxy. Every flow is captured at
the IP layer and decided by an ordered rules pipeline; the pipeline's third stage
(the decide stage, 阶段三) picks which node group a tunneled flow dials. A separate
**smart routing** layer probes individual domains and, when needed, pins the best
address in the **hosts file**. Each row carries an **exit set** — which address
families (`v4`/`v6`) and whether the tunnel it may use. Smart routing owns no
node group: a row reaches stage 3 only when its exit set allows the tunnel —
tunnel-only rows always; rows with selected families when the row's current
state is `tunnel` (normally a failed probe round's verdict, but a stored state
survives an exit-set edit or a legacy migration until the next probe
re-derives it). Stage 3 answers direct / node group / block. Each **policy group** owns its own smart profile; exactly one group (the
active one) is live, and only its profile is probed, published to hosts and
consulted for decisions.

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
  blocked direct path. With the tunnel selected the row reaches stage 3 as
  soon as its stored `state` is `tunnel` — a migrated automatic (`manual:false`)
  row can already carry that state, so it may hit the new rule from the first
  flow — otherwise it rides the direct path until some probe round moves it
  there. Either way the exit is state/probe-driven, not deterministic: remove
  the row so the `tunnel N` rule decides every matching flow.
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
     (`crates/sv-rules/src/pipeline.rs:199-215`, `crates/sv-net/src/relay.rs:4048-4076`);
   - otherwise → **direct**; no stage is evaluated at all (the family choice
     rides on the hosts pin). A row without `tunnel:true` stays direct even
     when every probe failed.
   The `state` leg normally carries the last probe verdict (all selected
   families failed), but `reconcile_state` keeps a stored `tunnel` state
   whenever `tunnel:true` remains — a panel save or legacy migration can retain
   `state:"tunnel"` across an exit-set edit, and it routes to stage 3 until a
   probe round re-derives it. The exit-set edit itself prompts an immediate
   probe, but a state that merely carried over (a migrated row, an older
   verdict) waits for a timed round — and the timed round is skipped while the
   domain carries healthy live flows (`timed_probe_suppressed`,
   `crates/sv-net/src/probe.rs:129-137`). A stored tunnel state can therefore
   keep routing to stage 3 well beyond the 60-second tunnel retry.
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
  pipeline. A tunnel-only row, or a row currently in `tunnel` state, never gets a
  pin at all — stage 3 owns its exit — so "this tunnel domain is missing from
  hosts" is normal, not a sync failure (`crates/sv-net/src/hosts_sync.rs:111-114`).
- **A proxy decision with nothing to dial is direct.** When stage 3 answers
  `tunnel N` — from a smart tunnel hit or from the ordinary pipeline — the relay
  checks the live node list before dialling: no subscription nodes, a group index
  that does not exist, or an empty dial order for that group (every node parked,
  or its `members`/`only` match no subscription node — parked is the only state
  the order drops) sends the flow out **directly**. The trace gains
  `选定的组没有可拨节点 → 直连` and the flow is counted as direct, not tunnel
  (`crates/sv-net/src/relay.rs:4098-4141`, `crates/sv-net/src/select.rs:410-423`).
- **Routing uses TCP latency; TLS/HTTP latency is only a service check.**
  Routing chooses by network latency, so it compares `tcp_ms` (TCP connect) with
  the direct baseline: `accept_ms = max(150ms, baseline × 1.5)`. The full TLS/HTTP
  time (`method_ms`) includes handshake and server response — it is reference
  only and never feeds the baseline. The exception this design must catch is the
  firewall's content-filtering queue, which TCP cannot see: if the TLS/HTTP
  method does not return within its 4s budget, the candidate is unusable even when
  TCP connected quickly. A method success with `tcp_ms > accept_ms` is also not
  selected. Do not compare `method_ms` with a direct row's `dial_ms`. A complete
  HTTP response proves the path only for non-5xx status: 5xx is a failed service
  and counts as probe failure; 401/403/404 still prove the path.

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
- Node selection is derived, never remembered: `selected` = first usable row
  (state `alive`, latency ≤ the group's `max_ms`). A node slower than `max_ms`
  is `slow`: never selected, but it sorts **right after the alive block** —
  ahead of unverified/dead/parked — and is the dial fallback (`next_to_try`)
  when nothing is selected (`crates/sv-net/src/select.rs:68-76,283-315`).
- Each smart domain has a latency **baseline** (a small piecewise curve, starts
  at 800 ms and converges). It is **global per domain**: the same domain in two
  groups reuses one curve, there are no per-group baselines. Two consecutive
  5-minute buckets above `max(150ms, baseline×1.5)`, or a failure, trigger one
  real probe. This only decides *when to probe*; the probe result's `fast/slow`
  label still uses `thresholds.slow_ms`.
- Exits are configuration, state is normally a measurement — but state still
  routes. `exits:{families,tunnel}` is the user's choice; `state`
  (`free`/`force_v4`/`force_v6`/`tunnel`) is re-derived by probe rounds, yet a
  stored `tunnel` state keeps the row on stage 3 while `tunnel:true` — only a
  new probe verdict or an edit that drops the tunnel (`reconcile_state`)
  replaces it.
  `manual` is a legacy migration input — always written `false` — and never
  locks anything or changes what is probed.
- Diagnose with what exists: there is no `/api/dns` or `/api/hosts`. Pollution
  is inferred from the probe (`ok`, `addr` inside the provider's announced
  range) plus the managed `hosts` block reported by `/api/smart`, not from raw
  resolver answers.
- Subscription cache is refetched when older than one hour; the manual refresh
  button is asynchronous and obeys that same one-hour gate
  (`crates/sv-sub/src/source.rs:20,144-150`; `crates/sv-cli/src/main.rs:2484-2488`).
  See Subscription.

## Connect

```powershell
$e = Get-Content "$env:ProgramData\SmartVPN\engine.json" | ConvertFrom-Json
$H = @{ Authorization = "Bearer $($e.token)" }
Invoke-RestMethod "http://127.0.0.1:$($e.port)/api/state" -Headers $H
```

Scripts do not need `Origin`; the `Host` header must be `127.0.0.1:<port>`.
401 → re-read `engine.json` (restart rotates nothing now, but a stale file is
common). 403 → wrong `Host`/`Origin`.

`GET /api/state.version` is the running build. `GET /api/state.resident_sockets`
is the live netstack TCP socket count, including half-open and draining sockets;
it is not the accepted-flow count. The fork caps it at 1024 and reaps
`LISTEN`/`SYN-RECEIVED` at 120 s. A count climbing toward that cap means repeated
or half-open connection load, not that a restart is the first answer. Auto-update is staged only: the
engine checks every 24 hours, verifies the signed manifest and zip, writes
`updates/<version>/` plus `pending.json` next to the executable, and the **next
start** swaps the files. There is no API to trigger or cancel an install; do not
delete `pending.json` or `updates/` while diagnosing. `SMARTVPN_UPDATE=0` turns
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
smart:{version,resolvers,domains[]}, group, live, enabled, hits, passive, hosts}`.
There is **no `group_id` anywhere**: smart routing owns no node group, the read
never emits the key, and a PUT that carries one is accepted with the key dropped
(`crates/sv-control/src/lib.rs:1393-1397`).
`group` is the policy group this answer belongs to (`null` when nothing is active);
`live` says whether the engine is routing it. Only when `live:true` do `domains[]`
carry the engine's live `state/pin/last/baseline/probe` and do `hits`/`passive`
mean anything — an inactive profile reads back as stored config, and the root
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
| `state` | one of `free`, `force_v4`, `force_v6`, `tunnel` (literal strings): normally the last classifier verdict, but **consulted at decision time** — a `tunnel` state with `tunnel:true` routes to stage 3, and a stored one can survive an exit-set edit or migration until the next probe; the write path only reconciles it against `exits` |
| `manual` | legacy field, read only to migrate rows that predate `exits`; every new write stores `false` and it never locks the state |
| `probe` | `{at_ms, v4:{addr,ms,ok,sample}, v6:{...}}`; `sample` ∈ `fast/slow/absent/inconclusive/not_measured`. The **last recorded round for that domain**, served from a cache that an exit-set change does **not** clear — it may predate the current exit set or profile. Check `at_ms`, `state` and `exits` before trusting it; a tunnel-only row is never re-probed, so its stale cache can be permanent |
| `pin` | `{family, ips[], source, at_ms, target}` — what the managed hosts block writes; `target` is the resolution name the pin was measured for (empty = legacy pin measured for the row's own name) |
| `baseline` | always `{value_ms, minute, initial, burst, degraded}`; `sample_ms`/`ratio` appear only when the latest round produced a sample (absence is not an error) |
| `thresholds` | `{slow_ms, stall_pct, min_samples}`. `slow_ms` still labels a **probe sample** fast/slow (default 800); the `baseline` only decides when an extra probe is triggered. Do not mix the two in an explanation. |

Exit-set contract (this is the part an agent must get right before switching a
domain):

```text
exits.families = selected direct families (v4/v6)
exits.tunnel   = allow stage 3 when no selected family is usable
state          = probe-derived, but consulted at decision time (the tunnel leg)
manual         = legacy field; new rows always false
```

- Only `exits.families` are probed (`probe_scope`/`probing_enabled`,
  `crates/sv-net/src/probe.rs:106-127`); the derived state never widens or
  narrows the scope, and unselected families never vote. The 60-second tunnel
  retry and the configured interval are **timed** rounds: while the domain has
  a healthy active flow they are skipped, so recovery can be later than the
  interval suggests.
- `families:[] + tunnel:true` is **tunnel-only**: not probed at all, every flow
  goes to stage 3.
- No tunnel selection can never enter stage 3. When every selected family
  fails, the row stays direct: no stage 3, no block, and **no new hosts pin**
  — the keep-previous rule leaves an existing published pin alone
  (`crates/sv-smart/src/model.rs:629-643`, `classify` at `model.rs:652-695`).
- Classifier verdict from the selected families' samples only: any selected
  family `Fast` → direct (`free` if both, else `force_v4`/`force_v6`); all
  selected families `Slow`/`Absent` with none `Inconclusive` → `tunnel` when
  `tunnel:true`, otherwise `free`. `Inconclusive`/`NotMeasured` never move the
  state.
- `state` is also **consulted**, not just displayed: while `tunnel:true`, a
  stored `tunnel` state — kept by `reconcile_state` across an exit-set edit, or
  carried in by legacy migration — sends flows to stage 3 until the next probe
  verdict replaces it. The edit itself queues that probe
  (`crates/sv-net/src/smart.rs:143-148`), so re-read `GET /api/smart` after a
  probe round before concluding where the row routes.
- Legacy rows without `exits` migrate on load keyed on `manual`: `manual:false`
  → both families + tunnel regardless of their stored state; `manual:true` → by
  state (`free`→both families, `force_v4`→v4, `force_v6`→v6, `tunnel`→tunnel-only)
  (`crates/sv-smart/src/model.rs:187-197`).
- Editing the exit set prompts an immediate probe on the prompt channel
  (`crates/sv-net/src/smart.rs:143-148`), and a write never stores a state the
  exit set disallows — `reconcile_state` fixes it and clears the matching pin
  (`crates/sv-smart/src/validate.rs:214-223`).

So "make it use the tunnel" has two different meanings now:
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
`{name, state, usable, latency_ms, multiplier, rank, reason}`. `selected` is a name or
`null`. Order is the group's mode key: `cost` = (multiplier, latency), so a
3x node with lower latency still ranks behind a 2x node. A group's `reason` is
non-null **only when it has no rows at all** (`select.rs:327-335`); otherwise
explain a null `selected` from root `phase`, `basis`, and `next_to_try`.

`/api/nodes` (GET, array): `{name, server, port, multiplier, state, latency_ms,
groups:[{id,state,usable}]}` (`select.rs:425-446`, route `crates/sv-control/src/lib.rs:183`).
This is the only place to read **exact node names** before writing
`nodegroups.members`.

`/api/runtime` (diagnostics): `kinds {direct,tunnel,block}`, `totals`,
`unmatched`, `entries` (per rule hit counts), `stages`, `live` bytes,
(`stages` is zero-based: 0 = gate 1, 1 = gate 2, 2 = decide; `entries` keys are
`"<stage>:<entry>"` and `default:` has no key),
`smart_hits {total,direct,tunnel,domain_unknown}`, and a 200-row `traces` ring
(`at`, `app`, `dst`, `refs`, `steps`, `decision`, `smart`, and **`bytesIn`/`bytesOut`**
— there is no `bytes` key, `crates/sv-cli/src/main.rs:933-945`). `domain_unknown` counts
flows where smart routing is active but **no name could be learned at all**:
no entry in the learned domain→IP table and the ClientHello/Host peek produced
nothing (IP literal, non-HTTP protocol). Ordinary unmanaged domains that do have
a name are not counted. There is **no uptime field**: counters reset on restart, so a zero
needs corroboration from `run.log` or `probe.at_ms`. The API is UTF-8; set the
console encoding (`[Console]::OutputEncoding=[Text.Encoding]::UTF8`) before
printing Chinese `steps`, or they look like mojibake.
For a smart hit the first `steps` line is `智能路由: 命中 <domain> → 直连` (with
`直连 v4` / `直连 v6` when the derived state forces one family) or
`智能路由: 命中 <domain> → 交给阶段三` (`crates/sv-net/src/smart.rs:576-591`). A
tunnel-exit hit then shows only stage 3 — `阶段三`, then
`<decide name>: 命中 <entry> → Tunnel(N)` or `<decide name>: 未命中 → 默认 <decision>`
(`crates/sv-rules/src/pipeline.rs:199-215`) — never a gate line, and a degraded
tunnel ends with `选定的组没有可拨节点 → 直连` with `decision` and `smart` both
reading Direct (`crates/sv-net/src/relay.rs:4098-4113`).

Baseline history (breach windows, segments, `egress_fp`, `short.ewma_ms`) is not
in the API; it lives in `%ProgramData%\SmartVPN\smart-baseline.json`, readable
without the engine. The file is **global**: one curve per domain across every
group, never pruned to the active profile (memory holds at most the active
profile's ≤64 curves and merges on write). Use it only when a burst verdict needs
the raw counters.

## Diagnose first

| Symptom | First call | What to look for |
| --- | --- | --- |
| "VPN not working" | `/api/state` | `tun=false` + `tun_note` says why; `ipv6.up`; `next_refresh_s` |
| "Wrong/current node" | `/api/selection` | `selected`; compare with `rows[0]`; `state`, `usable`, `reason` |
| "Slow site" | `/api/smart` + `/api/connections` | entry `exits`/`state`, probe **method**, `probe.v4/v6` (`ms`, `sample` — the cache may predate the current exits or profile; check `probe.at_ms` first), `baseline.value_ms`; the user's real path from `connections.dial_ms`/traces; `hosts.error/pending` |
| "I configured that domain, why is nothing pinned" | `GET /api/smart` | `group`/`live`: the domain may live in another group's profile — `GET /api/smart?group=X` for that inactive group answers `live:false` with no probes. A tunnel-only row, or a row currently in `tunnel` state, also never writes a pin: stage 3 owns its exit |
| "Domain is `tunnel` but flows still go direct" | `/api/runtime` + `/api/selection` | the trace's stage-3 line and `选定的组没有可拨节点 → 直连`: no subscription nodes, a `tunnel N` index with no such group, every node in that group parked, or its `members`/`only` match no subscription node — the dial order drops only parked nodes, so slow/dead/unverified are still dialable; `selected`/`phase`/`basis` say why |
| "Where is traffic going" | `/api/connections` | `process`, `name`, `via` (`direct`/`node`/`reject` **or absent = unknown**), `io` |
| "Which rule caught it" | `/api/runtime` | `traces[].steps`, `decision`, `refs` |
| "Quota/expiry" | `/api/state` + `/api/subscription` | `rx_dropped` (frames the capture path dropped), then `traffic.left/total/reset_day/expires_in_days` |
| "New connections hang, existing ones work" | `/api/state` | `syn_dropped` (new-flow SYNs refused at the 512-flow gate **before** netstack, one log line/second); `rx_dropped` non-zero instead means the stack could not keep up; `resident_sockets` near 1024 means the netstack socket cap, not the 512 flow gate |
| "Memory keeps growing" | `/api/state` | `resident_sockets` first; it includes half-open/draining sockets and is capped at 1024. The API does not expose private bytes; enable `%ProgramData%\SmartVPN\log.cfg` = `info` only for a bounded diagnostic run |
| "Network died after the app was closed" | `Get-NetRoute` + `smartvpn repair` | half-default routes (`0.0.0.0/1`, `128.0.0.0/1`, `::/1`, `8000::/1`) still on a SmartVPN adapter; `repair` works with no engine running and creates no TUN |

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

Every smart edit changes **`exits`** — `state` is normally probe-derived and
`manual` is a legacy input; editing either of those is not how you route. A
payload without `exits` still round-trips (the row migrates from
`state`/`manual` once); the write only *reconciles* `state` — a `tunnel` state
survives while `tunnel:true` and keeps routing to stage 3 until a probe
verdict replaces it — and always stores `manual:false`.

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

If `selected` is `null`, say why from the root `phase`, the group's `basis`/
`reason`, and the rows (`no alive node`, `all above max_ms`, `probing`); name
`next_to_try` as the fallback the relay would dial. Never invent a node.

## Configuration reference (everything the panel can change)

The panel is a thin client over these payloads; an agent can do all of it.

### Policy (`GET`/`PUT /api/policy`, `POST /api/reload`, `POST /api/activate`)

`GET /api/policy` → `{path,text,revision,seeded}`. Keep `revision`; every write
must send it as `base_revision`. `PUT /api/policy {text,base_revision}` parses
then writes (no reload step); `POST /api/reload {text,base_revision}` writes
**and** installs atomically under the config lock; `POST /api/reload {}`
re-applies the file. A stale revision is
`409 Conflict` with the current `revision` and writes nothing: re-read the
policy, reapply the intended change, then retry. Omitting `base_revision` is
legacy behavior for non-panel clients; do not omit it in an agent write.
Neither endpoint may move `active:`: submitted text whose `active:` names a
different group than the live one is a 400 that names `POST /api/activate`. The
old name-only activation endpoint is retired — it answers **410** and points at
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
  and the policy parser reject `*`/`?` with a line-numbered error; there is no
  literal fallback. Both gate stages and the decide stage use the same parser.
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
  `manual:false`, and `state` reconciled to the copied exit set (a tunnel-only
  source lands in `tunnel` at once).
  Baselines are not copied — they are global per domain and shared anyway.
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
- `max_ms` is an availability gate (above it ⇒ `slow`, never selected); `0` means
  500, the floor is 50 (`groups.rs:114-118`). `on_fail` only `next`.
- Response also carries `resolved_members`/`warnings`.

### Smart routing (`GET`/`PUT /api/smart`, `?group=`)

`smart.json` is **v2**: one profile per policy group, keyed by the exact group
name. The `version:1` field in the `GET /api/smart` wrapper is the **API schema**
version, not the file version; do not treat it as a v1 file or migrate it.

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
(never probed, always stage 3). A row without `exits` migrates on load keyed on
`manual`: `manual:false` → both families + tunnel regardless of its stored
state; `manual:true` → by state (`free`→both families, `force_v4`→v4,
`force_v6`→v6, `tunnel`→tunnel-only). After migration `manual` is stored false.

A `group_id` key left over from a pre-stage-3 file is read, ignored, and dropped
on the next write; the profile has no node-group field any more.

- Only the profile named by `policy.cfg`'s `active:` is probed, published to hosts
  and consulted for decisions. The others are stored bytes: a hand-broken
  **inactive** profile is preserved and cannot disable routing or quarantine the
  file; only a broken **root** JSON moves the file to `smart.json.bad` (smart off),
  and an invalid **active** profile turns smart off while the file stays.
- **v1 migration** happens once at startup: a `version:1` file becomes the profile
  of the group `active:` names. A missing policy is seeded first (under the
  seeded default group name) and the migration goes into that seeded name. A
  policy that exists but cannot be read
  (permissions, bad bytes) **or** reads but does not parse means **no group is
  guessed** — the v1 file is left alone, nothing is quarantined, and smart routing
  stays off until the policy is fixed. Every other group starts with no slot, which
  means empty smart routing, not a missing file.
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

**Write prerequisites** (`prepare_for_write`, `crates/sv-smart/src/validate.rs:188-242`):
- There is no node-group field to get wrong: a stray `group_id` in the payload is
  accepted and dropped, and the written slot omits it
  (`crates/sv-control/src/lib.rs:1393-1397`). Which group a tunneled domain
  dials is decided by that policy group's stage 3 at flow time.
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
  payload carries is reconciled against the exit set before writing, and
  `manual` is ignored and stored `false`.
- PUT replaces that one slot; every other profile keeps its bytes. Within the
  slot, read first and preserve `thresholds`, `pin`, `last`, `generation`,
  `state_since_ms`, `next_check_ms`. On a row whose **exit set you changed**,
  drop the carried `pin` and stale forced `state`: the engine re-derives the
  state and queues an immediate probe.
- `GET /api/smart` returns a wrapper `{smart, domains, hosts, group, live, …}`;
  **PUT the inner `smart` object**. The wrapper also deserializes (no
  `deny_unknown_fields`), but it drops the engine-owned
  `probe`/`baseline`/`next_check_at` and discards `hits`/`passive`/`hosts`, so it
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

### Baseline and resolvers

The baseline is **the measured direct-connect curve for that domain on this
machine**, not a fixed threshold:

- It starts as a flat 800 ms line; it learns only from direct-flow
  `connect_ms`/`dial_ms`. Probe handshakes and tunnel handshakes never enter the
  curve: a TLS/HTTP probe is a different quantity from a direct flow's TCP
  connect.
- The curve learns from every successful sample with α=0.05, clamped to
  50–4000 ms; the current value = the curve's value at that moment.
- One bucket every 5 minutes; inside a bucket a short EWMA (α=0.4) is compared
  against the current curve; the slow verdict = `max(150ms, curve × 1.5)`.
- Two consecutive buckets over the threshold, or a failure → one real probe is
  triggered. One probe round moves the derived state immediately: a selected
  family measured fast → direct (`free`/`force_v4`/`force_v6`); every selected
  family failed → `tunnel` when the exit set allows it, otherwise the row stays
  direct. A row parked in `tunnel` that still has probeable families re-probes
  the direct path every 60 seconds (the timed round defers while the domain
  carries healthy live flows); a tunnel-only row is never probed.
- So "700 ms right from the start" is not hardcoded — it is that domain's
  measured baseline on this line; a new domain starts from 800 ms.
- **Baselines are shared globally per domain, not per group**:
  `smart-baseline.json` keeps one curve per domain, and the same domain in
  several group profiles reuses that one curve; the group only decides which
  domains are loaded into memory (≤64 curves). The file keeps the curves of every
  group, merges on write and is never pruned to the active group. Copying a group
  does not copy baselines either. The cost: a bad curve learned on one egress is
  reused by other groups — latency is a property of the domain/line, not of the
  policy group.

Configure 2–3 **IPv4** DNS servers from different providers (for example
223.5.5.5, 1.1.1.1, 8.8.8.8); `resolvers` is **one set per group profile**, and
whichever group is active uses its own set. While the engine is pinned to the
physical interface, IPv6 **DNS server addresses** are skipped: the code only
has a proven IPv4 source-address pin. This does **not** disable AAAA queries:
an IPv4 resolver can return IPv6 addresses, and selected IPv6 destinations are
still probed. Use IPv4 DNS server addresses in `resolvers`.

How it works: the engine **queries every resolver in parallel**, merges unique
candidates per selected address family, and **runs the configured TLS/HTTP
method on every candidate concurrently**. Every candidate completes before a
choice: among method successes whose **TCP connect time** (`tcp_ms`) is within
`max(150ms, direct baseline × 1.5)`, the fastest is chosen. There is no fixed
candidate cap and no “first success cancels the rest”. An address the live
flow proved bad is quarantined and excluded from the next round; only a
successful alternative clears it. A long-lived flow with cumulative retransmits >= 1024 bytes while no upstream
application payload arrives for 60 s is treated as half-dead: the flow is
closed, its pin quarantined, and a new probe prompted. A smart-direct row also rejects a destination family it did not select
(a v4-only row rejects an IPv6 direct flow), and quarantine includes the
actual peer, not only the persisted pin. The cumulative count may
be flat; the missing upstream payload is what makes it a stall. The full TLS/HTTP time
(`method_ms`) only proves the method succeeded; it never feeds the direct
baseline. A fast TCP connect that drops TLS is not "available"; the report's
`method_ok`, `ok`, `chosen` and `attempts` show every tested address, the
accepted one, and any over-budget/method failure. The manual `/api/smart/test`
is read-only and probes only the matching row's selected families; an
unconfigured ad-hoc name is the only case that probes both families.
Several independent providers reduce single-point failure and the impact of a
single polluted DNS at the same time.

### Egress queueing / stalled full-size transfers

The engine offers a **one-packet diagnostic**, not a throughput test: `POST /api/smart/packet-test {url, timeout_ms?}` resolves and dials the URL through the pinned direct path, sends the request, consumes the response head, then waits for the **first body data** and stops immediately (read buffer capped at 1500 bytes; fewer than 1500 still counts as success). The deadline starts before DNS and covers resolve + dial + TLS + request + head + first body; on timeout the report has `stalled: true` and names the phase (`resolve`/`dial`/`tls`/`head`/`body`). HEAD/204/304/`Content-Length: 0` or EOF before body is not a valid test (`reason: "no body"`). The diagnostic never writes smart state, pins, baselines, windows or hosts.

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
  There is no 10-minute manual floor on this path. Poll `GET /api/subscription`
  `state` for the result; with no saved URL the call returns `{ok:false,error}`.

### Node probe

`POST /api/probe` body: `{}` (all), `{"group":"A"}` (id **or** numeric index,
`select.rs:393-401`), `{"only":["IEPL"]}`, or `{"names":["…"]}`. Returns
`{rows,stale,revision,selection}`; it never changes config.

`{}`, `group` and `only` **skip parked (cooling-down) nodes**; only `names` forces
a measurement of them, so re-testing a node that just failed needs `names`
(`select.rs:700-727`, `main.rs:1047-1053`). An unknown `group` is a 400 whose
message says there is no such node group; a group that resolves to no nodes
returns empty rows, not a full round (`crates/sv-control/src/lib.rs:988-1008`).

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
  active group, `?group=X` needs X named by `policy.cfg` or `smart.json`, and a
  stray `group_id` is accepted and dropped — it is not a node-group setting any
  more.
- Assuming a domain configured in another group is being probed or pinned: only the
  active group's profile runs. `GET /api/smart?group=X` answers `live:false` for an
  inactive X (no probe samples, hits, or hosts of its own); the same route answers
  `live:true` when X is the routed group.
- Trying to switch groups by editing `active:` (`PUT /api/policy` / `POST
  /api/reload` → 400) or by calling the retired name-only activation endpoint
  (410); `POST /api/activate {group}` is the only path.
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
  probes fail — it cannot; it stays direct, keeps the old published pin and
  writes no new one.
- Editing `state` or `manual` to change routing: `exits` is the user choice and
  `manual` only feeds migration; `state` is normally probe-derived — a kept
  `tunnel` state does route to stage 3 while `tunnel:true`, but the next probe
  round overwrites it, so it is not a stable control.
- Reporting five rows with the same `io` as five busy connections (it is one
  process counter).
- Treating a missing `via` as "direct": it means the flow has no decision
  recorded yet; check `/api/runtime` traces before concluding.
- Saying "baseline burst" from `sample: slow` alone; `slow` is the legacy 800 ms
  label. Check `baseline.burst/degraded` and the baseline file.
- Treating `process=null` rows as broken.
- Changing `max_ms` expecting a re-sort only: it changes availability, so the
  selected node can move.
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
  user does not want to reboot; there is no boot-time task and none should be
  registered.
