# Per-flow TCP watchdog — design

> **Superseded 2026-11-28.** This draft assumes the adaptive direct baseline and
> the TCP acceptance gate; both are removed. The current selection/reconnect
> design is `.superpowers/sdd/smartvpn-audit/selection-reset-design-v9.md` —
> design only: the superseded pool and its reaper, the per-flow latch and
> `selection_rev` are **not implemented**. `docs/STATUS.md` section 四十二 records
> the shipped selection numbers (budget, ranking, verdicts); it does not describe
> a shipped reconnect contract. Read this file as history only.

Status: draft for review. No implementation yet.

## Goal

Detect a proxied TCP flow that has stopped making progress, attribute the
failure to the correct leg, and switch future traffic without waiting for the
10-minute smart probe interval. Existing connections cannot be migrated; after
a new path is confirmed, eligible flows are closed so the application can
reconnect.

## Scope

- Every proxied TCP flow, independent of `wants_domains`.
- Direct and node paths.
- Domain, IP-only, SNI/Host, and no-name flows.
- Existing smart routing and policy routing stay in place.
- UDP is out of scope (the relay does not forward UDP).

## Non-goals

- Transparent L3 forwarding or NAT.
- A WireGuard/L3 tunnel.
- Packet capture, WFP/NDIS/WinDivert drivers.
- Per-HTTP-request timing for encrypted TLS.
- HTTP/2 stream-level resets.
- MITM or TLS termination.

## Decisions

| Topic | Decision |
|---|---|
| Metrics | Windows `TCP_INFO_v0` via `SIO_TCP_INFO`, once per second |
| Trigger | RTT sustained, or no-progress; first one wins |
| No-progress | B + C below |
| Node RTT threshold | group `max_ms` |
| Smart direct RTT threshold | `max(150ms, baseline × 1.5)` |
| IP-only direct RTT threshold | 300ms |
| RTT sustain | 30 seconds |
| No-progress threshold | 60 seconds |
| Reset scope | node: actual endpoint; smart: domain + old state; IP-only: target |
| Reset cap | 32 flows per wave |
| Cooldown | 60s per node/domain; each repeated wave doubles: 60 → 120 → 240 → 300s cap |
| Confirmation | C/RTT need an alternate; `NoResponse` closes the dead flow after the gate |
| UI | active flows do not expire after 30s; node RTT is labeled 本机↔节点 |

## Metrics source

Windows API:

- `SIO_TCP_INFO` with version `0`
- `TCP_INFO_v0` fields: `State`, `RttUs`, `MinRttUs`, `BytesInFlight`,
  `BytesRetrans`, `FastRetrans`, `DupAcksIn`, `TimeoutEpisodes`, `BytesIn`,
  `BytesOut`

Rules:

- Ignore samples where `State != TCPSTATE_ESTABLISHED` or `RttUs == 0`.
- Do not claim an exact "last ACK timestamp"; `TCP_INFO_v0` does not expose one. B is byte-only: it must fire even when
`TCP_INFO` is unavailable or `RttUs == 0`.
- Direct path: sample the upstream `TcpStream`.
- Node path: sample `TlsStream<TcpStream>` through `get_ref().0`.
- Sampling runs in the same flow task via `tokio::select!`; no detached sampler
  holds a raw socket after the stream is dropped.
- Every sample also refreshes the flow's `last_activity` and live rows.

## Trigger B: client waiting for a response

B is armed only when the client has stopped sending, and it counts
**application payload**, never "any byte that moved" (R7):

1. Record `last_client_payload_at` and `last_upstream_payload_at` per direction —
   the instant each direction last carried application payload
   (`live::LiveBytes::app_times`, fed by `live::TlsSniff`).
2. B is pending only if `last_client_payload_at > last_upstream_payload_at`, and
   only if that direction's payload counter actually says something was sent.
3. Trigger when `now - last_client_payload_at >= 60s` and no upstream payload
   arrived after it.
4. Upstream application data clears B. Protocol bytes do not: a TLS record header,
   a TLS 1.2 handshake/change-cipher/alert record, an
   alert, a change-cipher-spec byte or the half of a record that has not been read
   yet are what the peer sent, not what the client asked for. A node that keeps
   renegotiating or handing out tickets is still "talking", and counting those
   bytes kept a dead flow open forever.
5. New client payload restarts the timer, from the instant that payload left — not
   from the instant of the tick that noticed it.

The payload counters come from one `TlsSniff` per direction: the first two bytes
classify the stream (content type `0x14..=0x17` with version major 3 is TLS,
anything else is plaintext, and a single leading byte is held until the second
arrives), the five-byte record header is followed across fragmented writes, and
only `application_data` (23) bodies count. A plaintext stream counts every byte.
The raw byte counters are unchanged and still book the flow record's byte totals;
they are simply no longer evidence about whether a request was answered.

Consequences:

- A completed request/response is not pending; idle WebSocket/SSE flows are not
  pending.
- A long upload is not pending while the client keeps sending.
- A request that was fully sent and gets no response for 60s triggers, whatever
  protocol traffic the peer produces in the meantime.
- Flow-level only: an HTTP/2 connection with one stalled stream but other
  streams receiving bytes will not trigger. A SETTINGS, PING or WINDOW_UPDATE
  frame sits inside `application_data`, so this layer cannot tell it from payload
  either. Both are known limitations.

## Trigger C: in-flight bytes stop moving

C requires all of:

- `BytesInFlight > 0`
- `BytesInFlight` unchanged for 60s
- `BytesIn` and `BytesOut` unchanged for 60s
- `State == TCPSTATE_ESTABLISHED`

`BytesRetrans` and `TimeoutEpisodes` are recorded, but a growth in either is
evidence of a failing path, not a separate trigger. Exact equality of
`BytesInFlight` alone is not sufficient.

C is evaluated only on the node/direct upstream socket. It describes that leg,
not the remote target in node mode.

## Trigger RTT

- Node flow: `RttUs > group max_ms`.
- Smart direct: `RttUs > max(150ms, domain baseline × 1.5)`.
- IP-only direct: `RttUs > 300ms`.
- Must exceed the threshold for 30 consecutive seconds; one spike does not
  trigger.
- If `TCP_INFO` is unavailable, RTT trigger is disabled; B still works.

## Attribution

Three cases:

1. **Node leg failure**
   - Node socket RTT/retrans/timeouts/in-flight show failure.
   - Candidate for node-level action.

2. **Node leg healthy, no upstream data**
   - Node `TCP_INFO` is normal, but B fired.
   - This may be the target or the node's forwarding path.
   - `Trigger::NoResponse` must never produce a node reset intent.
   - If the flow has a domain/old state, emit a Smart intent; otherwise Target.
   - If the flow is smart-managed, request a domain probe and reset only after
     a new state is confirmed. Otherwise mark the flow stalled and leave the
     node alone.

3. **Direct path failure**
   - Direct upstream `TCP_INFO`/B fires.
   - Smart direct: re-probe the domain.
   - IP-only: re-test the target path; no domain-level state to change.

## Mid-flow error classification

The current `copy_bidirectional` `Err` arm does not call `health::note_fail`;
it only pushes a trace and calls `note_passive(..., 0, 0, false, false)`.
The watchdog adds a separate classifier:

| Class | Evidence | Action |
|---|---|---|
| Client closed | client EOF, upstream healthy | no node blame, no reset |
| Node/upstream error | upstream read/write error while client still open | node failure candidate |
| No progress | B or C | B closes after the gate; C confirms an alternate |
| Target-only | node socket healthy, no upstream bytes | do not blame node; smart probe or mark unknown |

`Counted` (or a sibling wrapper) records per-direction last-byte time and
error/EOF flags; the single `copy_bidirectional` error cannot identify a side.

## Alternate-path confirmation

`sv-net` relay cannot call the CLI `Dashboard::probe_filtered`. The design adds
an engine-owned confirmation seam, implemented by the CLI/control layer and
injected into the relay:

- node: confirm a usable alternative node for the failed endpoint
- smart: confirm a new domain state/pin for the old state
- IP-only: confirm the target path

Rules:

- `NoResponse` is not an alternate-path decision: it closes the dead flow
  after the gate, without a probe/route confirmation.
- C/RTT: no confirmation -> no reset. Confirm first; only then check cooldown;
  only advance the cooldown when flows were actually cancelled.
- For C/RTT, confirmation must commit/persist the new route before any flow is
  closed. `NoResponse` is exempt: it closes the dead flow after the gate.
- The seam must be non-blocking for the relay; a failed/timed-out confirmation
  is "no alternate" (C/RTT only).

## Active-flow-first control

A healthy active flow is stronger evidence than a synthetic probe:

- If a **healthy** active flow for a domain is below its threshold, do not run
  a timed probe for that domain and do not switch state. An unhealthy/stalled
  flow does not suppress probes.
- A probe is allowed only when:
  - there is no active flow for that domain, or
  - a real flow breached B/C/RTT, or
  - the user explicitly requests a test/refresh.
- A normal smart state/pin change applies to **new** connections. It must not
  reset a healthy existing flow.
- When a real flow is degraded, the watchdog emits a reset intent with the
  old route identity. `NoResponse` closes the dead flow after the reset gate;
  C/RTT require an alternate confirmation. A probe only decides the next
  route; it does not veto closing a flow that has no application response.
- A synthetic probe result never justifies interrupting a healthy flow.

This prevents the 172.* → 104.* case from breaking a working HTTP keep-alive,
HTTP/2, or SDK-pooled connection.

## Reset scope

### Node

- Store per-flow: node name, `endpoint_fp`, `peer_addr` of the actual upstream.
- Reset only flows whose actual upstream endpoint matches the failed node.
- Never reset by group or by initial candidate: dial failover can change the
  actual node.
- Cap 32 flows per wave.
- 60s cooldown per node; repeated waves double it: 60 → 120 → 240 → 300s cap.

### Smart

- Reset only flows with the same domain, old state, profile and `RouteId`
  (`state` + pin fingerprint of family and sorted addresses). The routing
  epoch is not a route identity; unrelated installs must not match.
- A domain shared by direct and tunnel flows must not reset both.
- Cap 32 flows per wave; 60s cooldown per `(domain, old_state)`, doubling on
  repeated waves to a 300s cap.

### IP-only direct

- No domain. A `NoResponse` breach closes that unhealthy flow after the reset
  gate; other triggers need a target-path confirmation before a broader reset.
- No broad reset without confirmation.

## Per-flow lifecycle

1. Register at accept, before domain gating.
2. Attach the upstream socket after dial success; store actual endpoint.
3. Run `copy_bidirectional` and the sampler in one `select!`.
4. On trigger: classify; for C/RTT confirm an alternate; check cooldown/cap,
   snapshot live byte totals, mark failure once, then cancel the copy.
   `NoResponse` skips the alternate confirmation.
5. Explicitly drop the copy future, shut down/linger the sockets, and unregister.
6. Use the pre-abort `live.totals()` for `flows::note`/`note_passive`; do not
   lose byte counts or double-count.
7. `LiveGuard` remains the final unregister safety net.

## Panel

Active flow row:

- domain or IP:port
- route: direct/node
- actual node + endpoint
- bytes both ways
- RTT, retrans, in-flight
- last activity
- state: normal / waiting / stalled / reset
- reset reason and count

Labels:

- Node RTT: **本机↔节点**
- Direct RTT: **本机↔目标**

Active rows must not disappear after 30s; refresh `last_activity` from the
sampler. Closed rows may expire 5 minutes after close.

Aggregate counters:

- stalled flows
- switch attempts
- reset flows
- suppressed by cooldown/no-alternate

## Testing

Unit:

- B: client sends application payload, no upstream payload for 60s -> trigger
- B: upstream application data arrives -> clear
- B: upstream sends nothing but TLS protocol records -> still armed (R7)
- B: client keeps sending payload -> no trigger
- B: idle WebSocket/SSE -> no trigger
- TLS sniff: only `application_data` bodies count; a record header or body split
  across writes is still followed; a plaintext stream counts every byte
- C: in-flight/bytes unchanged 60s -> trigger
- C: in-flight constant but bytes progress -> no trigger
- RTT sustained 30s -> trigger; one spike -> no trigger
- thresholds per node/smart direct/IP-only
- pure idle -> no trigger
- node vs target attribution
- actual endpoint matching after dial failover
- smart domain + old state scoping
- cooldown and cap 32
- one failure record per flow
- C/RTT with no alternate -> no reset; NoResponse still closes after the gate

Integration:

- fake node stops responding -> node candidate; C/RTT no reset without an alternate
- NoResponse -> closes the unhealthy flow without an alternate
- alternate confirmed -> only matching endpoint flows reset
- smart domain state change -> only old-state flows reset
- panel view includes live RTT/retrans/stalled state

`TcpInfoSource` is a trait; unit tests use a fake. Real `SIO_TCP_INFO` is tested
on Windows integration/manual runs.

## Risks accepted

- HTTP/2 multiplexing can mask one stalled stream at the flow level.
- Node→target latency/ACK is not observable in trojan mode.
- A false positive can interrupt a long-lived session; confirmation, cooldown,
  and cap limit the blast radius.
- 512 flows × 1 Hz `WSAIoctl` needs a benchmark; if it is too expensive, batch
  samples, but do not detach socket ownership.
