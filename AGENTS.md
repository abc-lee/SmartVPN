# SmartVPN — Agent notes

This file is project-wide and platform-neutral. Every checkout on every branch
(Windows, macOS, future ports) reads it first after a context reset.

## 1. Machine-local notes

Paths, branch layout, hosting credentials, release-key locations, runtime
process details and the current machine's state are **not** in this file. They
live in:

```
.agent-local/AGENTS.md
```

- `.agent-local/` is gitignored and never uploaded.
- Each machine/checkout keeps its own file. A macOS checkout creates its own
  `.agent-local/AGENTS.md` for macOS paths and branch workflow.
- If the file is absent, create it for the current OS; do not commit it.
- Read `.agent-local/AGENTS.md` after this file and before running
  machine-specific commands.

Do not put OS paths, usernames, tokens, release keys, current PIDs or local
repository names in this file.

## 2. Read order after compaction

1. This file.
2. `.agent-local/AGENTS.md` — machine-specific paths and workflow.
3. `docs/STATUS.md` — top block is current; latest numbered section is detailed;
   earlier sections are history.
4. `README.md` — user-facing scope and behavior.
5. `skill/SKILL.md` — Agent-facing control-plane contract.
6. Relevant code under `crates/` and `ui/public/policy.html`.

Do not infer current behavior from old plans or stale paragraphs. Check code and
the latest STATUS section.

## 3. Repository layout

- Rust workspace under `crates/`; the product binary is `sv-cli` (`smartvpn`).
- Single-page panel: `ui/public/policy.html`; build to
  `crates/sv-control/ui-dist/policy.html` with `node ui/build.mjs`.
- Agent Skill: `skill/SKILL.md`, compiled into the binary and copied to the
  per-user Agent directory at startup.
- Release tooling: `scripts/` and `crates/sv-update`; the host-specific build/sign command is recorded in `.agent-local/AGENTS.md`.
- Design/release docs: `docs/`.

## 4. Build and test

```sh
cargo test --workspace
cargo build --release -p sv-cli
```

- Rust 1.80+; Node.js only for the panel.
- Run the narrowest test first, then the workspace.
- Do not run `cargo fmt --all`; this repo is not globally rustfmt-clean and it
  rewrites unrelated files.
- Panel changes:

```sh
cd ui
node build.mjs
cd ..
node scripts/check-page.mjs crates/sv-control/ui-dist/policy.html
```

Never hand-edit `crates/sv-control/ui-dist/policy.html`.

## 5. Architecture (short)

- TUN full takeover, IPv4 + IPv6 (Wintun on Windows, utun on macOS); router, not a proxy.
- Three-stage first-match pipeline; policy groups are scenario profiles.
- Smart routing: exact hostnames; automatic / force v4 / force v6 / tunnel.
- Probe: DNS candidates all run the chosen TLS/HTTP method concurrently inside one
  4 s connect+method budget. Only a method that finishes inside it is a candidate
  at all; the round ranks candidates by **full method time** (`method_ms`) and the
  TCP connect time (`tcp_ms`) only breaks a tie. A 4 s method timeout is unusable
  even if TCP connected. The row's `slow_ms` labels a success fast or slow — both
  carry traffic; nothing adaptive gates acceptance.
- Poll: every row that selects a family is measured on its own `interval_s`
  whatever its live traffic looks like; a healthy flow never holds the round back.
  A row committed to `tunnel` that still selects a family re-tests the direct path
  every `TUNNEL_RETRY_S` = 60 s, not on its interval alone.
- Recovery pass (probe-first): the failed address is quarantined and a round is
  prompted, the pass awaits **that round's published answer** and verifies the
  commit against the live row, then pools superseded direct flows, then closes
  only watchdog-blamed flows through the gate ladder (60 s → 300 s per scope, one
  charge per verified move). No verified answer means nothing closes and the pin
  stays.
- A move to the tunnel needs the tunnel measured with **that row's own
  TLS/HTTP request** (13 s cap, the exempt-address check counted); an unstarted
  or unvalidated leg is inconclusive and never moves the row.
- Reaper: one loop, one scan per second. Only direct-origin flows whose route a
  verified commit replaced enter the pool; a pooled flow closes at ≥ 20 s of
  silence while still ESTABLISHED or CLOSE_WAIT, application progress defers it, the 32-flow
  cap defers the rest to the next scan, and tunnel-origin flows are never pooled.
- Diagnostics: rows carry `selection_rev`/`receipt`/`round`; the smart card root
  carries `diagnostics` (pool and reaper counters). Both are live engine state —
  never part of the edit base or `smart.json`. The per-flow latch is log-only.
- Manual `/api/smart/test` is read-only.
- No TCP-only probe, no fixed candidate cap.
- Hosts pins only method-success addresses; failed rounds keep the previous pin.
- Routes are volatile; only the managed hosts block is persistent.

## 6. Hard rules

- Never fetch a real subscription URL automatically in tests or scripts.
- Never commit real subscription URLs/tokens, node passwords, account emails,
  real node names/IPs, machine paths or release keys. Use `example.com` /
  `203.0.113.x` / `FAKE-*`.
- Never publish machine-local history or `.agent-local/`.
- Do not delete user-created untracked files; clean only artifacts your commands
  produced.
- Before claiming done: run the relevant test; for UI, open the actual page.
- Preserve one-writer ownership of routes/hosts; `repair` is manual only.
- No boot-repair scheduled task; routes are designed to disappear on reboot.

## 7. Current project state

See the top of `docs/STATUS.md` for the current version, release tag and known
gaps. Product and Skill versions are independent; the Skill version only moves
when its content changes.
