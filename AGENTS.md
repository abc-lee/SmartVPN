# SmartVPN — Agent operating notes

This file is the first thing to read after a context reset. It records how this
project is structured, which directories are authoritative, and the commands
that keep the two repositories and the release artifacts consistent.

## 1. Two directories, two jobs

| Path | Role | Rules |
|---|---|---|
| `E:\tools\smartVPN` | private development tree, full local history | May contain old sensitive history. **Never add a remote or push this history.** Current working tree is sanitized, but `.git` history is not. |
| `E:\tools\smartVPN-public` | clean distribution tree; remote `abc-lee/SmartVPN` | Single clean history, neutral/real author, no runtime state. This is what is eventually made public. |

Public repo: <https://github.com/abc-lee/SmartVPN> (currently private).

The remote may have commits created through the GitHub API when `git push` is
blocked. Before any push, `git fetch origin && git reset --hard origin/master` in
`smartVPN-public`; never force a divergent history over the remote.

Current release tags: `v0.2.1` (assets), `v0.2.2` (release pending). The
development tree owns source changes; the public tree must receive the same
content (patch or API commit) before packaging.

## 2. Read order after compaction

1. This file.
2. `docs/STATUS.md` — top block is current; the latest numbered section has the
   detailed state; earlier sections are history.
3. `README.md` — user-facing scope and current behavior.
4. `skill/SKILL.md` — the Agent-facing control-plane contract.
5. Relevant code under `crates/` and `ui/public/policy.html`.

Do not infer current behavior from old `docs/superpowers/plans` or stale
paragraphs; check the code and the latest STATUS section.

## 3. Build and test

```powershell
cargo test --workspace
cargo build --release -p sv-cli
```

- Rust 1.80+, Windows x64; Node.js is only needed for the panel.
- Run the narrowest test first, then the workspace.
- Do not run `cargo fmt --all`: this repo is not globally rustfmt-clean and it
  rewrites unrelated files.
- UI source of truth is `ui/public/policy.html`; regenerate the embedded copy:

```powershell
cd ui
node build.mjs
cd ..
node scripts/check-page.mjs crates/sv-control/ui-dist/policy.html
```

Never hand-edit `crates/sv-control/ui-dist/policy.html`.

### Running engine

- The engine binary is `target\release\smartvpn.exe`.
- Control plane: read `%ProgramData%\SmartVPN\engine.json` for `port`, `token`,
  `pid`, `url`. Do not guess the token.
- Stop before rebuilding over the exe:

```powershell
$e = Get-Content "$env:ProgramData\SmartVPN\engine.json" | ConvertFrom-Json
Invoke-RestMethod -Method Post -Uri "http://127.0.0.1:$($e.port)/api/quit" `
  -Headers @{ Authorization = "Bearer $($e.token)" } -ContentType application/json -Body "{}"
```

- Restart with `Start-Process -Verb RunAs` when testing; normal user double-click
  self-elevates with a hidden console.
- After tests: zero leftover engine processes/adapters/routes, except one running
  tray/engine if the user is actively using it.

## 4. Release and update

Signing key (never in repo): `%USERPROFILE%\.smartvpn-release\ed25519.secret`.
Public key is compiled from `crates/sv-update/pubkey.b64`.

Package from the **remote public tree**, not local uncommitted files:

1. Upload source changes to `abc-lee/SmartVPN` (API if git push fails).
2. Download the remote tarball to a temp dir, `git init`/commit there.
3. Run `scripts/package-release.ps1 -Commit <remote-head-12>`; it builds, signs,
   and verifies `latest.json`.
4. Create the tag at the same remote head (API `git/refs` if needed).
5. `gh release create v<version>` with zip, `.sha256`, `latest.json`,
   `latest.json.sig`, and `docs/releases/v<version>.md`.
6. Re-download the release assets and run `sv-release verify` against the
   compiled public key.

Update chain: engine checks every 24h, verifies Ed25519 manifest + SHA256,
stages under the exe directory, applies on the **next start**, health-checks
pid/version/`tun:true`, rolls back on failure. Private releases require auth, so
auto-update is dormant until the repo is public. `SMARTVPN_UPDATE=0` disables it.

## 5. Current architecture (short)

- TUN/Wintun full takeover, IPv4 + IPv6.
- Three-stage first-match pipeline; policy groups are scenario profiles.
- Smart routing: exact hostnames; automatic / force v4 / force v6 / tunnel.
- Probe redesign: DNS candidates **all run the chosen TLS/HTTP method
  concurrently**; the first method success is judged by its **TCP connect time**
  (`tcp_ms`) against `max(150ms, direct baseline × 1.5)`. `method_ms` is the full
  service time and is report/reference only. A 4s method timeout is unusable even
  if TCP connected.
- Manual `/api/smart/test` is read-only: no state/pin/hosts writes.
- No TCP-only probe. No 4/16 candidate cap.
- Hosts pins only method-success addresses; failed rounds keep the previous pin.
- Routes are volatile; only the managed hosts block is persistent.

## 6. Hard rules

- Never fetch a real subscription URL automatically in tests or scripts.
- Never commit real subscription URLs/tokens, node passwords, account emails,
  real node names/IPs, or machine paths. Use `example.com` / `203.0.113.x` /
  `FAKE-*`.
- Never push the private development history to any public remote.
- Do not delete user-created untracked files. Only clean artifacts your commands
  produced.
- Before claiming done: run the relevant test and, for UI, open the actual page.
- Preserve the one-writer ownership of routes/hosts; `repair` is manual only.
- No boot-repair scheduled task; routes are designed to disappear on reboot.

## 7. Current snapshot

- Development source version: product `0.2.2` (published), Skill `0.6.1`.
- Published assets: `v0.2.2` contains the concurrent probe reconstruction and
  TCP-based acceptance; older releases predate it.
- Latest known local HEADs: development `9878854` + release prep; public remote
  tracked in `E:\tools\smartVPN-public`.
- Running engine is a local development build; confirm `/api/state` before
  assuming a version.

Update this file whenever the directory workflow, release process, or hard
rules change.
