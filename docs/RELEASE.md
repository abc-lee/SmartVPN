# SmartVPN release package

One versioned zip is both the manual download and the future auto-update unit.
The layout is fixed so the updater can verify and stage it without guessing.

## Package layout

`SmartVPN-v<version>-win-x64.zip`, flat at the archive root:

```
smartvpn.exe
wintun.dll
wintun-LICENSE.txt
README.md
skill/SKILL.md
THIRD-PARTY-NOTICES.txt
VERSION.json
```

- `wintun.dll` is vendored at `vendor/wintun/wintun.dll` (0.14.1, amd64) and sits
  next to the exe, so an upgrade cannot keep using an older machine-wide DLL.
- `VERSION.json` records product, version, target, commit and build time.
- `README.md` and `skill/SKILL.md` ship so the package is usable without the repo;
  the updater only needs to replace the executable and DLL.

## Build

From a clean tree:

```powershell
pwsh -File scripts/package-release.ps1
```

Outputs in `dist/`:

```
SmartVPN-v<version>-win-x64.zip
SmartVPN-v<version>-win-x64.zip.sha256
latest.json
latest.json.sig
```

`latest.json` is the update manifest: version, tag, commit, asset URL, SHA256 and
size. The URL assumes the GitHub release `v<version>` in `-Repo` (placeholder
`<release-owner>/SmartVPN`). The real default is defined in
`scripts/package-release.ps1`; publishing to a different repository requires
passing `-Repo` there and matching `--repo` for `gh release create`.
`latest.json.sig` is the Ed25519 signature over the exact manifest bytes; the
public key is compiled into `crates/sv-update/pubkey.b64`.

The signing key defaults to `%USERPROFILE%\.smartvpn-release\ed25519.secret`,
outside the repository. Generate it once with:

```powershell
cargo run -p sv-update --bin sv-release -- keygen --dir "$env:USERPROFILE\.smartvpn-release"
```

Back it up offline. Losing it means no further signed releases; leaking it means
an attacker can sign updates.

## Publish

```powershell
gh release create v<version> `
  dist/SmartVPN-v<version>-win-x64.zip `
  dist/SmartVPN-v<version>-win-x64.zip.sha256 `
  dist/latest.json `
  dist/latest.json.sig `
  --repo <release-owner>/SmartVPN --title "SmartVPN v<version>" --notes-file docs/releases/v<version>.md
```

## Auto-update contract

The updater's `DEFAULT_FEED` must point at the same repository used for the release.

The updater will:

1. fetch `latest.json` and `latest.json.sig`;
2. verify the signature over the exact bytes before parsing;
3. compare `version` with the running build and reject downgrades;
4. download the asset URL and verify SHA256 and size;
5. extract to `updates/<version>/`, rejecting paths outside it;
6. on the next start — before the single-instance mutex, the adapter or any
   control port is this process's — rename the running `smartvpn.exe` to
   `smartvpn_old.exe` and `wintun.dll` to `wintun_old.dll`, copy the staged pair
   into place, and start the new exe with this process's own arguments plus
   `SMARTVPN_UPDATE_APPLYING=1` (that copy goes straight to the engine: no
   thin-client tray, no second elevation ask, no second install). The staged
   `wintun.dll` is installed even in a directory that never had one, so a new
   exe never runs against the machine's old copy; a swap that fails removes such
   a file again instead of restoring one;
7. let the old process supervise the new one: the publish file must name the PID
   it started, its control port must answer an authorized `/api/state`, the
   version in it must be the staged one, and — when this start was asked to
   capture traffic — `tun` must be `true`; then the old process exits. On failure
   it stops that PID — after proving its image path is the exe it installed —
   and restores `smartvpn_old.exe` / `wintun_old.dll`;
8. delete the staged package after a healthy start; a later start removes the
   parked pair. Three failed attempts drop `pending.json`, so a swap that cannot
   work stops being retried on every start.

The zip must stay flat and the asset name must stay stable; the updater must not
depend on README/Skill files.

