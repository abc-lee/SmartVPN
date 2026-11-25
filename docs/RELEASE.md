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
SmartVPN-v0.1.0-win-x64.zip
SmartVPN-v0.1.0-win-x64.zip.sha256
latest.json
latest.json.sig
```

`latest.json` is the update manifest: version, tag, commit, asset URL, SHA256 and
size. The URL assumes the GitHub release `v<version>` in `-Repo` (default
`abc-lee/SmartVPN`). `latest.json.sig` is the Ed25519 signature over the exact
manifest bytes; the public key is compiled into `crates/sv-update/pubkey.b64`.

The signing key defaults to `%USERPROFILE%\.smartvpn-release\ed25519.secret`,
outside the repository. Generate it once with:

```powershell
cargo run -p sv-update --bin sv-release -- keygen --dir "$env:USERPROFILE\.smartvpn-release"
```

Back it up offline. Losing it means no further signed releases; leaking it means
an attacker can sign updates.

## Publish

```powershell
gh release create v0.1.0 `
  dist/SmartVPN-v0.1.0-win-x64.zip `
  dist/SmartVPN-v0.1.0-win-x64.zip.sha256 `
  dist/latest.json `
  dist/latest.json.sig `
  --repo abc-lee/SmartVPN --title "SmartVPN v0.1.0" --notes-file docs/releases/v0.1.0.md
```

## Auto-update contract

The updater will:

1. fetch `latest.json` and `latest.json.sig`;
2. verify the signature over the exact bytes before parsing;
3. compare `version` with the running build and reject downgrades;
4. download the asset URL and verify SHA256 and size;
5. extract to `updates/<version>/`, rejecting paths outside it;
6. on the next start, rename the running `smartvpn.exe` to `smartvpn_old.exe`,
   keep `wintun_old.dll`, install the staged pair, and start the new process;
7. let the old process supervise the new one: health check by new PID, version
   and an authorized `/api/state`, then exit; on failure stop the new process and
   restore `smartvpn_old.exe` / `wintun_old.dll`;
8. delete the staged files and old pair after a healthy start; a later start
   removes leftovers.

The zip must stay flat and the asset name must stay stable; the updater must not
depend on README/Skill files.

