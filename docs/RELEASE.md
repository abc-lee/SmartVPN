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
```

`latest.json` is the update manifest: version, tag, commit, asset URL, SHA256 and
size. The URL assumes the GitHub release `v<version>` in `-Repo` (default
`abc-lee/SmartVPN`).

## Publish

```powershell
gh release create v0.1.0 `
  dist/SmartVPN-v0.1.0-win-x64.zip `
  dist/SmartVPN-v0.1.0-win-x64.zip.sha256 `
  dist/latest.json `
  --repo abc-lee/SmartVPN --title "SmartVPN v0.1.0" --notes-file docs/releases/v0.1.0.md
```

## Auto-update contract

The updater will:

1. fetch `latest.json`;
2. compare `version` with the running build;
3. download the asset URL and verify SHA256 and size;
4. extract to a staging directory, rejecting paths outside it;
5. stop the engine through `POST /api/quit`, replace `smartvpn.exe` and
   `wintun.dll`, and restart;
6. keep the previous pair until the new process reports healthy, then delete it.

The zip must stay flat and the asset name must stay stable; the updater must not
depend on README/Skill files.
