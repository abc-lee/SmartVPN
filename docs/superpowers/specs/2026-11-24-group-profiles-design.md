# Group Profiles: Per-Group Smart Routing, View/Activate Split

**Status:** approved design, not implemented
**Date:** 2026-11-24
**Scope:** policy groups, smart routing, panel, control API

## Goal

A policy group owns its three policy stages **and** its smart-routing configuration. Selecting a group only changes what the panel shows and edits; it never changes the active group. Activation is an explicit, confirmed action. Runtime probes, hosts records and decisions come only from the active group's smart profile.

Subscription and node groups stay global.

## Non-goals

- Per-group subscription or node-group lists.
- Copying probe state (`state`, `manual`, `pin`, `last`) or learned baselines.
- Multiple groups' smart routing running simultaneously.

## Current state

- `policy.cfg`: an `active:` line plus `group:` sections with two gates and one decide stage.
- `smart.json` v1: one global profile `{version, group_id, resolvers, domains}` where `group_id` is a **node group** used by tunnel state.
- `smart-baseline.json`: global curves keyed by domain.
- Panel: clicking a group writes `active:` immediately, so viewing a group activates it.
- New group handler deep-copies the current group's gates and decide entries but loses `default:` (it is rebuilt as `direct`).

## Requirements

1. Each policy group has its own smart profile: domains, resolvers, tunnel node group, probe settings.
2. Selecting a group in the rail only selects the **viewed** group. It must not write `active:`.
3. On page load the viewed group is the active group.
4. Activation happens only through a per-group **激活** button and a confirmation dialog. The button is absent/disabled for the already-active group.
5. The confirmation states that activation switches policy and smart routing and may interrupt existing connections.
6. Only the active group's smart profile is probed and published to hosts. Inactive profiles keep their configuration but have no scheduled probes, hits, pins or hosts records.
7. Creating a group asks: **empty group** or **copy the currently viewed group**.
   - Empty: empty blacklist gates, empty decide list, `default: direct`, empty smart profile.
   - Copy: all three policy stages including `default:`; smart domains/resolvers/tunnel node group/probe fields. State resets to `free`; `pin`, `last`, `state_since_ms`, `generation`, `next_check_ms` are not copied.
   - Subscription and node groups are not copied.
8. Latency baselines are **global and shared by domain**. A group loads a curve only for domains it contains; the same domain in another group reuses the same curve. No per-group baseline files.
9. State/pin remain per profile: the same domain in two groups has independent state and pin.
10. Existing v1 smart configuration migrates to the group that is active at upgrade time; other groups start empty.

## Data model

### smart.json v2

```json
{
  "version": 2,
  "profiles": [
    {
      "group": "默认",
      "group_id": "A",
      "resolvers": ["114.114.114.114"],
      "domains": []
    }
  ]
}
```

- `group` matches the policy group name exactly (policy names are the group identity).
- Each profile's `group_id`, `resolvers`, `domains` have the current v1 meaning.
- Unknown profiles are preserved on load; the active profile is selected by the `active:` line in `policy.cfg`.
- Writes are atomic (temp file + replace), same as today.

### smart-baseline.json

Unchanged shape: global curves keyed by domain. No migration.

### v1 migration

- If `version == 1`, read the legacy `group_id`, `resolvers`, `domains`.
- Find the active policy group; assign the legacy profile to it.
- Write v2 once, atomically. The group comes from the policy file, and the three
  ways that file can fail decide what happens: a **missing** file is seeded first,
  so the seeded default group owns the migrated profile; a file that cannot be
  **read** (not UTF-8) and a file that reads but does not **parse** are treated the
  same way — no group is guessed, the v1 store is left byte-for-byte alone, nothing
  is quarantined, and smart routing stays off until the policy is fixed. Guessing a
  group would file the user's domains under a profile their policy does not name.
- A v2 file with no profile for the active group means "empty smart routing" for that group.

## Activation

`POST /api/activate {group}`:

1. Validate that the group exists in `policy.cfg`.
2. Validate that its smart profile parses (or treat missing profile as empty).
3. Write the new `active:` line.
4. The engine's policy-install path reloads the active smart profile **before** swapping the pipeline: no interval where the new policy runs with the old group's domains.
5. After the swap, recompute hosts from the new profile. Old group's managed records disappear.
6. Return the new active group; failures leave the previous active group intact.

The panel calls this endpoint; it never edits `active:` through the policy text editor.

## Copy / create

`POST /api/groups {name, copy_from?}`:

- Creates a new policy group. With `copy_from`, copies the three stages including `default:`.
- Creates the matching smart profile. With `copy_from`, copies `group_id`, `resolvers`, and domain configuration but resets runtime fields.
- Atomic across `policy.cfg` and `smart.json`: if either write fails, neither changes.
- Rejects duplicate names and invalid smart configuration.

## API

| Endpoint | Behavior |
|---|---|
| `GET /api/smart` | Active group's profile + live state + hosts (compatible with current panel polling) |
| `GET /api/smart?group=X` | Stored profile for group X; no live state unless X is active |
| `PUT /api/smart?group=X` | Replaces group X's profile; only the active group is reinstalled immediately |
| `POST /api/activate {group}` | Confirmed activation flow above |
| `POST /api/groups {name, copy_from?}` | Create/copy group with atomic policy + smart writes |

`PUT /api/policy` continues to edit the viewed group's stages inside the policy text. It must not change `active:` unless the request is the activation endpoint.

## Panel

- Rail: clicking a group selects it for viewing/editing. The main column (all three stages + smart card/dialog) follows the viewed group.
- The rail shows two states: `查看中` and `当前激活`.
- The viewed group's header has an **激活** button when it is not active; clicking opens a confirmation dialog with the target group name and the interruption warning. The active group shows `已激活` instead.
- Page load selects the active group.
- Smart-routing dialog edits the viewed group's profile. It must never write another group's profile.
- New-group dialog: `建空组` / `复制当前组`; after creation the new group is viewed but not activated.
- Copying includes smart configuration, so the panel must request a profile copy, not reimplement it in JavaScript.

## Error handling

- Activate a missing group or a group whose profile fails validation: 400, no file changes.
- Copy with duplicate name: 409/400, no partial writes.
- `PUT /api/smart?group=X` for an unknown group: 400.
- Engine reload failure after writing `active:` must restore the previous `active:` value (or refuse before writing).
- Hosts write failure uses the existing retry path; it must not roll back the active group.

## Testing

- Unit: v1→v2 migration assigns to the active group; missing profile loads as empty; profile validation; copy resets runtime fields; copied `default:` survives.
- Unit: active-group selection from policy text; baseline lookup for a domain contained in the active profile only.
- Integration: activating group B swaps policy decisions and smart snapshot; probes for A stop; hosts contains only B's records; activating back restores A's persisted pins.
- Integration: `POST /api/groups` copy writes both files atomically and leaves `active:` unchanged.
- UI: viewing group B does not change `active:`; activation requires confirmation; page load shows the active group; new-group dialog defaults to empty; copy shows full stages including `default:`.
- Live: two groups with different domains; switch and confirm `/api/connections` decisions and hosts records follow the active group.

## Risks

- Policy and smart writes span two files; the activation path must be single-writer and ordered, or a crash can leave a mismatch.
- Existing v1 migration happens once; a failed migration must keep the old file readable rather than quarantine it.
- `smart-baseline.json` sharing means a bad curve learned under one path is reused by another group; accepted because latency is a property of the domain/line, not the policy group.

## Feasibility review corrections (binding)

An independent end-to-end review found the first draft infeasible as written. These decisions override the earlier sections where they conflict.

1. **Empty profiles must round-trip.** A profile with `domains: []` may carry `group_id: ""`; the validator rejects an empty `group_id` only when the profile has domains. Missing profiles load as empty profiles for that group.
2. **Baselines are never pruned by the active profile.** Load only the active profile's domains into memory (at most 64 curves), keep the file's curves for every group, and merge on write instead of rewriting only the active set. There is no global curve cap; the file is bounded by groups × 64. A watcher reload of the active profile runs both directions of that merge — memory out to the file, then the file's curves for the live profile back into memory — so a domain the edit **added** reuses the curve another group already learned instead of starting at the initial 800 ms line.
3. **Probe persistence is profile-aware.** `persist_transition` writes into the `profiles[].domains` entry of the profile the round was measured against (see 4), never into whichever slot a re-read happens to name; a missing profile/path must not silently no-op the in-memory transition.
4. **In-flight rounds carry profile identity.** `ProbeSpec` gains the profile/group name. `update_live` accepts a round only when both the group and generation match. Activation bumps a routing epoch so old rounds cannot commit; hysteresis carry is scoped to the same profile. The same identity is handed to the persistence writer, which re-reads the live profile **inside** the config lock and drops the write if it moved: a round that committed against A can never land in B's row after an activation, even when both groups list the same domain.
5. **One routing snapshot, one swap lock.** Pipeline and smart are swapped together under a process-wide routing lock (or one combined snapshot read per flow). Activation order: read and parse the policy, validate the target's smart profile, write the new `active:` line — all under the config lock — then **one** `RoutingUpdate::Activate` write publishes the profile and the pipeline together (one epoch bump, one hysteresis carry, one prune), with the outgoing profile's curves merged into the curve file before the swap and the target's curves read back from it after, then `hosts_sync::sync_now()`. There is no interval where the new group's rules run against the old group's domains, because the two halves are never published apart. Everything before the swap is a refusal: 400, `active:` restored, live pair untouched. After the swap a curve reload or a hosts failure is logged and left to the existing retry schedule, never rolled back. A policy-only install must still `hosts_sync::sync_now()`.
6. **One activation path.** Retire `POST /api/policy/activate`. `POST /api/reload` and `PUT /api/policy` reject (400) any submitted text that changes `active:`; only `POST /api/activate` may move it. `PUT /api/policy` otherwise edits group bodies and keeps the server's active line.
7. **Profile isolation on load.** Parse profiles as raw objects; validate the selected profile only. An invalid inactive profile is preserved and cannot disable smart routing or quarantine the file. Root JSON/schema failure keeps today's `.bad` behaviour.
8. **UI splits `VIEW` and server-owned `ACTIVE`.** The rail click sets only `VIEW`; `renderPolicy` emits the server active line; smart dialog GET/PUT uses `?group=VIEW`; live state/pins overlay only when `VIEW == ACTIVE`. Page load sets `VIEW = ACTIVE`.
9. **Create/delete.** New group calls `POST /api/groups` after pending commits drain; it sets only `VIEW`. Deleting the active group is refused; deleting another group removes its smart profile. A name the policy has no group for but the store still has a profile for is an orphan, and `DELETE /api/groups` removes that profile and succeeds — otherwise the name stays taken with no way to clear it. 404 only when neither half exists. Group rename is not supported in this version.
10. **API payload.** A smart profile payload is `{group, group_id, resolvers, domains}` validated by a profile-level validator. No-query GET/PUT remains active-group compatible. `GET ?group=X` includes `live: false` when X is not active.
11. **Two-file writes are serialized, not magically atomic.** One config write lock is shared by policy, smart, and probe persistence. Create/copy writes smart first, then policy, and repairs a policy with a missing profile on load. Tests cover normal-failure rollback and crash recovery, not impossible atomicity.
12. **Group names are identity.** Duplicate or empty group names are rejected at policy parse/save. Startup resolves/seeds the policy file before smart migration.
13. **Watcher noise, watcher authority.** The smart watcher compares the active profile digest and does not reinstall when an inactive profile changed. The policy file watcher keeps an out-of-band stage edit working but refuses an out-of-band `active:` move: it installs a pipeline only while the file still names the group the engine routes, so a hand-edit cannot pair another group's rules with the live profile, its probe rows and its hosts records. Moving the live pair is `POST /api/activate` or a restart.

No implementation starts until this corrected spec is approved.
