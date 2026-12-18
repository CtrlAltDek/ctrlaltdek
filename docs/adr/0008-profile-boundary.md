# ADR 0008 — Fixture and live profile boundary

Status: Proposed, December 2026.

## Context

Earlier builds could read opt-in HTTP and Git sources alongside simulated data. A label cannot stop a later run from loading cached observations, replaying events or applying a saved grant from the wrong mode. The fixture must remain available offline for demonstrations, development and regression testing.

## Proposed decision

Run **one immutable profile per broker process**. Choose the mode at startup, never from a view, agent or request. Reject mixed inputs rather than guessing the mode. Switching modes means starting another broker.

- `fixture` is the default. With no flags it runs in memory without credentials or outbound requests. Only this profile seeds simulated views, runs the fake agent, simulates hooks and provider effects, and registers `/v1/fixture/*` lab routes.
- `live` permits only operator-registered, credential-free HTTPS and local Git reads under [ADR 0005](0005-live-read-connectors.md). Without registrations it starts empty. It has no fixture world, enabled agent, provider credentials or provider write handlers.

### Identity and storage

`internal/profile.Identity` comprises installation ID, profile ID, mode, operator ID and persistence. Sharing an installation does not make two profiles interchangeable. Workspace and connection references include the profile ID. A destination includes its qualified connection, tenant ID and destination ID; provider IDs compare exactly. These types identify scope, not permission to act.

Memory storage creates fresh identities and databases on each start. Disk storage uses a private installation base outside Git worktrees, with at most one directory per mode, created on first use:

```text
<runtime-dir>/installation.json
<runtime-dir>/fixture/profile.json
<runtime-dir>/live/profile.json
```

Each profile directory also owns `install.json`, `runtime.db`, `policy.db`, SQLite sidecars and `broker.lock`. Startup checks the profile against the installation and requested mode, and the store against the profile ID and mode. It refuses a profile directory as the installation base, unidentified non-empty profile directories and pre-profile stores.

The **profile ID** occupies the store's installation ID slot in [ADR 0004](0004-storage-encryption.md). It selects the OS vault entry `root/<profileID>` and binds wrapped keys and encrypted records to the profile. Disk storage requires the OS vault. Profiles do not share view revisions, observation caches, audit history, grants, actions or connection settings.

Each broker creates its own scheduler, queues and event hub. Snapshots identify the hub's random stream. Server-sent event IDs use `<stream>:<sequence>`; a positive cursor from another stream or without a stream requires a new snapshot, not replay. This also applies after restarting the same profile.

### Explicit migration

Stop the old broker. For a dedicated pre-profile disk store, run `ctrlaltdek migrate-profile --runtime-dir <dir>` as described in the [running guide](../RUNNING.md#upgrading-a-pre-profile-disk-store). Startup never migrates automatically.

Migration takes the legacy lock, requires the existing OS vault key and refuses an existing `installation.json`, `fixture/` or `live/` alongside the old store. It moves the store into `fixture/` and adopts the old store ID as the fixture profile ID so the key entry and record bindings remain valid. It decrypts retained revisions, audit and policy records, verifies the audit chain, clears cached observations and writes `fixture/profile.json` last. Rollback on error is best effort, not crash recovery. An interrupted migration may require manual recovery.

Migration never creates a live profile. Review the source list **before** [registering opt-in feeds again](../RUNNING.md#moving-opt-in-feeds-from-earlier-builds); omit any source that must stay disabled.

## Open operator decisions

F1 uses these conservative defaults pending operator approval:

1. **Operator identity:** use one local operator, `local`, pending an enrolment model.
2. **Workspace and tenant mapping:** use `personal` and `release-team` in fixture, `personal` in live. Workspaces organise views, not access. Do not infer a provider tenant from a workspace.
3. **Retention:** require an explicitly named migration directory. Keep views, audit and policy, including any historical feed references and connection settings, in fixture only. Purge observations.
4. **Feed registration:** refuse `--http-sources` and `--git-repo` in fixture. Require `--mode live` and fresh registration. A new live profile starts registered sources enabled; old disablement does not transfer.
5. **CLI compatibility:** remove `--fixture` rather than alias it. Old invocations fail with an unknown flag. Use `--mode fixture` or `--mode live`.
6. **Live key custody:** default to a process-memory storage key for in-memory live runs. The live provider credential backend is `none`, independent of storage key custody.
7. **Disk location:** start with an empty dedicated base or reopen an identified installation. Refuse a shared default such as `%LOCALAPPDATA%\CtrlAltDek` if it holds unrelated files or lacks private access. Choose a fresh dedicated `--runtime-dir`; do not move unrelated data or migrate the shared directory.
8. **Existing permissions:** refuse unsafe or unverifiable Windows roots and files without rewriting their ACLs. Retain the Unix owner-only tightening of owned paths from ADR 0004.

## Evidence and limits

Offline tests alternate profiles across restarts with a simulated vault (`TestProfilesShareNothingAcrossRestarts`), check live lab-route exclusion and foreign stream resynchronisation (`TestLiveBrokerHasNoLabRoutes`, `TestForeignEventStreamCursorResyncs`), and exercise migration and refusal on synthetic stores (`TestMigrateLegacyIntoFixtureProfile`, `TestMigrateLegacyRefusesAndRollsBack`). These checks do not establish native keychain behaviour, recovery of real operator data or end-to-end tenant and consent enforcement.
