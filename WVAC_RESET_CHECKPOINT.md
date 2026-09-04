# WVAC clean reset checkpoint（履歴）

Status: `RESET COMPLETE / CLEAN CHECKPOINT / SUPERSEDED BY PLAN V4`

Date: `2026-09-04`

## Historical authority and purpose

This file is the exact historical authority for the clean reset. The reset
retains product source and honest historical records while removing abandoned
workspaces and disposable output from active locations. It did not complete or
authorize C2-T3, a release build, package/provenance closure, a proof run, or
product implementation.

On 2026-09-04, the Owner supplied a new First Sound directive. Current execution
authority is now [`RELAY_IMPLEMENTATION_PLAN.md`](RELAY_IMPLEMENTATION_PLAN.md)
V4. C2-T3 and the old 18-trial／TPM／Owner Trust path still must not auto-run.
This file remains immutable evidence of what the reset did and did not do.

## Repository identity

- Canonical private repository: `fukamin-lab/windows-virtual-audio-cable`
- Branch: `main`
- Reset input commit: `a7b5a7b4ff9cc6b62dcc3219f22f3298e1810920`
- Reset input tree: `f11caa934a120e1702f6449c08e38d3a6049223d`
- Published reset identity: the Git commit and tree containing this file. Resolve
  them from `main` at read time; an exact self-referential commit hash cannot be
  embedded in the file it hashes.

## Active worktrees

Only these clean, purpose-known worktrees remain registered:

- `C:\dev\fukamin\development\windows-virtual-audio-cable` — canonical `main`
- `%USERPROFILE%\.codex\worktrees\dd6f\windows-virtual-audio-cable` — reset writer/checkpoint

Twenty-three historical registered worktrees were retired. Their branches and
commits were preserved; no historical work was merged, committed, cherry-picked,
or reinterpreted.

## Local quarantine and removals

Private local quarantine:

`%LOCALAPPDATA%\WvacResetQuarantine\20260904T023726785Z`

No quarantine content was committed, pushed, published, or uploaded externally.
The quarantine contains manifests, SHA-256 hashes, restoration instructions, and:

- canonical `review_muse_spark/`: 19 files, 57,586 bytes; moved out of the repository;
- one historical dirty V2 worktree: 139 unstaged deletions and its remaining
  working copy; patch/copy restoration was verified before retirement;
- one historical provenance run: 40 files, 562,564 bytes, including raw logs;
- residual directories that Git could unregister but could not fully remove due
  Windows long-path handling; these are inactive and quarantined;
- retirement records for 22 other clean historical worktrees and 12 empty parent
  directories removed after validation.

The canonical checkout's nine exact ignored generated roots were classified as
generated/disposable and removed: 8,968 files totaling 1,357,495,083 bytes. They
included `driver/out/`, `out/`, `packages/`, and the three live-test projects'
`bin/` and `obj/` directories. No unknown item was deleted.

## Evidence state

### PROVEN

- The reset input local `main`, `origin/main`, and direct private remote matched
  the commit/tree recorded above before cleanup.
- The separately copied review folder, dirty V2 working-copy payload, and
  provenance run were hash-compared before retirement; the dirty V2 working
  state also passed a restoration comparison. Long-path removal residues were
  moved intact into local quarantine and were not treated as verified product
  evidence.
- The retained worktrees are purpose-known and clean at this checkpoint.
- Historical R4 facts remain frozen; the reset does not reinterpret or resolve them.

### NOT_PROVEN

- Four live endpoints, Cable A/B real audio transport, and live route readiness.
- Current driver/package acceptance on the Owner machine.
- Release package/provenance closure or a fresh proof run.
- R4 ownership, cleanup authority, or production Owner-trust readiness.

### NOT_EXECUTED

- C2-T3 implementation, build, test, package, provenance, or later gates.
- Driver/device/service/registry/certificate/private-key changes.
- BCD, TESTSIGNING, Secure Boot, BitLocker, HVCI/KMCI policy, reboot, default
  audio, endpoint, or live-audio changes.
- A new implementation plan, new task, or handoff.

### NOT_CONFIGURED

- Repository CI remains `NOT_CONFIGURED`; it is not reported as PASS.

## Stop condition

Driver, device, service, registry, certificate/private-key, boot/security policy,
reboot, default-audio, endpoint, and live-audio mutation count for this reset is
`0`. After publishing and reading back this checkpoint, stop and wait for the
Owner's new-plan strategy meeting. That historical stop was satisfied; subsequent
work is governed by Plan V4 and does not retroactively change this reset verdict.
