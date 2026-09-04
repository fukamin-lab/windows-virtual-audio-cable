# WVAC disposable TPM NV probe decision v1 — frozen archive

> **Status (2026-09-04): `SUPERSEDED / HISTORICAL REFERENCE / NOT EXECUTION AUTHORITY`**
>
> This document preserves the frozen incident boundary but is not the current
> execution authority. The active implementation phase is `NONE / RESET COMPLETE`;
> [`WVAC_RESET_CHECKPOINT.md`](../WVAC_RESET_CHECKPOINT.md) is the current state
> authority. Do not resume R4, C2-T3, cleanup, inspection, or any live action here.

Status: `SUPERSEDED / R4_FROZEN_RESIDUAL_INCIDENT / ALL_LIVE_AUTHORIZATION_REVOKED`

## Preserved no-action boundary

This file is an archive, not an Action Card or runbook. All former standing
authorization for V1 packet generation, TPM inspection, execution, retry, and
cleanup is revoked. It contains no executable command. The product `Program`
does not dispatch either historical V1 host.

The current live run remains `RESIDUAL_INCIDENT`. Do not retry it, inspect the
TPM again, manually clean it up, undefine the index, or probe another index.
The former forward strategy is preserved in `WVAC_OWNER_TRUST_STRATEGY_V2.md`.

## Preserved incident facts

- The exact probe index was absent before define.
- Exactly one define was submitted.
- A read-back in the same invocation observed the index on the present side.
- No increment and no undefine were submitted.
- The define TBS result, TPM response code, response digest, and parsed outcome
  were not durably recorded.
- The protected record therefore cannot prove that the current run owns the
  present index.

Matching the historical fixed public area, index `0x018ECDB7`, source revision,
or run metadata is not retroactive ownership proof. Future V2 source must not
adopt this residue, use it as a fixture, or authorize cleanup of it.

## Historical V1 risk record

The superseded V1 design bounded a successful disposable probe to define 1,
increment 2, and undefine 1. Its separate production retirement index was
`0x01B3D20F`; production trust and approval remained `Unavailable`.

Even a successful undefine would not have been a complete rollback. A TPM can
retain largest counter history that may affect a later counter's initial value.
これは完全なrollbackではない。
Power loss or process failure between mutation acceptance and durable response
recording can also leave the effect unknown. These properties are why the old
live surface is closed rather than repaired in place.

The full former packet and execution contract remains available in Git history
for audit only. It must not be copied into a command line or treated as current
authorization.

## Separate decisions

The frozen residue and future protocol are different problems:

1. The current index stays isolated with ownership `NOT_PROVEN`.
2. Any future cleanup proposal requires a separate Owner decision that accepts
   the residual risk and states the exact operation and failure residue.
3. Future raw-NV V2 research requires durable mutation intent and outcome,
   canonical `ExplicitRejected` versus `OutcomeUnknown`, run-specific ownership
   proof, read-only-first reconciliation, and a one-use approved recovery
   capability whose durable `CreateNew` consumption is itself fail-closed.
4. None of those future controls can recreate the evidence lost by V1.

No live TPM action is required for WVAC core work. Driver, package, rollback,
endpoint-attestation, and verifier source lanes continue independently.
