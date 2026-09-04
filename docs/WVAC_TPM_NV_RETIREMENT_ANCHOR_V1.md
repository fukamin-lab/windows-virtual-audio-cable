# WVAC fixed TPM NV retirement anchor v1

> **Status (2026-09-04): `SUPERSEDED / HISTORICAL REFERENCE / NOT EXECUTION AUTHORITY`**
>
> This document is retained as historical source context only. The active
> implementation phase is `NONE / RESET COMPLETE`;
> [`WVAC_RESET_CHECKPOINT.md`](../WVAC_RESET_CHECKPOINT.md) is the current state
> authority. Do not resume R4, C2-T3, TPM work, or any live action from this file.

Status: `HISTORICAL_V1 / RAW_NV_RESEARCH_ONLY / LIVE_SURFACE_NOT_WIRED`

## Purpose and boundary

This historical V1 contract fixes the TPM 2.0 NV command shapes that were used by
the Owner Trust retirement-anchor candidate. A live R4 run ended in a frozen
`RESIDUAL_INCIDENT`: the Define response was not durably recorded, so ownership
of the present index is not proven. No retry, further inspect, cleanup, or
undefine is allowed. Future source must not retroactively adopt that index.

The product Program no longer dispatches either the V1 packet command or its
execute host. The code remains only as historical source and synthetic-test
input while raw NV moves to isolated hardening research. Production V4 approval
remains wired to the explicitly unavailable admission source. The former
strategy and recovery separation are preserved in
`WVAC_OWNER_TRUST_STRATEGY_V2.md`.

## Primary sources

- Microsoft `TBS_CONTEXT_PARAMS2`: TPM 2.0-only contexts set version 2 and
  `includeTpm20`.
  <https://learn.microsoft.com/en-us/windows/win32/api/tbs/ns-tbs-tbs_context_params2>
- Microsoft `Tbsip_Submit_Command`: `TBS_SUCCESS` reports transport/API
  acceptance only; a TPM command error is returned separately in the TPM
  response buffer.
  <https://learn.microsoft.com/en-us/windows/win32/api/tbs/nf-tbs-tbsip_submit_command>
- Microsoft `Tbsi_Get_OwnerAuth`: storage owner authorization may be absent and
  returns `TBS_E_OWNERAUTH_NOT_FOUND` rather than authorizing a fallback.
  <https://learn.microsoft.com/en-us/windows/win32/api/tbs/nf-tbs-tbsi_get_ownerauth>
- Microsoft TBS command blocking: Windows maintains different TPM 2.0 allowed
  command policy for standard and administrative users. CurrentUser read is
  therefore ownerAuth-free, not guaranteed available on every machine.
  <https://learn.microsoft.com/en-us/windows/win32/tbs/command-blocking>
- TCG TPM 2.0 Library Specification Version 185, Part 2 Structures and Part 3
  Commands, published March 12, 2026.
  <https://trustedcomputinggroup.org/resource/tpm-library-specification/>
- TCG TPM 2.0 Version 1.83 Part 4 reference implementation: the accessibility
  check returns HANDLE for both undefined and disabled-hierarchy NV indices,
  while handle capability enumeration walks defined NV indices.
  <https://trustedcomputinggroup.org/wp-content/uploads/TPM-2.0-1.83-Part-4-Supporting-Routines-Code.pdf>
- TCG Registry of Reserved TPM 2.0 Handles and Localities v1.2: the Owner
  allocation range is `0x01800000` through `0x01BFFFFF`.
  <https://trustedcomputinggroup.org/resource/registry/>

## Fixed allocation

| Role | Symbolic name | Exact index |
| --- | --- | --- |
| production retirement anchor | `WVAC_OWNER_TRUST_RETIREMENT_ANCHOR_V1` | `0x01B3D20F` |
| disposable probe | `WVAC_OWNER_TRUST_NV_PROBE_V1` | `0x018ECDB7` |

The values use the first 22 bits of SHA-256 over the symbolic name, mapped into
the TCG Owner range. They are distinct and are never caller-selected.

Allocation is fail-closed:

既存indexは上書きせず、別用途として再利用もしない。

- `TPM2_NV_ReadPublic` is always performed before define.
- An exact `TPM_RC_HANDLE` (`0x0000008B`) or handle-1
  (`0x0000018B`) response is not sufficient absence proof. The fixed
  `TPM2_GetCapability(TPM_CAP_HANDLES)` query for the same index and a maximum
  count of one must confirm that the index is not enumerated.
- Any existing object at the requested index is an index conflict. Define does
  not overwrite, undefine, adopt, or reuse it, even if its public area happens
  to match.
- There is no alternate-index search and no arbitrary index parameter.
- Exact same-request recovery after a successfully defined WVAC index requires
  the protected `PREPARED` request binding. It is not adoption of an unknown
  pre-existing index.
- Production has no exposed undefine method. The historical V1 source contained
  a dedicated probe host, but the product `Program` no longer dispatches it and
  every former live authorization is revoked. There is no current execute or
  standalone cleanup surface.

## Fixed public area and authorization

Both indices use the legacy regular NV public structure with:

- `nameAlg = TPM_ALG_SHA256`
- `TPM_NT_COUNTER`
- `TPMA_NV_OWNERWRITE`
- `TPMA_NV_AUTHREAD`
- `TPMA_NV_NO_DA`
- `TPMA_NV_ORDERLY` clear
- `TPMA_NV_PLATFORMCREATE`, `AUTHWRITE`, `OWNERREAD`, `POLICYREAD`, and
  `POLICYWRITE` clear
- empty index `authValue`
- empty `authPolicy`
- `dataSize = 8`

The empty index auth makes the non-secret counter readable without ownerAuth.
It does not make increment or undefine public because `AUTHWRITE` is clear.
Define, increment, and the exact probe undefine use `TPM_RH_OWNER` with a
password session and the storage owner authorization obtained inside the
elevated owner-side TBS adapter. If the process is not elevated, ownerAuth is
not retained, or the Windows command allowlist rejects the operation, the
operation remains unavailable. Registry policy changes, TPM clear, platform
authorization, empty ownerAuth, and another auth source are forbidden
fallbacks.

## Exact commands

The private encoder emits only these TPM 2.0 commands:

| Operation | TPM command | Handles and parameters |
| --- | --- | --- |
| inspect | `TPM2_NV_ReadPublic` | exact production or probe index; no authorization |
| confirm absence | `TPM2_GetCapability` | `TPM_CAP_HANDLES`, property = exact production or probe index, `propertyCount = 1`; no authorization; sent only after an exact HANDLE error from inspect |
| read | `TPM2_NV_Read` | `authHandle = nvIndex`, exact same `nvIndex`, empty password session, `size = 8`, `offset = 0` |
| define | `TPM2_NV_DefineSpace` | `authHandle = TPM_RH_OWNER`, owner password session, empty index auth, exact public area |
| increment | `TPM2_NV_Increment` | `authHandle = TPM_RH_OWNER`, exact index, owner password session |
| probe cleanup | `TPM2_NV_UndefineSpace` | `authHandle = TPM_RH_OWNER`, exact probe index, owner password session |

There is no raw TPM command input, caller-selected command code, generic byte
buffer command surface, arbitrary index, arbitrary auth, path, environment
override, or automatic retry. The R4 host accepts only the complete strict
approval-packet schema on stdin; missing, additional, or changed fields stop
before ledger creation and TPM submission.

## Response and failure contract

`TBS_SUCCESS` and `TPM_RC_SUCCESS` are separate gates. Every response validates
the tag, declared total size, response code, parameter size, authorization
area, exact end of buffer, and absence of trailing bytes. ReadPublic also
validates the exact index, SHA-256 name algorithm, fixed attributes (allowing
only the TPM-managed `WRITTEN` bit to differ), empty policy, size 8, and the
recomputed NV Name.

TPM 2.0 permits `TPM_RC_HANDLE` without an argument-number modifier, and an NV
handle check can return HANDLE both when the index is undefined and when an
existing index belongs to a disabled hierarchy. Therefore neither `0x8B` nor
`0x18B` is normalized directly to `Absent`. Only the fixed capability response
may complete that classification:

- empty handle list with `moreData = NO`: `Absent`
- first returned NV handle greater than the exact index: `Absent`
- returned exact index: `IndexConflict`
- a lower or non-NV handle, count greater than one, wrong capability, malformed
  length/tag, or empty list with `moreData = YES`: `TransportUnavailable`

The raw HANDLE response remains attached to a confirmed `Absent` or
`IndexConflict` result. A capability transport or TPM error is preserved and
classified independently. No capability query is sent after successful
ReadPublic, an unrelated TPM error, or a malformed error response.

- unknown/malformed read response: `TransportUnavailable`
- ownerAuth unavailable before submit: `TransportUnavailable`
- valid TPM authorization error: `AuthorizationFailed`
- a non-success TPM response is classified only when it is exactly 10 bytes
  with `TPM_ST_NO_SESSIONS`; wrong tags, trailing data, and success-shaped
  errors are unknown
- existing or wrong index/public/Name: `IndexConflict`
- TPM `RETRY`, `YIELDED`, `NV_RATE`, or `NV_UNAVAILABLE`: `RetryForbidden`
- TBS failure or malformed response after a mutating submit may have reached
  the TPM: `OutcomeUnknown`
- all other valid non-success TPM responses: `TpmRejected`

Mutation does not resubmit automatically after `OutcomeUnknown` or a process
crash. A fresh exact-request recovery first reads the exact public area and
counter while the same protected `PREPARED` request and exclusive trust lease
are proven. For an established counter, only `expected` or `expected + 1` is
accepted. `expected + 1` means the exact request already advanced and no second
increment is sent; every other value stops.

Production mutation additionally requires an exclusive guard for the exact
protected request. Probe define, increment, and undefine require a guard that
proves both the exact prepared request and a run-owned protected probe ledger.
An exact matching public area alone is never ownership proof. Missing or lost
guards stop before command submission.

## Counter initialization and crash semantics

The first increment of a newly defined TPM counter is not assumed to produce
`1`. TPM 2.0 Version 185 permits initialization to a value greater than a prior
counter with the same Name. The first successful value is therefore an opaque
unsigned 64-bit baseline. Later increments require exact unsigned `+1` without
overflow. Any durable JSON form must use fixed 16-digit hexadecimal or decimal
string form, not a JavaScript number.

`TPMA_NV_ORDERLY` is clear, so the TPM specification requires the successful
update to be persistent when the update command completes. A crash after an
accepted increment is recovered by readback, never by mechanical resubmission.

## Probe cleanup is not complete rollback

The probe index is disposable only in the sense that its exact index can be
undefined and its absence read back. That is **not a complete rollback** of TPM
state. The TPM may retain largest counter history after undefine, and a later
counter's first value may be affected. The R4 approval packet must present this
irreversible effect before any separate Owner authorization. R4 must never claim that index absence restores
the TPM to its pre-probe state.

したがって、indexの削除と不在確認だけでは完全なrollbackではない。
packetのmachine bindingもWindows install identityに限定し、physical TPM identityや
production anchorの証明へ昇格しない。

## Evidence ceiling

Injected source tests cover exact command shapes, HANDLE response
disambiguation, hidden existing-index rejection, malformed capability
responses, opaque initial value, wrong index, response truncation, TPM error
with TBS success, process crash, double increment prevention, and undefine
ambiguity. They do not prove real TPM
availability, Windows command permission, retained ownerAuth, cross-process
lease behavior, production key/trust/grant/claim, cleanup, or machine
readiness. Those remain `NOT_EXECUTED` / `NOT_PROVEN`.
