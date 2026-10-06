# WVAC witnessed connection graph — current unsigned candidate

2026-10-06. Source/software unit only. First Sound and actual recovery remain NOT_EXECUTED/NOT_PROVEN.

## Current human scope

The original instruction selected witnessed operation and authorized connection/software work before
review of live changes. During this continuation the outgoing chat relayed the newer explicit Owner
instruction: 「全部許可だすからそのまま進めろ」. This supersedes the earlier wait for another routine
approval. Continue the current WVAC Goal after concretely fixing targets, baseline, risks and recovery;
do not ask the same permission again. It does not authorize unrelated deletion, purchases, publication,
third-party sharing or guard/sandbox changes. Actual access to BitLocker recovery material is a fact
that still must be established; general permission does not establish that access or a safe baseline.

## Separate candidate custody

`WitnessedArtifactCandidateProfile` explicitly fixes the retained unsigned candidate to:

- driver source commit `150734e89384b91e71d74264d9d079a4fc4e5cd7`, tree
  `2e0f6aed567a31df6d93f8513f1a906e29e21325`;
- retained manifest SHA-256 `59cc2eeb6b8fe495b5530496e5189c4ecf2db876c8be1f4d5a4a2c2ee1ef78c5`;
- that manifest's 40 relative build-input hashes and six Release/Debug artifact hashes.

The manifest is an opaque exact pinned file, not an input that can supply alternate expected hashes.
The profile is an immutable compiled allowlist, independent of historical S0/S1/ProofOperator pins.
No dynamic manifest schema, caller-provided package hashes, approval digest or signature claim is
accepted. Missing/extra/modified manifest bytes fail its exact digest without schema interpretation.
The reader holds verified file/ancestor handles and exact directory namespace custody for both
artifact Package directories. It checks exact three-file membership, hashes and artifact lengths,
then confirms every held identity before returning and before reporting the binding digest. Lost
custody permanently invalidates that object. Source `driver/Package` is an ordinary source directory;
only the two explicit `driver/out/package/{Release,Debug}/Package` directories require membership3.

`WitnessedCandidateIdentityReader` opens those directories with the existing genuine identity reader
as ordinary Directory bindings, then acquires one genuine namespace lease per package. Revalidation
checks the held directory identity and exact membership under that same namespace lease; it never
acquires a replacement namespace lease. Other file/directory bindings use the unchanged reader.
An acquisition exception, requested break, changed membership or failed identity confirmation rejects
and releases ownership; restoring a namespace afterwards cannot repair the invalid candidate.
The previous reader's revalidation reacquired membership leases. Postcommit readback actually
reported a Release package break; its native completion status and exact cause were not observed.
Avoiding reacquisition removes that custody transition without asserting the original failure's cause.
Windows documents that oplock completion can transfer a lock to a new handle, but that is a possible
mechanism here, not a measured status: [FSCTL_REQUEST_OPLOCK](https://learn.microsoft.com/en-us/windows/win32/api/winioctl/ni-winioctl-fsctl_request_oplock).

The read-only diagnostic `artifact-candidate-readback` accepts a root and separate expected/observed
tooling commit/tree fields over strict stdin JSON. Their equality is a binding check, not Git/remote
verification; output explicitly says `toolingBindingOnly=true` and
`gitRemoteStateVerifiedByReader=false`. The parent must independently establish current clean source,
private repository, branch, live remote and exact commit/tree. Driver provenance remains the retained
build provenance, regardless of a later tooling commit. This is not a hermetic build guarantee.

The returned candidate owns only read-only leases. It has no approval/card/sign/install conversion,
no signed-package field, and always reports `unsignedCandidateOnly=true`/`liveAdmission=false`.
Old `PrivateArtifactSetV1`, old card/pin parsers, A1 and disabled L0 remain unchanged. A later recovery
payload accepting this driver must have a distinct code/version and explicit witnessed materializer;
an optional V1 artifact override would alter historical authority and is not an acceptable route.
Signing must use a run-owned separate staging copy and retain this original unsigned package and
provenance. Signed bytes, signer identity and Windows signature verification are new evidence and
cannot inherit the unsigned digest or be inferred from a certificate label.

## Supported connection graph and remaining source edges

The candidate reader and fixed audio connection exist. The following platform edges are still not
connected to a real witnessed materializer. A fixed port's existence or a synthetic receipt is not
proof that its live edge is connected or that a recovery obligation can close.

| Edge | Required binding/evidence | Reusable component and remaining boundary |
| --- | --- | --- |
| admission/materialization | current clean tooling + unsigned candidate custody + exact human scope + fresh privileged security/audio pair + current recovery access | New witnessed payload/version and one run/card under its existing lease; no old approval issuer or activation toggle |
| security prepare / reboot | exact baseline/desired values, durable attempt before each mutation; fresh configured/runtime readbacks and boot identity transition | Extract fixed stateless BCD/BitLocker read/action helpers; physical Secure Boot is an observable action; do not revive old receipt dispatcher |
| certificate / signed copy | one run-owned selector, public identity, exact package custody and lawful signature verification | Old certificate authority is not the new materializer. Keep historic residual-key recovery separate; consumed reader/frozen candidate stay unchanged |
| root create / install | run-specific root instance, one install, actual acquired published INF and installed INF hash, four unique strong role bindings | `InstallWindowPort` contains fixed actions/readers but its whole session requires old `ReceiptOperatorFacade` and observer graph; extract the actions/readbacks instead of passing fabricated old authority |
| target audio adjustment | acquired four WVAC roles; exact target control baseline; ordinary/default controls unchanged | A single `AudioEndpointId` in old V1 cannot silently represent four modified controls. New payload must track each target that can require restoration |
| First Sound | active durable started context; exact run/source/tree/artifact/approval/process/driver binding; one fixed child; result and same-held-handle stop capsule | Existing `WitnessedFirstSoundConnection` and `FirstSoundProcessPort`; a new current process catalog must replace historical package/observer dependencies explicitly, without editing old constants |
| recovery | target audio controls, exact root/published INF/package/service absence, exact run certificate/key absence, baseline security/boot and ordinary audio | Evidence must describe observed postconditions under exact selectors. Missing/ambiguous ownership or evidence stays unknown/BLOCKED; no retry or name/PID-based stop inference |
| final restoration / cleanup | every obligation closed plus two fresh stable security/default-role/ordinary-control samples and ordinary-use observation | Existing planner/card ordering is a reusable contract, not authority to consume old `WindowsFinalRestorationPort` receipt payloads |

For the fixed child, result uncertainty never authorizes relaunch. Only a saved same-invocation stop
capsule can close its stop obligation; audio stays unknown and all other recovery obligations remain.
A future materializer must not bridge a new payload into old `PrivateRecoveryPayloadV1` by pretending
the unsigned candidate has historical hashes. Keep per-run exclusion, revision/read-back, durable
attempt-before-mutation and unknown-state reconciliation throughout the new graph.

## Next acceptance unit

Implement the distinct witnessed payload/materializer and narrow current process/platform adapters
against this graph, with synthetic failure/restart/ownership/missing-proof tests. The actual primitive
boundaries, not a generic callback surface, must be fixed. Obtain a current privileged read-only pair
without old artifact admission or consumed probes. Read the residual recovery source/frozen binding
only within its exact recovery purpose when needed. After source/tests/review/docs and audited private
push are clean, rotate as required while carrying the newer Owner instruction. A full approved security
mutation -> install/test -> rollback/restoration scope must stay within one parent chat from start to
end; do not enter it before all execution and recovery edges are concretely ready.