# WVAC First Sound Gate S2 runbook

> 2026-10-06 continuation: 最新のOwner指示「全部許可だすからそのまま進めろ」を引継ぎ元から受領。
> 下記の「準備後に別承認」という待ち条件はこの最新指示で更新された。同じroutine承認を聞き直さず、
> 対象・baseline・risk・復旧を具体化して現在のWVAC Goalを継続する。無関係な削除・課金・公開・共有、
> guard/sandbox変更へ広げない。復旧手段への実アクセスと安全な現状態は許可から推定しない。
> 現在の接続graphと未実装edgeは docs/WVAC_WITNESSED_CONNECTION_GRAPH.md を参照。


## 2026-10-07 security data and software collector protocol

`Wvac.FirstSoundGateS2.exe selftest-security-readbacks` runs only strict-decoder and FAKE two-sample
protocol matrices. It takes no root/command/origin input, creates no directory/card and invokes no
native process, audio or security getter. The full wrapper requires `securityReadbackSoftwareMatrix=true`
and `nativeSecurityCollectorConnected=false`. These are software evidence only.

The dedicated getter source contract is `WVAC_SECURITY_READBACK_DATA_V1`, bounded to16 KiB and exact schema.
All read-success flags must be true; absent BCD values must be null and present values booleans.
Unsafe known states can be decoded as data; admission and exact recovery policy are separate.
The existing broad private-readiness format is rejected by this decoder. No native issuer/collector or
recovery-access evidence is supplied. Do not invoke the stopped probes or turn these FAKE samples into
a witnessed preparation/card. Dedicated getter source now exists, with a precompiled CLR4 x64 helper.
`tests/run-security-getter-source-tests.ps1` executes only the pure fake-input projection and statically
parses the getter/builder; it never loads the helper or queries the machine. The helper builder invokes
the existing compiler without API queries. Neither successful build nor these tests proves the getter.
Partial independent input custody is now source-implemented as described in the connection graph.
`Wvac.FirstSoundGateS2.exe selftest-security-custody` runs FAKE lease/file/namespace and generated
helper metadata cases in an owned synthetic temp root, removed by verified normal cleanup. It invokes
no machine getter/native namespace or audio operation. The full wrapper also requires
`witnessedSecurityCustodySyntheticMatrix=true`, `securityDependencyClosureComplete=false` and
`nativeSecurityCollectorConnected=false`. There is no new security machine-read command.
The source now adds a bounded held-manifest candidate graph, with acquisition-only Framework64/GAC
candidate expansion and no publication-time exploration. The same synthetic matrix/full wrapper
requires `securityManifestCandidateGraphSyntheticMatrix=true`. Missing/ambiguous/unsupported candidates
remain explicit. One exact candidate is not actual CLR selection; policy, native-image eligibility,
loaded child association and build provenance remain unverified. See the current connection graph.
The same acquisition now observes the two already-held app/machine config byte streams as bounded,
immutable XML syntax. It retains duplicate/unknown sections and external-reference syntax without
following paths or activating configuration. Attribute/content values and namespace URIs are hashes;
namespace kinds alone are used for structural classification. The V3 custody digest includes these
observations. The existing command/full wrapper additionally requires
`securityLoaderInputSyntaxSyntheticMatrix=true`. Publisher/host-override inputs, effective policy,
loaded selection and NI eligibility remain unproven. No current-machine acquisition is exposed.
The independent publisher-policy inventory now observes only fixed CLR4 GAC family candidates and
one linked config in the same held version directory. Separate File/ManifestResource parsing and
metadata-hash verification preserve the ordinary single-module parser. The V4 custody digest adds
this bounded inventory and explicit unobserved host/AppDomain obligations. The command/full wrapper
also requires `securityPublisherPolicyInputSyntheticMatrix=true`. Unsupported resource shapes,
unsafe names, missing linked inputs, hashes or custody fail the whole preparation; no partial admission
is returned. Effective publisher inputs, host override acquisition, loaded selection and NI remain
unproven. No additional current-machine or production command is exposed.
Next complete the loader-policy/native-image/provider closure, actual child helper/source binding
and independent Job/invocation-stop/native-origin boundary in source. Do not retry stopped probes.

## 2026-10-07 ordinary preparation record-only store

The separate fixed `ordinary-preparations/<run>/ordinary-preparation.json` store preserves the V1
card run directory's exact one-file rule. CurrentUser DPAPI and Owner+SYSTEM ACL protect the private
record. Native capture has no caller snapshot/time/origin input; `CaptureNativeForRecording` binds its
same actual Prepared session and specific initial witnessed card before the preparation is returned.
The old unbound preparation remains available only for the existing read-only reader contract.
Caller-provided recovery pair/digests can materialize a card only in a synthetic temp store.

Publication acquires the same run lease and Prepared custody, consumes that preparation's record
attempt and checks both sample ages, origin/session identity, current candidate/process/source binding
and canonical immutable card digest. It writes once, flushes and atomically renames without replacement,
then strictly decrypts and rereads the binding and samples. Custody/freshness failure returns no result.
A partial directory blocks another attempt. A committed file survives postcommit/read-back failure and
may be reconciled read-only; it is never silently replaced, deleted or retried. These saved files have no
automatic GC in this unit. Card plus record is a non-atomic pair and native card creation is unavailable.

Restart read returns historical data only and verifies the current card's immutable private payload,
not outer revision/progress or ciphertext bytes. It checks bounded strict JSON, DPAPI, ACL, nonreparse
paths, exact single-file capsule directory, run/source/candidate/process/scope/payload binding and all
inventory/default/control consistency. Historical read does not require present freshness and cannot
restore process custody, native-origin/signature/approval proof, native preparation or live admission.
Native capture/store use has not been executed. First Sound and actual recovery remain NOT_PROVEN.

For a focused software-only check, `Wvac.FirstSoundGateS2.exe selftest-preparation-records` creates
its own protected `wvac-s2-synthetic-*` OS-temp root, fake identities and documents, exercises the
record matrix including a fresh OS child, and verifies normal nonreparse cleanup. It accepts no root,
selector or origin flag. It never calls native capture, Production stores or a real driver/audio action.
The full S2 wrapper also requires `witnessedPreparationCapsuleSyntheticMatrix=true`.

## 2026-10-07 witnessed recovery protocol

### Fixed temporary namespace fixture

`tests/run-namespace-fixture-diagnostic.ps1 -ExplicitOptIn` runs one fixed child against its own
fresh regular OS-temp root. It accepts no root, case selector, installed-runtime target or admission
input. Without opt-in it refuses; `-ContractSelfTest` uses fake process outcomes and owned guard files,
not native namespace leases. The ordinary S2 selftest exercises the window with fake leases only.

The eight ordered cases are Idle, DirectoryOpen, DirectoryConfirm, MembershipRead, FileOpen,
FileRead, FileConfirm and InsertEntry. Each uses a distinct seeded directory. Confirm cases hold
their identity before namespace acquisition; membership and seed metadata are sampled before it.
The window waits250ms for an initial break, queues an operation only if unbroken, then observes up
to750ms. Queued does not mean the native operation has begun. A break can shorten either window.
The first completion is copied before namespace close; the operation then drains for up to2seconds.
Undrained operations retain borrowed identity until child exit and stop remaining cases. Across-case
metadata includes preparation and disposal effects, not just the queued operation.

The parent waits at most60seconds, stops only its retained child Process if needed, and confirms
exit before any cleanup. It recovers the child's strict generated creation leaf even after a wait
exception. It verifies the exact owner marker, allowed directories/files/content and nonreparse
ancestors/items before normal `Remove-Item -LiteralPath ... -Recurse -ErrorAction Stop`, without
Force, then verifies absence. Unverified/mixed/linked or undeletable items are retained and reported
as cleanup unconfirmed. A child drain-uncertain result stays drain-uncertain/nonzero even if cleanup
succeeds. No installed-runtime retry, custody replacement, driver/security/audio/key mutation occurs.

No break in the bounded sample is not continuous stability. A completion alone identifies no actor;
an observed difference between fixed cases is bounded diagnostic evidence, not installed-runtime
causality, a source/build signature or live admission. Actual results belong in the software validation
record after the single opt-in batch and independent cleanup readback.

The distinct recovery payload/card and recovery-only materializer bind the current unsigned
candidate without weakening old V1 artifact or approval admission. Four-role target baselines and
each volume/mute attempt are durable before a synthetic setter. Unknown adjustment enters recovery;
unknown recovery is never retried. Target samples must follow operation/attempt boundaries. Typed
security observations separate configured restoration from post-reboot runtime and boot transition.
Final cleanup requires exact owned absence proofs and two fresh, distinct stable observations after
restoration, including ordinary-use observations. Materialization itself has no live admission.

The distinct current First Sound catalog/session now has a read-only prepare factory and
`process-custody-readback` command. It binds one held candidate, fixed LiveAudio output,
installed .NET host/runtime namespaces and files, the controlled working directory, and four fixed
product assembly files in the executing S2 output namespace. It does not
authenticate supplied Git bindings, prove source/build provenance or signatures, or mint a live token.
The fixed process readback now reports `details.custody` on success and
`details.namespaceDiagnostics` on both success and refusal. It records first managed completion
copies before failure disposal, fixed namespace classes, strictly numeric runtime versions and
collection stages. Unknown suffixes and exception text are suppressed. A verified output requires
successful GetOverlappedResult and exact returned size/header; failed/incomplete output is not read.
All classifications still publish a permanent break. Access/share modes are exposed only with
MODES_PROVIDED and loss of HANDLE caching. The collector checks existing custody after collection;
it never creates approval, repairs custody or chooses a retry. No captured completion means
`not_observed`; neither a success nor an error identifies the initiating process or guarantees
continuous stability. See [GetOverlappedResult](https://learn.microsoft.com/en-us/windows/win32/api/ioapiset/nf-ioapiset-getoverlappedresult)
and [REQUEST_OPLOCK_OUTPUT_BUFFER](https://learn.microsoft.com/en-us/windows/win32/api/winioctl/ns-winioctl-request_oplock_output_buffer).
Buffer ownership precedes pending I/O; acquisition failure drains or retains resources instead of
freeing pending buffers. Synthetic tests do not prove native callback/drain behavior.
Only software-created sessions with a synthetic temp store can obtain the private one-use token;
the token checks the witnessed card, open forward state, durable First Sound start and exact selectors.
Candidate/process breaks reach the fixed runner. Dispose during execution keeps custody until
terminal evidence; survival or drain uncertainty quarantines all resources even without a break.
Ordinary audio has a strict private read-only primitive preserving the original scalar volume.
LiveAudio now contains a distinct read-only native four-role ownership/baseline lease. It retains
four MMDevice objects and notification custody, checks root/container/filter/topology and exact
ordinary inventory/six default-role exclusion, and reads finite scalar/mute values including zero
and muted baselines. Its separate identity HMAC excludes volume/mute. It exposes no endpoint object,
setter, signature/package claim or admission token. S2 now references a narrow public read-only
facade; it does not use InternalsVisibleTo or expose the LiveAudio mutation/streaming internals.
Its native preparation takes two strict snapshots itself, accepting no caller snapshots/timestamps
or native-origin flag. All inventory (including inactive endpoints), six defaults and active controls
are frozen; only the four actually held target IDs are excluded during ordinary-state comparison.
Three target reads bracket two ordinary snapshots. Target control changes within a capture,
identity changes between captures, inventory/default/ordinary-control drift or query failure return
no partial sample and permanently revoke the reader. Legitimate target volume/mute changes between
captures remain observable. TryRead and Dispose are serialized. This is snapshot agreement, not
continuous monitoring or an atomic Windows state guarantee.
The distinct output has no conversion to journal target/driver/signature evidence or setter port.
Synthetic preparation is rejected before native acquisition. Native preparation/ownership has not
been invoked. The module file association below closes the four-product-file gap only. Full native security/recovery-access
preparation and card creation, and complete executing-code/source-build provenance remain production blockers.
The S2 target protocol's 0.25 scalar is incompatible with legacy First Sound's unmuted >=0.99 gate;
legacy shared PCM analysis also requires measured gain 0.995..1.005. Actual quarter-volume signal
gain is unobserved. Do not weaken V1 or label a software fixture a real First Sound PASS.
Native actions, signature verification, privileged preparation and live admission remain absent.
The old native session rejects witnessed cards. No real card,
certificate/key/signature, device, security/reboot or audio mutation was performed. See the current
[connection graph](WVAC_WITNESSED_CONNECTION_GRAPH.md) and validation record for remaining edges.

### Four product module file association and ownership borrow

The V2 witnessed process digest includes four fixed roles: S2, in-process LiveAudio, ProofOperator,
and ProtectedReceipts. Fixed type references select their actual assemblies; no caller Assembly,
assembly name lookup or load API is used. S2 must be the entry assembly. Every assembly must use the
Default load context, be non-dynamic/non-collectible and have one module, a nonempty MVID, and the
exact fixed DLL location beneath the S2 Release output. The separate child LiveAudio output remains
bound separately and cannot stand in for the in-process copy.

The continuous S2 output namespace lease precedes product file acquisition. Ancestor and file
handles remain held. Bounded bytes are read from that same held file handle, their length/hash are
checked, and PE assembly name/MVID/single-module metadata must match the loaded metadata. All custody
and loaded metadata are checked around capture; later checks retain the original leases and never
replace namespace custody. The digest includes roles, metadata and held file identities/hashes.

Native preparation requires a current non-synthetic process session. Native ownership acquisition
requires that exact session object from preparation. Captures borrow it, check custody after each
query and before/after sample publication, reject results on break/Dispose, and defer file/candidate
release until all captures finish. Failed native acquisition disposes partial ownership before
returning its borrow. Synthetic origins cannot enter native acquisition or preparation. This is a
process-local association; the separate historical record above does not reconstruct it across restart.

Public details fix moduleFileAssociation=path_and_mvid, moduleScope=four_product_assemblies and
moduleCount=4, with loadedImageBytesVerified, sourceBuildProvenanceVerified, signatureVerified and
liveAdmission all false. MVID/path association does not prove JIT/loaded image bytes, profiler or
Hot Reload effects, other managed/native modules, signatures, or the submitted Git source/build.
See [ModuleVersionId](https://learn.microsoft.com/en-us/dotnet/api/system.reflection.module.moduleversionid?view=net-10.0)
and [MetadataUpdater.ApplyUpdate](https://learn.microsoft.com/en-us/dotnet/api/system.reflection.metadata.metadataupdater.applyupdate?view=net-10.0).
Native module association/preparation/ownership has not been executed.

### Same-session post-child read-only custody

The one execution attempt remains permanently consumed. Prepared ownership acquisition and existing
reader capture are distinct purposes. Preparation and reader factories require Prepared; existing
readers may capture in Prepared or PostChildReadOnly. Neither purpose is allowed during InFlight.
A launch attempted with an outstanding borrow is consumed/revoked before the runner is called;
the borrow keeps resources until it ends and cannot publish a sample afterwards.

PostChildReadOnly requires the same fixed invocation's successful before/after confirmations, the
shared First Sound stop predicate and a final recheck of all original held custody, under the session
gate before clearing InFlight. The stop predicate requires may-have-run, no survival/drain uncertainty
and Completed, TimedOut, Cancelled, OutputLimitExceeded or SecretChannelUnavailable. Wire/exit-code
validity and audio PASS are independent. The port retains stop-callback-before-wire-parse ordering.
Missing/failed/duplicate confirmations, not-started or invalid custody close reads. Survival, drain
uncertainty, runner exceptions or a may-have-run outcome outside the stop contract quarantine custody.
Break/Dispose permanently invalidates capture; resources remain held until outstanding borrows finish.

Even after malformed wire, FAIL or a contained timeout, only a previously acquired reader can take
a fresh observation. Rearm, another child and new preparation/reader acquisition remain forbidden.
An attempted capture during the child permanently closes that reader. Observation cannot repair a
failed durable stop save, close a recovery obligation, issue a setter or prove restoration/admission.
Public diagnostics report executionConsumed, childMayHaveRun and custodyPhase; they never assert
that a child did not execute after its terminal observation. No native token issuer was added.

If the ordinary read-only readiness entry lacks Get-FileHash in Windows PowerShell, the fixed system
`C:/Windows/System32/WindowsPowerShell/v1.0/Modules/Microsoft.PowerShell.Utility/Microsoft.PowerShell.Utility.psd1`
may be imported in that same reader process before the unchanged readiness script. This bounded
lookup/import restored collection here; it changes no shared module path, policy, guard or source.
Retain unknown privileged fields as unknown. It is not authority to retry the rejected native fixture.

Default selftests use only
synthetic descriptors, in-memory PE fixtures and fake identity/audio ports. The earlier rejected
native namespace fixture remains stopped; a new chat or source unit does not authorize its retry.

## 2026-10-06 witnessed-mode source extension (historical slice)

The Owner initially selected a witnessed limited run and connection/software work. The newer
permission at this document's entry supersedes the historical separate-approval wait; concrete
machine baseline, exact changes and recovery facts must still be established before execution.
The source connects the coordinator's current durable `started` transition to the existing fixed,
one-shot First Sound process port. The execution context expires when the synchronous port returns;
the connection checks independent run/source/tree/artifact/approval/process bindings and the acquired
driver selector before calling the child. The native constructor requires a `PinBoundProcessSession`;
the fake-session factory accepts only a synthetic temp store. Neither is an approval issuer.

A strict, exited and drained child result is stored as protected typed evidence, including verdict,
reason, failed step, exit code and public-result digest. A validated FAIL sets only `first_sound_test`
to `failed`, closes forward execution and permits the existing recovery order. A FAIL cannot be
relabeled `completed`. Older V1 evidence without this extension remains readable; older consumers
reject the new `failed` state, and no real card is migrated automatically.

Exceptions, cancellation, timeout, incomplete drain, malformed results or failed result persistence
leave `started`. Before public-result validation, the fixed port can report a separate terminal
stop observation only when its existing runner confirms the held job/process handles are stopped,
the job is empty and input/output channels have drained. The active coordinator context durably
saves this observation as separate DPAPI evidence on the same card and rereads its revision.
Fresh reconciliation never launches a child and always records `outcome_unknown`. A valid saved
stop capsule closes only that invocation's stop obligation after exact run/source/tree/artifact/
approval/process-pin/acquired-driver-selector matching. The audio verdict remains unknown; all
other recovery obligations and two stable restoration samples remain required.
A parent crash before stop persistence, runner exception, missing capsule, incomplete drain or
ambiguous start still blocks final restoration/cleanup. No PID/name search, session disposal,
new session or driver/audio restoration substitutes for this proof. Historical V1 cards omit
the new nullable outer field and keep their original digest; no real card is migrated.
This source slice verifies synthetic state and recovery only, not actual process termination.

Platform operations and post-approval materialization remain unconnected. A1 and L0 production
activation remain disabled. The historical S0/S1 bindings below are unchanged and reject the newer
unsigned driver candidate. Do not use the old preflight command as admission for that candidate or
silently replace its pins. No new live CLI, approval, Run ID, real card, certificate/key, package
signature, device, security or audio operation was created by this source slice. The detailed source
verification is in [the current validation record](WVAC_SOFTWARE_VALIDATION_20261002.md).

## Purpose and boundary

Gate S2 prepares one Owner decision for a single First Sound run. It does not install a driver,
create or delete a device, create a certificate or key, sign a package, change BCD/TESTSIGNING,
BitLocker, Secure Boot, HVCI/KMCI, restart Windows, change default or ordinary audio, create a real
recovery card, or run real audio.

The gate deliberately keeps three identities separate:

- Gate S1 source: commit `8e6143ddbdb6baedd9605ff70b62ca1c2c803c54`, tree
  `eb92ebdd09ee4f124089e66ea6daeb3d5f59c6c0`.
- Gate S0 artifact source: commit `d00cef917eb16c1c248002acaf58c623255f7795`, tree
  `4bbfbec0be7328f2d1e8eac138001f889bfbc735`, manifest SHA-256
  `4067934ffadb44966728fec22664f81797ba9f787b311f5fd7d6dabbd2e14d22`.
- Current S2 tooling: the clean, pushed private canonical `main`, containing the L0 M1-M4 history
  through commit `5b3e570e3380c24432fb60d4844c6f39c76c5c9b`; the pair preflight returns and binds
  the exact current commit and tree.

The binding rejects a changed S1 `driver` or `Wvac.LiveAudio` path, a changed or extra artifact,
a reparse path, a non-canonical remote, a dirty worktree, or local/remote `main` drift. The exact S0
package remains three files:

| File | Bytes | SHA-256 |
|---|---:|---|
| `VirtualAudioCable.inf` | 8661 | `e5b5d5974a845c7bfb6dde036d2d48b79656e54d14b3e3cad26a909d80ef0b75` |
| `wvac.cat` | 1323 | `d14457099d7aa1edab8c59bdb719ff51f528fe81e72d3efe721ab7a03cb2a07d` |
| `wvac.sys` | 60928 | `26d969b2dbb8cadbe0c2f5e1343a6371d4d59e6a82eb9a60f4ca54c11b38f5fa` |

## Approval-ready read-only preflight

From a clean checkout whose `HEAD` is already the private canonical `main`, run:

```powershell
$artifactRoot = '<absolute Gate S0 Package directory>'
powershell.exe -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass `
  -File .\tools\Invoke-WvacFirstSoundGateS2PreflightPair.ps1 `
  -ArtifactRoot $artifactRoot
```

The pair runner builds the S2 helper, copies the helper, worker scripts, policy, binder, and a private
HMAC key into a fresh Owner+SYSTEM-only temp directory, requests elevation once, then starts two
distinct elevated Windows PowerShell 5.1 workers. The elevated coordinator verifies the exact Git
blob/source hashes, prepared-file allowlist and hashes, pinned runtime hashes, protected ACLs, and
absence of reparse components before worker 1, between workers, and after worker 2. Each worker
performs only:

- exact source/artifact/tool/remote binding;
- the existing private security and residue read-back, including the fixed WVAC machine-CNG key
  family without emitting key names;
- six default-role and all Active endpoint master-volume/mute reads;
- anonymous inventory and audio-control digests under one ephemeral HMAC key.

The key, the two detailed samples, and the helper output are removed with the verified temp root.
Only a privacy-safe pair summary is emitted. `technicalPreflightReady=true` requires two successful
workers, distinct process IDs, byte-stable fields, all required privileged reads, no pending reboot,
no WVAC residue or orphaned fixed-family machine key, six present default roles, and readable
volume/mute for every pre-existing Active endpoint. The fixed security baseline is Secure Boot On;
C: BitLocker Protection On, FullyEncrypted, Unlocked, 100 percent, with exactly one
RecoveryPassword protector; no configured `testsigning` or `nointegritychecks`; runtime
TESTSIGNING Off; Code Integrity enabled; and HVCI/KMCI configured, running, strict, and non-audit.

Technical readiness is not approval readiness. `approvalReady=true` additionally requires a
lowercase SHA-256 digest binding the Owner's current, explicit confirmation that usable BitLocker
recovery material is accessible now, production-ready post-approval Run ID/card preparation, and a
production-ready real First Sound connection. The 2026-08-22 historical confirmation and protector
count do not satisfy the current confirmation. `status=owner_confirmation_required` is reserved for
the case where that current confirmation is the only blocker. Otherwise a technically successful
pair reports `status=approval_blocked`, `approvalReady=false`, and exact typed blockers. No approval
packet may be issued while any blocker remains. The output always says `systemMutated=false` and
`realOperationsPerformed=false`.

Do not commit the machine-specific pair output. A source, artifact, tool, boot, security, audio, or
remote change invalidates the result and requires a new read-only pair before a new approval packet.

## Private recovery card

The helper stores a real-run card only after Owner approval and before the first external mutation at
`%LOCALAPPDATA%\WvacTest\first-sound\<run-id>\recovery-card.json`. Gate S2 selftests use only a
fresh OS temp root and leave no real card.

The card uses a protected Owner+SYSTEM DACL, rejects reparse components, uses CurrentUser DPAPI for
the strict versioned baseline and selector/evidence payloads, and commits each envelope with a
payload SHA-256 plus write-through atomic replacement. Every private payload is bound to the exact
run ID, source commit/tree, artifact manifest, approval digest, operation, and the three S0 artifact
hashes. Public results contain the run-ID digest and fixed step state, never the raw run ID,
endpoint/device selector, certificate selector, path, or baseline. Planned selectors are not
destructive recovery readiness: only an exact acquired selector or fresh absence reconciliation is.
The card is recovery evidence only; it is neither Owner approval nor mutation authority.

Every real step follows this sequence:

1. `card-begin` writes `started` and the fixed inverse intent, then reads it back durably.
2. Only after that read-back may the separate approved external operation run once.
3. `card-complete` records the read-back result and protected selector, or `card-reconcile` records a
   fresh read-only reconstruction.
4. A step left `started` is never run forward again. A fresh process may only reconcile it to
   `completed` or `outcome_unknown`.
5. `outcome_unknown` keeps an unresolved obligation and preserves the card. It never authorizes a
   guessed deletion.
6. Reconciliation of a forward step, whether `completed` or `outcome_unknown`, permanently closes
   the forward lane. Recovery may start early, but no later forward step may run.
7. Per-run process exclusion and monotonically increasing revisions prevent concurrent or stale
   writers from replacing a newer state.

The fixed order and inverse intent are:

| Order | Step | Fixed inverse or recovery intent |
|---:|---|---|
| 1 | `security_prepare` | `restore_security_baseline` |
| 2 | `reboot_after_security_prepare` | `reconcile_boot_security_state` |
| 3 | `certificate_create` | `remove_run_owned_certificate_and_private_key` |
| 4 | `driver_install` | `remove_exact_wvac_device_package_and_service` |
| 5 | `wvac_audio_adjust` | `restore_exact_wvac_endpoint_volume_and_mute` |
| 6 | `first_sound_test` | `stop_bounded_audio_and_preserve_evidence` |
| 7 | `wvac_audio_restore` | `reconcile_target_audio_restoration` |
| 8 | `driver_uninstall` | `reconcile_exact_driver_absence` |
| 9 | `certificate_cleanup` | `reconcile_run_certificate_absence` |
| 10 | `security_restore` | `reconcile_security_baseline` |
| 11 | `reboot_after_security_restore` | `reconcile_restored_boot_security_state` |
| 12 | `final_restoration` | `preserve_card_until_two_stable_samples` |

The public CLI accepts strict JSON through stdin only for `machine-key-snapshot` and the read-only
audio snapshot; recovery-card create/read/transition/cleanup commands are not public. The later
post-approval executor must own those calls through an opaque consumed-approval capability and must
decrypt and consume typed state only inside the process. No such production capability mint exists
yet; readiness booleans and connection self-report are explicitly insufficient. The CLI does not contain driver,
certificate, CNG-key deletion, BCD, BitLocker, reboot, or audio mutation commands.

The A1 source-only approval contract chooses an Owner-person-verified signing model. Its canonical
packet binds the S2/S1/S0 source pins, S0 manifest and three artifact hashes, the fresh pair evidence,
the Owner's signed current recovery-access statement, the exact target vocabulary, all twelve
operations and inverse intents, the Windows Hello verification method, and `maxRuns=1`. The grant
verifier accepts no caller clock, confirmation digest, readiness boolean, callback, or connection.
The synthetic claim model uses `CreateNew`, write-through, flush, protected readback, and releases its
post-approval Run ID only after the exact claim is readable. Existing, torn, or competing claims are
burned and never replaced with a new Run ID.

A1 does not provide a production signer or trust root. Its Owner+SYSTEM temp claim test is not treated
as a production anti-replay root because Codex runs as the same Owner user. Production remains
unavailable until Windows Hello actually forces an Owner gesture over the displayed exact packet and
authoritative fresh evidence and exact target values are derived inside that trusted boundary, and
both the verifier trust root and replay root cannot be replaced or deleted by the ordinary agent
context. A1 also does not initialize a real card, construct a real connection, or add a public approval,
claim, card, or mutation command. The two execution-path blockers therefore remain set.

`final_restoration` cannot begin while any obligation is unresolved. Its result remains `started`
until two identical restoration digests are durably recorded; only the second stable sample marks
it `completed`. Cleanup permits an intentionally unstarted forward tail after early rollback, but
requires no forward step left `started`, every recovery step completed, all obligations resolved,
and both stable samples. It deletes only the fixed card file and exact run directory, then reads
back their absence.

## Gate L0 action planner and M2 shell (source-only)

`L0ActionPlanner` is an internal, pure projection in the existing Gate S2 test project. It accepts
only an already materialized `RecoveryCard`, reuses the card's validation and fixed step order, and
returns exactly one next decision. It neither updates the card nor creates another journal, cursor,
phase, or state file. It has no public command, process launch, OS API, LiveAudio connection, or
production composition.

The fixed decision kinds are `BeginForward`, `ReconcileStarted`, `BeginRecovery`,
`CollectRestorationSample`, `Cleanup`, and `Blocked`:

- the first `not_started` forward step is selected only while the forward lane remains open;
- any `started` external-operation step is returned only as `ReconcileStarted`, never as a forward
  or recovery re-execution candidate;
- after forward reconciliation, `ForwardClosed`, or an `outcome_unknown`, the planner never selects
  a later forward step and advances the known recovery tail in the card's fixed order;
- an unresolved obligation blocks immediately before `final_restoration`, without skipping earlier
  known rollback steps;
- after final-restoration evidence is durable, zero or one stable sample selects
  `CollectRestorationSample`; two stable samples and the existing card cleanup predicate select
  `Cleanup`.

`BeginForward` and `BeginRecovery` are decisions for the later card-owning orchestration shell; this
M1 planner does not call the card's Begin, Complete, Reconcile, sample, or cleanup methods. Its
privacy-safe details contain only the fixed action, operation name, and reason. M1 creates no real
card, Run ID, approval, selector, or mutation adapter, and preserves `systemMutated=false` and
`realOperationsPerformed=false`.

M2 adds internal `L0Coordinator`, a card-owning shell in the same Gate S2 test project. It loads the
existing card under the existing per-run lease, obtains one planner decision, and delegates the card
transition to the existing card API. For a forward or recovery begin, it calls `Begin` and durably
saves the card before calling its injected port. An execution exception leaves that durable `started`
card intact; a fresh shell may only request `ReconcileStarted`, never retry the external operation.
The same shell delegates reconciliation, restoration-sample collection, and cleanup to the existing
card API. `Blocked` does not call the port or save the card.

The M2 port has synthetic fake implementations only. Its public projection contains only fixed action,
operation, reason, and mutation-false booleans; it contains no raw Run ID, selector, endpoint ID,
path, or machine value. M2 adds no public command, production adapter/composition, process launch,
OS API, LiveAudio/ProofOperator connection, real card, approval, or secondary persistent state. M3 is
the separate source-only step for fixed forward ports and a default-disabled First Sound production
composition.

M3 adds `L0FixedForwardPort`, which accepts only the six fixed forward operations and maps them to
an internal `IFirstSoundConnection`. M4 adds the distinct six fixed recovery operations, fixed
forward/recovery reconciliation, and a final-restoration-only sample path. It does not recreate the
planner, the card state machine, forward-close, or the two-stable-sample cleanup rule.
`L0ProductionComposition` remains unconditionally disabled: it returns no `L0Coordinator` and does
not call the connection, including its readiness method. Source selftests exercise the fixed ports
directly but cannot enable the composition. The readiness pair is not Owner approval or authority to
run an external operation. The source contains no public command, process launch, OS API,
L0-to-ProofOperator connection, real card, Run ID, approval, or secondary persistent state.

This source-only adapter slice adds one narrower building block inside `Wvac.ProofOperator`: a
one-use `FirstSoundProcessPort` can issue only the fixed
`Wvac.LiveAudio first-sound --selector-stdin` child request through the existing pin-bound,
kill-on-close process session. It accepts only the exact public First Sound schema, fixed ordered
steps, producer-consistent exit/defaults/verdict results, a completed drained child, empty stderr,
and bounded output. The selector and 32-byte digest key remain internal, and owned copies are
zeroized. This port owns no approval, Run ID, card, ledger, public CLI, or process creation. It is not
yet an `IFirstSoundConnection` implementation and remains unreachable from the disabled L0
composition, so it performs no real operation by itself.

## Required Owner approval packet

Before further authority wiring, the separate [signer capability probe](WVAC_FIRST_SOUND_SIGNER_PROBE.md)
can test one disposable Platform-provider P-256 key under a distinct exact-scope approval. Its source
tests do not create real keys. Even a live capability PASS does not establish Owner identity, trusted
display, protected trust/replay state, or production approval readiness. The S2 CLI stays unchanged.

The packet is emitted only when the clean pushed commit has a technically successful pair and the
Owner's current recovery-access confirmation is bound into that same pair. It must replace every
variable with the exact current value and include:

1. why one live driver/security/audio run is needed;
2. the current S2 commit/tree, S1 commit/tree, S0 commit/tree/manifest and three file hashes;
3. `runIdState=NOT_CREATED`, `generationTrigger=AFTER_EXPLICIT_OWNER_APPROVAL`, and the digest of
   the exact packet; no UUID, target scope, signing request, card, or claim exists yet;
4. every approved certificate, signed run-copy, security, reboot, driver/device, target-WVAC audio,
   First Sound, rollback, and final-restoration operation in fixed order;
5. what will remain unchanged, including HVCI/KMCI, all pre-existing default roles, and all ordinary
   audio endpoint volume/mute values;
6. first-failure stop, no forward retry, recovery-card reconciliation, and rollback behavior;
7. the recommendation, the no-run alternative, and the exact autonomous scope after approval.

After explicit approval, one atomic preparation may consume that exact packet, generate one lowercase
UUID-v4, bind it to the packet digest, and initialize/read back the private recovery card. A crash may
recover only that same UUID or burn the approval and stop; it never creates a replacement UUID. No
external mutation may start before the consumed approval capability and exact card are both read back.
Until that post-approval preparation and the real First Sound connection are production-wired and
independently reviewed, S2 reports their typed blockers and the approval packet is not emitted.

If any placeholder, read-back failure, unstable field, residue, pending reboot, missing recovery
condition, or missing current Owner confirmation remains, no approval packet is valid. Low or muted
target WVAC endpoints are not changed unless the packet explicitly authorizes a strong-role-bound
target-only adjustment and restoration.

## Status vocabulary

- S2 source/selftests can be `PASS` without any real card or real operation.
- L0 M1 source/selftests can be `PASS` while the planner remains unconnected to every execution port
  and `realOperationsPerformed=false`.
- L0 M2 source/selftests can be `PASS` while its card-owning shell uses only injected fake ports;
  `systemMutated=false`, `realOperationsPerformed=false`, and `routeReadiness=NOT_PROVEN` remain.
- L0 M3 source/selftests can be `PASS` while the fixed forward seam remains default-disabled and the
  First Sound connection has only a synthetic fake implementation; `systemMutated=false`,
  `realOperationsPerformed=false`, and `routeReadiness=NOT_PROVEN` remain.
- The fixed ProofOperator First Sound child port can pass source/selftests while no production L0
  connection or authority can reach it; that also leaves the real child `NOT_EXECUTED` and
  `routeReadiness=NOT_PROVEN`.
- L0 A1 source/selftests can be `PASS` while the human-verified signer, protected production trust and
  replay roots, real card initialization, and real connection remain unavailable. This is not an
  Owner approval and does not make `approvalReady` true.
- The elevated pair can be `PASS` while driver install and First Sound remain `NOT_EXECUTED`.
- Until one approved L0 run proves real shared A, shared B, simultaneous, five minutes, rollback, and
  restoration, `routeReadiness=NOT_PROVEN` and the live verdict is `NOT_PROVEN`.
