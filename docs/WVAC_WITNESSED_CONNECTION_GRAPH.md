# WVAC witnessed connection graph — current unsigned candidate

2026-10-08. Source/software units only. First Sound and actual recovery remain NOT_EXECUTED/NOT_PROVEN.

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

The returned candidate owns only read-only leases. It has no approval/sign/install conversion,
no signed-package field, and always reports `unsignedCandidateOnly=true`/`liveAdmission=false`.
The explicit recovery-only materializer described below consumes its current custody without
granting live admission. Historical `PrivateArtifactSetV1` and pin/admission parsers remain fixed;
the shared card has an explicit witnessed dispatch and the legacy decoder rejects that variant.
An optional V1 artifact override would alter historical authority and is not an acceptable route.
Signing must use a run-owned separate staging copy and retain this original unsigned package and
provenance. Signed bytes, signer identity and Windows signature verification are new evidence and
cannot inherit the unsigned digest or be inferred from a certificate label.

## Security data decoder and software pair — 2026-10-07

`SecurityReadbackDecoder` accepts only the bounded UTF-8 `WVAC_SECURITY_READBACK_DATA_V1` contract
for a future dedicated getter. It rejects missing/unknown/duplicate fields, failed read flags, invalid
types, noncanonical UTC boot time, malformed volume digest and inconsistent BCD presence/value.
It retains absent versus explicit-off BCD state. Known unsafe security values remain untrusted data;
there is no conversion to an admissible baseline, recovery access, native origin or approval.
The broad `WVAC_PRIVATE_SECURITY_READBACK_V1` wrapper is deliberately a different, rejected format.

At this initial slice, `SoftwareSecurityObservationCollector` was synthetic-store-only, with an injected FAKE port and clock.
It never executes a native getter or borrows/rearms FirstSound. One permanently consumed attempt
permits at most two sequential invocations under the same fake custody. Each invocation has its own
reference-bound before/after confirmation, strict successful stop/result metadata check and data decode.
Freshness includes acquisition start, completion and final publication; first failure prevents another
invocation. Generated IDs, increasing UTC times and exact data equality bind two snapshots only.
Break/Dispose discards observations, active-capture release is deferred, and unknown survival/drain or
throw quarantines the fake resources without retry. Final revalidation checks reentrant revocation.
Cancellation is rechecked after result stop classification before decode and immediately before pair
publication; a port ignoring cancellation cannot publish success or skip unknown-stop quarantine.
Returned immutable pairs always report native origin/recovery access/live admission false. No record
store, current machine data, production token, native constructor or command/origin input was added in that slice.
The 2026-10-09 D1 section below adds a runner-connected software factory and a separate historical store;
the original fake protocol seam does not issue runner association.

**Native security collector remains NOT_CONNECTED.** The dedicated getter source added below does not
complete its custody/session/origin connection. Existing `-PrivateSecurityReadback` runs broad
readiness including Add-Type, BitLocker modules, BCD/pnputil and package/tool checks before wrapping.
Holding only powershell.exe and that script does not hold the actual dependency closure. That closure
and independent child/Job/invocation-stop validation remain obligations of the present assurance route,
not instructions to expand it before the corrected Next acceptance unit. Partial independent input
custody now exists below. Old pin/receipt authority,
caller JSON, hashes or flags cannot mint native origin. Current native STOP and unproven actual recovery
material access remain. The software protocol is not completion of this missing connection.

## Partial independent security input custody — 2026-10-07

`WitnessedSecurityCatalog` and `WitnessedSecurityCustodySession` own a separate, fixed partial input
scope. They hold declared getter/projection/helper files, helper source/build script, fixed Windows
PowerShell/CLR/config/native input files, five unambiguous GAC families and selection namespaces.
Selection occurs after namespace acquisition; revalidation uses the same retained lease. The native-image
cache root namespace is held, while native-image family/content association remains unresolved.
Files/directories are capped at512/128. The security-only `WVAC_SECURITY_INPUT_NAMESPACE_V1` codec
allows empty roots and up to8192 names; the default FirstSound codec is unchanged.

The private owner constructs its own identity binding. Actual registered borrows and owner-issued
results reject forged objects and a foreign owner with an identical digest. Held helper bytes are
bounded, hash-checked and parsed for assembly name, nonempty MVID and single-module metadata. This
checks the held file only, not an actual loaded CLR4 child or source-to-loaded-bytes provenance.
Permanent break notifications only mark revocation, without taking the owner lock or releasing leases
on the notification stack. Validation and publishing defer release until they unwind. Disposal during
a borrow retains leases until return; closed/reentrant borrows cannot publish. Cleanup attempts every
lease in reverse order and reports any error without a retry.

At this initial slice, this type implemented no execution resolver/runner, security collection port or native-origin issuer,
and does not use FirstSound candidates/cards/tokens. `PrepareCurrent` exists only as uninvoked source;
there is no new machine-read command. `selftest-security-custody` and the full S2 wrapper use FAKE
leases and generated bytes under an owned synthetic temp root. Their success proves software behavior.
The unresolved obligations are transitive CLR/GAC/native-image resolution, MI/BCD/native
loader and OS providers, actual child/helper/source association, and native origin.
The 2026-10-09 D1 section adds the software runner/Job/result association, without proving native origin.
`DeclaredPathsAreHeldClosure=false`, `NativeCollectorConnected=false` and
`securityDependencyClosureComplete=false` remain. Existing native STOP and live gates remain.

## Held CLR4 manifest candidates — 2026-10-08

During acquisition only, `WitnessedSecurityManifestGraph` reads verified bytes through the same retained
file leases. Five fixed GAC seeds, Framework64 mscorlib and the helper seed contribute definition identity
(name, four-part version, culture, public-key token), MVID, file digest and manifest references. Each
neutral, supported reference inspects only the fixed Framework64 directory and GAC_MSIL/GAC_64 family
namespaces, considering both DLL and EXE candidates. Actual held metadata determines identity matches;
simple-name comparison is case-insensitive while preserving manifest spelling
([assembly names](https://learn.microsoft.com/en-us/dotnet/standard/assembly/names)). A missing entry is observed by
enumerating its retained parent namespace; access errors do not become absence through `Exists()`.

Physical files remain separate nodes even with identical identity/MVID/bytes. Edges preserve all exact
candidates: missing in this scope, one exact candidate or ambiguous. Culture-specific and unsupported
flag semantics remain separately unsupported. Only matching candidates' references are traversed;
other inspected files remain nodes without a transitive-selection claim. Cycles stop at visited physical
nodes. Existing five-seed multiversion/architecture rejection is unchanged. Limits are 128 nodes,
2048 edges, 256 references/file, 32 MiB/file and 256 MiB total inspected bytes; helper remains 1 MiB.
Existing 512-file/128-namespace/8192-entry budgets also apply. Exceeding a budget rejects the whole
preparation and unwinds retained leases; no truncated graph is published as complete.

The immutable graph digest joins the independent custody binding (V2 initially, V3 with loader inputs below). Publication
does not acquire more files or explore the filesystem. Helper file identity/MVID/hash and held producer
source/build-script hashes are co-observations in the same custody only. They are not compiler-output
provenance, signature verification or actual child image association. Changed bytes with the same name
and MVID change the graph. No compiler or helper API is invoked by this parser.

`BindingPolicyResolved`, `ActualLoadedSelectionVerified`, `NativeImageEligibilityVerified` and
`SourceBuildProvenanceVerified` are fixed false. One exact manifest candidate does not establish the
CLR's decision: application/publisher/machine policy, unification, previous loads, load context and
probing remain unresolved ([CLR binding](https://learn.microsoft.com/en-us/dotnet/framework/deployment/how-the-runtime-locates-assemblies)).
Native-image custody remains cache-root-namespace only. Truncated cache names and matching MVIDs do
not select NI bytes; runtime/configuration/dependency/security eligibility remains unresolved
([NGen](https://learn.microsoft.com/en-us/dotnet/framework/tools/ngen-exe-native-image-generator)).
The native collector/origin issuer and MI/BCD/provider boundaries remain disconnected. The existing
synthetic custody command/full wrapper includes `securityManifestCandidateGraphSyntheticMatrix`;
there is no new current-machine command or relaxation of the native STOP/live gates.

## Held loader configuration syntax — 2026-10-08

`WitnessedSecurityLoaderInputs` observes the two already-held PowerShell application and Framework64
machine config files through their original verified file leases, during acquisition only. It binds
each logical file identity and exact byte digest, ordered XML element/parent structure, namespace kind/hash,
attribute names/value lengths/digests, and content-node type/length/digest. Attribute and content values
are not published as raw strings. Comments/whitespace and sections outside the loader scope remain
accounted for; the file digest binds the complete original bytes, including encoding and markup.

The classifier recognizes only documented structural positions for startup/runtime and asm.v1 binding
directives. It does not validate attribute semantics, apply `appliesTo`, redirect versions, determine
precedence or resolve paths. Missing and duplicate loader sections remain distinguishable; unknown or
misplaced loader elements remain unsupported syntax. External-reference attributes are counted but
never followed. Namespace declarations are retained as attribute digests; namespace URIs in expanded
names are also stored as fixed kinds plus hashes, including unknown URIs. Classification uses only the
fixed namespace kind and local name ([runtime assemblyBinding schema](https://learn.microsoft.com/en-us/dotnet/framework/configure-apps/file-schema/runtime/assemblybinding-element-for-runtime)).

XML is read from held bytes with DTD prohibited and no resolver. No configuration section is activated,
assembly loaded, environment changed, compiler invoked, filesystem target explored or URL fetched.
Each config is limited to 1 MiB bytes/decoded characters, 4096 elements, 16384 attributes, 8192 content
nodes, depth below32 and 8192 characters/value. Both fixed documents must finish with matching held
length/hash and final custody confirmation. Failure rejects the whole preparation and unwinds it;
there is no partial success. The immutable syntax digest joins manifest/file identities in
`WVAC_SECURITY_INPUT_CUSTODY_V3`. Publication reuses this object and does no config parsing or discovery.

`BindingPolicyResolved`, `PublisherPolicyInputsAcquired`, `HostOverrideInputsAcquired`,
`ActualLoadedSelectionVerified` and `NativeImageEligibilityVerified` remain fixed false. GAC publisher
policy resources, host/AppDomain configuration overrides, framework unification, load history/context,
codebase/probing decisions and native-image eligibility remain unresolved. CLR configuration precedes
and interacts with those choices; an empty runtime section cannot prove policy absence
([CLR binding](https://learn.microsoft.com/en-us/dotnet/framework/deployment/how-the-runtime-locates-assemblies),
[assembly unification](https://learn.microsoft.com/en-us/dotnet/framework/configure-apps/redirect-assembly-versions)).
The existing synthetic custody command and full S2 wrapper require
`securityLoaderInputSyntaxSyntheticMatrix=true`; no current-machine collector or origin issuer is connected.

## Held publisher-policy candidates and unobserved host inputs — 2026-10-08

`WitnessedSecurityPublisherPolicyInputs` accounts for inspected manifest definitions/references, not
CLR-selected identities. Supported neutral strong-name inputs inspect only the derived
`policy.<major>.<minor>.<name>` family in the original CLR4 GAC_MSIL/GAC_64 namespaces. Weak names,
culture/flag semantics, missing family candidates and multiple physical candidates remain distinct.
Policy assembly versions are observed without choosing newest, applying architecture precedence,
evaluating redirects or verifying signatures. Family/name/token matches are metadata observations only.

The ordinary manifest parser still rejects AssemblyFiles. The separate policy parser accepts exactly
one non-metadata File row and one public ManifestResource pointing to that same file at offset0.
Embedded/foreign resources, multiple resources/modules, unsupported hashes and unsafe linked names
reject the entire preparation. The linked input must be a bounded `.config` leaf in the same retained
GAC version directory. SHA1/SHA256/SHA384/SHA512 metadata file hashes are checked against verified held
bytes; this integrity check is not cryptographic publisher authentication. Linked syntax uses the
existing DTD-prohibited, resolver-free XML inventory, never section activation or further discovery.
Resource names and linked filenames are represented by hashes in published candidates.

Limits are256 distinct inspected requests,64 physical policy candidates,16 versions/family/architecture,
1 MiB per policy manifest/config and32 MiB total inspected policy/config bytes, plus the shared
512-file/128-namespace budgets. Any read, hash, shape, namespace or budget failure rejects acquisition
and releases leases in reverse order. The frozen inventory and explicit unobserved-host obligations
join the V4 custody digest. Publication reuses it without reading config or acquiring another lease.

Host configuration-store data, AppDomain configuration file/bytes and application base/private-bin/load
context remain **unobserved**, not absent. Configuration bytes can replace application config for
binding ([AppDomain configuration bytes](https://learn.microsoft.com/en-us/dotnet/api/system.appdomainsetup.setconfigurationbytes?view=netframework-4.8.1));
the creating host supplies configuration-file context
([ConfigurationFile](https://learn.microsoft.com/en-us/dotnet/api/system.appdomainsetup.configurationfile)).
`PublisherPolicyInputsAcquired`, `HostOverrideInputsAcquired`, `BindingPolicyResolved`,
`ActualLoadedSelectionVerified` and `NativeImageEligibilityVerified` remain false. This covers a bounded
candidate subset, not all effective policy inputs or closure. No actual getter/helper/child/collector,
runner, origin, token or production path is connected. The synthetic command/full S2 wrapper requires
`securityPublisherPolicyInputSyntheticMatrix=true`; all native STOP and live boundaries remain.

## Dedicated security getter source — 2026-10-07

`Get-WvacSecurityReadbackData.ps1` has no caller selector/arguments. It imports fixed system Utility and
CimCmdlets manifests with module autoload disabled. It queries only OS boot time, DeviceGuard and the
Windows system drive's exact `Win32_EncryptableVolume`, calls three read-only BitLocker status methods,
and runs fixed `bcdedit /enum {current}`. Individual CIM operations have ten-second deadlines; complete
process timeout, child custody and output/drain limits still require the independent collector.

The precompiled CLR4 x64 helper uses only `NtQuerySystemInformation(103)` and the fixed one-byte UEFI
`SecureBoot` variable. Imports require System32 search. It neither enables privileges nor writes firmware.
The firmware API requires the account's system-environment privilege, so missing privilege/access is an
unknown read, not Secure Boot off: [Microsoft API contract](https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-getfirmwareenvironmentvariablew).
`Build-WvacSecurityReadbackNative.ps1` uses the existing Windows Framework64 compiler with no config or
implicit references and rejects reparse ancestry. This is a build, not native API execution or a hermetic
source-to-loaded-bytes provenance claim.

Pure projection preserves failed/unknown nullable reads and known unsafe states as untrusted DATA_V1.
It hashes the volume identity privately and emits no raw volume GUID. BCD absent and explicit-off remain
different; duplicate/current-plus-other identifiers, duplicate keys, cross-line values and unknown values
fail. English and Japanese identifier labels are supported; other localization remains unknown.
The rootless fake-input tests compare actual JSON fields/types with the existing strict decoder schema.
The getter and its API methods have not been executed.

`SecurityGetterSourceContract` declares fixed source/runtime inputs and explicitly reports
`DeclaredPathsAreHeldClosure=false` and `NativeCollectorConnected=false`. The fixed request has zero
stdin/secret, bounded output and no caller selector. Its enum value is appended and is deliberately
absent from the legacy production operation list, resolver and held bindings. It issues no capability.
Remaining work is an independent continuously held CLR4/PowerShell/GAC/CIM/native-loader/provider
closure, actual loaded-helper/source association and native origin validation. D1 below connects
the existing runner's before/after/stop call sites using fake children; it does not execute this getter.
These declared paths and successful software tests cannot produce a baseline, recovery access or card.

## Ordinary preparation record-only persistence — 2026-10-07

`WitnessedPreparationCapsuleStore` adds a separate fixed CurrentUser DPAPI / Owner+SYSTEM ACL store.
An existing initial witnessed card remains exactly one file. Native recording uses only the actual
native snapshot factory and same Prepared process session; its factory prebinds the specific run and
canonical entire immutable private card payload under that run lease. The software factory is confined
to the existing synthetic temp store, including its deterministic test clock. Unbound ordinary-reader
preparation cannot be published. Publisher rechecks the same session object, capture mode, tooling,
candidate/process binding and immutable card digest; the same digest in a foreign session is insufficient.

The protected document retains distinct generated sample IDs, UTC times, complete inactive/active
inventory with flow/state, six defaults and all active scalar/mute controls. Friendly names are excluded.
Arrays are frozen and ordering is canonical. Both samples must be fresh at save and before commit;
Prepared custody spans save/read-back/final publication. Once an attempt begins it is consumed. Atomic
rename never replaces an existing record. An existing partial run directory blocks another attempt.
A commit followed by read-back/revocation/freshness failure can leave saved evidence without a successful
publication receipt; reconcile it read-only. No automatic cleanup/GC or recreate path exists.

Restart returns only `RecordedOrdinaryPreparation`, bound to the same card's immutable payload even
when outer revision/progress has advanced. It does not reconstruct current custody, a native session,
native-origin proof, signature verification, Owner authorization or a setter/child/admission capability.
DPAPI/ACL authenticate protected local storage, not the origin of observations or approval. Card and
capsule stores are separate, not a transactional pair. Orphan/partial capsules are retained as evidence;
any future deletion needs exact binding, card cleanup eligibility and explicit retention handling.

The old caller-supplied pair/digest materializer is now explicitly synthetic-store-only. Native security
and volume-specific recovery-access collectors and production witnessed-card creation are still absent;
this unit does not fabricate them. Native capture/publish/read-back was not invoked. A1/L0 and live
admission remain disabled. Full source/build provenance, signatures, exact system preparation/recovery
and the 25% versus legacy >=99% / PCM-gain conflict remain separate blockers.

## Supported connection graph and remaining source edges

### Recovery format and synthetic target protocol completed on 2026-10-07

`WVAC_WITNESSED_RECOVERY_CARD_V1` / `WVAC_WITNESSED_PRIVATE_RECOVERY_V1` use separate
strict codecs under the existing per-run lease, revision, atomic store and CurrentUser DPAPI.
The payload binds tooling and retained driver provenance separately, unsigned candidate custody,
human-scope evidence digest, process binding, a two-observation security/audio preparation pair,
volume-specific recovery-access evidence and planned run-owned selectors. Materialization reports
`recoveryOnly=true`, `liveAdmission=false`, `approvalIssued=false`; digests bind supplied facts and
do not establish authorization, Git currentness, recovery access or native ownership themselves.

The target adapter can currently be constructed only with a synthetic temp store. It records four
strong role/control baselines, then saves and rereads a distinct attempt before each of the eight
fixed volume/mute setters. A failed setter retains its started attempt; reconciliation performs no
setter or relaunch. Recovery has separate per-control attempts, and uncertain recovery is not retried.
Every target observation must follow the current operation start and previous readbacks; a fresh
snapshot collected before adjustment cannot masquerade as restoration. Restoration needs a separate
unused observation after all related attempts, matching all four baseline values. Ordinary controls
and six default roles are checked independently against the original baseline.

Security evidence contains a unique sample ID, UTC capture time and typed state. Its durable step
start precedes the observation. Configured restoration is checked before reboot; runtime restoration
and a changed boot are checked afterwards. Final evidence must follow that restored boot, target
restoration and exact owned driver/certificate absence observations. Cleanup requires two distinct,
chronological, fresh observations with the same boot/state and observed ordinary use. Required bool
and number fields, duplicate JSON members, wrong owned selectors and legacy evidence are rejected.
The fixed child still saves its same-invocation stop proof separately from the audio verdict.

This completes a source recovery protocol, not production primitive execution. The distinct current
First Sound catalog/session now has a read-only prepare factory; its one-use token issuer is limited
to software-created sessions and synthetic stores. No production token is issued. Its custody digest
binds current candidate/tooling and measured identities, not authorization, clean Git state,
source/build provenance or signature trust. Fixed LiveAudio output names and all installed .NET
host/runtime namespaces are held without resampling the expected membership after enumeration.
Actual loader resolution remains unproven. Ordinary audio now has a strict private read-only primitive.
The separate native ownership reader now has a source-only read-only S2 observation bridge described
below. There is no signature verifier, privileged preparation collector or live platform admission.
The old native session constructor rejects a
witnessed card. A1/L0 default activation remains disabled. See the current validation record for
executed synthetic checks and the two independent review findings corrected by the parent.

The candidate reader and fixed audio connection exist. The following platform edges are still not
connected to a real witnessed materializer. A fixed port's existence or a synthetic receipt is not
proof that its live edge is connected or that a recovery obligation can close.

| Edge | Required binding/evidence | Reusable component and remaining boundary |
| --- | --- | --- |
| admission/materialization | current clean tooling + unsigned candidate custody + exact human scope + fresh privileged security/audio pair + current recovery access | Distinct recovery-only payload/materializer implemented; native collectors and live admission still absent; no old approval issuer or activation toggle |
| security prepare / reboot | exact baseline/desired values, durable attempt before each mutation; fresh configured/runtime readbacks and boot identity transition | Extract fixed stateless BCD/BitLocker read/action helpers; physical Secure Boot is an observable action; do not revive old receipt dispatcher |
| certificate / signed copy | one run-owned selector, public identity, exact package custody and lawful signature verification | Old certificate authority is not the new materializer. Keep historic residual-key recovery separate; consumed reader/frozen candidate stay unchanged |
| root create / install | run-specific root instance, one install, actual acquired published INF and installed INF hash, four unique strong role bindings | `InstallWindowPort` contains fixed actions/readers but its whole session requires old `ReceiptOperatorFacade` and observer graph; extract the actions/readbacks instead of passing fabricated old authority |
| target audio adjustment | acquired four WVAC roles; exact target control baseline; ordinary/default controls unchanged | Per-control durable protocol and synthetic adapter implemented; native ownership/baseline reader has a read-only S2 bridge with ordinary snapshot comparison. Ordinary record-only persistence is implemented; full native security/recovery-access preparation, card creation, setter/admission and journal evidence conversion remain absent. A single old V1 endpoint is not four controls |
| First Sound | active durable started context; exact run/source/tree/artifact/approval/process/driver binding; one fixed child; result and same-held-handle stop capsule | Distinct current catalog/session custody and synthetic token exist. S2 scalar0.25 conflicts with legacy unmuted >=0.99 and shared PCM gain0.995..1.005. Fixed witnessed child/signal contract, production token, actual provenance and native admission remain absent; historical constants unchanged |
| recovery | target audio controls, exact root/published INF/package/service absence, exact run certificate/key absence, baseline security/boot and ordinary audio | Typed owned-selector/postcondition protocol implemented; actual stateless native actions/readers still unconnected. Missing/ambiguous ownership or evidence stays unknown/BLOCKED |
| final restoration / cleanup | every obligation closed plus two fresh stable security/default-role/ordinary-control samples and ordinary-use observation | Existing planner/card ordering is a reusable contract, not authority to consume old `WindowsFinalRestorationPort` receipt payloads |

For the fixed child, result uncertainty never authorizes relaunch. Only a saved same-invocation stop
capsule can close its stop obligation; audio stays unknown and all other recovery obligations remain.
A future materializer must not bridge a new payload into old `PrivateRecoveryPayloadV1` by pretending
the unsigned candidate has historical hashes. Keep per-run exclusion, revision/read-back, durable
attempt-before-mutation and unknown-state reconciliation throughout the new graph.

## Native ownership reader source — 2026-10-07

`WitnessedEndpointOwnershipLease.TryOpenNative` is an internal LiveAudio read-only API with a separate
ownership result and `WVAC_WITNESSED_ENDPOINT_OWNERSHIP_V1` identity domain. Input contains the exact
run/root/published-INF selector, a private baseline of all ordinary endpoint IDs and six default
roles, and a 32-byte private digest key. Inputs are validated before COM acquisition. The source
registers notifications before capture, holds the same four MMDevice objects, and brackets each
capture with strict root reads and notification epochs. Changed root/filter/role/topology, target
membership, ordinary inventory or defaults fails closed and permanently revokes that lease.

The common strict root/container/filter/topology/policy/format core returns an ownership-purpose
result. Legacy attestation adds its existing VolumeReady requirement and retains its V1 envelope,
identity digest and public schema. Ownership identity excludes scalar/mute and localized labels;
fresh private target observations contain finite [0,1] scalar and mute. Native controls have a
two-pass equality check; this is an observed stable sample, not a promise of atomic OS state.
Missing/duplicate controls or a failed query return no partial sample. Dispose unregisters and
releases held devices and zeroizes the owned key. No MMDevice/setter is exposed.

The baseline is supplied through the S2 strict preparation connection described below, not
authenticated by this reader. Installed-INF/SYS/CAT hashes and Windows signature evidence are
separate obligations; this reader never fills `WitnessedDriverOwnership` with supplied signature
hashes or fabricates a PASS. There is no production invocation or new public CLI in this slice.
Only fake read-only sources exercised the reader contract; no actual four endpoints were observed.

## S2 read-only ownership bridge source — 2026-10-07

S2 references LiveAudio through `WitnessedOwnershipReader`, a narrow public read-only facade;
no InternalsVisibleTo, MMDevice/setter or arbitrary internal access was added. Native preparation
self-captures two strict `AudioSnapshot` frames and UTC times. It takes no caller snapshots,
callbacks, timestamps or native-origin flag. Copies normalize Windows endpoint IDs and retain
all inventory IDs/flow/state (including inactive endpoints), exactly six defaults and readable
finite active scalar/mute controls. Duplicate/case-duplicate, missing/extra active controls,
invalid flows/defaults or unstable/stale preparation fail closed. Synthetic preparation cannot
open the native bridge.

Each serialized read has target/ordinary/target/ordinary/target stages. Only actual held target IDs
are removed from ordinary comparison, and the preparation must exclude those IDs. Target identity
and controls must agree within the capture; later captures can reflect legitimate volume/mute
changes with the same ownership identity. Any ordinary inventory/default/control drift, target
identity change, notification rejection or query failure returns no partial sample and permanently
revokes the reader. Dispose uses the same lock. Fresh sample IDs/times label observed agreement;
double snapshots do not establish continuous monitoring, atomicity or absence of ABA changes.

The output is a separate read-only observation, with no conversion to existing
`WitnessedDriverOwnership`, journal target evidence, signature evidence, setter ports or a token.
Native preparation/COM ownership was not invoked; tests use synthetic stores and fake read-only
ports. Preparation is process-local and cannot currently be durably authenticated across reboot.
At the initial bridge slice the catalog held the child/runtime closure only. The next module-file
association slice adds the four product DLLs in S2 output, as described below. Complete executing-code/
source-build provenance and durable preparation remain blockers alongside signatures and privileged
security/recovery facts.

The existing S2 setter protocol fixes scalar0.25 while old `IsVolumeReady` requires unmuted >=0.99.
Old shared PCM integrity requires measured gain0.995..1.005. The API scalar does not establish actual
signal gain, so a new fixed witnessed child/volume/signal contract remains an independent unresolved
edge. Do not project volume-ready=true, change legacy hashes, or infer real PCM compatibility.

## Four product module file association source — 2026-10-07

Fixed typeof references bind S2 (the entry assembly), in-process LiveAudio, ProofOperator and
ProtectedReceipts to exact DLL locations under S2 Release output. Non-dynamic Default context,
non-collectible single-module loaded metadata is compared to held-file bounded PE name/MVID.
Namespace custody is acquired first and remains continuous; ancestor/file handles and hashes are
retained. The V2 process binding includes fixed roles, metadata and file identities. The child
LiveAudio copy is a separate role/closure. Caller-selected assembly/path/loading is absent.

Native preparation and ownership now require the same non-synthetic session object. Read-only
borrows span native capture and partial-acquisition cleanup. Break/Dispose rejects publication and
keeps session resources until captures finish. Synthetic tests cover invalid roles/loaded descriptors/
PE metadata/hash, cleanup, different-byte digests, origin/session mismatch, late break and Dispose
races. Native association/audio acquisition remains NOT_EXECUTED.

This association is limited to path/name/MVID and four product files. loadedImageBytesVerified,
sourceBuildProvenanceVerified, signatureVerified and liveAdmission remain false. Complete executing-
code provenance, durable authenticated preparation, signatures, privileged forward/recovery readers
and the fixed quarter-volume PCM contract remain unresolved. A matching MVID or Git claim cannot
supply one of those missing edges.

The completed software unit separates permanent execution consumption from post-child read-only custody.
Successful same-invocation before/after confirmation, the shared stop/drain predicate and final held
custody revalidation permit only an existing reader to capture afterwards. Preparation/factories stay
Prepared-only. InFlight refuses reads/acquisition; a launch while a borrow exists consumes the attempt
and closes custody without calling the runner. Break/Dispose never recover. Unknown survival/drain,
runner exceptions and unsupported may-have-run outcomes quarantine resources. Captures retain custody
until they finish and publish no sample after invalidation. Diagnostics use conservative may-have-run
and phase fields. No native issuer, setter or new platform edge was introduced.

Malformed wire, FAIL and a contained timeout may leave a read-only observation available after known
stop. Observation is independent of durable stop storage, audio validity and recovery completion;
it does not fabricate a journal capsule or enable another child/new reader. Actual native lifecycle,
durable preparation/restart custody, signature/build provenance, privileged readers and the fixed
signal contract remain unproven or unimplemented as described above.

## Next acceptance unit

**2026-10-09 V5 disposition: D1_SOURCE_IMPLEMENTED / LIVE_BLOCKED / FIRST SOUND NOT_PROVEN.**
The finite map is not a completed executable route. D1 same-child result issuance and historical
persistence are source implemented with fake runner integration. Implement D2 witnessed signal/volume contract,
then D3 finite witnessed adapters in bounded source
units. Native execution capability and live evidence remain separate gates; neither blocks source
edits/build/fake integration tests. Do not extend loader inventory by default. The authoritative plan
is RELAY_IMPLEMENTATION_PLAN.md, section "2026-10-08 V5 再計画".

### Trust-boundary decision

| Route | Trusted boundary and independently checked product code | Same-user substitution / replay limit | Disposition |
| --- | --- | --- | --- |
| Current live-assurance route | Keep the current custody/closure obligations, including executing getter/helper association, source/build provenance and independent Job/stop issuer. Windows kernel, security APIs and documented providers are the eventual platform boundary; their actual loading/provider scope is still unresolved | Existing protection requirements remain; matching file hash/MVID, a CLR candidate graph or DPAPI/Owner ACL alone cannot satisfy them | Retained, incomplete. Every current false closure/origin/readiness claim stays false; no new inventory work is scheduled |
| Bounded OS-trusting diagnostic route | A fixed getter and helper may eventually produce record-only observations under the existing runner's same-child containment. This is a separate data route, not a replacement live authority | Does not establish complete dependency closure, same-user tamper resistance, protected replay authority or source-to-loaded-image provenance | Source integration can proceed now; actual execution remains gated. No conversion to admissible baseline, native-origin issuer, recovery access, approval, card creation or action token |
| Bounded OS-trusting live proposal | Explicitly trust kernel/loader/PowerShell/CLR/providers while retaining fixed product request/source/helper associations, same-child results, replay and wrong-endpoint safeguards | Does not guarantee resistance to arbitrary same-process/same-user or OS tampering. A private object is not that security boundary; JSON/hash equality alone is insufficient | Pro recommendation, NOT ADOPTED. Requires an explicit policy-difference decision before live use. Existing false claims and historical records do not change |

The earlier independent Astra read-only review supported the then-current native STOP. It also
identified that `SoftwareSecurityObservationCollector.Invocation.ConfirmBefore/After` checks call order,
while `ProcessExecutionResult` has no child issuer. Neither is a same-child attestation. A getter's
`bcdedit` descendant belongs to the same stop/drain obligation. GUIDs, PID lookup and child-written
identity fields cannot fill this gap. The reviewer did not execute tests or native operations.
The subsequent GPT-6 Pro initial answer and source-based correction were both read. V5 adopts its
source/live gate separation; its bounded live trust proposal remains unaccepted, and its initial
amplitude/LS recommendations were explicitly retracted as recorded below.

### Finite connection and inverse map

Paths below are relative to `tests/live/`: S2 means `Wvac.FirstSoundGateS2`, PO means
`Wvac.ProofOperator`, LA means `Wvac.LiveAudio`. **D** = declared shape, **S** = synthetic contract,
**N** = native primitive source exists, **O** = actual observation. A row containing N is not a
connected witnessed adapter or evidence of execution. The missing call sites are implementation work,
not new public commands, generic callbacks, proof engines or old-authority payload conversions.

| Required result / concrete failure prevented | Existing component and missing witnessed call site | Completion evidence / inverse / STOP |
| --- | --- | --- |
| Exact tooling and unsigned candidate; prevent running a different package | S2 `WitnessedArtifactCandidate` / `WitnessedArtifactCandidateProfile` / `WitnessedModuleAssociation` (N/S). Missing executing-code provenance and native live materializer; `WitnessedRecoveryMaterializer.MaterializeRecoveryOnly` remains synthetic-store-only | Independent clean/private remote read-back plus current retained candidate/module custody. Lost custody or unsigned-to-signed identity substitution stops admission; retain unsigned originals |
| Fresh security data from the same invocation; prevent fake/foreign-child output | `SecurityGetterSourceContract.Request` (D), `WitnessedSecurityCustodySession` (N/S, partial), `RunnerSecurityReadbackPort` / `SoftwareSecurityObservationCollector` (S), PO `FixedSecurityObservation` at `RunWithBindingAsync` / `RunBoundCoreAsync` / stop call sites (N/S). Fixed software binding and private runner issuer connected; native factory/loaded helper provenance still absent | Fake child/Job tests exercise exact request/custody/result association, strict DATA_V1 and two fresh equal samples. Timeout/nonzero/malformed output stops capture; unknown survival/drain quarantines resources and prevents sample2/retry. `SecurityObservationRecordStore` persists historical data only |
| Fresh ordinary audio plus security and current recovery access; prevent false safe baseline | S2 `WitnessedOwnershipPreparation`, `WitnessedPreparationCapsuleStore.PublishNative`, `RecordedPreparationBinding.From` (N/S); `WitnessedRecoveryAccess` is only data. Missing privileged security/audio preparation assembler and actual current recovery-material access observation | Distinct security/audio pairs plus six defaults and current recovery access before install/security mutation. New four-role scalar/mute baseline only after install and strong binding, before target audio change. Getter cannot require its own future baseline. Historical claims, missing privileged reads or unknown pending reboot block live materialization |
| Durable exact-scope run and preparation; prevent replay/partial creation becoming authority | S2 `RecoveryCardStore`, `L0Coordinator`, recovery-only materializer and ordinary record store (S/N storage). Missing native preparation/admission factory and live fixed platform adapter | Attempt-before-mutation, exclusive run lease, revision/read-back and exact scope/package bindings. Card and record writes are non-atomic; partial/commit-after-throw state is retained, never deleted/replaced to retry. Record read-back cannot mint authority |
| `security_prepare`; prevent partial security change without recovery | PO `FixedProcessCatalog` has fixed `SuspendBitLockerSystemVolume` / `EnableTestSigning` shapes; `WindowsSecurityRestorationPort` has old-session action/readback logic (N). Missing witnessed binding to S2 security-start journal, exact baseline and inverse selectors | Durable per-action start, verified current volume/recovery access, configured/runtime read-back. Physical Secure Boot change requires an observable procedure; no fabricated automated setter. Inverse is `security_restore`; unknown action outcome closes forward progress |
| `reboot_after_security_prepare`; prevent treating configured settings as runtime | S2 card/`L0ActionPlanner`/`L0ProductionComposition` ordering (S); boot identity is decoded by the getter (D/N). Missing witnessed physical reboot/resume collector | Fresh boot transition and two stable configured/runtime observations. No transition or unverified recovery access means STOP; reconcile existing obligations without reboot retry or a new run |
| `certificate_create` and signed staging; prevent deleting/signing an unrelated key/package | PO `WindowsCertificateCreationNativeApi.CreateMyCertificate` / `AddPublicCertificateCopy` / `ReadBack`, `WindowsSignedAssetsCreationPort.CreateOnceAndVerifyAsync`, fixed signing/catalog/verification requests (N). Existing wrappers require old manifest/receipt/package authority; missing witnessed run-owned staging/selector adapters | Before-action durable run selector; acquired certificate DER/public-key/key-container identity; separately held signed copy and actual signature/catalog verification. Preserve original unsigned package. Inverse is exact `certificate_cleanup` plus owned staging reconciliation; partial realization stays unknown |
| `driver_install` includes root creation; prevent name-based install/removal or a second install | PO `FixedProcessCatalog.CreateAddRootDevice` / `CreateAddDriverPackage`, `InstallWindowPort.cs` method `CreateRootDeviceOnceAsync`, `WindowsInstalledDriverPackageForwardReader` (N). Missing witnessed held signed-copy/run selector/action/readback bridge; old install observer/receipt graph cannot be fabricated | One durable install attempt; acquired root instance, published INF, installed INF hash, service/package linkage and four unique strong role bindings. Inverse is `driver_uninstall`; ambiguous ownership/unknown outcome blocks forward and forbids install retry |
| `wvac_audio_adjust`; prevent changing ordinary/default devices or losing target baseline | S2 `WitnessedTargetAudioAdapter.Adjust`, card `RecordWitnessedTargets` / `BeginWitnessedTarget` / `CompleteWitnessedTarget` (S), LA ownership reader and S2 read-only bridge (N/S). Missing admitted native setter and coherent signal contract | Exact four nonordinary, nondefault controls; durable original scalar/mute and each of eight starts; read-back after each change and unchanged ordinary/default snapshots. Inverse `Restore`; current quarter-volume contract must not launch the legacy child |
| `first_sound_test`; prevent foreign child/relaunch/false PCM PASS | S2 `WitnessedFirstSoundConnection.ExecuteForward`, `WitnessedProcessSession`, PO `FirstSoundProcessPort`, LA `WindowsFirstSoundOperations` (N/S). Missing witnessed native token/provenance, completed signal contract and actual same-child execution | Fixed shared A -> B -> simultaneous -> 300 real monotonic seconds, transmitted PCM checked as-is, separation/stop-residual checks and unchanged defaults/ordinary controls. Save same-held-child stop capsule independently of verdict. Failure stops remaining cases; unknown result never authorizes relaunch |
| `wvac_audio_restore`; prevent restoring the wrong target or accepting a write as restoration | S2 `WitnessedTargetAudioAdapter.Restore` and per-control journal (S), LA ownership reader (N/S). Missing exact witnessed native setters/readbacks | Restore only acquired four-role bindings to each saved scalar/mute; durable attempts, fresh read-back and ordinary/default equality. Missing/rebound target or unknown write remains unresolved; no name lookup fallback |
| `driver_uninstall`; prevent broad removal and false absence | PO `WindowsRootDeviceNativeApi.ReadExact` / `RemoveExact`, `WindowsDriverPackageRollbackPort.DeleteOnceAndReadBackAsync`, `WindowsInstalledDriverPackageReader.ReadExact` (N). Missing witnessed owned-selector translation, fixed process session and service/package/endpoint absence assembler | Same acquired root/INF/hash, exact root removal and fixed package deletion, fresh exact device/package/service/target-endpoint absence. No name search, force removal or unrelated package deletion; unknown absence/reboot requirement blocks completion |
| `certificate_cleanup`; prevent unrelated key deletion and surviving owned key | PO `WindowsCertificateRollbackPort.RemoveOnceAndReadBack`, `WindowsCertificateRollbackNativeApi.ReadExact` / `RemoveExact` (N). Missing witnessed acquired certificate/key binding and absence evidence adapter | Acquired thumbprint + DER/public-key digest + key name, exact store/key removal and fresh absence. Historical standalone residual key is separate and UNKNOWN here. Ambiguity remains BLOCKED; no retry/name-based deletion |
| `security_restore`; prevent wrong BCD presence or unprotected BitLocker completion | PO `FixedProcessCatalog.CreateRestoreTestSigning`, `ResumeBitLockerSystemVolume`, `WindowsSecurityRestorationPort.RestoreTestSigningOnceAsync` / `RestoreBitLockerOnceAsync` (N). Missing witnessed baseline-presence/volume binding and journal/readback adapter | Restore absent versus explicit-off TESTSIGNING exactly, physical Secure Boot baseline, BitLocker Protection On on the same volume, HVCI/KMCI/runtime baseline. Retain starts/unknowns; a command exit or configured value is insufficient |
| `reboot_after_security_restore`; prevent claiming restoration before runtime changes | S2 card/planner ordering (S); no new witnessed reboot executor | Verified required boot transition then fresh configured/runtime security pair. Missing transition or unsafe security state leaves restoration open; no automatic extra reboot |
| `final_restoration` and cleanup; prevent clearing unresolved obligations | S2 `WitnessedFinalSample`, card `AddWitnessedRestorationSample` and planner (S). Legacy `AddRestorationSample` explicitly rejects witnessed cards; never route through that digest-only entry. PO `WindowsFinalRestorationPort.CollectAsync` is an old-manifest/receipt path (N), not the witnessed assembler | All obligations closed, target-owned artifact absence, two fresh distinct stable security/default/ordinary-control samples and actual ordinary-use observation. Only then card cleanup; retain card/evidence on unknowns, stale/replayed sample, same-boot mismatch or any unresolved obligation |

All witnessed mutation rows remain unconnected to a native materializer. Existing abstract ports and
synthetic evidence are not O. The 2026-10-08 non-admin ordinary readiness is O of that reader only:
Secure Boot/BitLocker/BCD UNKNOWN, pendingReboot true, no privileged preparation, recovery access or
four-role/default audio baseline acquired. It cannot admit this path, and is not a fresh getter sample.

### Witnessed volume / signal / verdict / restoration decision

The source conflict spans more than one setter: `WitnessedTargetAudioAdapter.cs:35` sets0.25, while
`WitnessedRecoveryCard.cs` validates and journals0.25 at its adjustment/desired/read-back sites.
LA `EndpointSet.IsVolumeReady` requires unmuted scalar>=0.99; `StreamingSignalAnalysis` requires
measured shared gain0.995..1.005, correlation>=0.999 and SNR>=60dB. `LiveAudioRunner` currently uses
IndependentStereo for single-cable cases and QuadratureTone amplitude24000 for simultaneous cases.

The reviewed recommendation is a **new witnessed fixed contract**: the same four owned virtual
controls at scalar1.0/unmuted, a fixed lower-amplitude 48kHz/16-bit/stereo transmitted signal, the
existing measured unity-gain/correlation/SNR and separation requirements, and exact restoration to
the durable original per-role scalar/mute. Unity scalar does not prove unity PCM gain. Expected bytes
must be the transmitted integer PCM, never a gain-normalized capture. Ordinary/default controls are
never setters' targets. This recommendation does not authorize a real100% adjustment or alter V1.

This contract is **not finalized or implemented**. Candidate peak8191 (~-12dBFS) needs integer
quantization, marker/reference bytes for both profiles and a finite all-permitted-phase certificate.
The prior direct comparison of `b = 2/(Amplitude-sqrt(2))` with `T = 0.0001` was incorrect and is
retracted. `b` is the relative denominator term in `upper = (observed+conversion)/(1-b)`.
For `0 <= b < 1`, test `observed+conversion <= T*(1-b)`. At8191, b is about0.0002442126 and
the budget is about0.00009997558; b>T does not by itself reject this candidate. Actual conversion,
condition/coherence, phase, residual and rounding margins are not yet certified, so8191 is not PASS.
Pro also retracted its proposed Amplitude>=20002 and LS-reference redesign: current four-column LS
already uses the exact quantized short lookup transmitted by the generator. D2 first traces that
existing chain and certifies both clean acceptance and independent ground-truth fault rejection.
If conversion alone exceeds the budget, this certificate cannot admit the candidate; it is not an
observed hardware failure. A few phase tests or all-model-invalid outcomes do not prove detection.
No threshold relaxation, observed-gain normalization or unbounded amplitude search is allowed.
The25% alternative needs an independent transfer contract. Keep actual target controls and legacy
proof unchanged; any witnessed source change must cohere across setter/card/child/analyzer/restore.

### D1 source integration implemented — 2026-10-09; native execution remains gated

D1 connects fixed getter request -> same-child start/stop -> strict result -> fresh security pair ->
record-only persistence in source. `ForRunnerSoftwareVerification` injects fake process/Job/clock
implementations into the existing runner; there is no second launcher or production factory.
The source route now enforces the following contract. Do not execute the native route to clear capability:

1. Bind `SecurityGetterSourceContract.Request()` and held source/helper/session identity to one
   private invocation. Extend the existing runner at its retained suspended-child/Job/binding/stop
   call sites to issue opaque association for that exact request/result; do not add a second launcher.
   Runner alone binds its own output/error bytes, status, timing, stream completion and empty Job.
   Caller-created `ProcessExecutionResult`, before/after callbacks, matching digests or PID/GUID fields
   cannot issue association. Include descendants. This prevents trusted-parent misuse, not arbitrary
   same-process/same-user tampering. Each of the two invocations needs its own association.
2. Consume one attempt permanently, permit at most two sequential successful invocations under the
   same retained custody, reject revocation and reentrant disposal, and quarantine unknown stop/drain.
   Reject wrong-child/result issuer, fake substitution, timeout, nonzero exit, stderr, malformed/hash/
   length mismatch, changed data, reversed time or stale acquisition before allowing another sample.
   Keep strict DATA_V1, absent/explicit-off BCD distinction and the existing five-minute freshness bound.
3. Persist historical data only, with tooling/candidate/security-custody and both invocation/result/
   sample bindings. Use a narrow separate fixed security-record file/store with the existing DPAPI,
   Owner+SYSTEM ACL, CreateNew/write-through/read-back primitives. Do not insert a second file into
   the ordinary store's exact-one-file directory or change the historical card format. Keep partial
   writes without replacement/retry; post-restart read cannot restore current custody or authority.
   No native-origin, admissible-baseline, recovery-access, approval, run/card creation or action-token
   conversion is available from the record. A saved security pair does not establish an audio pair.

`FixedSecurityObservation` binds the actual retained child, Job, fixed request and custody before resume,
copies private result bytes after runner-observed stop/drain/empty Job, and seals after successful
post-binding. Its private registries require exact ticket/custody/result references; matching constructed
results or callbacks cannot register. Each invocation consumes once, even on failed/foreign input.
`RunnerSecurityReadbackPort` holds one pair-wide borrow, consumes at most two tickets and closes new
reader acquisition for that custody. Unknown association/stop retains quarantined resources, including
after collector disposal. Collector disposal synchronously propagates cancellation to the existing
runner coordinator, while in-flight borrow release remains deferred until terminal classification.
The dedicated `SecurityObservationRecordStore` accepts only that collector's exact issued pair once.
DPAPI/Owner+SYSTEM ACL and CreateNew/write-through/read-back retain partial and committed-after-failure
files without replacement or retry. Restart exposes historical-only false-authority details.

`runnerSecurityObservationSyntheticMatrix` exercises runner/issuer/collector/record call sites with
positive data and fake/foreign/mutated/replayed/revoked/stale results, before/after binding failure,
timeout/nonzero/stderr/malformed data, nonempty Job/drain uncertainty, failed record commits and
historical restart. Dispose-before-resume rejects resume; Dispose-after-resume requests automatic
termination without manual fake completion; stop-pending custody stays held and sample2 is blocked.
Independent Astra read-only review found the disposal propagation P1. Parent fixed it and verified
these deterministic cases; this is not a claim of a second independent review or native execution.
Native execution and every live factory remain disabled until their own required evidence exists.

### Execution-capability blocker and finite diagnostic disposition

Read-only inspection of retained `out/current-namespace-fixture-20261007/native-start-rejection-readback.json`
and the corresponding handoff confirms the recorded single start refusal was **before unified exec
shell/process creation**, OS error5, without a session or fixture result. Follow-up same-tool read-only
execution succeeded. The record explicitly reports rejection origin UNKNOWN. It contains no issuer/
policy diagnostic that establishes why the affected request was refused. This inspection is not a new
native trial and cannot identify an approval reviewer, PowerShell execution policy, actor or cause.

**BLOCKED_EXECUTION_CAPABILITY_UNKNOWN** is separate from D1's **SOURCE_SAME_CHILD_ASSOCIATION_IMPLEMENTED**,
**BLOCKED_SIGNAL_CONTRACT** and the missing live adapters/baseline/recovery facts above. A successful
ordinary read, existing binaries, build PASS or task rotation cannot clear the remaining live blockers. Do not switch
launcher/path/tool/chat, retry the fixture/getter/native preparation/audio, or change guards/config.

Inspect only retained/official read-only diagnostic evidence within a finite scope. If it does not
identify the past cause, close that investigation as `UNKNOWN_FROM_RETAINED_EVIDENCE /
AFFECTED_CAPABILITY_NOT_ESTABLISHED`. Do not turn past-cause discovery into a permanent prerequisite
for all source work. Before any new live trial, separately fix and review the supported conditions
for establishing current affected capability, without retry/bypass under the present STOP.
D2 source integration is the next implementation unit; D1 completion or D2 does not clear execution
or live readiness. Existing Owner permission is retained and is not the missing fact.

For D3, unknown outcome closes forward progress. Narrow read-only reconciliation within existing
exact scope may still recover a unique run-owned selector for its fixed inverse. Ambiguous ownership
forbids name-based cleanup or a new install/signing hypothesis. Cover partial mutation before receipt,
preserve unsigned originals, and verify ordinary/default before/after including indirect effects;
do not overwrite third-party changes blindly. Final fresh typed samples use
`AddWitnessedRestorationSample`, never a fabricated legacy restoration payload.

## Retained diagnostic history and unresolved obligations

This chronological record is not a fresh execution instruction. The current Next acceptance unit and
native STOP take precedence over historical "next" steps below.

The narrow completion diagnostic source now captures the first Win32 observation for the intermittent
read-only runtime namespace revocation observed at source checkpoint
`9bf24fe`: one invocation rejected `witnessed/dotnet/host/fxr/6.0.35/membership`, and one bounded repeat
returned608 files/11 namespaces with equal observed names/bytes/hashes around the repeat. The native
completion status/cause was not captured in those earlier invocations. Preserve both observations, keep permanent revocation, and
do not turn success on a repeat into a production admission policy. Any diagnostic extension should
be fixed/read-only and disclose logical stage/status only, without raw machine/file identities.
The current fixed readback collector copies managed completion records before namespace/candidate/
session failure disposal, preserves the first record, and checks existing custody again after
collection. Collection stage is not the exact break time or actor. No completion means `not_observed`,
not absence of a cause. A bounded new read-only observation may answer the new completion-status
question; it cannot erase earlier refusals or grant admission. No retry-until-PASS policy is allowed.
One invocation at clean private `be159ec` actually captured a verified24-byte completion for
`dotnet_runtime / 10.0.12` during collection at ProcessConfirm: level3 ->0, Flags1 ACK_REQUIRED,
with no MODES_PROVIDED. Custody was rejected. The actor/cause and any actual namespace mutation
remain unknown. Do not infer an updater, source mismatch or self-break from those fields alone.
Next use a bounded owned temporary fixture to isolate the influence of the reader's own directory/
ancestor opens and ConfirmCurrent versus a controlled namespace change. Preserve the installed-
runtime refusal and avoid another real-runtime invocation without a new fixed diagnostic question.
The eight fixed cases and explicit opt-in source are now implemented in NamespaceFixture, with
fake window/process tests and a parent that confirms child exit before verified owned cleanup.
Native fixture evidence is a separate single postcommit batch. See the fixed temporary namespace
fixture section in the S2 runbook; it accepts no caller-selected target or action and grants no
authority. Unknown drain/exit/cleanup stays unconfirmed; no break in a sample is not continuous
stability and case correlation alone does not identify an actor.
The single fixture-start request at clean private `7c672dc` was rejected before unified exec process
creation with access denied/OS error5. Native fixture execution is NOT_EXECUTED. Subsequent read-only
execution succeeded; rejection origin/cause remains unknown. Do not infer a native failure, self-break
or approval-review/policy cause, change a guard, or switch execution routes. Preserve that affected
action until its cause/capability is established. Module/source provenance remains an unresolved
obligation of the present route; it is not an automatic next source unit after this review.

The following is the retained unresolved-edge inventory, not an instruction to complete every assurance
lane before reviewing the corrected critical path. Under the present route, durable preparation binding,
executing-code/source-build provenance beyond the four-file association, signature verification,
fresh privileged preparation and the witnessed quarter-volume child/signal contract remain unproven.
The current catalog/read-only session prepare and synthetic token/custody matrix are implemented;
do not enable them by treating a matching digest or a recovery-only materialization as authority. The actual primitive
boundaries, not a generic callback surface, must be fixed. The retained 2026-10-08 non-admin readiness had three
non-WVAC pending deletion pairs and pendingReboot=true; cause unknown, no entries cleared or reboot
performed. Keep live baseline admission blocked until fresh evidence establishes a safe state.
Obtain a current privileged read-only pair without old artifact admission or consumed probes.
Read the residual recovery source/frozen binding
only within its exact recovery purpose when needed. After source/tests/review/docs and audited private
push are clean, rotate as required while carrying the newer Owner instruction. A full approved security
mutation -> install/test -> rollback/restoration scope must stay within one parent chat from start to
end; do not enter it before all execution and recovery edges are concretely ready.
