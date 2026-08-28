# x64 fresh proof runbook

## Status and authority

This document is a manual, one-run restoration plan. It is not an installer and does not itself authorize any action. Production preflight creates the protected run root and therefore is part of the approved run, not an autonomous read-only check. No production preflight, RunId, key, certificate, boot-policy change, device operation or audio trial may begin until the exact committed source and fresh pin set have been reviewed and the Owner has explicitly approved that source-changed one-run scope.

As of 2026-08-22 the machine prerequisite is complete, while the source-changed proof target remains `BLOCKED` pending source closure, clean private-canonical push, fresh pins and a new explicit approval:

- two separate post-reboot elevated Windows PowerShell 5.1 samples are field-stable with Secure Boot On; TESTSIGNING and `nointegritychecks` elements absent; runtime TESTSIGNING Off; HVCI configured/running; and KMCI enabled, strict and not audit;
- C: is FullyEncrypted, Unlocked and 100% with BitLocker Protection On;
- the classified non-WVAC pending rename was applied by the approved preliminary reboot; both samples have zero pending rename operations and `pendingReboot=false`;
- one RecoveryPassword protector is present, and the Owner explicitly confirmed actual access to usable recovery material without disclosing the key or protector ID;
- target device/package/service/key/store-folder/legacy-binary residues and the bounded legacy certificate family are zero, while the unique historical certificate selector remains unknown;
- no production receipt root, RunId, active HMAC key, run-owned recovery key material or run-owned certificate exists; the read-backs made no proof-run mutation.

The earlier grouped approval covered only the source and pins then fixed by this runbook. The current Operator/ProtectedReceipts source changes create a new execution target, so that approval does not authorize production preflight, signing, install or trials for the changed source. Do not repeat the completed BitLocker resume or preliminary reboot merely because source work or task rotation occurred. Any drift from the stable Protection On / `pendingReboot=false` baseline fails closed.

`src/reference/x64-proof-plan.mjs` schema v3 separates the boot/code-integrity baseline, the encrypted-volume baseline and BitLocker Protection state and adds the protected-receipt helper as the eighth tool pin. It can only return `BLOCKED` or `OWNER_APPROVAL_REQUIRED`. Missing Owner recovery-access confirmation or Protection Off can therefore be named in one grouped request without treating an unknown/unsafe boot, code-integrity or volume state as approvable. The module has no command, file, approval-recording or mutation surface. `src/reference/x64-run-lifecycle.mjs` schema v3 only checks supplied values for internal consistency; its `PASS` is not historical or operational proof.

## Fixed target and pins

Only this target is in scope:

| Item | Fixed value |
|---|---|
| Hardware ID | `Root\FukaminVirtualAudioCable` |
| Provider | `Fukamin Lab` |
| Original INF | `VirtualAudioCable.inf` |
| Service | `wvac` |
| Package files | `VirtualAudioCable.inf`, `wvac.sys`, `wvac.cat` |
| A Playback endpoint | Render, `Virtual Cable A Playback`, `9A24C625-D5C9-4D10-83F4-E2DE3D551A92` |
| A Recording endpoint | Capture, `Virtual Cable A Recording`, `1C29D82B-B067-43FF-ABFB-21F5F3C82EBC` |
| B Playback endpoint | Render, `Virtual Cable B Playback`, `7624F483-F403-4CD4-AE56-BEFA5A93DB62` |
| B Recording endpoint | Capture, `Virtual Cable B Recording`, `9086BBBA-6548-4F17-8330-C823FFF00A16` |
| Endpoint default policy | all four `PKEY_AudioDevice_NeverSetAsDefaultEndpoint=0x307` |

The unsigned canonical package must still have these SHA-256 values immediately before the approved run and after final restoration:

| File | SHA-256 |
|---|---|
| `VirtualAudioCable.inf` | `731F25E1E30EE649307CB47BB9D0F2051C2CB8A14A35F62BBDBDF377C65D954F` |
| `wvac.sys` | `EE8CEA668F2B76CE5417739C1EB664F6ECFA26A926AA161E946306BE71C22B2F` |
| `wvac.cat` | `EAF3CD955B8275F79967E05D7704A876877C7B50EDDA8849F4FC1B3D2825AA5C` |

The run must use the repository-pinned WDK/SDK 10.0.26100.6584 tools. Their fixed SHA-256 values are:

| Tool | SHA-256 |
|---|---|
| DevGen | `AD37B38853566B750BF4B6CB21EEFE771E567E6CDB9C7A79C716A0E64BD23170` |
| Inf2Cat | `B594728D38B271979367ABC8060A971B8E42422738009BE126710B1F5DD0FCBC` |
| SignTool | `010B6A17FD7803E3FC74AF1F2E89BBD2BD225AAB5F3368F4ED7D7EA4A09EB287` |

The exact committed source commit/tree, readiness script, ChappyJoin default observer, built live harness, built protected-receipt helper and `%SystemRoot%\System32\pnputil.exe` must be captured after the final clean build and private-canonical push. Run this read-only collector twice from the WVAC root in separate fixed x64 Windows PowerShell 5.1 processes and require byte-identical one-line verified output:

```powershell
$fixedWindowsPowerShell = Join-Path ([Environment]::SystemDirectory) 'WindowsPowerShell\v1.0\powershell.exe'
& $fixedWindowsPowerShell -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File .\tools\Get-WvacX64ProofPins.ps1
```

The collector performs a live `ls-remote` read-back plus a GitHub metadata read-back and requires both repositories to be unarchived/private and clean on `main`, with local HEAD, `origin/main` and the private canonical live remote equal. It rejects every nonempty process-local `NODE_*` or .NET host override, proves that its executing host is the fixed x64 Windows PowerShell 5.1 binary, and proves that the fixed Program Files .NET root matches every registered x64 install root. It then invokes the exact captured Node executable with all `NODE_*` values removed from that child environment; the internal pure verifier self-checks its executing Node hash/version/architecture before it derives, rather than accepts, the eight tool pins. `readiness`, `observer`, `liveHarness` and `protectedReceipts` are domain-separated bounded execution-closure digests; DevGen, Inf2Cat, SignTool and PnPUtil are direct file SHA-256 values. The observer closure includes its fixed Node -> Windows PowerShell -> C# source chain, both runtime hosts and the ChappyJoin commit/tree. Both .NET closures include the fixed runtime-loadable output set, selected `dotnet.exe`, hostfxr and the complete selected Microsoft.NETCore.App directory. PDB files are required as the only allowed non-runtime output but are excluded from the execution-closure digests. This is a bounded execution closure, not an attestation of every Windows DLL or the whole OS.

The raw capture stays in memory and only the verified pin set is emitted; neither contains an absolute path, RunId, selector or authority, and neither is written to Git or the production receipt root. Independently review the fixed closure policy and the stable verified output, then retain only both privacy-safe repository commit IDs and `pinSetSha256` in the private handoff/approval evidence. A Windows update, runtime change or source change invalidates the pin-set digest and requires a new read-only capture and review; it does not authorize a substitute tool. The preliminary reboot is already complete: in a fresh process, re-run the same collector with `-ExpectedPinSetSha256 <approved-pin-set-sha256>` immediately before Phase 1 and after each later approved reboot. Any mismatch returns nonzero and stops before RunId or run-asset creation.

Git, GitHub CLI and Node resolve only from their fixed Program Files locations; PnPUtil, BCDedit and Windows PowerShell resolve only from `[Environment]::SystemDirectory`. After verification, the collector repeats both complete repository captures and requires the branch, HEAD, tree, tracking/live remote, cleanliness and private-canonical metadata to be byte-equivalent to the opening capture before it emits anything.

## Closed approval scope

After the clean source checkpoint and fresh pin review, one new grouped Owner response must bind the changed source/pin set to the exact single run below and reconfirm that usable recovery material remains actually accessible, without printing or recording it. An ambiguous or partial response authorizes no production preflight or mutation.

The new grouped approval must name all of the following contingent operations:

1. Creation and final removal of one fresh private run directory, two independent CurrentUser-DPAPI-protected 32-byte HMAC key envelopes (the helper-internal journal key and the harness privacy-digest key), and one signed copy of the three pinned package files.
2. Creation and final removal of one fresh non-exportable RSA-3072 code-signing certificate/private key. Its exact public certificate may appear only in LocalMachine `My`, `Root` and `TrustedPublisher`.
3. After the protected run baseline is established, `Suspend-BitLocker -MountPoint "C:" -RebootCount 0` immediately before boot-policy/firmware changes and explicit `Resume-BitLocker -MountPoint "C:"` only after exact restoration. Decryption, protector creation/removal and recovery-key display are out of scope.
4. From the required Secure Boot On baseline, one physical On-to-Off change for the test and one Off-to-On restoration. Secure Boot Off or unknown at baseline is technically `BLOCKED` and cannot proceed to an approval request for this proof.
5. Change only the current loader TESTSIGNING element to On and restore its exact baseline presence/value. Each required reboot is included. `nointegritychecks`, HVCI and KMCI are invariants, not mutation targets.
6. Create exactly one ROOT device with the fixed hardware ID, add/install exactly one run-owned driver package, then remove only the captured device instance and delete only the captured published OEM INF.
7. Run the existing privacy-safe probes and the fixed 18-trial real-audio matrix: `short` 10 seconds, then `five-minute` 300 seconds, then `thirty-minute` 1,800 seconds; within each stage run `shared` then `exclusive`, and within each mode run cases `a`, `b`, then `simultaneous`. Every trial has its own verify command, observer process, final summary, exit receipt and private receipt digests. Never change default audio, ordinary device state, volume or mute.

The grouped approval must explicitly cover the real elapsed window, not just one nominal duration. The six five-minute payloads total 1,800 seconds (30 minutes), plus six bounded observer guard/finalization margins and receipt-handling overhead. The six thirty-minute payloads total 10,800 seconds (3 hours), plus six bounded observer guard/finalization margins and receipt-handling overhead. With the fixed observer windows below, the five-minute stage occupies at least 36 minutes plus process-start/receipt overhead, and the thirty-minute stage occupies at least 3 hours 30 minutes plus process-start/receipt overhead. Reboots, install/probes and rollback are additional. A shortened, accelerated, replayed or synthetic clock run is outside this scope and cannot satisfy real-device acceptance.

Approval does not include a second device-create/install attempt, failure retry, failed-trial continuation, corrected-source reinstall/re-run, another certificate/package/tool, INF/GUID/node/registry edits, wildcard or force cleanup, manual service/file/registry residue deletion, Driver Verifier, HLK, default-audio mutation, HVCI/KMCI changes, or `nointegritychecks` changes. The first hard failure stops all remaining trials and enters exact rollback. Source diagnosis/fix/test/review/commit/fresh-pin work may follow restoration, but any reinstall or real-machine re-run requires a separate Owner approval that states the first failure boundary, evidence, source and pin delta, mutations, rollback impact and acceptance criteria.

This WVAC approval never includes joining a real Zoom meeting, operating a real Voice AI account, sending private/meeting/third-party audio to an external service, changing a real account, or join/leave/mute/unmute actions in a real meeting. The first such E2E requires a separate Owner-present or Owner-verifiable approval naming providers, accounts, audio scope, third-party presence, storage/logging, mute-first, stop/rollback, duration and success conditions.

## Preconditions before requesting approval

All checks are read-only. A nullable/unknown value is failure, not Off or zero.

1. The two stable verified pin-set captures above succeed after final push, match byte-for-byte, have an independently reviewed closure policy/output and bind the clean WVAC and ChappyJoin commits/trees to their equal local, tracking and live private-canonical `main` heads. The fixed package hashes and all eight derived tool pins match.
2. An elevated Windows PowerShell 5.1 process executes the same hash-pinned `tools/Get-WvacV1Readiness.ps1` twice in separate child processes. Both one-line JSON results are byte/field stable and have `administrator=true`, `mutatesSystem=false`, and all Secure Boot, BitLocker, BCD, HVCI/KMCI, runtime Code Integrity, pending-reboot and target-residue read-success fields true.
3. The boot/code-integrity and encrypted-volume arrival baselines are exact: Secure Boot On; TESTSIGNING absent or explicit Off and runtime disabled; `nointegritychecks` absent; HVCI configured/running; KMCI enabled/strict/not audit; C: FullyEncrypted, Unlocked, 100% and Protection On. Unknown, partially encrypted, locked or Protection Off state is `BLOCKED` and is not an approved run baseline.
4. At least one RecoveryPassword protector exists. This technical read-back remains mandatory before requesting approval.
5. The new source-changed approval request asks the Owner to reconfirm actual access to usable recovery material in the same grouped response, without printing, copying to the repository, or recording the protector ID/key in public evidence. Approval is an external governance fact and is never represented by a caller-supplied boolean or synthesized receipt field; an omitted or ambiguous confirmation forbids production preflight and every later operation.
6. Device, driver package, service, service key, DriverStore folder and fixed legacy binary target residue are all read successfully and zero/absent. The fixed legacy certificate-family scan succeeds and returns zero entries/public certificates/private keys. That family scan is not a deletion selector and does not prove unrelated certificates absent.
7. With one fresh 32-byte secret held outside stdout/logs, two separate `snapshot-digest` processes return identical default digest, full audio-inventory digest and Render/Capture x Active/Disabled/NotPresent/Unplugged count vectors. Two separate selector-free `probe` processes return byte-stable privacy-safe visibility with the expected target-absent status and exit 4. The target-absent attestor smoke also returns its fixed privacy-safe `root_not_found` boundary without changing defaults.
8. The hash-pinned default-endpoint observer passes a 1.5-second live preflight, including READY, final PASS and process exit 0. Its READY receipt is point-in-time only; final summary remains authoritative.
9. WVAC core and native tests, ChappyJoin observer tests, the built LiveAudio `selftest` and built ProtectedReceipts `selftest` all pass. A read-only ProtectedReceipts production `verify` of a missing root returns its fixed not-found result without creating it; the production receipt root is separately read successfully and remains absent before and after every autonomous check. Failed or retried checks remain part of the run record.
10. Both fresh elevated samples must have `pendingReboot=false` and zero pending rename operations. Any new or unexpected pending operation is `BLOCKED`; the completed preliminary reboot is not repeated as a source-build or task-rotation side effect.
11. Both fresh elevated samples must have BitLocker Protection On. Protection Off or unstable protection is `BLOCKED`; do not enter production preflight and do not infer authority to repeat a security mutation from the earlier approval.

The gate never accepts a caller-supplied `sourceAndToolPinsMatch`, approval or review-acknowledgement boolean. It validates a domain-separated verified pin set, requires two byte-stable pin-set capture samples, and requires separate fail-closed semantic evidence from pinned LiveAudio and ProtectedReceipts runtimes plus missing-root verification, stable target-absent probes, target-absent attestor smoke, observer preflight, ordinary-audio smoke and production-root absence. WVAC/native/ChappyJoin source suites remain mandatory clean-checkpoint evidence outside the production receipt; generic test stdout is not promoted into production proof evidence. Until the final post-push capture, independent review and these checks succeed, the verdict remains `BLOCKED`. No installed target has yet passed the attestor and no real WVAC audio trial has yet run.

## Fresh identities and private receipts

The autonomous pre-approval work consumes read-only evidence only; it neither accepts nor creates a plan, production root or RunId. Only after clean source commit/push, two fresh stable pin captures and their independent review, a new exact source-changed approval, and two fresh stable elevated samples may production preflight generate one lowercase UUID v4 `RunId` in the exact form `xxxxxxxx-xxxx-4xxx-[89ab]xxx-xxxxxxxxxxxx`. The protected facade materializes the embedded cross-language-reviewed plan from that fresh RunId and approved pin set; any mismatch stops before further run assets or system mutation. Reject uppercase, non-v4 or otherwise non-canonical values. The RunId defines only planned identities:

- certificate subject: `CN=WVAC Test <RunId>`;
- certificate friendly name: `WVAC Test <RunId>`;
- DevGen instance leaf: `WVAC_<RunId without hyphens>`.

Before continuing past each mutation, privately capture and read back the actual selector:

- certificate thumbprint, SHA-256 of public DER, store set and private-key container digest;
- exact created device instance ID plus fixed hardware ID;
- exact published `oem#.inf`, provider, original INF and installed INF hash;
- exact signed-package INF/SYS/CAT hashes;
- exact baseline TESTSIGNING element presence/value;
- exact Secure Boot, BitLocker, HVCI/KMCI, default-audio and full inventory baselines.

No selector is written to stdout, Git, this document or public evidence. A planned label is never substituted for a missing actual selector. If a mutation might have occurred but its selector cannot be recovered uniquely, stop forward execution and enter rollback; do not guess, force, wildcard-delete or continue the audio test. A missing cleanup selector blocks only that exact device/package/certificate cleanup and final `PASS`; it never blocks restoration attempts for the captured TESTSIGNING, Secure Boot and BitLocker baselines.

Every selector-bearing `mutation-complete` uses exact schema `WVAC_PROTECTED_ROLLBACK_SELECTOR_V2` with only `schema`, `runId`, `manifestSha256`, `forwardId`, `inverseId`, `targetScopeSha256`, `sourceAndPackageBindingSha256`, `selectorType` and `selectorData`. The helper recomputes its canonical SHA-256 and exact-binds the common fields to the manifest and matching mutation pair. `selectorData` is an exact per-forward shape: certificate subject/friendly-name/thumbprint/public-DER/key-container/store-set; signed INF/SYS/CAT plus canonical package binding; BitLocker volume/baseline/Protection On; Secure Boot baseline/enabled true; TESTSIGNING baseline element presence/value; root device instance/hardware ID; or device/published-INF/provider/original-INF/installed-INF hash. `{}`, unrelated selector fields, planned labels and cross-run/source/package selectors are invalid. A failed external action that still produced a uniquely observed selector records that selector with `pass=false`; the helper never invents or discovers one itself.

After install returns the actual device instance and published INF, create one protected private JSON object at `<RunDir>\assets\endpoint-selector.v1.json` with exactly four string fields: `schema=WVAC_ENDPOINT_ATTESTATION_SELECTOR_V1`, the lowercase UUID-v4 `runId`, `deviceInstanceId=ROOT\FUKAMINVIRTUALAUDIOCABLE\WVAC_<32 uppercase hex digits derived from RunId>`, and the canonical lowercase `publishedInf=oem#.inf`. It is passed to the harness through a maximum-2-KiB stdin stream; never through argv, an additional environment variable, stdout or a repository file. The separate harness privacy-digest key uses a dedicated anonymous pipe: the child inherits only the read handle named by canonical positive-decimal `WVAC_DEFAULT_DIGEST_KEY_PIPE_HANDLE`, while the parent write handle is non-inheritable and sends exactly 32 binary bytes followed by EOF. `WVAC_DEFAULT_DIGEST_KEY` is a rejected legacy secret transport. The selector stdin and key pipe remain separate, and every plaintext copy is zeroized after its bounded write or read completes.

The runtime attestor proves only that the actual started root and four held MMDevice endpoints match the fixed runtime contract and exact published-INF identity. `DriverInfPath == publishedInf` does not prove installed package bytes, and the MediaCategories Name GUID literals are not runtime-readable through this path. The protected private install receipt must separately bind the same RunId/device/published INF to the install-returned selector, reviewed source commit/tree, live-harness hash, and exact INF/SYS/CAT and installed-INF hashes. Name-GUID association is therefore indirect only: the receipt pins reviewed source/package bytes while runtime separately matches the compiled reference/flow/connected-subtype/friendly-name contract. Neither the runtime HMAC nor a friendly name substitutes for that package/source receipt, and the attestor alone cannot prove a Name GUID literal.

Each of the 18 audio trials also requires two separate protected private receipt envelopes: one for the harness JSON/exit and one for the observer READY/final-summary/exit. Each envelope binds its own fixed trial order/id/stage/mode/case/seconds to the same `RunId`, reviewed source commit/tree, package hashes, eight tool pins, pre-install default/full-inventory/count-vector baseline, and the stable post-install full audio-inventory digest/count vector. The eighth pin is the built `Wvac.ProtectedReceipts` helper itself. The full-inventory digest is the value actually emitted by `snapshot-digest`; the count-vector delta alone does not uniquely attribute a device change to the target package. Hash each complete envelope with SHA-256 after capture as `verifyReceiptSha256` or `observerReceiptSha256`. All 18 hashes of each kind must be distinct, and no JSON, hash or observer run-set may be reused by another trial. These hashes are private run receipts; they are not endpoint IDs and are not written to Git or public output.

The JavaScript plan and C# helper share one canonical 18-entry matrix. Each entry has exactly `order`, `id`, `stageOrder`, `stage`, `mode`, `case`, `seconds`, `observerDurationMilliseconds`, `verifyReceiptId` and `observerReceiptId`; trial IDs are `short-shared-a` through `thirty-minute-exclusive-simultaneous`, with `verify-` and `observer-` receipt prefixes. Canonical SHA-256 is `828c7da9273fca8bbf276c95f7555bd29de85b4ddf127866e80df752f91229b6`, and the initialize manifest must carry that exact value as `trialMatrixSha256`. A locally re-ordered, renumbered or differently named matrix is rejected before a run is created.

`tests/live/Wvac.ProtectedReceipts` stores and verifies these envelopes but never launches the harness or observer. Its public executable surface is exactly `selftest` and no-argument/no-stdin `root-absent`. The latter is read-only: a missing production root returns exit 3 with `operation=root-absent`, `state=not_found`, `reason=run_not_found` and both mutation flags false; an authenticated active root returns only the fixed privacy-safe public fields, and an invalid or unsafe root fails closed. Legacy external `initialize`/`append`/`verify`/`seal` commands are unsupported. Every production initialize, append, replay, seal, asset operation and cleanup is available only through the friend-assembly `ReceiptOperatorFacade` inside the pin-bound `Wvac.ProofOperator`; a public caller cannot supply a RunId, path, kind, selector, thumbprint, receipt or safety boolean. The canonical journal-record read/write limit is 260 KiB, and the final wrapper size is checked before the temporary file is created, so a successful append cannot create a record that the next replay rejects for size. A complete successful lifecycle uses 177 records against the hard 256-record limit. Production storage is internally derived as `%LOCALAPPDATA%\WvacTest\manual\<RunId>`; arbitrary roots are unavailable. The run root has a strict layout: the helper journal files/directories plus one protected `assets` directory. `assets` permits only the fixed DPAPI digest-key custody, endpoint selector and signed-package states; the final package permits only `VirtualAudioCable.inf`, `wvac.sys` and `wvac.cat`. Every present object must be a non-reparse Owner+SYSTEM protected-DACL object before replay or transition proceeds. `selftest` uses only a fresh injected OS-temp root and removes it; production `root-absent` never creates a missing root.

The helper creates its own fresh 32-byte journal HMAC key, protects it with CurrentUser DPAPI plus `CRYPTPROTECT_UI_FORBIDDEN` and never `LOCAL_MACHINE`; this key never leaves the helper and is not the harness privacy key. It restricts every managed directory/file to protected Owner+SYSTEM DACLs after rejecting reparse points. A no-wait `FileShare.None` root/run lock permits at most one run and writer. Canonical UTF-8 records are domain-separated HMAC-SHA256 authenticated and bind the manifest digest, sequence, full previous-record SHA-256 and payload digest; CreateNew/write-through/Flush(true) followed by a no-replace `MoveFileExW(MOVEFILE_WRITE_THROUGH)` rename makes a corrupt or abandoned tail fail closed. Every forward-open append first commits a permanent `append-intent` with the request kind, canonical payload SHA-256 and domain-separated rejection-evidence SHA-256 before semantic evaluation. General requests retain this small hash-only closure even near the stdin limit. A `mutation-complete` intent additionally exact-binds the complete private request and rollback selector inside the same Owner+SYSTEM-protected HMAC chain, because that selector is obtained only after the external mutation. Acceptance requires the immediately following permanent `append-commit` to exact-bind the intent full-record SHA-256, request kind, canonical payload SHA-256 and complete payload; a matching pair applies the request exactly once. A terminal full `mutation-complete` intent is strictly revalidated against the replayed state to recover only its exact selector, then always becomes a `receipt-failure` abort rather than forward success. Other terminal hash-only intents also become aborts. Orphan, nested or mismatched protocol records, or full-intent payload/hash/evidence drift, are journal-invalid. One immutable `run.v1` marker plus the verified chain derives active/sealed state, so there is no competing active/sealed marker to repair. Any public failure for an existing run sets `forward_allowed=false` and conservatively reports `restoration_required=true`; it never claims rollback is prohibited.

The fixed chain covers `run-manifest`; recovery-safe `mutation-complete` records that store and recompute the hash of the private rollback selector even when the external action failed; exact package-bound `signed-assets`; enumerated `security-readback` phases; `install-selector`; exactly two byte-identical post-install attestation-HMAC, full-inventory and count-vector bindings; and each fixed trial as `observer-ready` -> `verify-complete` -> `observer-complete`. Each post-install probe envelope stores the complete fixed snapshot and attestation public JSON plus both process exits, and exact-binds their emitted digest/count/attestation facts to the outer claims. The helper stores each private READY/verify/observer receipt object in its canonical journal payload and recomputes the supplied receipt SHA-256. READY binds the raw UUID-v4 observer run-set and public READY; verify binds the fixed trial, public verify result, exit/status and attestation; observer final binds the same run-set, READY receipt hash, public READY, full public final summary and exit/status. An internal `FAIL`, trial/run/source/package/pin/baseline/post-install drift, edited public status or contradictory exit cannot be hidden by an outer `pass=true`. The common proof binding is derived from the manifest digest, installed selector digest and those stable post-install facts, and every trial record plus `receipt-index` must repeat it exactly. Observer run-set, READY receipt, verify receipt and observer receipt hashes are globally single-use. A rejected probe/trial leaves its already durable terminal `append-intent`, which replay converts to abort, so no corrected retry can reopen forward execution. A `mutation-complete` failure before commit temporary-file creation replays the finalized full intent, strictly recovers its selector and then enters abort/rollback. If a commit `.tmp` tail was already created, strict layout verification reports journal-invalid and the helper never promotes, deletes or repairs it; retain the protected run directory and its finalized full intent for explicit incident recovery. A failure before the intent temporary file can be created occurs before semantic evaluation and leaves the prior chain unchanged; no helper can durably close a store it could not write. Nevertheless, any facade append failure is an external rollback-only boundary: never retry a corrected append in that run, even if a later read-only replay can still verify the prior chain as forward-open. It then requires exact selector-bound inverse-ID rollback records, and each inverse can be attempted only once. If a mutation was started but its selector is missing or ambiguous, one exact `rollback-unavailable` with reason `selector-not-recoverable` or `selector-ambiguous` marks only that inverse attempted and unresolved; the state machine continues later independent certificate/assets and security inverses/read-backs but never retries, guesses, clears the unresolved mutation or reaches `final-restoration`. Failed target cleanup is likewise retained unresolved while later independent security restoration remains recordable. The chain finally requires two stable baseline/residue bindings, the canonical package binding, clean source and ordinary-audio smoke evidence in `final-restoration`; an index of 18 unique verify plus 18 unique observer hashes; and `seal`. Abort branches remain representable and restoration remains reachable. The harness and ChappyJoin observer do not create those durable private receipt envelopes automatically; the operator captures their bounded outputs in-process and appends through the facade without exposing a write CLI. Until that capture and authenticated replay are complete, the trial is `NOT_PROVEN`. The observer receipt contains the public READY/final JSON and process exit; it is not the raw private observer NDJSON artifact.

This HMAC chain authenticates only records written by the CurrentUser holding that DPAPI key. It does not record or prove human approval, independently attest which process produced a receipt, generate commands, execute child processes, or call audio, driver, certificate-store, registry, BCD, BitLocker, Secure Boot or other security mutation APIs.

## Execution phases after approval

### Completed protection checkpoint: revalidate, do not repeat

The earlier approved prerequisite has already been completed: the Owner confirmed actual access to usable recovery material, BitLocker was resumed once, and two separate elevated samples established C: FullyEncrypted, Unlocked, 100% and Protection On. Protection On is therefore the formal run baseline and final restoration target. Source work, a new approval or task rotation does not authorize or require another resume/suspend cycle. The new source-bound grouped response must reconfirm that usable recovery material remains accessible, without printing or recording it. Any fresh read-back that is unknown, unstable or not Protection On stops before production preflight; do not mutate security state merely to repair the approval gate.

### Completed Phase 0 checkpoint: revalidate, do not reboot again

The single classified preliminary reboot has already been completed. Two post-boot elevated samples established `pendingReboot=false`, zero pending rename operations, the exact protected security/code-integrity baseline and zero target residue. Do not repeat that reboot because source work, a new approval or task rotation occurred. Immediately before the newly approved production preflight, repeat the Phase 1 fixed resolution-and-recapture block through the expected-digest check without generating a RunId or run asset, then take the two fresh stable elevated readiness samples required by the new approval gate. Any pending-reboot return, privileged-field uncertainty, target residue or baseline drift stops without another reboot or any WVAC mutation and requires fresh classification and scope.

### Phase 1: create the fresh run and baselines

In a fresh Owner Windows PowerShell process whose Node and .NET override variables are absent, resolve the proof executables exactly once from the same fixed locations used by the collector:

```powershell
$wvacRoot = (Get-Item -LiteralPath '.').FullName
$developmentRoot = Split-Path -Parent $wvacRoot
$observerRoot = Join-Path $developmentRoot 'meeting-copilot'
$programFilesRoot = [Environment]::GetFolderPath('ProgramFiles')
$systemDirectory = [Environment]::SystemDirectory
$fixedWindowsPowerShell = Join-Path $systemDirectory 'WindowsPowerShell\v1.0\powershell.exe'
$observerNode = Join-Path $programFilesRoot 'nodejs\node.exe'
$dotnetRoot = Join-Path $programFilesRoot 'dotnet'
$readinessScript = Join-Path $wvacRoot 'tools\Get-WvacV1Readiness.ps1'
$pinCollector = Join-Path $wvacRoot 'tools\Get-WvacX64ProofPins.ps1'
$liveHarness = Join-Path $wvacRoot 'tests\live\Wvac.LiveAudio\bin\Release\net10.0-windows10.0.26100.0\win-x64\Wvac.LiveAudio.exe'
$protectedReceipts = Join-Path $wvacRoot 'tests\live\Wvac.ProtectedReceipts\bin\Release\net10.0-windows10.0.26100.0\win-x64\Wvac.ProtectedReceipts.exe'
$proofOperator = Join-Path $wvacRoot 'tests\live\Wvac.ProofOperator\bin\Release\net10.0-windows10.0.26100.0\win-x64\Wvac.ProofOperator.exe'
$devgen = Join-Path $wvacRoot 'packages\Microsoft.Windows.WDK.x64.10.0.26100.6584\c\tools\10.0.26100.0\x64\devgen.exe'
$inf2cat = Join-Path $wvacRoot 'packages\Microsoft.Windows.WDK.x64.10.0.26100.6584\c\bin\10.0.26100.0\x86\Inf2Cat.exe'
$signtool = Join-Path $wvacRoot 'packages\Microsoft.Windows.SDK.CPP.10.0.26100.6584\c\bin\10.0.26100.0\x64\signtool.exe'
$pnputil = Join-Path $systemDirectory 'pnputil.exe'
$bcdedit = Join-Path $systemDirectory 'bcdedit.exe'
& $fixedWindowsPowerShell -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $pinCollector -ExpectedPinSetSha256 '<approved-pin-set-sha256>'
if ($LASTEXITCODE -ne 0) { throw 'Approved pin set is no longer exact.' }
$env:DOTNET_ROOT_X64 = $dotnetRoot
```

Use only these variables with PowerShell's call operator for every proof executable; PATH/bare-name launches, `npm run` and `dotnet run` are forbidden. Setting `DOTNET_ROOT_X64` is process-local only; clear it after the last helper child, and do not set a machine/user environment value or any roll-forward/additional-deps/shared-store override. Only after the collector succeeds may Phase 1 generate the fresh RunId and instantiate the pin-bound plan. Then the Owner process generates a fresh independent 32-byte harness privacy-digest key in memory. Before any run directory exists, each bounded key-consuming harness child receives that exact binary key through the dedicated anonymous pipe described above. The process runner creates the child suspended with an explicit inherited-handle list containing only the child stdin/stdout/stderr handles and the key-pipe read handle, assigns the child to the kill-on-close Job, injects only the decimal read-handle value into `WVAC_DEFAULT_DIGEST_KEY_PIPE_HANDLE`, writes exactly 32 bytes through the non-inherited parent handle, closes it to establish EOF, and zeroizes the producer buffer only after the write has completed. Missing, short, long, non-pipe or legacy environment transport is rejected. Capture two stable pre-install `snapshot-digest` results and two stable `probe` visibility results with that same key. Retain the original byte array only in the Owner process long enough to build the manifest and initialize protected storage; never print it, encode it into an environment variable, or put it in argv/stdin.

This resolution-and-recapture block is a per-boot invariant. After the preliminary, Secure-Boot-off, TESTSIGNING-on and restoration reboots, each new Owner process must repeat it and match the approved `pinSetSha256` before the first forward readiness/helper/observer/mutation-tool execution. No path or process-local binding survives a reboot by assumption. A mismatch after a forward mutation starts rollback and makes the run `NOT_PROVEN`; it never suppresses best-effort execution of already-known exact TESTSIGNING, Secure Boot or BitLocker security inverses, even when the pin verifier or receipt helper is unavailable during restoration.

Pass only a V2 high-level preflight request containing the approved `expectedPinSetSha256` through stdin to the hash-pinned `Wvac.ProofOperator preflight --request-stdin`. The operator itself runs the fixed read-only collectors, constructs the raw V2 preflight privately, obtains the opaque validated-preflight capability, compares its approved digest before initialization, and only then asks the facade to generate the fresh RunId and create protected storage. The manifest includes the exact canonical matrix digest `trialMatrixSha256=828c7da9273fca8bbf276c95f7555bd29de85b4ddf127866e80df752f91229b6` in addition to the reviewed source/package/eight-tool/baseline/target/residue fields. This is the only production initialization: it internally derives one private run directory outside the repository under `%LOCALAPPDATA%\WvacTest\manual\<RunId>`, creates the protected strict `assets` boundary, rejects reparse points, restricts access to the current Owner and SYSTEM and refuses a second run. The public request and result contain no RunId, path, selector, approval boolean or raw evidence. The manifest therefore contains baselines already captured with the separate harness key; there is no dependency on the helper-generated journal key. Production preflight has not been executed while preparing this contract.

Immediately after successful initialize, the same Owner process protects the retained harness key with the Windows CurrentUser `ProtectedData.Protect` API and no optional entropy, writes only the ciphertext to `<RunDir>\assets\digest-key.dpapi` with a protected Owner+SYSTEM DACL, reads it back and verifies a CurrentUser `ProtectedData.Unprotect` round trip in memory, then zeroizes all plaintext/ciphertext working arrays. On every later boot, that exact envelope is unprotected only in the Owner process and passed as exact binary bytes through a fresh dedicated anonymous key pipe for each bounded child; the plaintext and producer buffer are zeroized after the write lifecycle completes. The helper's private `key.dpapi` remains internal and is never unwrapped for LiveAudio. Keep both envelopes until the final digest comparison.

Run the existing ChappyJoin observer preflight:

```powershell
& $observerNode scripts/windows/default-endpoint-observer.mjs check --duration-ms 1500 --heartbeat-ms 250 --emit-ready
```

The default observer runs from the ChappyJoin project root. The live harness commands run from this WVAC project root.

### Phase 2: prepare and verify one signed run copy

Copy only the pinned canonical INF/SYS/CAT into `<RunDir>\assets\package` and verify the source and copy hashes before any signing. Apply and read back the protected Owner+SYSTEM DACL on the package directory and all three fixed files before the next journal append. Never sign or modify the canonical package.

Create one two-day, non-exportable RSA-3072 SHA-256 certificate in LocalMachine `My` with only DigitalSignature key usage, code-signing EKU `1.3.6.1.5.5.7.3.3`, Microsoft Software Key Storage Provider and the exact fresh subject/friendly name. Export only its public DER and import that exact DER into LocalMachine `Root` and `TrustedPublisher`. Require one matching thumbprint/DER in each of `My`, `Root` and `TrustedPublisher`, and a private key only in `My`.

Sign the run-copy SYS only with `$signtool`, remove only the run-copy CAT, regenerate it only with `$inf2cat` using `/os:10_25H2_X64 /uselocaltime`, and sign the new CAT only with `$signtool`. Verify the SYS and CAT signatures, signer thumbprint, and both SYS and INF membership in the CAT. Re-read all three canonical package hashes to prove the source was unchanged.

If any step fails, remove only the captured fresh certificate/key/store copies and exact run copy, prove the certificate-family counts and canonical hashes returned to baseline, and stop. Do not enter the security phase.

### Phase 3: enter and verify the test-signing window

When the baseline has BitLocker Protection On, suspend only C: with `RebootCount 0` immediately before the first boot-policy/firmware change. Confirm Protection Off without decrypting the volume or changing protectors. Protection remains suspended until explicit final resume.

From the required Secure Boot On baseline, the Owner physically disables it and reboots. In the new Owner process, repeat the fixed resolution-and-recapture block before any forward read-back or helper use. Then read back Secure Boot Off, BitLocker suspended, TESTSIGNING still at baseline, `nointegritychecks` absent, and HVCI/KMCI still enforced.

Set only the current loader TESTSIGNING element:

```powershell
& $bcdedit /set '{current}' testsigning on
```

Reboot once. In the new Owner process, repeat the fixed resolution-and-recapture block before any forward read-back, helper or observer use. Continue only after two stable elevated samples prove runtime TESTSIGNING enabled, Secure Boot at the approved temporary value, BitLocker still suspended, `nointegritychecks` absent, HVCI configured/running and KMCI enabled/strict/not audit. Any null or drift starts restoration; it never authorizes an HVCI or integrity-policy change.

### Phase 4: one install and bounded audio proof

Start a separate ChappyJoin install-window default observer before device creation and wait for its opt-in READY receipt. Use `--duration-ms 600000 --heartbeat-ms 250 --run-set-id <fresh-install-observer-uuid> --emit-ready`; READY is not final PASS. Capture two stable pre-install privacy-safe snapshots in this same boot/device window. This bounded installation observer is not any of the 18 audio-trial observers and its receipt cannot be reused for a trial.

Create exactly one ROOT test device:

```powershell
& $devgen /add /bus ROOT /instanceid WVAC_<RunId-without-hyphens> /hardwareid Root\FukaminVirtualAudioCable
```

Require exactly one new device matching the fixed hardware ID and planned leaf, then privately capture its exact device instance ID. Add/install exactly one run-owned package:

```powershell
& $pnputil /add-driver <RunDir>\assets\package\VirtualAudioCable.inf /install
```

Require exactly one matching package delta, privately capture its exact published `oem#.inf`, and verify provider `Fukamin Lab`, original name `VirtualAudioCable.inf`, installed INF hash, service `wvac`, DriverStore binary hash and one target device. An unexpected reboot request, count other than +1/+1, ambiguous selector, ordinary-device error, default digest change or HVCI/KMCI drift immediately starts rollback.

Run `snapshot-digest` twice and diagnostic `probe` twice. The two post-install count vectors and diagnostic visibility must be stable and the surrounding device window must have no unrelated audio churn. The selector-free command can return only `diagnostic_probe_pass`; it is visibility evidence and never target attribution or proof PASS.

Then stream the same protected selector to two separate attested probes, without echoing it:

```powershell
Get-Content -Raw -LiteralPath $selectorPath | & $liveHarness probe-attested --selector-stdin
Get-Content -Raw -LiteralPath $selectorPath | & $liveHarness probe-attested --selector-stdin
```

Each must exit 0 with `status=attestation_probe_pass`, `defaults_unchanged=true`, schema `WVAC_ENDPOINT_ATTESTATION_V1`, `attested=true`, all six contract/stability booleans true, target/Active counts both 4, `failure_reason=none`, and one 64-hex `evidence_hmac_sha256`. Require the two HMAC values to be byte-exact identical under the same run key and retain that value as the protected post-install attestation baseline. The attestor checks actual CfgMgr root properties and all-state MMDevice ContainerIds, connected filter InstanceId/ContainerId/KSCATEGORY_AUDIO/ReferenceString, connected-side line/microphone subtype, flow/name/policy/format/volume and distinct endpoint/filter/reference identities. It registers notification before collection, brackets root before/after, holds the exact role-mapped devices and rejects any notification or identity churn without retry.

If the four-role contract is absent, different, Disabled, NotPresent, Unplugged, unreadable or ambiguous, either attested probe differs/fails, or its defaults change, retain only the privacy-safe snapshot/probe summaries and roll back. Do not run real audio and do not create/install again.

Only after the exact four-role gate passes, wait for the install-window observer to finish and require its final summary and process exit to agree on PASS. Then run the existing analyzer self-test once. Its fast/synthetic checks do not count as any real trial:

```powershell
& $liveHarness selftest
```

The real trial matrix is fixed below. `Payload total` is real analyzer payload time; each row also has its own observer window and receipt overhead.

| Stage order | Stage | Trial orders | Seconds per trial | Observer ms per trial | Payload total | Observer-window total |
|---:|---|---:|---:|---:|---:|---:|
| 1 | `short` | 1-6 | 10 | 60,000 | 60 seconds | 6 minutes |
| 2 | `five-minute` | 7-12 | 300 | 360,000 | 30 minutes | 36 minutes |
| 3 | `thirty-minute` | 13-18 | 1,800 | 2,100,000 | 3 hours | 3 hours 30 minutes |

For every row below, first start a fresh ChappyJoin observer in a separate process from the ChappyJoin root, using that stage's exact observer duration and a fresh lowercase UUID v4:

```powershell
& $observerNode scripts/windows/default-endpoint-observer.mjs check --duration-ms <ObserverMs> --heartbeat-ms 250 --run-set-id <fresh-trial-observer-uuid> --emit-ready
```

Capture the observer READY JSON synchronously into that trial's private observer receipt and wait for READY before starting the corresponding verify command. For every command, `$selectorPath` resolves to the same protected private selector captured from this install; `Get-Content` is piped only to the child stdin and is never separately emitted. Run exactly these 18 commands, once each and in this order. Each command uses one case and `--selector-stdin`; `--case all` is rejected by the attested path. Selector-free `verify` is diagnostic-only and can return only `diagnostic_verify_pass`, never the required proof status:

```powershell
# Stage 1: short, trials 1-6
Get-Content -Raw -LiteralPath $selectorPath | & $liveHarness verify --selector-stdin --mode shared --case a --seconds 10
Get-Content -Raw -LiteralPath $selectorPath | & $liveHarness verify --selector-stdin --mode shared --case b --seconds 10
Get-Content -Raw -LiteralPath $selectorPath | & $liveHarness verify --selector-stdin --mode shared --case simultaneous --seconds 10
Get-Content -Raw -LiteralPath $selectorPath | & $liveHarness verify --selector-stdin --mode exclusive --case a --seconds 10
Get-Content -Raw -LiteralPath $selectorPath | & $liveHarness verify --selector-stdin --mode exclusive --case b --seconds 10
Get-Content -Raw -LiteralPath $selectorPath | & $liveHarness verify --selector-stdin --mode exclusive --case simultaneous --seconds 10

# Stage 2: five-minute, trials 7-12
Get-Content -Raw -LiteralPath $selectorPath | & $liveHarness verify --selector-stdin --mode shared --case a --seconds 300
Get-Content -Raw -LiteralPath $selectorPath | & $liveHarness verify --selector-stdin --mode shared --case b --seconds 300
Get-Content -Raw -LiteralPath $selectorPath | & $liveHarness verify --selector-stdin --mode shared --case simultaneous --seconds 300
Get-Content -Raw -LiteralPath $selectorPath | & $liveHarness verify --selector-stdin --mode exclusive --case a --seconds 300
Get-Content -Raw -LiteralPath $selectorPath | & $liveHarness verify --selector-stdin --mode exclusive --case b --seconds 300
Get-Content -Raw -LiteralPath $selectorPath | & $liveHarness verify --selector-stdin --mode exclusive --case simultaneous --seconds 300

# Stage 3: thirty-minute, trials 13-18
Get-Content -Raw -LiteralPath $selectorPath | & $liveHarness verify --selector-stdin --mode shared --case a --seconds 1800
Get-Content -Raw -LiteralPath $selectorPath | & $liveHarness verify --selector-stdin --mode shared --case b --seconds 1800
Get-Content -Raw -LiteralPath $selectorPath | & $liveHarness verify --selector-stdin --mode shared --case simultaneous --seconds 1800
Get-Content -Raw -LiteralPath $selectorPath | & $liveHarness verify --selector-stdin --mode exclusive --case a --seconds 1800
Get-Content -Raw -LiteralPath $selectorPath | & $liveHarness verify --selector-stdin --mode exclusive --case b --seconds 1800
Get-Content -Raw -LiteralPath $selectorPath | & $liveHarness verify --selector-stdin --mode exclusive --case simultaneous --seconds 1800
```

After each verify process closes, capture its single fixed JSON and exact exit code into that trial's private verify receipt. The outer result must be `status=verify_pass` and `defaults_unchanged=true`. `details.endpoint_attestation` must have schema `WVAC_ENDPOINT_ATTESTATION_V1`, `attested=true`, both counts 4, all contract/stability booleans true, `failure_reason=none`, and a 64-hex `evidence_hmac_sha256`; bind that digest and the private selector/package receipt into this trial envelope. The final attestation HMAC from every one of the 18 verify processes must be byte-exact identical to the retained two-probe post-install baseline HMAC. A different HMAC proves cross-process root/endpoint/filter/selector identity drift and immediately makes the run `NOT_PROVEN`, even if that individual process reported `attested=true`; do not retry the trial. `details.audio` must contain the requested mode/seconds and exactly one case object. That case object must bind `test_case`, `mode`, `seconds`, `requested_seconds`, `streaming=true`, both exact clock names, both real elapsed values, expected/processed frames and windows, playback completion and per-active-cable playback/capture frame counts, duration/sleep-gap results, the bounded/configured retained-memory scalars, the signal/isolation profile and block evidence described below, and `capture_complete`／`integrity_pass`／`isolation_pass`. Both case duration fields must equal the matrix seconds. Require both system-monotonic and unbiased elapsed seconds to be at least the trial seconds, `duration_requirement_met=true`, `sleep_gap_detected=false`, expected and processed frame/window counts equal, every active cable's playback/capture frames equal expected frames, `playback_complete=true`, all three case acceptance booleans true, and all retained/configured bounds at or below `retained_pcm_limit_bytes=33554432`.

For each `a` or `b` receipt require `signal_profile=independent_stereo_prbs`; `isolation_model`, `isolation_model_exclusions`, `opposite_coefficient_semantics` and all nullable tone scalar evidence are null; `tone_block_frames`, `expected_opposite_block_count`, both evaluated-opposite-block counts and both valid-tone-block counts are zero; and all tone clipping/block-length/nonfinite flags are false. For each `simultaneous` receipt require `signal_profile=quadrature_tone_dft_v1`, `isolation_model=real_static_2x2_common_delay_bounded_int16_v1`, `isolation_model_exclusions=nonlinear_frequency_conversion_and_fir_out_of_scope`, and `opposite_coefficient_semantics=maximum_100ms_block_frobenius_upper_bound`. Its fixed design is 48,000 Hz, 4,800 frames per block, cable-A bin 97, cable-B bin 211, amplitude 24,000, lookup SHA-256 `0439E4856216D524A1D2365994AE38B7304B506098E9ED5DBB784FF0A22F23E2`, and assumed per-sample conversion error 0.5. Require `tone_lookup_hash_valid=true`, `tone_gain_1_005_headroom_valid=true`, `tone_design_valid=true`, both cable model-valid fields true, each expected/evaluated/valid block count equal (`seconds * 10`: 100, 3,000 or 18,000), each maximum upper Frobenius norm at most 0.0001, observed residual max/RMS no greater than its emitted assumed bound, and every clipping/block-length/nonfinite flag false. Gram condition, coherence, conversion-vector UCB, source-coefficient bias, projection amplification, observed norm and upper norm must all be finite. This proves only the stated real static 2x2 cross matrix with all-channel common delay and bounded int16 conversion error; nonlinear frequency conversion and per-channel or frequency-selective FIR behavior remain out of scope, while the ordinary exact/SNR/gain/lag integrity checks remain an auxiliary fail-closed gate.

Then wait for that same trial's observer process to finish. Its final public summary must be PASS and its process exit must be 0. Hash and read back the separate private verify/observer receipt envelopes before starting the next trial. A READY-only observer, final/exit mismatch, reused observer run-set, duplicate receipt hash, edited/replayed JSON, missing real elapsed field, virtual/accelerated clock, early completion or fast self-test is `NOT_PROVEN`, never real proof. All six trials in a stage must pass before the next stage starts; any nonzero exit or failed receipt immediately starts rollback, with no trial retry and no second install.

Success also requires exact exclusive PCM; shared correlation/window correlation at least 0.999, SNR/window SNR at least 60 dB and gain 0.995-1.005; lag drift at most two frames; opposite-cable peak at most 1 and RMS at most -100 dBFS; simultaneous maximum 100 ms block Frobenius upper bound at most 0.0001 under the stated model; at least 0.6 seconds of quiet tail with no amplification; and unchanged defaults.

No single observer may cover a whole five-minute or thirty-minute stage. In particular, a three-hour observer is forbidden: each thirty-minute case starts its own observer, waits for READY, and requires that process's final PASS/exit match. The 2,100,000 ms (35-minute) maximum exists only to cover one 1,800-second case plus bounded guard/finalization time. Before security reboot, require all 18 distinct verify and observer receipt pairs to pass and bind to the same reviewed run/source/pins/default baseline, and read back that all 18 final attestation HMAC values byte-exact match the same two-probe post-install baseline HMAC.

### Phase 5: rollback in fixed reverse scope

Rollback runs after success or failure. It never broadens selectors. Target-asset cleanup and security restoration are independent obligations: failure, a reboot requirement, residue or selector ambiguity in device/package/certificate cleanup must not prevent best-effort execution of every captured TESTSIGNING, Secure Boot and BitLocker inverse. The historical pre-prerequisite Protection Off state is never an inverse; the established Protection On baseline is authoritative, and all stop and final paths preserve or restore On.

1. Let the production Operator remove only the privately captured exact device instance. The Operator must obtain the authenticated `WVAC_PROTECTED_ROLLBACK_SELECTOR_V2` owner in-process, durably append `rollback-attempt`, re-open the exact instance and revalidate `Root\FukaminVirtualAudioCable`, then call the typed SetupAPI/NewDev `DiUninstallDevice` port at most once. The raw instance ID must not enter shell text, argv, environment, public output or exception text. Close the `HDEVINFO` handle and perform a fresh SetupAPI exact-instance read-back after the call. Only fresh absence with no reboot requirement is `reconciled`; `NeedReboot`, a native failure, selector mismatch, residue or unknown read-back is `unresolved`, keeps the root-device mutation active, and cannot become final restoration PASS. If only the attempt became durable, a fresh process records `attempt-outcome-ambiguous` and must not call the port again.

2. Let the production Operator delete only the privately captured published INF. It must read the authenticated `WVAC_PROTECTED_ROLLBACK_SELECTOR_V2` in-process, validate the exact lowercase `oemN.inf`, provider `Fukamin Lab`, original name `VirtualAudioCable.inf` and installed-INF SHA-256, and durably append `rollback-attempt` before the deletion child can launch. The typed package rollback port creates a fresh two-sample pin-bound process session, reopens `%SystemRoot%\INF\<published-inf>` through the fixed Windows file-identity reader, and requires its SHA-256 to match immediately before constructing the only permitted request shape: argument 1 `/delete-driver`, argument 2 the validated exact published INF, and no further argument. The fixed PnPUtil executable is launched suspended, assigned to the kill-on-close Job and binding lease, then resumed at most once.
   The request shape categorically forbids `/uninstall`, `/force` and `/reboot`. The published INF remains only in the authenticated protected selector and the exact in-process request; it never enters a public result or exception. Process output is retained only in-process, and the protected result records privacy-safe enums and hashes rather than raw command output.
3. After that one call, independently reopen the exact installed-INF path. When process termination is confirmed, use the same fresh pin-bound session for a new readiness read-back and prove target device/package/service/service-key/DriverStore-folder/legacy-binary residue is zero. If process survival cannot be excluded, do not launch another child: perform only the exact installed-INF read-only check and treat readiness as unknown. Only exit 0, no reboot requirement, fresh exact-INF absence and all-zero/false residue are `reconciled`; already-absent is `reconciled` only after the same full fresh read-back. Exit 3010, process/containment uncertainty, selector or installed-INF hash mismatch, partial residue, nullable/failed read-back or any other exit is `unresolved`, keeps the driver-package mutation active and prevents final restoration PASS. A committed attempt is never launched again: attempt commit-before-throw moves to fresh-process ambiguity closure, and result commit-before-throw is accepted only by fresh authenticated state. Do not use manual service/registry/file cleanup, guess a selector or introduce a new cleanup hypothesis. Skip only the unsafe or unavailable exact target cleanup and continue immediately with the remaining fixed rollback, including all security inverses.
4. Before the final digest comparison, let the production Operator consume only the authenticated run-owned certificate selector in-process. It must validate the exact run-bound subject and friendly-name claims, uppercase SHA-1 thumbprint, public DER SHA-256, deterministic CNG key-name digest and the canonical rollback-scope digest for LocalMachine `TrustedPublisher`, `Root`, `My` plus the Microsoft Software Key Storage Provider machine key. It must durably append `rollback-attempt` before any store or key removal. The typed in-process `X509Store` and `CngKey` port uses no shell, argv, environment selector or generic certificate CLI and follows the only permitted cleanup order: `TrustedPublisher` -> `Root` -> `My` -> `CngKey`.
   Each certificate copy is selected only by the exact thumbprint and then revalidated by byte-identical DER; subject or friendly-name family matches are never search selectors. The certificate public key, the private CNG key linked from `My`, and the standalone machine key must have the same in-process public-blob SHA-256. The standalone key must also match the run-derived name, provider, RSA-3072 shape and non-exportable policy immediately before deletion. If a full selector's certificate identity cannot be recovered from any current exact store copy, a remaining same-name key is not deleted by metadata alone and the result is `unresolved`. A protected partial-realization selector authorizes only its recorded per-artifact ownership flags; other exact copies are read back but never deleted, and a key-only selector does not invent a certificate identity or scan a name family. Failure on one artifact does not skip independently exact later artifacts.
   After the bounded pass, perform a fresh read-back of every selector-identified store and the exact key. Only all-authorized artifacts absent with no API uncertainty is `reconciled`. A duplicate thumbprint, DER/key selector mismatch, unowned exact residue, API failure or uncertain outcome, or any fresh residue/unknown read-back is `unresolved`; it keeps the certificate mutation active, blocks final restoration PASS and still continues signed-assets and security restoration. Attempt commit-before-throw never calls the port in that process, a fresh process closes it as `attempt-outcome-ambiguous`, result commit-before-throw is accepted only from fresh authenticated state, and the removal is never retried.
5. Before the final digest comparison, delete only the exact signed package subtree. Retain the protected digest-key envelope and run directory until after that comparison.
6. Regardless of the outcome of steps 1-5, make the best-effort exact TESTSIGNING restoration attempt from the captured baseline:
   - baseline element absent: `& $bcdedit /deletevalue '{current}' testsigning`;
   - baseline element present and explicit Off: `& $bcdedit /set '{current}' testsigning off`.
   The production Operator, not caller-supplied shell text, constructs this exact fixed request after the authenticated selector has been rebound to the manifest baseline. It durably appends both TESTSIGNING and Secure Boot attempts before launching the one fixed BCDedit child. Stable exit 0 records only `reboot-pending`; an unknown launch/exit or commit-before-throw is never retried and closes as `attempt-outcome-ambiguous`. A partial append never suppresses the still-known Secure Boot inverse.
7. Reboot and make the approved physical best-effort restoration of Secure Boot to the required On baseline during this restoration reboot, even when target-asset cleanup is incomplete. In the new Owner process, attempt the fixed expected-digest recapture before proof/helper use; a mismatch keeps the run `NOT_PROVEN` but never delays the remaining fixed security restoration or read-back.
   Secure Boot remains a physical Owner action; the Operator has no generic CLI or environment-variable bypass. After reboot it runs the fixed readiness collector twice in private security-readback mode, binds both samples to one boot identity and the approved pin set, and appends `testsigning-restored` followed by same-boot `secure-boot-on` only when the authenticated state machine accepts the complete baseline-bound security invariants.
8. Continue the captured BitLocker restoration path even when target-asset cleanup is incomplete. The production Operator first exact-binds the authenticated selector to the run, manifest, target scope, source/package binding, baseline digest, Protection On baseline and privacy-safe system-volume identity digest. It durably appends `rollback-attempt`, then uses one approved pin-bound session to collect two private readiness samples. Only byte-stable TESTSIGNING exact baseline/runtime disabled, `nointegritychecks` baseline, Secure Boot On, HVCI configured/running, KMCI enabled/strict/not audit, FullyEncrypted/Unlocked/100%, Protection Off and the exact same volume digest authorize the fixed Windows PowerShell 5.1 request. That request imports only the hash-pinned system BitLocker module closure and runs exact `Resume-BitLocker -MountPoint 'C:' -Confirm:$false`; no selector enters argv, environment or public output. If the two pre-samples already show Protection On with all invariants stable, the Operator does not invoke the mutation. In either path, it keeps the mutation active until a later fresh two-sample `bitlocker-on` readback proves FullyEncrypted, Unlocked, 100% and Protection On. A committed attempt is never executed again; selector/volume mismatch, mixed or unknown readback, process uncertainty and commit-before-throw close fail-safe rather than retrying or inventing a substitute mutation. This source contract and its fake-process tests do not authorize or prove an actual BitLocker change; the real command remains `NOT_EXECUTED` until the exact grouped Owner approval is active.
9. After the required `bitlocker-on` readback is authenticated, let the production Operator freshly replay the journal and select `RecordFinalRestoration` only when every active mutation, pending rollback attempt, required security readback and rollback-evidence failure is closed. The final-restoration port first reuses the fixed security port to collect a new two-sample `bitlocker-on` readback and requires the manifest security baseline, same-boot transition, exact system-volume digest and final residue. It then opens a separate fresh pin-bound session, retains the approved source-pin pair, and runs exactly one original-key `snapshot-digest` before sample, one keyless ordinary-audio smoke, one original-key `snapshot-digest` after sample and one keyless observer. This yields two stable elevated readiness samples and two stable `snapshot-digest` samples. The two snapshots must be canonically identical and match the manifest default digest, identical full inventory digest and identical flow/state count vector; the ordinary evidence and its canonical hash must validate from those same snapshots. Only that complete `WVAC_PROTECTED_FINAL_RESTORATION_V2` payload is appended. An append exception is accepted only when a fresh authenticated replay proves the exact final-restoration postcondition; unavailable or invalid collection writes no final record and performs no same-process retry.
10. Verify canonical package hashes and Git cleanliness. Ensure neither key-transport environment name remains in the supervising process or any later child, close every key-pipe handle, and zeroize every plaintext privacy-key copy after its write/read ownership completes. If any target cleanup, selector or security read-back remains unresolved, do not delete the protected journal, endpoint selector, helper key, privacy-key envelope or private run directory: they are the only durable recovery evidence and `restoration_required` signal. Retain that Owner+SYSTEM protected run for explicit incident handoff; if a separate privacy decision requires deleting only `assets\digest-key.dpapi`, the run remains permanently `NOT_PROVEN` and the journal/selector/run directory still remain. On a rollback-abort lifecycle, the production Operator now freshly replays the journal after `final-restoration`, requires the dispatcher to select `Seal`, and appends only the protected abort seal. A seal exception is accepted only when another fresh authenticated replay proves the exact sealed-abort postcondition; it is never retried in the same process. Delete both exact DPAPI envelopes and the exact private run directory only after every restoration obligation is resolved, `final-restoration` has been appended, `seal` has been read back as valid, and all needed receipt evidence has been captured.

Before any overall proof result, require an exact receipt index with orders 1-18, the fixed stage/mode/case/seconds matrix, 18 unique verify receipt hashes, 18 unique observer receipt hashes, every exit/final result PASS, and one identical reviewed run/source/package/tool/default-baseline binding. A missing, duplicate, reordered, shortened, retried or cross-run receipt makes the audio proof `NOT_PROVEN` even when restoration succeeds.

`evaluateFinalRestoration` may report `PASS` only for internally consistent supplied values. The operator must separately prove that the values came from the two independent final processes and the same reviewed run; a phase label or caller assertion is not historical evidence. Restoration PASS and audio-trial PASS are independent requirements and neither may substitute for the other.

## Abort boundaries

Start fixed-scope rollback immediately on any of these conditions:

- privileged read-back is null, incomplete, unstable or drifts;
- pending reboot remains or a new pending operation appears;
- either fresh preflight sample no longer reproduces the completed Protection On / `pendingReboot=false` baseline;
- recovery-password protector or Owner access to recovery material is not proved;
- source/package/tool pin or per-boot identity rebinding fails;
- Secure Boot, BitLocker, TESTSIGNING, `nointegritychecks`, HVCI or KMCI differs from the expected phase;
- certificate, signed package, target device or published OEM INF selector is missing, ambiguous or differs from its exact receipt;
- endpoint publication, identity, state or attestation fails, or target device/package delta is not exactly +1/+1;
- default render/capture digest changes, ordinary-audio smoke fails, or unrelated audio endpoint churn occurs;
- install requests an unexpected reboot or affects an ordinary device;
- the exact four roles are incomplete, the first real-audio gate fails, or any probe/verify check fails;
- the observer final summary/exit is not PASS;
- child-process creation/containment/cancellation cannot be proved closed, receipt/evidence binding fails, or exact rollback capability is no longer a hard PASS;
- any trial is missing, out of order, shortened, retried, lacks real monotonic duration, reuses an observer/run-set/receipt digest, or does not bind the same reviewed run/source/pins/default baseline;
- any rollback selector or restoration read-back is ambiguous. Selector ambiguity blocks that exact cleanup and final `PASS`, but rollback still proceeds through every safe known-baseline security inverse.
- any in-process `ReceiptOperatorFacade` append or atomic record commit fails, including a storage failure before `append-intent` can be created. Treat the external run as rollback-only and do not retry that append, regardless of a later authenticated replay.

Record only the first clear hard-failure boundary. Stop every not-yet-started trial immediately and enter rollback; do not run the remainder of the 18-trial matrix merely to collect more failures. After the single exact install, missing or incorrect endpoints produce only privacy-safe diagnostic summaries followed by rollback. Source edits and a second install are deliberately outside this run.

## Primary references

- Microsoft Learn: PnPUtil add/delete/remove syntax — <https://learn.microsoft.com/en-us/windows-hardware/drivers/devtest/pnputil-command-syntax>
- Microsoft Learn: DevGen test-device syntax and limitations — <https://learn.microsoft.com/en-us/windows-hardware/drivers/devtest/devgen-command-syntax>
- Microsoft Learn: enabling test-signed drivers and HVCI requirement — <https://learn.microsoft.com/en-us/windows-hardware/drivers/install/the-testsigning-boot-configuration-option>
- Microsoft Learn: Resume-BitLocker command and semantics — <https://learn.microsoft.com/en-us/powershell/module/bitlocker/resume-bitlocker>
- Microsoft Learn: suspend/resume BitLocker for non-Microsoft boot changes — <https://learn.microsoft.com/en-us/troubleshoot/windows-client/windows-security/suspend-bitlocker-protection-non-microsoft-updates>
- Microsoft Learn: install test certificates in Root/TrustedPublisher — <https://learn.microsoft.com/en-us/windows-hardware/drivers/install/using-certmgr-to-install-test-certificates-on-a-test-computer>
- Microsoft Learn: Inf2Cat syntax and package membership — <https://learn.microsoft.com/en-us/windows-hardware/drivers/devtest/inf2cat>
