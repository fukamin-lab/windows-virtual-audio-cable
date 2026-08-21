# x64 fresh proof runbook

## Status and authority

This document is a manual, one-run restoration plan. It is not an installer, it does not authorize any action, and Phase 0 must not be executed until the pre-approval gate returns `OWNER_APPROVAL_REQUIRED` and the Owner both approves the complete scope and explicitly confirms access to usable recovery material in the same response. That grouped approval includes the preliminary reboot and only conditionally includes later operations: approval alone never permits Phase 1 or any later mutation.

As of 2026-08-21 the gate is `BLOCKED`:

- the current Codex process is not elevated, so Secure Boot, BitLocker and current-loader BCD read-back is incomplete;
- the current machine has one classified non-WVAC pending rename operation and `pendingReboot=true`;
- a recovery-password protector has not been proved in the elevated window, and the Owner has not yet confirmed access to usable recovery material in the grouped response;
- `tools/Get-WvacV1Readiness.ps1` intentionally returns `installReadinessAsserted=false`.

The pending operation was locally classified without publishing its path: it is a stale Microsoft Edge Update old-version delete, its source is already absent, and it does not mention a WVAC or ChappyJoin path. A preliminary reboot would still apply an external queued effect and therefore belongs to the grouped Owner approval. Once every other pre-approval check passes, this classified `pendingReboot=true` state does not deadlock the approval request: the gate returns `OWNER_APPROVAL_REQUIRED` for the reboot plus contingent scope. No driver, certificate, boot-policy, firmware or audio mutation may begin before that reboot is complete and two new elevated readiness samples prove `pendingReboot=false` and every post-reboot technical gate remains satisfied.

`src/reference/x64-proof-plan.mjs` fixes the manual scope and can only return `BLOCKED` or `OWNER_APPROVAL_REQUIRED`. Once the technical checks pass, missing Owner recovery-access confirmation does not block issuing the request; it adds an explicit reason requiring that confirmation in the same response and forbidding Phase 0 without it. The module has no command, file, approval-recording or mutation surface. `src/reference/x64-run-lifecycle.mjs` only checks supplied values for internal consistency; its `PASS` is not historical or operational proof.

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

The exact committed source commit/tree, readiness script, ChappyJoin default observer, built live harness and `%SystemRoot%\System32\pnputil.exe` hashes must be captured after the final clean build. A Windows update or source change invalidates those captured pins and requires a new read-only review; it does not authorize a substitute tool.

## Closed approval scope

The same grouped Owner response must do two things: explicitly confirm access to usable recovery material, without printing or recording it, and approve all contingent operations below. A response that approves mutations but omits that access confirmation authorizes nothing, including Phase 0.

The one grouped approval must name all of the following contingent operations:

1. One preliminary reboot to apply the classified Edge Update pending operation, followed by read-only revalidation. Every later approved operation is conditional on two stable post-reboot elevated samples proving `pendingReboot=false` and all technical gates satisfied.
2. Creation and final removal of one fresh private run directory, one DPAPI-protected 32-byte HMAC key envelope, and one signed copy of the three pinned package files.
3. Creation and final removal of one fresh non-exportable RSA-3072 code-signing certificate/private key. Its exact public certificate may appear only in LocalMachine `My`, `Root` and `TrustedPublisher`.
4. If the elevated baseline is BitLocker Protection On, `Suspend-BitLocker -MountPoint "C:" -RebootCount 0` immediately before boot-policy/firmware changes and explicit `Resume-BitLocker -MountPoint "C:"` only after exact restoration. Decryption, protector creation/removal and recovery-key display are out of scope.
5. From the required Secure Boot On baseline, one physical On-to-Off change for the test and one Off-to-On restoration. Secure Boot Off or unknown at baseline is technically `BLOCKED` and cannot proceed to an approval request for this proof.
6. Change only the current loader TESTSIGNING element to On and restore its exact baseline presence/value. Each required reboot is included. `nointegritychecks`, HVCI and KMCI are invariants, not mutation targets.
7. Create exactly one ROOT device with the fixed hardware ID, add/install exactly one run-owned driver package, then remove only the captured device instance and delete only the captured published OEM INF.
8. Run the existing privacy-safe probes and bounded shared/exclusive real-audio tests. Never change default audio, ordinary device state, volume or mute.

Approval does not include a second device-create/install attempt, another certificate/package/tool, INF/GUID/node/registry edits, wildcard or force cleanup, manual service/file/registry residue deletion, Driver Verifier, HLK, default-audio restoration, HVCI/KMCI changes, or `nointegritychecks` changes. Any such need is a new hypothesis and a new Owner boundary.

## Preconditions before requesting approval

All checks are read-only. A nullable/unknown value is failure, not Off or zero.

1. Git is clean at a reviewed commit/tree; `origin` is the exact private canonical repository; the package and all tool pins match.
2. An elevated Windows PowerShell 5.1 process executes the same hash-pinned `tools/Get-WvacV1Readiness.ps1` twice in separate child processes. Both one-line JSON results are byte/field stable and have `administrator=true`, `mutatesSystem=false`, and all Secure Boot, BitLocker, BCD, HVCI/KMCI, runtime Code Integrity, pending-reboot and target-residue read-success fields true.
3. The protected baseline is exact: Secure Boot On; TESTSIGNING absent or explicit Off and runtime disabled; `nointegritychecks` absent; HVCI configured/running; KMCI enabled/strict/not audit; C: FullyEncrypted, Unlocked, 100%, Protection On. Secure Boot Off or unknown is failure for this proof, not an alternative baseline.
4. At least one RecoveryPassword protector exists. This technical read-back remains mandatory before requesting approval.
5. The approval request asks the Owner to explicitly confirm access to usable recovery material in the same grouped response, without printing, copying to the repository, or recording the protector ID/key in public evidence. `recoveryMaterialAccessConfirmed=false` may reach `OWNER_APPROVAL_REQUIRED` so the question can be asked, but an omitted or ambiguous confirmation forbids Phase 0 and every later operation.
6. Device, driver package, service, service key, DriverStore folder and fixed legacy binary target residue are all read successfully and zero/absent. The fixed legacy certificate-family scan succeeds and returns zero entries/public certificates/private keys. That family scan is not a deletion selector and does not prove unrelated certificates absent.
7. With one fresh 32-byte secret held outside stdout/logs, two separate `snapshot-digest` processes return identical default digest, full audio-inventory digest and Render/Capture x Active/Disabled/NotPresent/Unplugged count vectors. Two `probe` processes also return stable visibility; target absence is the expected pre-install result.
8. The default-endpoint observer passes a 1.5-second live preflight, including process exit matching its final summary. Its READY receipt is point-in-time only; final summary remains authoritative.
9. The pure self-test and all source/native tests pass. Failed or retried checks remain part of the run record.
10. If `pendingReboot=true`, the operation is exactly classified as the non-WVAC Edge Update operation above and the requested grouped scope includes Phase 0. This state may reach `OWNER_APPROVAL_REQUIRED`, but `pendingReboot=false` remains an absolute post-reboot precondition for Phase 1 and every later mutation.

The current known state fails items 2, 3 and 4, so no approval request or mutation is ready yet. Item 5 is intentionally resolved by the Owner in the eventual grouped response, not by a separate preliminary approval. The classified pending reboot makes approved Phase 0 mandatory; it is not by itself a reason to request that the Owner approve Phase 0 separately from the contingent remainder.

## Fresh identities and private receipts

After approval, generate one lowercase UUID v4 `RunId` in the exact form `xxxxxxxx-xxxx-4xxx-[89ab]xxx-xxxxxxxxxxxx`. Reject uppercase, non-v4 or otherwise non-canonical values before creating any run asset. It defines only planned identities:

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

## Execution phases after approval

### Phase 0: clear the classified pending operation

Before rebooting, require one unambiguous grouped Owner response that both approves the full contingent scope and explicitly confirms access to usable recovery material. Without both statements Phase 0 is forbidden. Then perform the single approved preliminary reboot before creating signing assets or changing security state. After boot, run the same elevated readiness script twice. Continue only if both samples are stable, all privileged fields are known, target residue is zero, Secure Boot is On, the rest of the security baseline is protected, and `pendingReboot=false`. Otherwise stop without starting the WVAC mutation sequence; the grouped approval does not waive or replace this post-reboot gate.

### Phase 1: create the fresh run and baselines

Create a private run directory outside the repository under `%LOCALAPPDATA%\WvacTest\manual\<RunId>`. Resolve the absolute parent/child paths first, reject reparse points, restrict access to the current Owner and SYSTEM, and never use a broad path, wildcard or unresolved environment variable as a deletion target.

Generate a cryptographically random 32-byte HMAC key and persist only a CurrentUser-DPAPI-protected envelope in that exact run directory. Pass the decrypted key to the existing harness only through the process environment variable `WVAC_DEFAULT_DIGEST_KEY`; clear that variable and zero the decoded byte array after each use. Keep the envelope until the final post-reboot digest comparison, then delete only the verified run directory.

Capture two stable pre-install `snapshot-digest` results and two stable `probe` visibility results. Run the existing ChappyJoin observer preflight:

```powershell
npm run check:windows:default-observer -- --duration-ms 1500 --heartbeat-ms 250 --emit-ready
```

The default observer runs from the ChappyJoin project root. The live harness commands run from this WVAC project root.

### Phase 2: prepare and verify one signed run copy

Copy only the pinned canonical INF/SYS/CAT into `<RunDir>\package` and verify the source and copy hashes before any signing. Never sign or modify the canonical package.

Create one two-day, non-exportable RSA-3072 SHA-256 certificate in LocalMachine `My` with only DigitalSignature key usage, code-signing EKU `1.3.6.1.5.5.7.3.3`, Microsoft Software Key Storage Provider and the exact fresh subject/friendly name. Export only its public DER and import that exact DER into LocalMachine `Root` and `TrustedPublisher`. Require one matching thumbprint/DER in each of `My`, `Root` and `TrustedPublisher`, and a private key only in `My`.

Sign the run-copy SYS, remove only the run-copy CAT, regenerate it with the pinned Inf2Cat using `/os:10_25H2_X64 /uselocaltime`, and sign the new CAT. Verify the SYS and CAT signatures, signer thumbprint, and both SYS and INF membership in the CAT. Re-read all three canonical package hashes to prove the source was unchanged.

If any step fails, remove only the captured fresh certificate/key/store copies and exact run copy, prove the certificate-family counts and canonical hashes returned to baseline, and stop. Do not enter the security phase.

### Phase 3: enter and verify the test-signing window

When the baseline has BitLocker Protection On, suspend only C: with `RebootCount 0` immediately before the first boot-policy/firmware change. Confirm Protection Off without decrypting the volume or changing protectors. Protection remains suspended until explicit final resume.

From the required Secure Boot On baseline, the Owner physically disables it and reboots. Read back Secure Boot Off, BitLocker suspended, TESTSIGNING still at baseline, `nointegritychecks` absent, and HVCI/KMCI still enforced.

Set only the current loader TESTSIGNING element:

```text
bcdedit /set {current} testsigning on
```

Reboot once. Continue only after two stable elevated samples prove runtime TESTSIGNING enabled, Secure Boot at the approved temporary value, BitLocker still suspended, `nointegritychecks` absent, HVCI configured/running and KMCI enabled/strict/not audit. Any null or drift starts restoration; it never authorizes an HVCI or integrity-policy change.

### Phase 4: one install and bounded audio proof

Start the ChappyJoin default observer before device creation and wait for its opt-in READY receipt. Use `--duration-ms 1800000 --heartbeat-ms 250 --emit-ready`; READY is not final PASS. Capture two stable pre-install privacy-safe snapshots in this same boot/device window.

Create exactly one ROOT test device:

```text
devgen /add /bus ROOT /instanceid WVAC_<RunId-without-hyphens> /hardwareid Root\FukaminVirtualAudioCable
```

Require exactly one new device matching the fixed hardware ID and planned leaf, then privately capture its exact device instance ID. Add/install exactly one run-owned package:

```text
pnputil /add-driver <RunDir>\package\VirtualAudioCable.inf /install
```

Require exactly one matching package delta, privately capture its exact published `oem#.inf`, and verify provider `Fukamin Lab`, original name `VirtualAudioCable.inf`, installed INF hash, service `wvac`, DriverStore binary hash and one target device. An unexpected reboot request, count other than +1/+1, ambiguous selector, ordinary-device error, default digest change or HVCI/KMCI drift immediately starts rollback.

Run `snapshot-digest` twice and `probe` twice. The two post-install count vectors must be stable, the surrounding device window must have no unrelated audio churn, and `probe` must return the exact four unique Active roles with the expected flow, 48 kHz/16-bit/stereo support, unmuted state and volume at least 99%.

If the four-role contract is absent, different, Disabled, NotPresent, Unplugged or ambiguous, retain only the privacy-safe snapshot/probe summaries and roll back. Do not run real audio and do not create/install again.

Only after the exact four-role gate passes, run the existing analyzer:

```powershell
dotnet run --project tests/live/Wvac.LiveAudio/Wvac.LiveAudio.csproj -c Release --no-build -- selftest
dotnet run --project tests/live/Wvac.LiveAudio/Wvac.LiveAudio.csproj -c Release --no-build -- verify --mode shared --case all --seconds 10
dotnet run --project tests/live/Wvac.LiveAudio/Wvac.LiveAudio.csproj -c Release --no-build -- verify --mode exclusive --case all --seconds 300
```

Both modes run Cable A, Cable B and simultaneous cases. Success requires exact exclusive PCM; shared correlation/window correlation at least 0.999, SNR/window SNR at least 60 dB and gain 0.995-1.005; lag drift at most two frames; opposite-cable peak at most 1 and RMS at most -100 dBFS; simultaneous cross-signal coefficient at most 0.0001; at least 0.6 seconds of quiet tail with no amplification; and unchanged defaults. Any nonzero exit stops testing and starts rollback.

Before security reboot, wait for the default observer to finish and require its final summary and process exit to agree on PASS. READY alone is insufficient.

### Phase 5: rollback in fixed reverse scope

Rollback runs after success or failure. It never broadens selectors. Target-asset cleanup and security restoration are independent obligations: failure, a reboot requirement, residue or selector ambiguity in device/package/certificate cleanup must not prevent best-effort execution of every captured TESTSIGNING, Secure Boot and BitLocker inverse.

1. Remove only the privately captured exact device instance:

   ```text
   pnputil /remove-device <exact-created-device-instance-id>
   ```

2. After that device is absent, delete only the privately captured published INF, without `/uninstall`, `/force` or `/reboot`:

   ```text
   pnputil /delete-driver <exact-captured-oem-inf>
   ```

3. Prove target device/package/service/service-key/DriverStore-folder/legacy-binary residue is zero. If an exact removal reports a reboot requirement, residue remains, or its actual selector is ambiguous, record the unresolved state and preserve every known selector. Do not use manual service/registry/file cleanup, guess a selector or introduce a new cleanup hypothesis. Skip only the unsafe or unavailable exact target cleanup and continue immediately with the remaining fixed rollback, including all security inverses.
4. Before the final digest comparison, remove the fresh public certificate from `TrustedPublisher` and `Root` only after thumbprint and DER hash both match the receipt. Remove the exact `My` certificate with its private key only after the same identity checks. Do not act on family-name matches alone. If certificate identity is ambiguous, record and retain it rather than guessing, then continue security restoration; final restoration cannot pass with that unresolved delta.
5. Before the final digest comparison, delete only the exact signed package subtree. Retain the protected digest-key envelope and run directory until after that comparison.
6. Regardless of the outcome of steps 1-5, make the best-effort exact TESTSIGNING restoration attempt from the captured baseline:
   - baseline element absent: `bcdedit /deletevalue {current} testsigning`;
   - baseline element present and explicit Off: `bcdedit /set {current} testsigning off`.
7. Reboot and make the approved physical best-effort restoration of Secure Boot to the required On baseline during this restoration reboot, even when target-asset cleanup is incomplete.
8. Continue the captured BitLocker restoration path even when target-asset cleanup is incomplete. Before resuming protection, verify TESTSIGNING exact baseline and runtime disabled, `nointegritychecks` absent, Secure Boot On, HVCI configured/running and KMCI enabled/strict/not audit. Then run `Resume-BitLocker -MountPoint "C:"` and verify C: returned to FullyEncrypted, Unlocked, 100%, Protection On. If a security inverse or its prerequisite read-back fails, record restoration as incomplete, do not invent a substitute mutation, and continue every other independent known-baseline restoration and read-back that is still safe.
9. Take two stable elevated readiness samples and two stable `snapshot-digest` samples using the original HMAC key. Require zero target residue, zero fresh certificate/private-key/store-copy delta, exact security baseline, `pendingReboot=false`, identical default digest, identical full inventory digest and identical flow/state count vector.
10. Verify ordinary audio smoke behavior, canonical package hashes and Git cleanliness. Only after the final digest comparison, delete the exact DPAPI envelope and private run directory; unresolved restoration evidence makes the proof fail even though privacy-key cleanup must still be completed.

`evaluateFinalRestoration` may report `PASS` only for internally consistent supplied values. The operator must separately prove that the values came from the two independent final processes and the same reviewed run; a phase label or caller assertion is not historical evidence.

## Abort boundaries

Start fixed-scope rollback immediately on any of these conditions:

- privileged read-back is null, incomplete, unstable or drifts;
- pending reboot remains or a new pending operation appears;
- recovery-password protector or Owner access to recovery material is not proved;
- source/package/tool hash or signature mismatch;
- Secure Boot, BitLocker, TESTSIGNING, `nointegritychecks`, HVCI or KMCI differs from the expected phase;
- target device/package delta is not exactly +1/+1;
- default digest changes or unrelated audio endpoint churn occurs;
- install requests an unexpected reboot or affects an ordinary device;
- actual device, published INF or certificate selector is ambiguous;
- the exact four roles are incomplete or any probe/verify check fails;
- the observer final summary/exit is not PASS;
- any rollback selector or restoration read-back is ambiguous. Selector ambiguity blocks that exact cleanup and final `PASS`, but rollback still proceeds through every safe known-baseline security inverse.

After the single exact install, missing or incorrect endpoints produce only privacy-safe diagnostic summaries followed by rollback. Source edits and a second install are deliberately outside this run.

## Primary references

- Microsoft Learn: PnPUtil add/delete/remove syntax — <https://learn.microsoft.com/en-us/windows-hardware/drivers/devtest/pnputil-command-syntax>
- Microsoft Learn: DevGen test-device syntax and limitations — <https://learn.microsoft.com/en-us/windows-hardware/drivers/devtest/devgen-command-syntax>
- Microsoft Learn: enabling test-signed drivers and HVCI requirement — <https://learn.microsoft.com/en-us/windows-hardware/drivers/install/the-testsigning-boot-configuration-option>
- Microsoft Learn: suspend/resume BitLocker for non-Microsoft boot changes — <https://learn.microsoft.com/en-us/troubleshoot/windows-client/windows-security/suspend-bitlocker-protection-non-microsoft-updates>
- Microsoft Learn: install test certificates in Root/TrustedPublisher — <https://learn.microsoft.com/en-us/windows-hardware/drivers/install/using-certmgr-to-install-test-certificates-on-a-test-computer>
- Microsoft Learn: Inf2Cat syntax and package membership — <https://learn.microsoft.com/en-us/windows-hardware/drivers/devtest/inf2cat>
