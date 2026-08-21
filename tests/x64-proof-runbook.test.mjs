import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import test from "node:test";

const runbook = await readFile(
  new URL("../X64_FRESH_PROOF_RUNBOOK.md", import.meta.url),
  "utf8",
);

test("x64 runbook is explicitly non-authorizing and preserves the historical blocked checkpoint", () => {
  assert.match(runbook, /does not authorize any action/u);
  assert.match(runbook, /As of 2026-08-21 the overall proof gate is `BLOCKED`/u);
  assert.match(runbook, /two separate elevated Windows PowerShell 5\.1 samples are field-stable/iu);
  assert.match(runbook, /FullyEncrypted, Unlocked and 100%, but BitLocker Protection is Off/u);
  assert.match(runbook, /one RecoveryPassword protector is present/u);
  assert.doesNotMatch(runbook, /current Codex process is not elevated/u);
  assert.doesNotMatch(runbook, /recovery-password protector has not been proved/u);
  assert.match(runbook, /manualSigningPrechecksPass=false/u);
  assert.match(runbook, /installReadinessAsserted=false/u);
  assert.match(runbook, /OWNER_APPROVAL_REQUIRED/u);
  assert.match(runbook, /one grouped approval/u);
  assert.match(runbook, /preliminary reboot.*Edge Update/isu);
  assert.match(runbook, /Protection Off also does not create an approval deadlock/isu);
  assert.match(runbook, /grouped approval.*protection prerequisite.*only conditionally includes later operations/isu);
  assert.match(runbook, /pendingReboot=false.*absolute post-reboot precondition/isu);
  assert.match(
    runbook,
    /Owner both approves the complete scope and explicitly confirms access to usable recovery material in the same response/isu,
  );
  assert.match(
    runbook,
    /recoveryMaterialAccessConfirmed=false.*may reach `OWNER_APPROVAL_REQUIRED`.*omitted or ambiguous confirmation forbids Phase 0/isu,
  );
  assert.match(
    runbook,
    /Without both statements, run nothing/isu,
  );
});

test("runbook derives an exact path-free verified pin set before approval and rechecks it", () => {
  assert.match(
    runbook,
    /\[Environment\]::SystemDirectory.*WindowsPowerShell\\v1\.0\\powershell\.exe/isu,
  );
  assert.match(runbook, /\$fixedWindowsPowerShell.*Get-WvacX64ProofPins\.ps1/isu);
  assert.match(runbook, /live `ls-remote` read-back/iu);
  assert.match(runbook, /local HEAD, `origin\/main` and the private canonical live remote equal/iu);
  assert.match(runbook, /eight tool pins.*domain-separated bounded execution-closure digests/isu);
  assert.match(runbook, /DevGen, Inf2Cat, SignTool and PnPUtil are direct file SHA-256/u);
  assert.match(runbook, /Node -> Windows PowerShell -> C# source chain/iu);
  assert.match(runbook, /complete selected Microsoft\.NETCore\.App directory/u);
  assert.match(runbook, /PDB files are required.*excluded from the execution-closure digests/isu);
  assert.match(runbook, /only the verified pin set is emitted.*neither contains an absolute path, RunId, selector or authority/isu);
  assert.match(runbook, /neither is written to Git or the production receipt root/iu);
  assert.match(runbook, /-ExpectedPinSetSha256 <approved-pin-set-sha256>/u);
  assert.match(runbook, /Any mismatch returns nonzero and stops before RunId/iu);
  assert.match(runbook, /rejects every nonempty process-local `NODE_\*` or \.NET host override/iu);
  assert.match(runbook, /executing host is the fixed x64 Windows PowerShell 5\.1 binary/iu);
  assert.match(runbook, /fixed Program Files \.NET root matches every registered x64 install root/iu);
  assert.match(runbook, /all `NODE_\*` values removed.*self-checks its executing Node hash\/version\/architecture/isu);
  assert.match(runbook, /fixed Program Files locations.*`\[Environment\]::SystemDirectory`/isu);
  assert.match(runbook, /repeats both complete repository captures.*byte-equivalent to the opening capture/isu);
  assert.match(runbook, /fresh Owner Windows PowerShell process.*Node and \.NET override variables are absent/iu);
  assert.match(runbook, /Setting `DOTNET_ROOT_X64` is process-local only/iu);
  assert.match(runbook, /do not set a machine\/user environment value.*roll-forward\/additional-deps\/shared-store override/isu);
  assert.match(runbook, /never accepts a caller-supplied `sourceAndToolPinsMatch` boolean/u);
  assert.match(runbook, /requires two byte-stable pin-set capture samples/iu);
  assert.match(runbook, /exact-binds the independent-review evidence.*`pinSetSha256`/iu);
  assert.match(runbook, /independently reviewed closure policy\/output/iu);
});

test("BitLocker protection is restored and proved before the single preliminary reboot", () => {
  const resume = runbook.indexOf("Resume-BitLocker -MountPoint \"C:\"");
  const protectionReadback = runbook.indexOf("two stable elevated read-backs proving Protection On");
  const preliminaryReboot = runbook.indexOf("One preliminary reboot");
  const createRunDirectory = runbook.indexOf("Creation and final removal of one fresh private run directory");
  assert.ok(resume >= 0 && protectionReadback > resume);
  assert.ok(preliminaryReboot > protectionReadback);
  assert.ok(createRunDirectory > preliminaryReboot);
  assert.match(runbook, /first and only permitted mutation is `Resume-BitLocker/iu);
  assert.match(runbook, /Do not reboot and do not create a RunId.*first/isu);
  assert.match(runbook, /Protection Off is not the rollback baseline/u);
  assert.match(runbook, /If pending reboot remains, do not reboot a second time/u);
  assert.match(runbook, /Only when every gate passes may execution proceed to Phase 1/u);
  assert.match(runbook, /all stop and final paths preserve or restore On/u);
  assert.match(
    runbook,
    /pre-approval gate.*neither accepts nor creates a plan or RunId.*Only after the grouped approval.*preliminary reboot.*Phase 1 generate one lowercase UUID v4/isu,
  );
  assert.match(runbook, /createFreshProofPlanFromPinSet.*approved pre-approval `pinSetSha256`/isu);
  assert.match(
    runbook,
    /per-boot invariant.*preliminary, Secure-Boot-off, TESTSIGNING-on and restoration reboots/isu,
  );
  assert.match(runbook, /No path or process-local binding survives a reboot by assumption/iu);
  assert.match(runbook, /mismatch.*never suppresses best-effort execution.*security inverses/isu);
});

test("x64 runbook fixes the exact target, hashes, one attempt, and audio gate", () => {
  for (const value of [
    "Root\\FukaminVirtualAudioCable",
    "Fukamin Lab",
    "VirtualAudioCable.inf",
    "wvac",
    "Virtual Cable A Playback",
    "Virtual Cable A Recording",
    "Virtual Cable B Playback",
    "Virtual Cable B Recording",
    "9A24C625-D5C9-4D10-83F4-E2DE3D551A92",
    "1C29D82B-B067-43FF-ABFB-21F5F3C82EBC",
    "7624F483-F403-4CD4-AE56-BEFA5A93DB62",
    "9086BBBA-6548-4F17-8330-C823FFF00A16",
    "PKEY_AudioDevice_NeverSetAsDefaultEndpoint=0x307",
    "731F25E1E30EE649307CB47BB9D0F2051C2CB8A14A35F62BBDBDF377C65D954F",
    "EE8CEA668F2B76CE5417739C1EB664F6ECFA26A926AA161E946306BE71C22B2F",
    "EAF3CD955B8275F79967E05D7704A876877C7B50EDDA8849F4FC1B3D2825AA5C",
    "AD37B38853566B750BF4B6CB21EEFE771E567E6CDB9C7A79C716A0E64BD23170",
    "B594728D38B271979367ABC8060A971B8E42422738009BE126710B1F5DD0FCBC",
    "010B6A17FD7803E3FC74AF1F2E89BBD2BD225AAB5F3368F4ED7D7EA4A09EB287",
  ]) {
    assert.match(runbook, new RegExp(value.replaceAll("\\", "\\\\"), "u"));
  }
  assert.match(runbook, /exactly one ROOT test device/u);
  assert.match(runbook, /add\/install exactly one run-owned driver package/u);
  assert.match(runbook, /do not create\/install again/u);
  assert.match(runbook, /at least 60 dB/u);
  assert.match(runbook, /at least 0\.6 seconds/u);
});

test("runbook fixes stdin-only endpoint attestation and its private receipt boundary", () => {
  assert.match(runbook, /exactly four string fields.*WVAC_ENDPOINT_ATTESTATION_SELECTOR_V1/isu);
  for (const field of ["runId", "deviceInstanceId", "publishedInf"]) {
    assert.match(runbook, new RegExp(`\\b${field}\\b`, "u"));
  }
  assert.match(runbook, /maximum-2-KiB stdin stream/iu);
  assert.match(runbook, /never through argv, an additional environment variable, stdout or a repository file/iu);
  assert.match(runbook, /diagnostic_probe_pass/u);
  assert.match(runbook, /diagnostic_verify_pass/u);
  assert.match(runbook, /probe-attested --selector-stdin/u);
  assert.match(runbook, /DriverInfPath == publishedInf.*does not prove installed package bytes/isu);
  assert.match(runbook, /Name GUID literals are not runtime-readable/iu);
  assert.match(runbook, /Name-GUID association is therefore indirect only.*compiled reference\/flow\/connected-subtype\/friendly-name contract/isu);
  assert.match(runbook, /attestor alone cannot prove a Name GUID literal/iu);
  assert.match(runbook, /protected private install receipt.*reviewed source commit\/tree.*exact INF\/SYS\/CAT and installed-INF hashes/isu);
  assert.match(runbook, /two HMAC values to be byte-exact identical.*post-install attestation baseline/isu);
  assert.match(runbook, /every one of the 18 verify processes.*byte-exact identical.*two-probe post-install baseline HMAC/isu);
  assert.match(runbook, /even if that individual process reported `attested=true`.*do not retry/isu);
  assert.match(runbook, /WVAC_PROTECTED_ROLLBACK_SELECTOR_V1.*manifestSha256.*sourceAndPackageBindingSha256/isu);
  assert.match(runbook, /exact per-forward shape.*certificate.*signed INF\/SYS\/CAT.*BitLocker.*Secure Boot.*TESTSIGNING.*root device.*published-INF/isu);
  assert.match(runbook, /post-install probe envelope stores the complete fixed snapshot and attestation public JSON plus both process exits/iu);
  assert.match(runbook, /internal `FAIL`.*cannot be hidden by an outer `pass=true`/isu);
  assert.match(runbook, /canonical journal-record read\/write limit is 260 KiB/iu);
  assert.match(runbook, /complete successful lifecycle uses at most 168 records.*hard 256-record limit/isu);
  assert.match(runbook, /General requests retain this small hash-only closure even near the stdin limit/iu);
  assert.match(runbook, /`mutation-complete` intent additionally exact-binds the complete private request and rollback selector/iu);
  assert.match(runbook, /immediately following permanent `append-commit`.*intent full-record SHA-256.*complete payload/isu);
  assert.match(runbook, /terminal full `mutation-complete` intent.*strictly revalidated.*recover only its exact selector.*always becomes a `receipt-failure` abort/isu);
  assert.match(runbook, /commit `\.tmp` tail.*journal-invalid.*never promotes, deletes or repairs/isu);
  assert.match(runbook, /failure before the intent temporary file can be created.*prior chain unchanged/isu);
  assert.match(runbook, /any helper append failure is an external rollback-only boundary.*never retry/isu);
  assert.match(runbook, /64-hex copy through `WVAC_DEFAULT_DIGEST_KEY`/u);
  assert.match(runbook, /every later boot.*encoded as a 64-hex copy/isu);
  assert.doesNotMatch(runbook, /Base64 copy through `WVAC_DEFAULT_DIGEST_KEY`/u);
});

test("runbook fixes all 18 case-specific real trials in short to 5m to 30m order", () => {
  const verifyCommands = [...runbook.matchAll(
    /^Get-Content -Raw -LiteralPath \$selectorPath \| & \$liveHarness verify --selector-stdin --mode (shared|exclusive) --case (a|b|simultaneous) --seconds (10|300|1800)$/gmu,
  )].map((match) => [match[1], match[2], Number(match[3])]);
  assert.deepEqual(verifyCommands, [
    ["shared", "a", 10],
    ["shared", "b", 10],
    ["shared", "simultaneous", 10],
    ["exclusive", "a", 10],
    ["exclusive", "b", 10],
    ["exclusive", "simultaneous", 10],
    ["shared", "a", 300],
    ["shared", "b", 300],
    ["shared", "simultaneous", 300],
    ["exclusive", "a", 300],
    ["exclusive", "b", 300],
    ["exclusive", "simultaneous", 300],
    ["shared", "a", 1_800],
    ["shared", "b", 1_800],
    ["shared", "simultaneous", 1_800],
    ["exclusive", "a", 1_800],
    ["exclusive", "b", 1_800],
    ["exclusive", "simultaneous", 1_800],
  ]);
  assert.doesNotMatch(runbook, /^(?:Get-Content[^\n]*\|\s*)?dotnet run\b/gmu);
  assert.doesNotMatch(runbook, /^npm run\b/gmu);
  assert.equal((runbook.match(/^Get-Content[^\n]*verify --selector-stdin/gmu) ?? []).length, 18);
  assert.match(runbook, /`--case all` is rejected/u);
  assert.match(runbook, /short.*10 seconds.*five-minute.*300 seconds.*thirty-minute.*1,800 seconds/isu);
  assert.match(runbook, /six five-minute payloads total 1,800 seconds \(30 minutes\)/u);
  assert.match(runbook, /six thirty-minute payloads total 10,800 seconds \(3 hours\)/u);
  assert.match(runbook, /five-minute stage occupies at least 36 minutes/iu);
  assert.match(runbook, /thirty-minute stage occupies at least 3 hours 30 minutes/iu);
  assert.match(runbook, /60,000.*360,000.*2,100,000/isu);
  assert.match(runbook, /one canonical 18-entry matrix/iu);
  assert.match(runbook, /`order`, `id`, `stageOrder`, `stage`, `mode`, `case`, `seconds`, `observerDurationMilliseconds`, `verifyReceiptId` and `observerReceiptId`/u);
  assert.match(runbook, /828c7da9273fca8bbf276c95f7555bd29de85b4ddf127866e80df752f91229b6/u);
  assert.match(runbook, /trialMatrixSha256/u);
});

test("every real trial has a distinct observer and receipt bound to real elapsed proof", () => {
  assert.match(
    runbook,
    /Every trial has its own verify command, observer process, final summary, exit receipt and private receipt digests/u,
  );
  assert.match(runbook, /fresh-trial-observer-uuid/u);
  assert.match(runbook, /wait for READY before starting the corresponding verify command/u);
  assert.match(runbook, /final public summary must be PASS and its process exit must be 0/u);
  assert.match(runbook, /All 18 hashes of each kind must be distinct/u);
  assert.match(runbook, /verifyReceiptSha256.*observerReceiptSha256/u);
  assert.match(runbook, /same `RunId`, reviewed source commit\/tree, package hashes, eight tool pins/isu);
  assert.match(runbook, /pre-install default\/full-inventory\/count-vector baseline/isu);
  assert.match(runbook, /system-monotonic and unbiased elapsed seconds to be at least the trial seconds/u);
  assert.match(runbook, /duration_requirement_met=true/u);
  assert.match(runbook, /sleep_gap_detected=false/u);
  assert.match(runbook, /retained_pcm_limit_bytes=33554432/u);
  assert.match(runbook, /signal_profile=independent_stereo_prbs/u);
  assert.match(runbook, /signal_profile=quadrature_tone_dft_v1/u);
  assert.match(runbook, /isolation_model=real_static_2x2_common_delay_bounded_int16_v1/u);
  assert.match(runbook, /nonlinear_frequency_conversion_and_fir_out_of_scope/u);
  assert.match(runbook, /4,800 frames per block.*cable-A bin 97.*cable-B bin 211.*amplitude 24,000/isu);
  assert.match(runbook, /0439E4856216D524A1D2365994AE38B7304B506098E9ED5DBB784FF0A22F23E2/u);
  assert.match(runbook, /tone_lookup_hash_valid=true.*tone_gain_1_005_headroom_valid=true/isu);
  assert.match(runbook, /expected\/evaluated\/valid block count equal.*100, 3,000 or 18,000/isu);
  assert.match(runbook, /maximum upper Frobenius norm at most 0\.0001/u);
  assert.match(runbook, /observed residual max\/RMS no greater than its emitted assumed bound/u);
  assert.match(runbook, /nonlinear frequency conversion and per-channel or frequency-selective FIR behavior remain out of scope/u);
  assert.match(runbook, /shortened, accelerated, replayed or synthetic clock run.*cannot satisfy real-device acceptance/isu);
  assert.match(runbook, /not the raw private observer NDJSON artifact/u);
  assert.match(runbook, /do not create those durable private receipt envelopes automatically/u);
});

test("observer coverage is bounded per case and never replaced by one three-hour observer", () => {
  assert.match(runbook, /2,100,000 ms \(35-minute\) maximum/u);
  assert.match(runbook, /each thirty-minute case starts its own observer, waits for READY/iu);
  assert.match(runbook, /A three-hour observer is forbidden/iu);
  assert.match(runbook, /all 18 distinct verify and observer receipt pairs/iu);
});

test("every mutation has an exact bounded restoration and final proof", () => {
  for (const pattern of [
    /DPAPI-protected 32-byte HMAC key envelope.*final removal/isu,
    /exact public certificate.*LocalMachine `My`, `Root` and `TrustedPublisher`/isu,
    /Suspend-BitLocker.*Resume-BitLocker/isu,
    /Secure Boot On.*Off.*On restoration/isu,
    /TESTSIGNING element.*restore its exact baseline presence\/value/isu,
    /Create exactly one ROOT device.*remove only the captured device instance/isu,
    /add\/install exactly one run-owned driver package.*captured published OEM INF/isu,
    /baseline element absent: `& \$bcdedit \/deletevalue '\{current\}' testsigning`/u,
    /baseline element present and explicit Off: `& \$bcdedit \/set '\{current\}' testsigning off`/u,
    /two stable elevated readiness samples and two stable `snapshot-digest` samples/isu,
    /identical default digest.*identical full inventory digest.*identical flow\/state count vector/isu,
    /Before the final digest comparison.*certificate/isu,
    /Before the final digest comparison.*signed package subtree/isu,
    /Delete both exact DPAPI envelopes.*private run directory only after every restoration obligation is resolved.*`final-restoration`.*`seal`/isu,
  ]) {
    assert.match(runbook, pattern);
  }
});

test("cleanup uncertainty cannot suppress known security restoration", () => {
  assert.match(
    runbook,
    /failure, a reboot requirement, residue or selector ambiguity.*must not prevent best-effort execution.*TESTSIGNING.*Secure Boot.*BitLocker/isu,
  );
  assert.match(
    runbook,
    /Skip only the unsafe or unavailable exact target cleanup.*continue immediately.*security inverses/isu,
  );
  assert.match(runbook, /Regardless of the outcome of steps 1-5.*TESTSIGNING restoration/isu);
  assert.match(runbook, /Secure Boot.*required On baseline.*target-asset cleanup is incomplete/isu);
  assert.match(runbook, /BitLocker restoration path.*target-asset cleanup is incomplete/isu);
  assert.match(runbook, /each inverse can be attempted only once/iu);
  assert.match(runbook, /`rollback-unavailable`.*`selector-not-recoverable`.*`selector-ambiguous`/isu);
  assert.match(runbook, /never retries, guesses, clears the unresolved mutation or reaches `final-restoration`/isu);
  assert.match(runbook, /If any target cleanup, selector or security read-back remains unresolved, do not delete the protected journal.*endpoint selector.*private run directory/isu);
  assert.match(runbook, /only durable recovery evidence and `restoration_required` signal/iu);
  assert.match(runbook, /Retain that Owner\+SYSTEM protected run for explicit incident handoff/iu);
  assert.match(runbook, /deleting only `assets\\digest-key\.dpapi`.*permanently `NOT_PROVEN`.*journal\/selector\/run directory still remain/isu);
});

test("runbook requires lowercase UUID v4 and a Secure Boot On baseline", () => {
  assert.match(runbook, /lowercase UUID v4.*xxxxxxxx-xxxx-4xxx-\[89ab\]xxx-xxxxxxxxxxxx/isu);
  assert.match(runbook, /Reject uppercase, non-v4/isu);
  assert.match(runbook, /Secure Boot Off or unknown.*technically `BLOCKED`/isu);
  assert.match(runbook, /required Secure Boot On baseline.*Secure Boot Off or unknown at baseline is technically `BLOCKED`/isu);
  assert.doesNotMatch(runbook, /Owner-confirmed Off baseline/iu);
  assert.doesNotMatch(runbook, /If the baseline is Off, leave it Off/iu);
});

test("runbook forbids broad or second-hypothesis mutation", () => {
  assert.match(runbook, /does not include a second device-create\/install attempt/u);
  assert.match(runbook, /wildcard or force cleanup/u);
  assert.match(runbook, /manual service\/file\/registry residue deletion/u);
  assert.match(runbook, /nointegritychecks.*invariants/isu);
  assert.match(runbook, /HVCI.*KMCI.*invariants/isu);
  assert.match(runbook, /Never change default audio/isu);
  assert.doesNotMatch(runbook, /(?:pnputil|\$pnputil)[^\n]*\/force/iu);
  assert.doesNotMatch(runbook, /nointegritychecks\s+(?:on|off)/iu);
  assert.doesNotMatch(runbook, /(?:pnputil|\$pnputil) \/delete-driver \*/iu);
  assert.doesNotMatch(runbook, /OLD-RUN-ID|d79c12d|WvacBuild/iu);
});

test("every proof executable is resolved from a fixed path and never launched by bare name", () => {
  for (const variable of [
    "observerNode",
    "liveHarness",
    "protectedReceipts",
    "devgen",
    "inf2cat",
    "signtool",
    "pnputil",
    "bcdedit",
  ]) {
    assert.match(runbook, new RegExp(`\\$${variable} = Join-Path`, "u"));
  }
  for (const command of ["devgen", "pnputil", "bcdedit", "Inf2Cat", "signtool", "node.exe"]) {
    assert.doesNotMatch(
      runbook,
      new RegExp(`^\\s*${command}(?:\\.exe)?\\s+\\/`, "imu"),
    );
  }
  assert.match(runbook, /Use only these variables with PowerShell's call operator/iu);
  assert.match(runbook, /& \$devgen \/add/iu);
  assert.match(runbook, /& \$pnputil \/add-driver/iu);
  assert.match(runbook, /& \$bcdedit \/set '\{current\}' testsigning on/iu);
});

test("runbook links only primary Microsoft command references", () => {
  for (const path of [
    "pnputil-command-syntax",
    "devgen-command-syntax",
    "the-testsigning-boot-configuration-option",
    "suspend-bitlocker-protection-non-microsoft-updates",
    "using-certmgr-to-install-test-certificates-on-a-test-computer",
    "inf2cat",
  ]) {
    assert.match(runbook, new RegExp(`https://learn\\.microsoft\\.com/[^\\s>]*${path}`, "u"));
  }
});
