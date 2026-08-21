import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import test from "node:test";

const runbook = await readFile(
  new URL("../X64_FRESH_PROOF_RUNBOOK.md", import.meta.url),
  "utf8",
);

test("x64 runbook is explicitly non-authorizing and current state remains blocked", () => {
  assert.match(runbook, /does not authorize any action/u);
  assert.match(runbook, /As of 2026-08-21 the gate is `BLOCKED`/u);
  assert.match(runbook, /installReadinessAsserted=false/u);
  assert.match(runbook, /OWNER_APPROVAL_REQUIRED/u);
  assert.match(runbook, /one grouped approval/u);
  assert.match(runbook, /preliminary reboot.*Edge Update/isu);
  assert.match(runbook, /classified `pendingReboot=true` state does not deadlock the approval request/isu);
  assert.match(runbook, /grouped approval.*only conditionally includes later operations/isu);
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
    /Without both statements Phase 0 is forbidden/isu,
  );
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
  assert.match(runbook, /--mode shared --case all --seconds 10/u);
  assert.match(runbook, /--mode exclusive --case all --seconds 300/u);
  assert.match(runbook, /at least 60 dB/u);
  assert.match(runbook, /at least 0\.6 seconds/u);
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
    /baseline element absent: `bcdedit \/deletevalue \{current\} testsigning`/u,
    /baseline element present and explicit Off: `bcdedit \/set \{current\} testsigning off`/u,
    /two stable elevated readiness samples and two stable `snapshot-digest` samples/isu,
    /identical default digest.*identical full inventory digest.*identical flow\/state count vector/isu,
    /Before the final digest comparison.*certificate/isu,
    /Before the final digest comparison.*signed package subtree/isu,
    /Only after the final digest comparison.*DPAPI envelope.*private run directory/isu,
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
});

test("runbook requires lowercase UUID v4 and a Secure Boot On baseline", () => {
  assert.match(runbook, /lowercase UUID v4.*xxxxxxxx-xxxx-4xxx-\[89ab\]xxx-xxxxxxxxxxxx/isu);
  assert.match(runbook, /Reject uppercase, non-v4/isu);
  assert.match(runbook, /Secure Boot Off or unknown.*technically `BLOCKED`/isu);
  assert.match(runbook, /Secure Boot On.*Off or unknown is failure/isu);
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
  assert.doesNotMatch(runbook, /pnputil[^\n]*\/force/iu);
  assert.doesNotMatch(runbook, /nointegritychecks\s+(?:on|off)/iu);
  assert.doesNotMatch(runbook, /pnputil \/delete-driver \*/iu);
  assert.doesNotMatch(runbook, /OLD-RUN-ID|d79c12d|WvacBuild/iu);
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
