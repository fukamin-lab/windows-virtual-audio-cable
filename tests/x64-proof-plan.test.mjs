import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import test from "node:test";

import {
  X64_FRESH_PROOF_PLAN_SCHEMA_VERSION,
  assessPreApprovalGate,
  createFreshProofPlan,
  createPlannedProofRecord,
} from "../src/reference/x64-proof-plan.mjs";

function digest(character) {
  return character.repeat(64);
}

function planInput() {
  return {
    schemaVersion: X64_FRESH_PROOF_PLAN_SCHEMA_VERSION,
    runId: "e5075e8b-e606-4f56-9c92-1d879cf36910",
    sourceCommit: "1".repeat(40),
    sourceTree: "2".repeat(40),
    sourceClean: true,
    packageSha256: {
      inf: digest("a"),
      sys: digest("b"),
      cat: digest("c"),
    },
    toolPins: {
      readiness: digest("1"),
      observer: digest("2"),
      liveHarness: digest("3"),
      devgen: digest("4"),
      inf2cat: digest("5"),
      signtool: digest("6"),
      pnputil: digest("7"),
    },
  };
}

function evidence(value = true) {
  return {
    elevatedSamplesStable: value,
    elevatedReadbackComplete: value,
    sourceAndToolPinsMatch: value,
    protectedSecurityBaseline: value,
    recoveryPasswordProtectorPresent: value,
    recoveryMaterialAccessConfirmed: value,
    pendingReboot: false,
    targetResidueReadSucceeded: value,
    targetResidueClean: value,
    legacyCertificateFamilyReadSucceeded: value,
    legacyCertificateFamilyClean: value,
    audioSamplesStable: value,
    defaultDigestCaptured: value,
    audioInventoryDigestCaptured: value,
  };
}

test("fresh proof plan fixes the target, one attempt, acceptance, and exact inverse set", () => {
  const plan = createFreshProofPlan(planInput());

  assert.equal(plan.authority, "NONE");
  assert.equal(plan.planKind, "x64-fresh-proof-manual-only");
  assert.equal(plan.target.hardwareId, "Root\\FukaminVirtualAudioCable");
  assert.equal(plan.target.provider, "Fukamin Lab");
  assert.equal(plan.target.originalInfName, "VirtualAudioCable.inf");
  assert.equal(plan.target.serviceName, "wvac");
  assert.deepEqual(plan.target.endpointRoles, [
    {
      role: "cable-a-playback",
      flow: "Render",
      name: "Virtual Cable A Playback",
      nameGuid: "9A24C625-D5C9-4D10-83F4-E2DE3D551A92",
    },
    {
      role: "cable-a-recording",
      flow: "Capture",
      name: "Virtual Cable A Recording",
      nameGuid: "1C29D82B-B067-43FF-ABFB-21F5F3C82EBC",
    },
    {
      role: "cable-b-playback",
      flow: "Render",
      name: "Virtual Cable B Playback",
      nameGuid: "7624F483-F403-4CD4-AE56-BEFA5A93DB62",
    },
    {
      role: "cable-b-recording",
      flow: "Capture",
      name: "Virtual Cable B Recording",
      nameGuid: "9086BBBA-6548-4F17-8330-C823FFF00A16",
    },
  ]);
  assert.equal(plan.acceptance.installAttempts, 1);
  assert.equal(plan.acceptance.postInstallStableSamples, 2);
  assert.equal(plan.acceptance.activeEndpointRoles, 4);
  assert.equal(plan.acceptance.sharedSeconds, 10);
  assert.equal(plan.acceptance.exclusiveSeconds, 300);
  assert.ok(plan.acceptance.requirements.includes("secure-boot-on-protected-baseline"));
  assert.equal(plan.mutations.length, 6);
  assert.deepEqual(
    plan.mutations.map(({ order }) => order),
    [1, 2, 3, 4, 5, 6],
  );
  for (const mutation of plan.mutations) {
    assert.match(mutation.forward, /\S/u);
    assert.match(mutation.inverse, /\S/u);
    assert.ok(mutation.receiptFields.length > 0);
  }
  assert.match(
    plan.mutations.find(({ id }) => id === "ENABLE_TEST_SIGNING").inverse,
    /exact baseline presence and value/u,
  );
  const signingAssets = plan.mutations.find(
    ({ id }) => id === "CREATE_FRESH_SIGNING_ASSETS",
  );
  assert.match(signingAssets.forward, /DPAPI-protected privacy-key envelope/u);
  assert.match(
    signingAssets.inverse,
    /Before final digest comparison.*signed package.*certificate.*After that comparison.*privacy-key envelope.*run directory/u,
  );
  assert.ok(signingAssets.receiptFields.includes("privacyKeyEnvelopeDigest"));
  assert.match(
    plan.mutations.find(({ id }) => id === "ADD_INSTALL_ONE_DRIVER_PACKAGE").inverse,
    /Before final digest comparison/u,
  );
  assert.match(
    plan.mutations.find(({ id }) => id === "CHANGE_SECURE_BOOT_IF_REQUIRED").forward,
    /required protected On baseline.*Off or unknown baseline blocks/u,
  );
  assert.match(
    plan.transitions.find(({ id }) => id === "PRELIMINARY_REBOOT_BEFORE_MUTATIONS").safeguard,
    /grouped Owner approval.*preliminary reboot.*pendingReboot=false/u,
  );
  assert.equal(Object.isFrozen(plan), true);
  assert.equal(Object.isFrozen(plan.mutations[0].receiptFields), true);
});

test("planned selectors are fresh and deterministic without pretending captured selectors exist", () => {
  const plan = createFreshProofPlan(planInput());
  assert.deepEqual(plan.plannedSelectors, {
    certificateLabel: "WVAC Test e5075e8b-e606-4f56-9c92-1d879cf36910",
    deviceInstanceLeaf: "WVAC_e5075e8be6064f569c921d879cf36910",
  });
  assert.doesNotMatch(
    JSON.stringify(plan.plannedSelectors),
    /thumbprint|publishedInf|deviceInstanceId|privateKeyContainer/iu,
  );
});

test("the pre-approval gate can only block or request Owner approval", () => {
  const plan = createFreshProofPlan(planInput());
  assert.deepEqual(assessPreApprovalGate({ plan, evidence: evidence() }), {
    verdict: "OWNER_APPROVAL_REQUIRED",
    reasons: ["OS_SECURITY_DEVICE_AND_REBOOT_MUTATIONS_REQUIRE_OWNER_APPROVAL"],
  });

  const pendingPreliminaryReboot = evidence();
  pendingPreliminaryReboot.pendingReboot = true;
  assert.deepEqual(assessPreApprovalGate({ plan, evidence: pendingPreliminaryReboot }), {
    verdict: "OWNER_APPROVAL_REQUIRED",
    reasons: [
      "GROUPED_OWNER_APPROVAL_INCLUDES_PRELIMINARY_REBOOT_AND_CONDITIONAL_MUTATIONS",
    ],
  });

  const ownerMustConfirmRecoveryAccess = evidence();
  ownerMustConfirmRecoveryAccess.recoveryMaterialAccessConfirmed = false;
  assert.deepEqual(assessPreApprovalGate({
    plan,
    evidence: ownerMustConfirmRecoveryAccess,
  }), {
    verdict: "OWNER_APPROVAL_REQUIRED",
    reasons: [
      "OWNER_MUST_EXPLICITLY_CONFIRM_USABLE_RECOVERY_MATERIAL_ACCESS_IN_SAME_RESPONSE_WITHOUT_IT_PHASE_0_IS_FORBIDDEN",
      "OS_SECURITY_DEVICE_AND_REBOOT_MUTATIONS_REQUIRE_OWNER_APPROVAL",
    ],
  });

  const rebootAndRecoveryConfirmation = evidence();
  rebootAndRecoveryConfirmation.pendingReboot = true;
  rebootAndRecoveryConfirmation.recoveryMaterialAccessConfirmed = false;
  assert.deepEqual(assessPreApprovalGate({
    plan,
    evidence: rebootAndRecoveryConfirmation,
  }), {
    verdict: "OWNER_APPROVAL_REQUIRED",
    reasons: [
      "OWNER_MUST_EXPLICITLY_CONFIRM_USABLE_RECOVERY_MATERIAL_ACCESS_IN_SAME_RESPONSE_WITHOUT_IT_PHASE_0_IS_FORBIDDEN",
      "GROUPED_OWNER_APPROVAL_INCLUDES_PRELIMINARY_REBOOT_AND_CONDITIONAL_MUTATIONS",
    ],
  });

  const blockedEvidence = evidence();
  blockedEvidence.elevatedSamplesStable = false;
  blockedEvidence.elevatedReadbackComplete = false;
  blockedEvidence.protectedSecurityBaseline = false;
  blockedEvidence.recoveryPasswordProtectorPresent = false;
  blockedEvidence.recoveryMaterialAccessConfirmed = false;
  blockedEvidence.pendingReboot = true;
  assert.deepEqual(assessPreApprovalGate({ plan, evidence: blockedEvidence }), {
    verdict: "BLOCKED",
    reasons: [
      "ELEVATED_SAMPLES_NOT_STABLE",
      "ELEVATED_READBACK_INCOMPLETE",
      "SECURITY_BASELINE_NOT_PROTECTED",
      "RECOVERY_PASSWORD_PROTECTOR_NOT_PROVEN",
    ],
  });

  for (const currentEvidence of [
    evidence(),
    pendingPreliminaryReboot,
    ownerMustConfirmRecoveryAccess,
    rebootAndRecoveryConfirmation,
    blockedEvidence,
  ]) {
    assert.doesNotMatch(
      assessPreApprovalGate({ plan, evidence: currentEvidence }).verdict,
      /READY|PASS/u,
    );
  }
});

test("the current known non-admin x64 state is mechanically blocked", () => {
  const current = evidence();
  current.elevatedSamplesStable = false;
  current.elevatedReadbackComplete = false;
  current.protectedSecurityBaseline = false;
  current.recoveryPasswordProtectorPresent = false;
  current.recoveryMaterialAccessConfirmed = false;
  current.pendingReboot = true;
  assert.equal(
    assessPreApprovalGate({ plan: createFreshProofPlan(planInput()), evidence: current }).verdict,
    "BLOCKED",
  );
});

test("the plan rejects dirty, stale, incomplete, and extra inputs", () => {
  const dirty = planInput();
  dirty.sourceClean = false;
  assert.throws(() => createFreshProofPlan(dirty), /clean source snapshot/u);

  const stale = planInput();
  stale.runId = "OLD-RUN-ID";
  assert.throws(() => createFreshProofPlan(stale), /run id is invalid/u);

  const nonV4 = planInput();
  nonV4.runId = "e5075e8b-e606-1f56-9c92-1d879cf36910";
  assert.throws(() => createFreshProofPlan(nonV4), /run id is invalid/u);

  const uppercaseV4 = planInput();
  uppercaseV4.runId = "E5075E8B-E606-4F56-9C92-1D879CF36910";
  assert.throws(() => createFreshProofPlan(uppercaseV4), /run id is invalid/u);

  const missingPin = planInput();
  delete missingPin.toolPins.pnputil;
  assert.throws(() => createFreshProofPlan(missingPin), /invalid shape/u);

  const extra = planInput();
  extra.approvalToken = "forbidden";
  assert.throws(() => createFreshProofPlan(extra), /invalid shape/u);

  const badGate = evidence();
  badGate.ownerApproval = true;
  assert.throws(
    () => assessPreApprovalGate({ plan: planInput(), evidence: badGate }),
    /invalid shape/u,
  );
});

test("a Secure Boot Off or unknown baseline remains technically blocked", () => {
  const secureBootOff = evidence();
  secureBootOff.protectedSecurityBaseline = false;
  assert.deepEqual(
    assessPreApprovalGate({ plan: createFreshProofPlan(planInput()), evidence: secureBootOff }),
    {
      verdict: "BLOCKED",
      reasons: ["SECURITY_BASELINE_NOT_PROTECTED"],
    },
  );
});

test("the planned record binds the plan but carries no mutation authority", () => {
  const record = createPlannedProofRecord(createFreshProofPlan(planInput()));
  assert.deepEqual(Object.keys(record), [
    "schemaVersion",
    "recordKind",
    "sequence",
    "planSha256",
    "mutationStarted",
    "restorationRequired",
    "authority",
  ]);
  assert.equal(record.recordKind, "planned-no-mutation");
  assert.equal(record.mutationStarted, false);
  assert.equal(record.restorationRequired, false);
  assert.equal(record.authority, "NONE");
  assert.match(record.planSha256, /^[a-f0-9]{64}$/u);
  assert.equal(Object.isFrozen(record), true);
});

test("the proof plan has no command, storage, approval-recording, or runtime mutation surface", async () => {
  const source = await readFile(
    new URL("../src/reference/x64-proof-plan.mjs", import.meta.url),
    "utf8",
  );
  assert.doesNotMatch(
    source,
    /child_process|node:fs|powershell|pwsh|\.exe\b|Start-Process|shutdown|restart-computer|new-selfsignedcertificate|import-certificate|remove-item|set-itemproperty/iu,
  );
  assert.doesNotMatch(source, /approvalToken|approvalRecorded|installReadinessAsserted/iu);
  assert.doesNotMatch(source, /OLD-RUN-ID|AppData|WvacBuild|d79c12d/iu);
});
