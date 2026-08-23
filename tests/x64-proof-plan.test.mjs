import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import test from "node:test";

import {
  X64_FRESH_PROOF_PLAN_SCHEMA_VERSION,
  assessPreApprovalGate,
  createFreshProofPlan,
  createFreshProofPlanFromPinSet,
  createPlannedProofRecord,
} from "../src/reference/x64-proof-plan.mjs";
import {
  createVerifiedX64ProofPinSet,
  X64_PROOF_FIXED_DIRECT_TOOL_SHA256,
  X64_PROOF_FIXED_PACKAGE_SHA256,
  X64_PROOF_PIN_CAPTURE_SCHEMA,
  X64_PROOF_PIN_COMPONENT_IDS,
} from "../src/reference/x64-proof-pins.mjs";

const liveRunnerSource = await readFile(
  new URL("./live/Wvac.LiveAudio/LiveAudioRunner.cs", import.meta.url),
  "utf8",
);

function digest(character) {
  return character.repeat(64);
}

function pinComponents(ids, character) {
  return ids.map((id) => ({ id, sha256: digest(character) }));
}

function loaderSearchComponents() {
  const roots = [
    "output/live-audio",
    "output/protected-receipts",
    "output/proof-operator",
    "dotnet/runtime-parent",
    "dotnet/hostfxr-parent",
    "dotnet/runtime",
    "dotnet/hostfxr",
    "app/node",
    "app/windows-powershell",
    "app/csc",
    "app/devgen",
    "app/inf2cat",
    "app/signtool",
    "app/git",
    "app/git-remote-https",
    "app/gh",
    "cwd/wvac",
    "cwd/observer",
  ];
  return [
    ...pinComponents(roots.map((root) => `loader/${root}/membership`), "5"),
    ...pinComponents(
      roots.filter((root) => root.startsWith("app/"))
        .map((root) => `loader/${root}/file/0000`),
      "6",
    ),
  ];
}

function pinRepository(head, tree) {
  return {
    branch: "main",
    head,
    tree,
    trackingHead: head,
    remoteHead: head,
    clean: true,
    canonicalOrigin: true,
    privateRemote: true,
    liveRemoteRead: true,
  };
}

function pinSet() {
  return createVerifiedX64ProofPinSet({
    schema: X64_PROOF_PIN_CAPTURE_SCHEMA,
    mutatesSystem: false,
    repositories: {
      wvac: pinRepository("1".repeat(40), "2".repeat(40)),
      observer: pinRepository("3".repeat(40), "4".repeat(40)),
    },
    packageSha256: structuredClone(X64_PROOF_FIXED_PACKAGE_SHA256),
    closures: {
      readiness: pinComponents(X64_PROOF_PIN_COMPONENT_IDS.readiness, "1"),
      observer: pinComponents(X64_PROOF_PIN_COMPONENT_IDS.observer, "2"),
      liveHarness: pinComponents(X64_PROOF_PIN_COMPONENT_IDS.liveHarness, "3"),
      protectedReceipts: pinComponents(
        X64_PROOF_PIN_COMPONENT_IDS.protectedReceipts,
        "4",
      ),
      loaderSearch: loaderSearchComponents(),
    },
    runtimes: {
      node: { version: "22.14.0", architecture: "x64", sha256: digest("5") },
      windowsPowerShell: {
        version: "5.1",
        architecture: "x64",
        sha256: digest("6"),
      },
      dotnet: {
        runtimeVersion: "10.0.11",
        hostFxrVersion: "10.0.11",
        architecture: "x64",
        registeredInstallRootMatches: true,
        executableSha256: digest("7"),
        hostFxrComponents: [{ id: "hostfxr.dll", sha256: digest("8") }],
        netCoreComponents: [
          { id: "System.Private.CoreLib.dll", sha256: digest("9") },
          { id: "coreclr.dll", sha256: digest("a") },
          { id: "hostpolicy.dll", sha256: digest("b") },
        ],
      },
    },
    directTools: {
      ...structuredClone(X64_PROOF_FIXED_DIRECT_TOOL_SHA256),
      pnputil: digest("c"),
    },
  });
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
      protectedReceipts: digest("8"),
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
    pinSetCaptureSamplesStable: value,
    pinSetIndependentReviewPassed: value,
    wvacCoreTestsPassed: value,
    wvacNativeTestsPassed: value,
    chappyObserverTestsPassed: value,
    liveHarnessSelftestPassed: value,
    protectedReceiptsSelftestPassed: value,
    protectedReceiptsMissingRootVerifyPassed: value,
    targetAbsentProbeSamplesStable: value,
    targetAbsentAttestorSmokePassed: value,
    observerPreflightPassed: value,
    productionReceiptRootReadSucceeded: value,
    productionReceiptRootAbsent: value,
    endpointAttestorReady: value,
    protectedReceiptContractReady: value,
    bootAndCodeIntegrityBaselineExact: value,
    bitLockerVolumeBaselineExact: value,
    bitLockerProtectionOn: value,
    bitLockerProtectionOff: false,
    recoveryPasswordProtectorPresent: value,
    recoveryMaterialAccessConfirmed: value,
    pendingReboot: false,
    pendingRebootExactlyClassifiedNonTarget: false,
    targetResidueReadSucceeded: value,
    targetResidueClean: value,
    legacyCertificateFamilyReadSucceeded: value,
    legacyCertificateFamilyClean: value,
    audioSamplesStable: value,
    defaultDigestCaptured: value,
    audioInventoryDigestCaptured: value,
    independentlyReviewedPinSetSha256: pinSet().pinSetSha256,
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
      referenceString: "TopologyCableAPlayback",
      connectorSubtype: "KSNODETYPE_LINE_CONNECTOR",
    },
    {
      role: "cable-a-recording",
      flow: "Capture",
      name: "Virtual Cable A Recording",
      nameGuid: "1C29D82B-B067-43FF-ABFB-21F5F3C82EBC",
      referenceString: "TopologyCableARecording",
      connectorSubtype: "KSNODETYPE_MICROPHONE",
    },
    {
      role: "cable-b-playback",
      flow: "Render",
      name: "Virtual Cable B Playback",
      nameGuid: "7624F483-F403-4CD4-AE56-BEFA5A93DB62",
      referenceString: "TopologyCableBPlayback",
      connectorSubtype: "KSNODETYPE_LINE_CONNECTOR",
    },
    {
      role: "cable-b-recording",
      flow: "Capture",
      name: "Virtual Cable B Recording",
      nameGuid: "9086BBBA-6548-4F17-8330-C823FFF00A16",
      referenceString: "TopologyCableBRecording",
      connectorSubtype: "KSNODETYPE_MICROPHONE",
    },
  ]);
  assert.equal(plan.acceptance.installAttempts, 1);
  assert.equal(plan.acceptance.postInstallStableSamples, 2);
  assert.equal(plan.acceptance.activeEndpointRoles, 4);
  assert.deepEqual(plan.acceptance.stageOrder, [
    "short",
    "five-minute",
    "thirty-minute",
  ]);
  assert.deepEqual(plan.acceptance.stages, [
    {
      order: 1,
      id: "short",
      seconds: 10,
      expectedTrialCount: 6,
      stagePayloadSeconds: 60,
      observerDurationMilliseconds: 60_000,
    },
    {
      order: 2,
      id: "five-minute",
      seconds: 300,
      expectedTrialCount: 6,
      stagePayloadSeconds: 1_800,
      observerDurationMilliseconds: 360_000,
    },
    {
      order: 3,
      id: "thirty-minute",
      seconds: 1_800,
      expectedTrialCount: 6,
      stagePayloadSeconds: 10_800,
      observerDurationMilliseconds: 2_100_000,
    },
  ]);
  assert.deepEqual(plan.acceptance.modes, ["shared", "exclusive"]);
  assert.deepEqual(plan.acceptance.cases, ["a", "b", "simultaneous"]);
  assert.equal(plan.acceptance.expectedTrialCount, 18);
  assert.deepEqual(
    plan.acceptance.trialMatrix.map((trial) => [
      trial.order,
      trial.stage,
      trial.mode,
      trial.case,
      trial.seconds,
      trial.observerDurationMilliseconds,
    ]),
    [
      [1, "short", "shared", "a", 10, 60_000],
      [2, "short", "shared", "b", 10, 60_000],
      [3, "short", "shared", "simultaneous", 10, 60_000],
      [4, "short", "exclusive", "a", 10, 60_000],
      [5, "short", "exclusive", "b", 10, 60_000],
      [6, "short", "exclusive", "simultaneous", 10, 60_000],
      [7, "five-minute", "shared", "a", 300, 360_000],
      [8, "five-minute", "shared", "b", 300, 360_000],
      [9, "five-minute", "shared", "simultaneous", 300, 360_000],
      [10, "five-minute", "exclusive", "a", 300, 360_000],
      [11, "five-minute", "exclusive", "b", 300, 360_000],
      [12, "five-minute", "exclusive", "simultaneous", 300, 360_000],
      [13, "thirty-minute", "shared", "a", 1_800, 2_100_000],
      [14, "thirty-minute", "shared", "b", 1_800, 2_100_000],
      [15, "thirty-minute", "shared", "simultaneous", 1_800, 2_100_000],
      [16, "thirty-minute", "exclusive", "a", 1_800, 2_100_000],
      [17, "thirty-minute", "exclusive", "b", 1_800, 2_100_000],
      [18, "thirty-minute", "exclusive", "simultaneous", 1_800, 2_100_000],
    ],
  );
  assert.equal(
    new Set(plan.acceptance.trialMatrix.map(({ verifyReceiptId }) => verifyReceiptId)).size,
    18,
  );
  assert.equal(
    new Set(plan.acceptance.trialMatrix.map(({ observerReceiptId }) => observerReceiptId)).size,
    18,
  );
  assert.deepEqual(plan.acceptance.endpointAttestationContract, {
    selectorSchema: "WVAC_ENDPOINT_ATTESTATION_SELECTOR_V1",
    selectorTransport: "stdin-only",
    selectorMaxBytes: 2_048,
    selectorFields: ["schema", "runId", "deviceInstanceId", "publishedInf"],
    probeCommand: "probe-attested --selector-stdin",
    verifyFlag: "--selector-stdin",
    publicSchema: "WVAC_ENDPOINT_ATTESTATION_V1",
    targetEndpointCount: 4,
    activeTargetEndpointCount: 4,
    requiredTrueFields: [
      "attested",
      "root_contract_matched",
      "container_binding_matched",
      "runtime_topology_contract_matched",
      "policy_format_volume_matched",
      "identity_stable",
    ],
    requiredFailureReason: "none",
    evidenceHmacAlgorithm: "HMAC-SHA256",
    evidenceHmacHexLength: 64,
    postInstallProbeCount: 2,
    diagnosticOnlyPassStatuses: ["diagnostic_probe_pass", "diagnostic_verify_pass"],
    driverInfPathIsPackageContentProof: false,
    nameGuidIsRuntimeReadable: false,
    externalSourcePackageReceiptBindingRequired: true,
  });
  assert.deepEqual(plan.acceptance.trialEvidenceContract, {
    evidenceMode: "real-device",
    caseAllAccepted: false,
    selectorRequired: true,
    selectorTransport: "stdin-only",
    endpointAttestationRequired: true,
    attestationEvidenceHmacStableAcrossAllTrials: true,
    attestationEvidenceHmacByteExactMatchToPostInstallBaseline: true,
    protectedSelectorPackageReceiptBindingRequired: true,
    oneVerifyCommandPerTrial: true,
    oneObserverProcessPerTrial: true,
    observerReadyBeforeVerify: true,
    observerFinalDecision: "PASS",
    observerExitCode: 0,
    verifyStatus: "verify_pass",
    verifyExitCode: 0,
    requiredVerifyReceiptFields: [
      "test_case",
      "mode",
      "seconds",
      "streaming",
      "requested_seconds",
      "system_monotonic_clock",
      "unbiased_clock",
      "system_monotonic_elapsed_seconds",
      "unbiased_elapsed_seconds",
      "expected_frames",
      "processed_frames",
      "window_count",
      "expected_window_count",
      "duration_requirement_met",
      "sleep_gap_detected",
      "bounded_peak_retained_pcm_bytes",
      "configured_case_retained_pcm_upper_bound_bytes",
      "configured_queue_metadata_upper_bound_bytes",
      "configured_case_retained_upper_bound_bytes",
      "retained_pcm_limit_bytes",
      "playback_complete",
      "cable_a_playback_payload_frames_supplied",
      "cable_b_playback_payload_frames_supplied",
      "cable_a_capture_processed_frames",
      "cable_b_capture_processed_frames",
      "signal_profile",
      "isolation_model",
      "isolation_model_exclusions",
      "opposite_coefficient_semantics",
      "expected_opposite_block_count",
      "cable_a_opposite_blocks_evaluated",
      "cable_b_opposite_blocks_evaluated",
      "cable_a_tone_valid_blocks",
      "cable_b_tone_valid_blocks",
      "tone_sample_rate_hz",
      "tone_block_frames",
      "tone_cable_a_bin",
      "tone_cable_b_bin",
      "tone_amplitude",
      "tone_lookup_sha256",
      "tone_lookup_hash_valid",
      "tone_gain_1_005_headroom_valid",
      "tone_design_valid",
      "tone_gram_condition_number",
      "tone_maximum_design_coherence",
      "tone_assumed_conversion_error_per_sample",
      "tone_source_coefficient_relative_bias_upper_bound",
      "tone_assumed_maximum_residual",
      "tone_assumed_residual_rms",
      "tone_residual_projection_maximum_amplification",
      "cable_a_tone_model_valid",
      "cable_b_tone_model_valid",
      "cable_a_tone_conversion_vector_upper_bound",
      "cable_b_tone_conversion_vector_upper_bound",
      "cable_a_tone_maximum_observed_frobenius_norm",
      "cable_b_tone_maximum_observed_frobenius_norm",
      "cable_a_tone_maximum_upper_frobenius_norm",
      "cable_b_tone_maximum_upper_frobenius_norm",
      "cable_a_tone_maximum_observed_residual",
      "cable_b_tone_maximum_observed_residual",
      "cable_a_tone_maximum_residual_rms",
      "cable_b_tone_maximum_residual_rms",
      "cable_a_tone_clipping_detected",
      "cable_b_tone_clipping_detected",
      "cable_a_tone_block_length_mismatch",
      "cable_b_tone_block_length_mismatch",
      "cable_a_tone_nonfinite_detected",
      "cable_b_tone_nonfinite_detected",
      "capture_complete",
      "integrity_pass",
      "isolation_pass",
    ],
    requiredDistinctReceiptDigests: [
      "verifyReceiptSha256",
      "observerReceiptSha256",
    ],
    receiptDigestsDistinctAcrossTrials: true,
    observerPublicJsonIsPrivateTraceArtifact: false,
    systemMonotonicClock: "Stopwatch.GetTimestamp",
    unbiasedClock: "QueryUnbiasedInterruptTime",
    observedDurationsMustMeetTrialSeconds: true,
    expectedAndProcessedFramesMustMatch: true,
    expectedAndObservedWindowCountsMustMatch: true,
    playbackMustComplete: true,
    activeCablePayloadAndCaptureFramesMustMatchExpected: true,
    singleCableToneEvidence: {
      signalProfile: "independent_stereo_prbs",
      isolationModel: null,
      expectedOppositeBlockCount: 0,
      evaluatedOppositeBlockCount: 0,
      validToneBlockCount: 0,
      toneScalarEvidence: null,
    },
    simultaneousToneEvidence: {
      signalProfile: "quadrature_tone_dft_v1",
      isolationModel: "real_static_2x2_common_delay_bounded_int16_v1",
      isolationModelExclusions: "nonlinear_frequency_conversion_and_fir_out_of_scope",
      coefficientSemantics: "maximum_100ms_block_frobenius_upper_bound",
      sampleRateHz: 48_000,
      blockFrames: 4_800,
      cableABin: 97,
      cableBBin: 211,
      amplitude: 24_000,
      lookupSha256: "0439E4856216D524A1D2365994AE38B7304B506098E9ED5DBB784FF0A22F23E2",
      lookupHashAndGainHeadroomMustBeValid: true,
      assumedConversionErrorPerSample: 0.5,
      maximumUpperFrobeniusNorm: 0.0001,
      designAndCableModelsMustBeValid: true,
      evaluatedAndValidBlockCountsMustEqualExpected: true,
      residualsMustNotExceedAssumedBounds: true,
      clippingBlockMismatchAndNonfiniteAccepted: false,
    },
    caseAcceptanceBooleansMustBeTrue: true,
    retainedPcmLimitBytes: 33_554_432,
    sleepGapAccepted: false,
    virtualOrAcceleratedTimeAccepted: false,
    allTrialsMustPass: true,
  });
  assert.deepEqual(plan.acceptance.sameReviewedRunBinding, {
    runId: true,
    sourceCommit: true,
    sourceTree: true,
    packageSha256: true,
    toolPins: true,
    protectedInstallSelectorReceipt: true,
    endpointAttestationEvidenceHmac: true,
    preInstallDefaultDigest: true,
    preInstallAudioInventoryDigest: true,
    preInstallFlowStateCounts: true,
    postInstallAudioInventoryDigest: true,
    postInstallFlowStateCounts: true,
  });
  assert.ok(plan.acceptance.requirements.includes("secure-boot-on-protected-baseline"));
  assert.ok(plan.acceptance.requirements.includes("all-eighteen-trials-pass"));
  assert.ok(plan.acceptance.requirements.includes("real-monotonic-duration-proof"));
  assert.ok(plan.acceptance.requirements.includes("stdin-only-exact-endpoint-attestation"));
  assert.ok(plan.acceptance.requirements.includes(
    "post-install-and-all-trial-attestation-hmac-identical",
  ));
  assert.ok(plan.acceptance.requirements.includes(
    "protected-selector-package-source-receipt-binding",
  ));
  assert.ok(plan.acceptance.requirements.includes(
    "runtime-driver-inf-is-not-package-content-or-name-guid-proof",
  ));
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
  const installPackage = plan.mutations.find(
    ({ id }) => id === "ADD_INSTALL_ONE_DRIVER_PACKAGE",
  );
  assert.ok(installPackage.receiptFields.includes("attestationSelectorEnvelopeDigest"));
  assert.ok(installPackage.receiptFields.includes("postInstallAttestationEvidenceHmac"));
  assert.match(
    plan.mutations.find(({ id }) => id === "CHANGE_SECURE_BOOT_IF_REQUIRED").forward,
    /required protected On baseline.*Off or unknown baseline blocks/u,
  );
  assert.match(
    plan.transitions.find(({ id }) => id === "ESTABLISH_PROTECTED_BITLOCKER_BASELINE").safeguard,
    /Resume-BitLocker.*first and only mutation.*two new stable elevated samples.*Protection On.*arrival Off state is never a rollback target/isu,
  );
  assert.match(
    plan.transitions.find(({ id }) => id === "PRELIMINARY_REBOOT_BEFORE_MUTATIONS").safeguard,
    /exactly classified.*preliminary reboot.*BitLocker Protection On.*pendingReboot=false/isu,
  );
  assert.match(
    plan.transitions.find(({ id }) => id === "REBOOT_DURING_RESTORATION").safeguard,
    /Attempt Resume-BitLocker only after.*TESTSIGNING.*Secure Boot.*nointegritychecks.*HVCI\/KMCI.*encrypted-volume.*After Resume.*two stable elevated samples.*Protection On.*zero target residue/isu,
  );
  assert.equal(Object.isFrozen(plan), true);
  assert.equal(Object.isFrozen(plan.mutations[0].receiptFields), true);
  assert.equal(Object.isFrozen(plan.acceptance.trialMatrix[0]), true);
  assert.equal(Object.isFrozen(plan.acceptance.trialEvidenceContract), true);
});

test("a canonical plan rejects any relaxation or reordering of the real trial matrix", () => {
  const canonical = createFreshProofPlan(planInput());
  const relaxed = structuredClone(canonical);
  relaxed.acceptance.trialMatrix = relaxed.acceptance.trialMatrix.slice(0, -1);
  relaxed.acceptance.expectedTrialCount = 17;
  assert.throws(
    () => createPlannedProofRecord(relaxed),
    /does not match the fixed plan/u,
  );

  const reordered = structuredClone(canonical);
  [reordered.acceptance.trialMatrix[0], reordered.acceptance.trialMatrix[1]] = [
    reordered.acceptance.trialMatrix[1],
    reordered.acceptance.trialMatrix[0],
  ];
  assert.throws(
    () => createPlannedProofRecord(reordered),
    /does not match the fixed plan/u,
  );

  const virtual = structuredClone(canonical);
  virtual.acceptance.trialEvidenceContract.virtualOrAcceleratedTimeAccepted = true;
  assert.throws(
    () => createPlannedProofRecord(virtual),
    /does not match the fixed plan/u,
  );
});

test("the proof-plan receipt field names are emitted by the live runtime", () => {
  const plan = createFreshProofPlan(planInput());
  for (const field of plan.acceptance.trialEvidenceContract.requiredVerifyReceiptFields) {
    assert.match(liveRunnerSource, new RegExp(`\\b${field}\\b`, "u"));
  }
  assert.match(liveRunnerSource, /"quadrature_tone_dft_v1"/u);
  assert.match(liveRunnerSource, /"real_static_2x2_common_delay_bounded_int16_v1"/u);
  assert.match(liveRunnerSource, /"nonlinear_frequency_conversion_and_fir_out_of_scope"/u);
  assert.match(liveRunnerSource, /"maximum_100ms_block_frobenius_upper_bound"/u);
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
  const pins = pinSet();
  assert.deepEqual(assessPreApprovalGate({ pinSet: pins, evidence: evidence() }), {
    verdict: "OWNER_APPROVAL_REQUIRED",
    reasons: ["OS_SECURITY_DEVICE_AND_REBOOT_MUTATIONS_REQUIRE_OWNER_APPROVAL"],
  });

  const pendingPreliminaryReboot = evidence();
  pendingPreliminaryReboot.pendingReboot = true;
  pendingPreliminaryReboot.pendingRebootExactlyClassifiedNonTarget = true;
  assert.deepEqual(assessPreApprovalGate({ pinSet: pins, evidence: pendingPreliminaryReboot }), {
    verdict: "OWNER_APPROVAL_REQUIRED",
    reasons: [
      "GROUPED_OWNER_APPROVAL_INCLUDES_ONE_CLASSIFIED_PRELIMINARY_REBOOT_AFTER_PROTECTION_ON_AND_CONDITIONAL_MUTATIONS",
    ],
  });

  const ownerMustConfirmRecoveryAccess = evidence();
  ownerMustConfirmRecoveryAccess.recoveryMaterialAccessConfirmed = false;
  assert.deepEqual(assessPreApprovalGate({
    pinSet: pins,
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
  rebootAndRecoveryConfirmation.pendingRebootExactlyClassifiedNonTarget = true;
  rebootAndRecoveryConfirmation.recoveryMaterialAccessConfirmed = false;
  assert.deepEqual(assessPreApprovalGate({
    pinSet: pins,
    evidence: rebootAndRecoveryConfirmation,
  }), {
    verdict: "OWNER_APPROVAL_REQUIRED",
    reasons: [
      "OWNER_MUST_EXPLICITLY_CONFIRM_USABLE_RECOVERY_MATERIAL_ACCESS_IN_SAME_RESPONSE_WITHOUT_IT_PHASE_0_IS_FORBIDDEN",
      "GROUPED_OWNER_APPROVAL_INCLUDES_ONE_CLASSIFIED_PRELIMINARY_REBOOT_AFTER_PROTECTION_ON_AND_CONDITIONAL_MUTATIONS",
    ],
  });

  const protectionMustBeRestored = evidence();
  protectionMustBeRestored.bitLockerProtectionOn = false;
  protectionMustBeRestored.bitLockerProtectionOff = true;
  assert.deepEqual(assessPreApprovalGate({ pinSet: pins, evidence: protectionMustBeRestored }), {
    verdict: "OWNER_APPROVAL_REQUIRED",
    reasons: [
      "GROUPED_OWNER_APPROVAL_FIRST_RESUMES_BITLOCKER_AND_REQUIRES_TWO_STABLE_PROTECTION_ON_READBACKS_BEFORE_ANY_REBOOT",
      "OS_SECURITY_DEVICE_AND_REBOOT_MUTATIONS_REQUIRE_OWNER_APPROVAL",
    ],
  });

  const unclassifiedPendingReboot = evidence();
  unclassifiedPendingReboot.pendingReboot = true;
  assert.deepEqual(assessPreApprovalGate({ pinSet: pins, evidence: unclassifiedPendingReboot }), {
    verdict: "BLOCKED",
    reasons: ["PENDING_REBOOT_NOT_EXACTLY_CLASSIFIED_NON_TARGET"],
  });

  const stalePendingRebootClassification = evidence();
  stalePendingRebootClassification.pendingRebootExactlyClassifiedNonTarget = true;
  assert.deepEqual(
    assessPreApprovalGate({ pinSet: pins, evidence: stalePendingRebootClassification }),
    {
      verdict: "BLOCKED",
      reasons: ["PENDING_REBOOT_CLASSIFICATION_WITHOUT_PENDING_REBOOT"],
    },
  );

  const blockedEvidence = evidence();
  blockedEvidence.elevatedSamplesStable = false;
  blockedEvidence.elevatedReadbackComplete = false;
  blockedEvidence.bootAndCodeIntegrityBaselineExact = false;
  blockedEvidence.bitLockerVolumeBaselineExact = false;
  blockedEvidence.recoveryPasswordProtectorPresent = false;
  blockedEvidence.recoveryMaterialAccessConfirmed = false;
  blockedEvidence.pendingReboot = true;
  blockedEvidence.pendingRebootExactlyClassifiedNonTarget = true;
  assert.deepEqual(assessPreApprovalGate({ pinSet: pins, evidence: blockedEvidence }), {
    verdict: "BLOCKED",
    reasons: [
      "ELEVATED_SAMPLES_NOT_STABLE",
      "ELEVATED_READBACK_INCOMPLETE",
      "BOOT_AND_CODE_INTEGRITY_BASELINE_NOT_EXACT",
      "BITLOCKER_VOLUME_BASELINE_NOT_EXACT",
      "RECOVERY_PASSWORD_PROTECTOR_NOT_PROVEN",
    ],
  });

  for (const currentEvidence of [
    evidence(),
    pendingPreliminaryReboot,
    ownerMustConfirmRecoveryAccess,
    rebootAndRecoveryConfirmation,
    protectionMustBeRestored,
    unclassifiedPendingReboot,
    blockedEvidence,
  ]) {
    assert.doesNotMatch(
      assessPreApprovalGate({ pinSet: pins, evidence: currentEvidence }).verdict,
      /READY|PASS/u,
    );
  }
});

test("once every non-owner prerequisite passes, the exact current security-state projection routes to grouped approval", () => {
  const current = evidence();
  current.bitLockerProtectionOn = false;
  current.bitLockerProtectionOff = true;
  current.recoveryMaterialAccessConfirmed = false;
  current.pendingReboot = true;
  current.pendingRebootExactlyClassifiedNonTarget = true;
  assert.deepEqual(
    assessPreApprovalGate({ pinSet: pinSet(), evidence: current }),
    {
      verdict: "OWNER_APPROVAL_REQUIRED",
      reasons: [
        "OWNER_MUST_EXPLICITLY_CONFIRM_USABLE_RECOVERY_MATERIAL_ACCESS_IN_SAME_RESPONSE_WITHOUT_IT_PHASE_0_IS_FORBIDDEN",
        "GROUPED_OWNER_APPROVAL_FIRST_RESUMES_BITLOCKER_AND_REQUIRES_TWO_STABLE_PROTECTION_ON_READBACKS_BEFORE_ANY_REBOOT",
        "GROUPED_OWNER_APPROVAL_INCLUDES_ONE_CLASSIFIED_PRELIMINARY_REBOOT_AFTER_PROTECTION_ON_AND_CONDITIONAL_MUTATIONS",
      ],
    },
  );
});

test("an unreviewed verified pin set remains blocked without weakening other evidence", () => {
  const current = evidence();
  current.pinSetIndependentReviewPassed = false;
  current.protectedReceiptContractReady = true;
  current.bitLockerProtectionOn = false;
  current.bitLockerProtectionOff = true;
  current.recoveryMaterialAccessConfirmed = false;
  current.pendingReboot = true;
  current.pendingRebootExactlyClassifiedNonTarget = true;
  assert.deepEqual(
    assessPreApprovalGate({ pinSet: pinSet(), evidence: current }),
    {
      verdict: "BLOCKED",
      reasons: ["PIN_SET_INDEPENDENT_REVIEW_NOT_PASSED"],
    },
  );
});

test("independent pin review is exact-bound to the supplied pin-set digest", () => {
  const current = evidence();
  current.independentlyReviewedPinSetSha256 = digest("f");
  assert.deepEqual(
    assessPreApprovalGate({ pinSet: pinSet(), evidence: current }),
    {
      verdict: "BLOCKED",
      reasons: ["INDEPENDENTLY_REVIEWED_PIN_SET_DIGEST_MISMATCH"],
    },
  );
});

test("each autonomous source and read-only prerequisite fails closed", () => {
  const required = [
    ["pinSetCaptureSamplesStable", "PIN_SET_CAPTURE_SAMPLES_NOT_STABLE"],
    ["pinSetIndependentReviewPassed", "PIN_SET_INDEPENDENT_REVIEW_NOT_PASSED"],
    ["wvacCoreTestsPassed", "WVAC_CORE_TESTS_NOT_PASSED"],
    ["wvacNativeTestsPassed", "WVAC_NATIVE_TESTS_NOT_PASSED"],
    ["chappyObserverTestsPassed", "CHAPPY_OBSERVER_TESTS_NOT_PASSED"],
    ["liveHarnessSelftestPassed", "LIVE_HARNESS_SELFTEST_NOT_PASSED"],
    ["protectedReceiptsSelftestPassed", "PROTECTED_RECEIPTS_SELFTEST_NOT_PASSED"],
    [
      "protectedReceiptsMissingRootVerifyPassed",
      "PROTECTED_RECEIPTS_MISSING_ROOT_VERIFY_NOT_PASSED",
    ],
    ["targetAbsentProbeSamplesStable", "TARGET_ABSENT_PROBE_SAMPLES_NOT_STABLE"],
    ["targetAbsentAttestorSmokePassed", "TARGET_ABSENT_ATTESTOR_SMOKE_NOT_PASSED"],
    ["observerPreflightPassed", "OBSERVER_PREFLIGHT_NOT_PASSED"],
    ["productionReceiptRootReadSucceeded", "PRODUCTION_RECEIPT_ROOT_UNREADABLE"],
    ["productionReceiptRootAbsent", "PRODUCTION_RECEIPT_ROOT_PRESENT"],
  ];
  for (const [name, reason] of required) {
    const current = evidence();
    current[name] = false;
    assert.deepEqual(assessPreApprovalGate({ pinSet: pinSet(), evidence: current }), {
      verdict: "BLOCKED",
      reasons: [reason],
    });
  }
});

test("pre-approval has no RunId and Phase 1 alone instantiates a fresh pin-bound plan", () => {
  const pins = pinSet();
  assert.throws(
    () => assessPreApprovalGate({
      pinSet: pins,
      runId: "e5075e8b-e606-4f56-9c92-1d879cf36910",
      evidence: evidence(),
    }),
    /invalid shape/u,
  );
  const plan = createFreshProofPlanFromPinSet({
    runId: "e5075e8b-e606-4f56-9c92-1d879cf36910",
    approvedPinSetSha256: pins.pinSetSha256,
    pinSet: pins,
  });
  assert.equal(plan.runId, "e5075e8b-e606-4f56-9c92-1d879cf36910");
  assert.equal(plan.sourceCommit, pins.sourceCommit);
  assert.equal(plan.sourceTree, pins.sourceTree);
  assert.deepEqual(plan.packageSha256, pins.packageSha256);
  assert.deepEqual(plan.toolPins, pins.toolPins);

  assert.throws(
    () => createFreshProofPlanFromPinSet({
      runId: "e5075e8b-e606-4f56-9c92-1d879cf36910",
      approvedPinSetSha256: digest("f"),
      pinSet: pins,
    }),
    /approved pre-approval snapshot/u,
  );
  assert.throws(
    () => createFreshProofPlanFromPinSet({
      runId: "OLD-RUN-ID",
      approvedPinSetSha256: pins.pinSetSha256,
      pinSet: pins,
    }),
    /run id is invalid/u,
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
    () => assessPreApprovalGate({ pinSet: pinSet(), evidence: badGate }),
    /invalid shape/u,
  );
});

test("a Secure Boot Off or unknown baseline remains technically blocked", () => {
  const secureBootOff = evidence();
  secureBootOff.bootAndCodeIntegrityBaselineExact = false;
  assert.deepEqual(
    assessPreApprovalGate({ pinSet: pinSet(), evidence: secureBootOff }),
    {
      verdict: "BLOCKED",
      reasons: ["BOOT_AND_CODE_INTEGRITY_BASELINE_NOT_EXACT"],
    },
  );
});

test("an incomplete, locked, or partially encrypted BitLocker volume remains blocked", () => {
  const invalidVolume = evidence();
  invalidVolume.bitLockerVolumeBaselineExact = false;
  invalidVolume.bitLockerProtectionOn = false;
  invalidVolume.bitLockerProtectionOff = true;
  assert.deepEqual(
    assessPreApprovalGate({ pinSet: pinSet(), evidence: invalidVolume }),
    {
      verdict: "BLOCKED",
      reasons: ["BITLOCKER_VOLUME_BASELINE_NOT_EXACT"],
    },
  );
});

test("an unknown or contradictory BitLocker protection state remains blocked", () => {
  const unknown = evidence();
  unknown.bitLockerProtectionOn = false;
  assert.deepEqual(
    assessPreApprovalGate({ pinSet: pinSet(), evidence: unknown }),
    {
      verdict: "BLOCKED",
      reasons: ["BITLOCKER_PROTECTION_STATE_NOT_EXACT"],
    },
  );

  const contradictory = evidence();
  contradictory.bitLockerProtectionOff = true;
  assert.deepEqual(
    assessPreApprovalGate({ pinSet: pinSet(), evidence: contradictory }),
    {
      verdict: "BLOCKED",
      reasons: ["BITLOCKER_PROTECTION_STATE_NOT_EXACT"],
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
