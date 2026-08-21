import { canonicalSha256 } from "./x64-run-lifecycle.mjs";
import { normalizeVerifiedX64ProofPinSet } from "./x64-proof-pins.mjs";

export const X64_FRESH_PROOF_PLAN_SCHEMA_VERSION = 3;

const UUID_PATTERN = /^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/u;
const GIT_OBJECT_PATTERN = /^[a-f0-9]{40}$/u;
const SHA256_PATTERN = /^[a-f0-9]{64}$/iu;
const PACKAGE_HASH_NAMES = Object.freeze(["inf", "sys", "cat"]);
const TOOL_PIN_NAMES = Object.freeze([
  "readiness",
  "observer",
  "liveHarness",
  "protectedReceipts",
  "devgen",
  "inf2cat",
  "signtool",
  "pnputil",
]);
const BOOLEAN_EVIDENCE_NAMES = Object.freeze([
  "elevatedSamplesStable",
  "elevatedReadbackComplete",
  "pinSetCaptureSamplesStable",
  "pinSetIndependentReviewPassed",
  "wvacCoreTestsPassed",
  "wvacNativeTestsPassed",
  "chappyObserverTestsPassed",
  "liveHarnessSelftestPassed",
  "protectedReceiptsSelftestPassed",
  "protectedReceiptsMissingRootVerifyPassed",
  "targetAbsentProbeSamplesStable",
  "targetAbsentAttestorSmokePassed",
  "observerPreflightPassed",
  "productionReceiptRootReadSucceeded",
  "productionReceiptRootAbsent",
  "endpointAttestorReady",
  "protectedReceiptContractReady",
  "bootAndCodeIntegrityBaselineExact",
  "bitLockerVolumeBaselineExact",
  "bitLockerProtectionOn",
  "bitLockerProtectionOff",
  "recoveryPasswordProtectorPresent",
  "recoveryMaterialAccessConfirmed",
  "pendingReboot",
  "pendingRebootExactlyClassifiedNonTarget",
  "targetResidueReadSucceeded",
  "targetResidueClean",
  "legacyCertificateFamilyReadSucceeded",
  "legacyCertificateFamilyClean",
  "audioSamplesStable",
  "defaultDigestCaptured",
  "audioInventoryDigestCaptured",
]);
const EVIDENCE_NAMES = Object.freeze([
  ...BOOLEAN_EVIDENCE_NAMES,
  "independentlyReviewedPinSetSha256",
]);

function isEnumerableDataProperty(value, key) {
  const descriptor = Object.getOwnPropertyDescriptor(value, key);
  return (
    descriptor?.enumerable === true &&
    Object.hasOwn(descriptor, "value") &&
    descriptor.get === undefined &&
    descriptor.set === undefined
  );
}

function requirePlainObject(value, expectedKeys, label) {
  if (
    value === null ||
    typeof value !== "object" ||
    Array.isArray(value) ||
    Object.getPrototypeOf(value) !== Object.prototype
  ) {
    throw new TypeError(`${label} must be a plain object`);
  }
  const actualKeys = Reflect.ownKeys(value);
  if (actualKeys.some((key) => (
    typeof key !== "string" || !isEnumerableDataProperty(value, key)
  ))) {
    throw new TypeError(`${label} has an invalid shape`);
  }
  const sortedActual = actualKeys.sort();
  const sortedExpected = [...expectedKeys].sort();
  if (
    sortedActual.length !== sortedExpected.length ||
    sortedActual.some((key, index) => key !== sortedExpected[index])
  ) {
    throw new TypeError(`${label} has an invalid shape`);
  }
  return value;
}

function requireBoolean(value, label) {
  if (typeof value !== "boolean") throw new TypeError(`${label} must be boolean`);
  return value;
}

function normalizeSha256(value, label) {
  if (typeof value !== "string" || !SHA256_PATTERN.test(value)) {
    throw new TypeError(`${label} must be a SHA-256 digest`);
  }
  return value.toLowerCase();
}

function normalizeHashMap(value, expectedKeys, label) {
  requirePlainObject(value, expectedKeys, label);
  return Object.fromEntries(expectedKeys.map((key) => [
    key,
    normalizeSha256(value[key], `${label}.${key}`),
  ]));
}

function deepFreeze(value) {
  if (value === null || typeof value !== "object" || Object.isFrozen(value)) return value;
  for (const child of Object.values(value)) deepFreeze(child);
  return Object.freeze(value);
}

const TARGET = deepFreeze({
  hardwareId: "Root\\FukaminVirtualAudioCable",
  provider: "Fukamin Lab",
  originalInfName: "VirtualAudioCable.inf",
  serviceName: "wvac",
  endpointRoles: [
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
  ],
});

const MUTATIONS = deepFreeze([
  {
    order: 1,
    id: "CREATE_FRESH_SIGNING_ASSETS",
    forward: "Create one private run directory, one DPAPI-protected privacy-key envelope, one run-owned package copy, one run-owned signing certificate and private key, and only the required store copies; sign and verify only that copy.",
    inverse: "Before final digest comparison, remove only the exact signed package plus certificate DER/thumbprint store copies and private key captured for this run. After that comparison, remove only the exact privacy-key envelope and run directory.",
    receiptFields: [
      "privacyKeyEnvelopeDigest",
      "runPackageDigest",
      "certificateThumbprint",
      "certificateDerSha256",
      "certificatePrivateKeyContainerDigest",
    ],
  },
  {
    order: 2,
    id: "SUSPEND_BITLOCKER_PROTECTION",
    forward: "Suspend protection on C: only when the protected baseline requires security or firmware reboots.",
    inverse: "Resume protection on C: and verify the exact protected baseline after all boot settings and firmware state are restored.",
    receiptFields: ["bitLockerBefore", "bitLockerAfterSuspend", "bitLockerAfterResume"],
  },
  {
    order: 3,
    id: "CHANGE_SECURE_BOOT_IF_REQUIRED",
    forward: "Change Secure Boot only from the required protected On baseline to the approved temporary Off value; an Off or unknown baseline blocks this proof.",
    inverse: "Restore Secure Boot to the required On baseline before BitLocker protection is resumed.",
    receiptFields: ["secureBootBefore", "secureBootDuring", "secureBootAfter"],
  },
  {
    order: 4,
    id: "ENABLE_TEST_SIGNING",
    forward: "Set only the current loader TESTSIGNING element to On; never change nointegritychecks or HVCI/KMCI.",
    inverse: "Restore the current loader TESTSIGNING element to the exact baseline presence and value, then verify runtime TESTSIGNING is disabled after reboot.",
    receiptFields: [
      "testSigningElementPresentBefore",
      "testSigningValueBefore",
      "testSigningRuntimeDuring",
      "testSigningElementPresentAfter",
      "testSigningValueAfter",
      "testSigningRuntimeAfter",
    ],
  },
  {
    order: 5,
    id: "CREATE_ONE_ROOT_DEVICE",
    forward: "Create exactly one ROOT test device with the fixed hardware ID and the fresh planned instance leaf.",
    inverse: "Remove only the exact device instance ID captured from that creation.",
    receiptFields: ["createdDeviceInstanceIdDigest"],
  },
  {
    order: 6,
    id: "ADD_INSTALL_ONE_DRIVER_PACKAGE",
    forward: "Add and install exactly one verified run-owned INF package for the created device.",
    inverse: "Before final digest comparison and after the exact device is removed, delete only the exact published OEM INF captured from this add operation, without force.",
    receiptFields: [
      "publishedInfDigest",
      "installedPackageDigest",
      "attestationSelectorEnvelopeDigest",
      "postInstallAttestationEvidenceHmac",
    ],
  },
]);

const TRANSITIONS = deepFreeze([
  {
    id: "ESTABLISH_PROTECTED_BITLOCKER_BASELINE",
    safeguard: "When arrival read-back is FullyEncrypted, Unlocked and 100% but BitLocker Protection is Off, grouped Owner approval permits Resume-BitLocker on C: as the first and only mutation before any reboot. Continue only after two new stable elevated samples prove Protection On with every other invariant unchanged. The arrival Off state is never a rollback target.",
  },
  {
    id: "PRELIMINARY_REBOOT_BEFORE_MUTATIONS",
    safeguard: "When an exactly classified non-target pendingReboot is true, grouped Owner approval includes exactly one preliminary reboot, but only after two stable elevated samples prove BitLocker Protection On. Begin no proof mutation unless two new post-reboot elevated samples are stable and prove pendingReboot=false with every technical gate satisfied.",
  },
  {
    id: "REBOOT_AFTER_SECURE_BOOT_CHANGE",
    safeguard: "Continue only after elevated read-back proves the expected Secure Boot, BitLocker, HVCI/KMCI and nointegritychecks state.",
  },
  {
    id: "REBOOT_AFTER_TEST_SIGNING_CHANGE",
    safeguard: "Continue only after elevated read-back proves the expected runtime TESTSIGNING state while HVCI/KMCI remain enforced.",
  },
  {
    id: "REBOOT_DURING_RESTORATION",
    safeguard: "Attempt Resume-BitLocker only after read-back proves the exact TESTSIGNING, Secure Boot, nointegritychecks, HVCI/KMCI and encrypted-volume restoration prerequisites. After Resume, require two stable elevated samples to prove BitLocker Protection On together with the exact final security baseline and zero target residue.",
  },
]);

const TRIAL_MODES = deepFreeze(["shared", "exclusive"]);
const TRIAL_CASES = deepFreeze(["a", "b", "simultaneous"]);
const TRIAL_STAGES = deepFreeze([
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

const TRIAL_MATRIX = deepFreeze(TRIAL_STAGES.flatMap((stage) => (
  TRIAL_MODES.flatMap((mode) => TRIAL_CASES.map((trialCase) => {
    const order = (
      (stage.order - 1) * TRIAL_MODES.length * TRIAL_CASES.length +
      TRIAL_MODES.indexOf(mode) * TRIAL_CASES.length +
      TRIAL_CASES.indexOf(trialCase) +
      1
    );
    const id = `${stage.id}-${mode}-${trialCase}`;
    return {
      order,
      id,
      stageOrder: stage.order,
      stage: stage.id,
      mode,
      case: trialCase,
      seconds: stage.seconds,
      observerDurationMilliseconds: stage.observerDurationMilliseconds,
      verifyReceiptId: `verify-${id}`,
      observerReceiptId: `observer-${id}`,
    };
  }))
)));

export const X64_FRESH_PROOF_TRIAL_MATRIX = TRIAL_MATRIX;
export const X64_FRESH_PROOF_TRIAL_MATRIX_SHA256 = canonicalSha256(TRIAL_MATRIX);

const ACCEPTANCE = deepFreeze({
  installAttempts: 1,
  postInstallStableSamples: 2,
  activeEndpointRoles: 4,
  stageOrder: TRIAL_STAGES.map(({ id }) => id),
  stages: structuredClone(TRIAL_STAGES),
  modes: structuredClone(TRIAL_MODES),
  cases: structuredClone(TRIAL_CASES),
  expectedTrialCount: TRIAL_MATRIX.length,
  trialMatrix: structuredClone(TRIAL_MATRIX),
  endpointAttestationContract: {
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
  },
  trialEvidenceContract: {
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
  },
  sameReviewedRunBinding: {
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
  },
  requirements: [
    "secure-boot-on-protected-baseline",
    "exact-four-role-contract",
    "short-then-five-minute-then-thirty-minute",
    "six-case-specific-trials-per-stage",
    "distinct-receipts-and-digests-per-trial",
    "real-monotonic-duration-proof",
    "all-eighteen-trials-pass",
    "same-reviewed-source-pins-and-default-baseline",
    "stdin-only-exact-endpoint-attestation",
    "post-install-and-all-trial-attestation-hmac-identical",
    "protected-selector-package-source-receipt-binding",
    "runtime-driver-inf-is-not-package-content-or-name-guid-proof",
    "cable-a-and-b-independent",
    "no-self-loop-or-cross-leakage",
    "pre-and-post-signal-silence",
    "tail-stability",
    "default-audio-unchanged",
    "full-security-and-residue-restoration",
  ],
});

const FORBIDDEN_ACTIONS = deepFreeze([
  "second-install-or-device-create",
  "nointegritychecks-change",
  "hvci-or-kmci-change",
  "ordinary-audio-device-change",
  "default-audio-volume-or-mute-change",
  "wildcard-force-or-manual-residue-cleanup",
  "unplanned-inf-guid-node-or-registry-edit",
  "alternate-certificate-package-or-tool",
  "driver-verifier-or-hlk",
]);

export function createFreshProofPlan(input) {
  requirePlainObject(input, [
    "schemaVersion",
    "runId",
    "sourceCommit",
    "sourceTree",
    "sourceClean",
    "packageSha256",
    "toolPins",
  ], "Fresh proof plan input");
  if (input.schemaVersion !== X64_FRESH_PROOF_PLAN_SCHEMA_VERSION) {
    throw new TypeError("Fresh proof plan schema version is invalid");
  }
  if (typeof input.runId !== "string" || !UUID_PATTERN.test(input.runId)) {
    throw new TypeError("Fresh proof plan run id is invalid");
  }
  if (typeof input.sourceCommit !== "string" || !GIT_OBJECT_PATTERN.test(input.sourceCommit)) {
    throw new TypeError("Fresh proof plan source commit is invalid");
  }
  if (typeof input.sourceTree !== "string" || !GIT_OBJECT_PATTERN.test(input.sourceTree)) {
    throw new TypeError("Fresh proof plan source tree is invalid");
  }
  if (input.sourceClean !== true) {
    throw new TypeError("Fresh proof plan requires a clean source snapshot");
  }
  const compactRunId = input.runId.replaceAll("-", "");
  return deepFreeze({
    schemaVersion: X64_FRESH_PROOF_PLAN_SCHEMA_VERSION,
    planKind: "x64-fresh-proof-manual-only",
    authority: "NONE",
    runId: input.runId,
    sourceCommit: input.sourceCommit,
    sourceTree: input.sourceTree,
    sourceClean: true,
    packageSha256: normalizeHashMap(
      input.packageSha256,
      PACKAGE_HASH_NAMES,
      "Fresh proof plan package hashes",
    ),
    toolPins: normalizeHashMap(
      input.toolPins,
      TOOL_PIN_NAMES,
      "Fresh proof plan tool pins",
    ),
    target: structuredClone(TARGET),
    plannedSelectors: {
      certificateLabel: `WVAC Test ${input.runId}`,
      deviceInstanceLeaf: `WVAC_${compactRunId}`,
    },
    mutations: structuredClone(MUTATIONS),
    transitions: structuredClone(TRANSITIONS),
    acceptance: structuredClone(ACCEPTANCE),
    forbiddenActions: structuredClone(FORBIDDEN_ACTIONS),
  });
}

export function createFreshProofPlanFromPinSet(input) {
  requirePlainObject(input, [
    "runId",
    "approvedPinSetSha256",
    "pinSet",
  ], "Fresh proof plan pin-set input");
  const pinSet = normalizeVerifiedX64ProofPinSet(input.pinSet);
  const approvedPinSetSha256 = normalizeSha256(
    input.approvedPinSetSha256,
    "Fresh proof plan approved pin-set digest",
  );
  if (pinSet.pinSetSha256 !== approvedPinSetSha256) {
    throw new TypeError("Fresh proof plan pin set does not match the approved pre-approval snapshot");
  }
  return createFreshProofPlan({
    schemaVersion: X64_FRESH_PROOF_PLAN_SCHEMA_VERSION,
    runId: input.runId,
    sourceCommit: pinSet.sourceCommit,
    sourceTree: pinSet.sourceTree,
    sourceClean: true,
    packageSha256: pinSet.packageSha256,
    toolPins: pinSet.toolPins,
  });
}

function normalizeCanonicalPlan(value, label) {
  requirePlainObject(value, [
    "schemaVersion",
    "planKind",
    "authority",
    "runId",
    "sourceCommit",
    "sourceTree",
    "sourceClean",
    "packageSha256",
    "toolPins",
    "target",
    "plannedSelectors",
    "mutations",
    "transitions",
    "acceptance",
    "forbiddenActions",
  ], label);
  const expected = createFreshProofPlan({
    schemaVersion: value.schemaVersion,
    runId: value.runId,
    sourceCommit: value.sourceCommit,
    sourceTree: value.sourceTree,
    sourceClean: value.sourceClean,
    packageSha256: value.packageSha256,
    toolPins: value.toolPins,
  });
  if (canonicalSha256(value) !== canonicalSha256(expected)) {
    throw new TypeError(`${label} does not match the fixed plan`);
  }
  return expected;
}

export function createPlannedProofRecord(plan) {
  const canonicalPlan = normalizeCanonicalPlan(plan, "Planned proof record plan");
  return deepFreeze({
    schemaVersion: X64_FRESH_PROOF_PLAN_SCHEMA_VERSION,
    recordKind: "planned-no-mutation",
    sequence: 0,
    planSha256: canonicalSha256(canonicalPlan),
    mutationStarted: false,
    restorationRequired: false,
    authority: "NONE",
  });
}

export function assessPreApprovalGate(input) {
  requirePlainObject(input, ["pinSet", "evidence"], "Pre-approval gate input");
  const pinSet = normalizeVerifiedX64ProofPinSet(input.pinSet);
  requirePlainObject(input.evidence, EVIDENCE_NAMES, "Pre-approval evidence");
  const evidence = Object.fromEntries(BOOLEAN_EVIDENCE_NAMES.map((name) => [
    name,
    requireBoolean(input.evidence[name], `Pre-approval evidence.${name}`),
  ]));
  const independentlyReviewedPinSetSha256 = normalizeSha256(
    input.evidence.independentlyReviewedPinSetSha256,
    "Pre-approval evidence.independentlyReviewedPinSetSha256",
  );
  const reasons = [];
  if (independentlyReviewedPinSetSha256 !== pinSet.pinSetSha256) {
    reasons.push("INDEPENDENTLY_REVIEWED_PIN_SET_DIGEST_MISMATCH");
  }
  const requiredTrue = [
    ["elevatedSamplesStable", "ELEVATED_SAMPLES_NOT_STABLE"],
    ["elevatedReadbackComplete", "ELEVATED_READBACK_INCOMPLETE"],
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
    ["endpointAttestorReady", "ENDPOINT_ATTESTOR_NOT_READY"],
    ["protectedReceiptContractReady", "PROTECTED_RECEIPT_CONTRACT_NOT_READY"],
    ["bootAndCodeIntegrityBaselineExact", "BOOT_AND_CODE_INTEGRITY_BASELINE_NOT_EXACT"],
    ["bitLockerVolumeBaselineExact", "BITLOCKER_VOLUME_BASELINE_NOT_EXACT"],
    ["recoveryPasswordProtectorPresent", "RECOVERY_PASSWORD_PROTECTOR_NOT_PROVEN"],
    ["targetResidueReadSucceeded", "TARGET_RESIDUE_UNREADABLE"],
    ["targetResidueClean", "TARGET_RESIDUE_NOT_CLEAN"],
    ["legacyCertificateFamilyReadSucceeded", "LEGACY_CERTIFICATE_FAMILY_UNREADABLE"],
    ["legacyCertificateFamilyClean", "LEGACY_CERTIFICATE_FAMILY_NOT_CLEAN"],
    ["audioSamplesStable", "AUDIO_SAMPLES_NOT_STABLE"],
    ["defaultDigestCaptured", "DEFAULT_AUDIO_BASELINE_MISSING"],
    ["audioInventoryDigestCaptured", "AUDIO_INVENTORY_BASELINE_MISSING"],
  ];
  for (const [name, reason] of requiredTrue) {
    if (!evidence[name]) reasons.push(reason);
  }
  if (evidence.bitLockerProtectionOn === evidence.bitLockerProtectionOff) {
    reasons.push("BITLOCKER_PROTECTION_STATE_NOT_EXACT");
  }
  if (evidence.pendingReboot && !evidence.pendingRebootExactlyClassifiedNonTarget) {
    reasons.push("PENDING_REBOOT_NOT_EXACTLY_CLASSIFIED_NON_TARGET");
  }
  if (!evidence.pendingReboot && evidence.pendingRebootExactlyClassifiedNonTarget) {
    reasons.push("PENDING_REBOOT_CLASSIFICATION_WITHOUT_PENDING_REBOOT");
  }
  if (reasons.length > 0) {
    return deepFreeze({ verdict: "BLOCKED", reasons });
  }
  const approvalReasons = [];
  if (!evidence.recoveryMaterialAccessConfirmed) {
    approvalReasons.push(
      "OWNER_MUST_EXPLICITLY_CONFIRM_USABLE_RECOVERY_MATERIAL_ACCESS_IN_SAME_RESPONSE_WITHOUT_IT_PHASE_0_IS_FORBIDDEN",
    );
  }
  if (evidence.bitLockerProtectionOff) {
    approvalReasons.push(
      "GROUPED_OWNER_APPROVAL_FIRST_RESUMES_BITLOCKER_AND_REQUIRES_TWO_STABLE_PROTECTION_ON_READBACKS_BEFORE_ANY_REBOOT",
    );
  }
  approvalReasons.push(evidence.pendingReboot
    ? "GROUPED_OWNER_APPROVAL_INCLUDES_ONE_CLASSIFIED_PRELIMINARY_REBOOT_AFTER_PROTECTION_ON_AND_CONDITIONAL_MUTATIONS"
    : "OS_SECURITY_DEVICE_AND_REBOOT_MUTATIONS_REQUIRE_OWNER_APPROVAL");
  return deepFreeze({
    verdict: "OWNER_APPROVAL_REQUIRED",
    reasons: approvalReasons,
  });
}
