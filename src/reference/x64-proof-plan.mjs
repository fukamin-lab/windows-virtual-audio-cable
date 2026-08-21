import { canonicalSha256 } from "./x64-run-lifecycle.mjs";

export const X64_FRESH_PROOF_PLAN_SCHEMA_VERSION = 1;

const UUID_PATTERN = /^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/u;
const GIT_OBJECT_PATTERN = /^[a-f0-9]{40}$/u;
const SHA256_PATTERN = /^[a-f0-9]{64}$/iu;
const PACKAGE_HASH_NAMES = Object.freeze(["inf", "sys", "cat"]);
const TOOL_PIN_NAMES = Object.freeze([
  "readiness",
  "observer",
  "liveHarness",
  "devgen",
  "inf2cat",
  "signtool",
  "pnputil",
]);
const EVIDENCE_NAMES = Object.freeze([
  "elevatedSamplesStable",
  "elevatedReadbackComplete",
  "sourceAndToolPinsMatch",
  "protectedSecurityBaseline",
  "recoveryPasswordProtectorPresent",
  "recoveryMaterialAccessConfirmed",
  "pendingReboot",
  "targetResidueReadSucceeded",
  "targetResidueClean",
  "legacyCertificateFamilyReadSucceeded",
  "legacyCertificateFamilyClean",
  "audioSamplesStable",
  "defaultDigestCaptured",
  "audioInventoryDigestCaptured",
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
    receiptFields: ["publishedInfDigest", "installedPackageDigest"],
  },
]);

const TRANSITIONS = deepFreeze([
  {
    id: "PRELIMINARY_REBOOT_BEFORE_MUTATIONS",
    safeguard: "When pendingReboot is true, grouped Owner approval includes exactly one preliminary reboot; begin no other mutation unless two new elevated samples are stable and prove pendingReboot=false with every technical gate satisfied.",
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
    safeguard: "Resume BitLocker only after the final two stable elevated samples prove the exact security baseline and zero target residue.",
  },
]);

const ACCEPTANCE = deepFreeze({
  installAttempts: 1,
  postInstallStableSamples: 2,
  activeEndpointRoles: 4,
  sharedSeconds: 10,
  exclusiveSeconds: 300,
  cases: ["cable-a", "cable-b", "simultaneous"],
  requirements: [
    "secure-boot-on-protected-baseline",
    "exact-four-role-contract",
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
  requirePlainObject(input, ["plan", "evidence"], "Pre-approval gate input");
  normalizeCanonicalPlan(input.plan, "Pre-approval gate plan");
  requirePlainObject(input.evidence, EVIDENCE_NAMES, "Pre-approval evidence");
  const evidence = Object.fromEntries(EVIDENCE_NAMES.map((name) => [
    name,
    requireBoolean(input.evidence[name], `Pre-approval evidence.${name}`),
  ]));
  const reasons = [];
  const requiredTrue = [
    ["elevatedSamplesStable", "ELEVATED_SAMPLES_NOT_STABLE"],
    ["elevatedReadbackComplete", "ELEVATED_READBACK_INCOMPLETE"],
    ["sourceAndToolPinsMatch", "SOURCE_OR_TOOL_PIN_MISMATCH"],
    ["protectedSecurityBaseline", "SECURITY_BASELINE_NOT_PROTECTED"],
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
  if (reasons.length > 0) {
    return deepFreeze({ verdict: "BLOCKED", reasons });
  }
  const approvalReasons = [];
  if (!evidence.recoveryMaterialAccessConfirmed) {
    approvalReasons.push(
      "OWNER_MUST_EXPLICITLY_CONFIRM_USABLE_RECOVERY_MATERIAL_ACCESS_IN_SAME_RESPONSE_WITHOUT_IT_PHASE_0_IS_FORBIDDEN",
    );
  }
  approvalReasons.push(evidence.pendingReboot
    ? "GROUPED_OWNER_APPROVAL_INCLUDES_PRELIMINARY_REBOOT_AND_CONDITIONAL_MUTATIONS"
    : "OS_SECURITY_DEVICE_AND_REBOOT_MUTATIONS_REQUIRE_OWNER_APPROVAL");
  return deepFreeze({
    verdict: "OWNER_APPROVAL_REQUIRED",
    reasons: approvalReasons,
  });
}
