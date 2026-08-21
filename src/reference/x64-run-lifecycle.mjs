import { createHash } from "node:crypto";

export const X64_RUN_LIFECYCLE_SCHEMA_VERSION = 3;

const UUID_PATTERN = /^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/u;
const GIT_OBJECT_PATTERN = /^[a-f0-9]{40}$/u;
const SHA256_PATTERN = /^[a-f0-9]{64}$/iu;
const FLOW_NAMES = Object.freeze(["Render", "Capture"]);
const COUNT_NAMES = Object.freeze([
  "Active",
  "Disabled",
  "NotPresent",
  "Unplugged",
  "Total",
]);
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
const RESIDUE_COUNT_NAMES = Object.freeze([
  "deviceCount",
  "driverPackageCount",
  "serviceCount",
  "serviceKeyCount",
  "driverStoreFolderCount",
  "legacyBinaryCount",
  "certificateCount",
  "privateKeyCount",
  "signedPackageCount",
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
  const ownKeys = Reflect.ownKeys(value);
  if (
    ownKeys.some((key) => (
      typeof key !== "string" ||
      !isEnumerableDataProperty(value, key)
    ))
  ) {
    throw new TypeError(`${label} has an invalid shape`);
  }
  const actualKeys = ownKeys.sort();
  const requiredKeys = [...expectedKeys].sort();
  if (
    actualKeys.length !== requiredKeys.length ||
    actualKeys.some((key, index) => key !== requiredKeys[index])
  ) {
    throw new TypeError(`${label} has an invalid shape`);
  }
  return value;
}

function requireBoolean(value, label) {
  if (typeof value !== "boolean") throw new TypeError(`${label} must be boolean`);
  return value;
}

function requireNonNegativeInteger(value, label) {
  if (!Number.isSafeInteger(value) || value < 0) {
    throw new TypeError(`${label} must be a non-negative integer`);
  }
  return value;
}

function requireString(value, label) {
  if (typeof value !== "string" || value.length === 0) {
    throw new TypeError(`${label} must be a non-empty string`);
  }
  return value;
}

function normalizeSha256(value, label) {
  if (typeof value !== "string" || !SHA256_PATTERN.test(value)) {
    throw new TypeError(`${label} must be a SHA-256 digest`);
  }
  return value.toLowerCase();
}

function deepFreeze(value) {
  if (value === null || typeof value !== "object" || Object.isFrozen(value)) return value;
  for (const child of Object.values(value)) deepFreeze(child);
  return Object.freeze(value);
}

function canonicalJson(value, ancestors = new Set()) {
  if (value === null) return "null";
  if (typeof value === "string" || typeof value === "boolean") return JSON.stringify(value);
  if (typeof value === "number") {
    if (!Number.isFinite(value)) throw new TypeError("Canonical values must be finite");
    return JSON.stringify(value);
  }
  if (typeof value !== "object") {
    throw new TypeError("Canonical values must be JSON-compatible");
  }
  if (ancestors.has(value)) throw new TypeError("Canonical values must not be cyclic");
  ancestors.add(value);
  try {
    if (Array.isArray(value)) {
      if (Object.getPrototypeOf(value) !== Array.prototype) {
        throw new TypeError("Canonical arrays must use Array.prototype");
      }
      const actualKeys = Reflect.ownKeys(value).filter((key) => key !== "length");
      if (
        actualKeys.length !== value.length ||
        actualKeys.some((key, index) => (
          typeof key !== "string" ||
          key !== String(index) ||
          !isEnumerableDataProperty(value, key)
        ))
      ) {
        throw new TypeError("Canonical arrays must be dense and have no extra properties");
      }
      return `[${value.map((item) => canonicalJson(item, ancestors)).join(",")}]`;
    }
    if (Object.getPrototypeOf(value) !== Object.prototype) {
      throw new TypeError("Canonical objects must be plain objects");
    }
    const ownKeys = Reflect.ownKeys(value);
    if (
      ownKeys.some((key) => (
        typeof key !== "string" ||
        !isEnumerableDataProperty(value, key)
      ))
    ) {
      throw new TypeError("Canonical objects must have enumerable string keys only");
    }
    return `{${ownKeys.sort().map((key) => (
      `${JSON.stringify(key)}:${canonicalJson(value[key], ancestors)}`
    )).join(",")}}`;
  } finally {
    ancestors.delete(value);
  }
}

export function canonicalSha256(value) {
  return createHash("sha256").update(canonicalJson(value), "utf8").digest("hex");
}

function normalizeHashMap(value, expectedKeys, label) {
  requirePlainObject(value, expectedKeys, label);
  return Object.fromEntries(expectedKeys.map((key) => [
    key,
    normalizeSha256(value[key], `${label}.${key}`),
  ]));
}

function normalizeCounts(value, label) {
  requirePlainObject(value, FLOW_NAMES, label);
  const counts = {};
  for (const flow of FLOW_NAMES) {
    requirePlainObject(value[flow], COUNT_NAMES, `${label}.${flow}`);
    const flowCounts = Object.fromEntries(COUNT_NAMES.map((name) => [
      name,
      requireNonNegativeInteger(value[flow][name], `${label}.${flow}.${name}`),
    ]));
    if (
      flowCounts.Active +
      flowCounts.Disabled +
      flowCounts.NotPresent +
      flowCounts.Unplugged !== flowCounts.Total
    ) {
      throw new TypeError(`${label}.${flow} total is inconsistent`);
    }
    counts[flow] = flowCounts;
  }
  return counts;
}

function normalizeSecurity(value, label, { requireProtectedBaseline } = {}) {
  requirePlainObject(value, [
    "readSucceeded",
    "secureBoot",
    "testSigning",
    "noIntegrityChecks",
    "hvci",
    "kmci",
    "bitLocker",
    "pendingReboot",
  ], label);
  requirePlainObject(
    value.readSucceeded,
    ["secureBoot", "bcd", "hvci", "codeIntegrityRuntime", "bitLocker", "pendingReboot"],
    `${label}.readSucceeded`,
  );
  requirePlainObject(
    value.testSigning,
    ["elementPresent", "value", "runtimeEnabled"],
    `${label}.testSigning`,
  );
  requirePlainObject(
    value.noIntegrityChecks,
    ["elementPresent", "value"],
    `${label}.noIntegrityChecks`,
  );
  requirePlainObject(value.hvci, ["configured", "running"], `${label}.hvci`);
  requirePlainObject(
    value.kmci,
    ["enabled", "strictModeEnabled", "auditModeEnabled"],
    `${label}.kmci`,
  );
  requirePlainObject(
    value.bitLocker,
    [
      "volumeStatus",
      "lockStatus",
      "encryptionPercentage",
      "protection",
      "recoveryPasswordProtectorReadSucceeded",
      "recoveryPasswordProtectorCount",
      "recoveryProtectorDigest",
      "recoveryMaterialAccessConfirmed",
    ],
    `${label}.bitLocker`,
  );
  if (
    value.testSigning.value !== null &&
    typeof value.testSigning.value !== "boolean"
  ) {
    throw new TypeError(`${label}.testSigning.value must be boolean or null`);
  }
  if (
    value.noIntegrityChecks.value !== null &&
    typeof value.noIntegrityChecks.value !== "boolean"
  ) {
    throw new TypeError(`${label}.noIntegrityChecks.value must be boolean or null`);
  }
  if (!value.testSigning.elementPresent && value.testSigning.value !== null) {
    throw new TypeError(`${label}.testSigning element is inconsistent`);
  }
  if (!value.noIntegrityChecks.elementPresent && value.noIntegrityChecks.value !== null) {
    throw new TypeError(`${label}.noIntegrityChecks element is inconsistent`);
  }
  const recoveryReadSucceeded = requireBoolean(
    value.bitLocker.recoveryPasswordProtectorReadSucceeded,
    `${label}.bitLocker.recoveryPasswordProtectorReadSucceeded`,
  );
  if (!recoveryReadSucceeded && (
    value.bitLocker.recoveryPasswordProtectorCount !== null ||
    value.bitLocker.recoveryProtectorDigest !== null ||
    value.bitLocker.recoveryMaterialAccessConfirmed !== false
  )) {
    throw new TypeError(`${label}.bitLocker recovery readback is inconsistent`);
  }
  if (recoveryReadSucceeded && (
    value.bitLocker.recoveryPasswordProtectorCount === null ||
    value.bitLocker.recoveryProtectorDigest === null
  )) {
    throw new TypeError(`${label}.bitLocker recovery readback is incomplete`);
  }
  const security = {
    readSucceeded: {
      secureBoot: requireBoolean(
        value.readSucceeded.secureBoot,
        `${label}.readSucceeded.secureBoot`,
      ),
      bcd: requireBoolean(value.readSucceeded.bcd, `${label}.readSucceeded.bcd`),
      hvci: requireBoolean(value.readSucceeded.hvci, `${label}.readSucceeded.hvci`),
      codeIntegrityRuntime: requireBoolean(
        value.readSucceeded.codeIntegrityRuntime,
        `${label}.readSucceeded.codeIntegrityRuntime`,
      ),
      bitLocker: requireBoolean(
        value.readSucceeded.bitLocker,
        `${label}.readSucceeded.bitLocker`,
      ),
      pendingReboot: requireBoolean(
        value.readSucceeded.pendingReboot,
        `${label}.readSucceeded.pendingReboot`,
      ),
    },
    secureBoot: requireBoolean(value.secureBoot, `${label}.secureBoot`),
    testSigning: {
      elementPresent: requireBoolean(
        value.testSigning.elementPresent,
        `${label}.testSigning.elementPresent`,
      ),
      value: value.testSigning.value,
      runtimeEnabled: requireBoolean(
        value.testSigning.runtimeEnabled,
        `${label}.testSigning.runtimeEnabled`,
      ),
    },
    noIntegrityChecks: {
      elementPresent: requireBoolean(
        value.noIntegrityChecks.elementPresent,
        `${label}.noIntegrityChecks.elementPresent`,
      ),
      value: value.noIntegrityChecks.value,
    },
    hvci: {
      configured: requireBoolean(value.hvci.configured, `${label}.hvci.configured`),
      running: requireBoolean(value.hvci.running, `${label}.hvci.running`),
    },
    kmci: {
      enabled: requireBoolean(value.kmci.enabled, `${label}.kmci.enabled`),
      strictModeEnabled: requireBoolean(
        value.kmci.strictModeEnabled,
        `${label}.kmci.strictModeEnabled`,
      ),
      auditModeEnabled: requireBoolean(
        value.kmci.auditModeEnabled,
        `${label}.kmci.auditModeEnabled`,
      ),
    },
    bitLocker: {
      volumeStatus: requireString(
        value.bitLocker.volumeStatus,
        `${label}.bitLocker.volumeStatus`,
      ),
      lockStatus: requireString(value.bitLocker.lockStatus, `${label}.bitLocker.lockStatus`),
      encryptionPercentage: requireNonNegativeInteger(
        value.bitLocker.encryptionPercentage,
        `${label}.bitLocker.encryptionPercentage`,
      ),
      protection: requireString(value.bitLocker.protection, `${label}.bitLocker.protection`),
      recoveryPasswordProtectorReadSucceeded: recoveryReadSucceeded,
      recoveryPasswordProtectorCount: recoveryReadSucceeded
        ? requireNonNegativeInteger(
          value.bitLocker.recoveryPasswordProtectorCount,
          `${label}.bitLocker.recoveryPasswordProtectorCount`,
        )
        : null,
      recoveryProtectorDigest: recoveryReadSucceeded
        ? normalizeSha256(
          value.bitLocker.recoveryProtectorDigest,
          `${label}.bitLocker.recoveryProtectorDigest`,
        )
        : null,
      recoveryMaterialAccessConfirmed: requireBoolean(
        value.bitLocker.recoveryMaterialAccessConfirmed,
        `${label}.bitLocker.recoveryMaterialAccessConfirmed`,
      ),
    },
    pendingReboot: requireBoolean(value.pendingReboot, `${label}.pendingReboot`),
  };
  if (security.bitLocker.encryptionPercentage > 100) {
    throw new TypeError(`${label}.bitLocker.encryptionPercentage is invalid`);
  }
  const testSigningDisabled = (
    (!security.testSigning.elementPresent && security.testSigning.value === null) ||
    (security.testSigning.elementPresent && security.testSigning.value === false)
  );
  if (requireProtectedBaseline && (
    Object.values(security.readSucceeded).some((readSucceeded) => !readSucceeded) ||
    security.secureBoot !== true ||
    !testSigningDisabled ||
    security.testSigning.runtimeEnabled !== false ||
    security.noIntegrityChecks.elementPresent !== false ||
    security.noIntegrityChecks.value !== null ||
    security.hvci.configured !== true ||
    security.hvci.running !== true ||
    security.kmci.enabled !== true ||
    security.kmci.strictModeEnabled !== true ||
    security.kmci.auditModeEnabled !== false ||
    security.bitLocker.volumeStatus !== "FullyEncrypted" ||
    security.bitLocker.lockStatus !== "Unlocked" ||
    security.bitLocker.encryptionPercentage !== 100 ||
    security.bitLocker.protection !== "On" ||
    security.bitLocker.recoveryPasswordProtectorReadSucceeded !== true ||
    security.bitLocker.recoveryPasswordProtectorCount < 1 ||
    security.bitLocker.recoveryMaterialAccessConfirmed !== true ||
    security.pendingReboot !== false
  )) {
    throw new TypeError(`${label} is not a protected baseline`);
  }
  return security;
}

function normalizeSnapshot(value, label, { requireProtectedBaseline = false } = {}) {
  requirePlainObject(value, [
    "defaultDigest",
    "audioInventoryDigest",
    "counts",
    "security",
  ], label);
  return {
    defaultDigest: normalizeSha256(value.defaultDigest, `${label}.defaultDigest`),
    audioInventoryDigest: normalizeSha256(
      value.audioInventoryDigest,
      `${label}.audioInventoryDigest`,
    ),
    counts: normalizeCounts(value.counts, `${label}.counts`),
    security: normalizeSecurity(value.security, `${label}.security`, {
      requireProtectedBaseline,
    }),
  };
}

function normalizeSamplePair(
  value,
  label,
  { requireProtectedBaseline = false, requireEqual = false } = {},
) {
  requirePlainObject(value, ["first", "second"], label);
  const pair = {
    first: normalizeSnapshot(value.first, `${label}.first`, { requireProtectedBaseline }),
    second: normalizeSnapshot(value.second, `${label}.second`, { requireProtectedBaseline }),
  };
  if (requireEqual && canonicalSha256(pair.first) !== canonicalSha256(pair.second)) {
    throw new TypeError(`${label} samples are not stable`);
  }
  return pair;
}

export function createFreshRunManifest(input) {
  requirePlainObject(input, [
    "schemaVersion",
    "runId",
    "sourceCommit",
    "sourceTree",
    "sourceClean",
    "ownerSidDigest",
    "targetScopeDigest",
    "packageSha256",
    "toolPins",
    "initialResidue",
    "baseline",
  ], "Fresh run manifest");
  if (input.schemaVersion !== X64_RUN_LIFECYCLE_SCHEMA_VERSION) {
    throw new TypeError("Fresh run manifest schema version is invalid");
  }
  if (typeof input.runId !== "string" || !UUID_PATTERN.test(input.runId)) {
    throw new TypeError("Fresh run manifest run id is invalid");
  }
  if (typeof input.sourceCommit !== "string" || !GIT_OBJECT_PATTERN.test(input.sourceCommit)) {
    throw new TypeError("Fresh run manifest source commit is invalid");
  }
  if (typeof input.sourceTree !== "string" || !GIT_OBJECT_PATTERN.test(input.sourceTree)) {
    throw new TypeError("Fresh run manifest source tree is invalid");
  }
  if (input.sourceClean !== true) {
    throw new TypeError("Fresh run manifest requires a clean source snapshot");
  }
  const targetScopeDigest = normalizeSha256(
    input.targetScopeDigest,
    "Fresh run manifest target scope",
  );
  const initialResidue = normalizeResidue(input.initialResidue, {
    label: "Fresh run manifest initial residue",
    requireClean: true,
  });
  if (initialResidue.scopeDigest !== targetScopeDigest) {
    throw new TypeError("Fresh run manifest initial residue scope is invalid");
  }
  return deepFreeze({
    schemaVersion: X64_RUN_LIFECYCLE_SCHEMA_VERSION,
    runId: input.runId,
    sourceCommit: input.sourceCommit,
    sourceTree: input.sourceTree,
    sourceClean: true,
    ownerSidDigest: normalizeSha256(input.ownerSidDigest, "Fresh run manifest owner SID"),
    targetScopeDigest,
    packageSha256: normalizeHashMap(
      input.packageSha256,
      PACKAGE_HASH_NAMES,
      "Fresh run manifest package hashes",
    ),
    toolPins: normalizeHashMap(
      input.toolPins,
      TOOL_PIN_NAMES,
      "Fresh run manifest tool pins",
    ),
    initialResidue,
    baseline: normalizeSamplePair(input.baseline, "Fresh run manifest baseline", {
      requireProtectedBaseline: true,
      requireEqual: true,
    }),
  });
}

export function createInitialJournalRecord(manifest) {
  const canonicalManifest = createFreshRunManifest(manifest);
  return deepFreeze({
    schemaVersion: X64_RUN_LIFECYCLE_SCHEMA_VERSION,
    sequence: 0,
    phase: "initialized",
    previousRecordSha256: null,
    manifestSha256: canonicalSha256(canonicalManifest),
    mutationStarted: false,
    restorationRequired: false,
    installAttempts: 0,
    retryCount: 0,
  });
}

function normalizeResidue(value, { label = "Final residue", requireClean = false } = {}) {
  requirePlainObject(
    value,
    ["scopeDigest", "readSucceeded", ...RESIDUE_COUNT_NAMES],
    label,
  );
  const readSucceeded = requireBoolean(value.readSucceeded, `${label} read status`);
  const residue = {
    scopeDigest: normalizeSha256(value.scopeDigest, `${label} scope`),
    readSucceeded,
  };
  for (const name of RESIDUE_COUNT_NAMES) {
    if (!readSucceeded) {
      if (value[name] !== null) {
        throw new TypeError(`Unread ${label} counts must be null`);
      }
      residue[name] = null;
    } else {
      residue[name] = requireNonNegativeInteger(value[name], `${label} ${name}`);
    }
  }
  if (requireClean && (
    !readSucceeded ||
    RESIDUE_COUNT_NAMES.some((name) => residue[name] !== 0)
  )) {
    throw new TypeError(`${label} is not a clean target baseline`);
  }
  return residue;
}

export function evaluateFinalRestoration(input) {
  requirePlainObject(
    input,
    ["manifest", "initialRecord", "after", "phase", "residue"],
    "Final restoration input",
  );
  const manifest = createFreshRunManifest(input.manifest);
  const expectedInitialRecord = createInitialJournalRecord(manifest);
  requirePlainObject(
    input.initialRecord,
    Object.keys(expectedInitialRecord),
    "Final restoration initial record",
  );
  const initialRecordMatches = (
    canonicalSha256(input.initialRecord) === canonicalSha256(expectedInitialRecord)
  );
  const afterSamples = normalizeSamplePair(input.after, "Final restoration readback", {
    requireProtectedBaseline: false,
    requireEqual: false,
  });
  const readbackStable = (
    canonicalSha256(afterSamples.first) === canonicalSha256(afterSamples.second)
  );
  const before = manifest.baseline.first;
  const after = afterSamples.first;
  const phase = requireString(input.phase, "Final restoration phase");
  const residue = normalizeResidue(input.residue);
  const reasons = [];
  if (!initialRecordMatches) reasons.push("INITIAL_RECORD_NOT_BOUND");
  if (phase !== "final-restored") reasons.push("PHASE_NOT_FINAL_RESTORED");
  if (!readbackStable) reasons.push("READBACK_NOT_STABLE");
  if (canonicalSha256(before.security) !== canonicalSha256(after.security)) {
    reasons.push("SECURITY_BASELINE_MISMATCH");
  }
  if (canonicalSha256(before.counts) !== canonicalSha256(after.counts)) {
    reasons.push("AUDIO_COUNT_VECTOR_MISMATCH");
  }
  if (before.defaultDigest !== after.defaultDigest) {
    reasons.push("DEFAULT_AUDIO_DIGEST_MISMATCH");
  }
  if (before.audioInventoryDigest !== after.audioInventoryDigest) {
    reasons.push("AUDIO_INVENTORY_DIGEST_MISMATCH");
  }
  if (residue.scopeDigest !== manifest.targetScopeDigest) {
    reasons.push("TARGET_SCOPE_MISMATCH");
  } else if (!residue.readSucceeded) {
    reasons.push("TARGET_RESIDUE_UNREADABLE");
  } else if (RESIDUE_COUNT_NAMES.some((name) => residue[name] !== 0)) {
    reasons.push("TARGET_RESIDUE_REMAINS");
  }
  return deepFreeze({
    verdict: reasons.length === 0 ? "PASS" : "NOT_PROVEN",
    reasons,
  });
}
