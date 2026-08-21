import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import test from "node:test";

import {
  X64_RUN_LIFECYCLE_SCHEMA_VERSION,
  canonicalSha256,
  createFreshRunManifest,
  createInitialJournalRecord,
  evaluateFinalRestoration,
} from "../src/reference/x64-run-lifecycle.mjs";

function digest(character) {
  return character.repeat(64);
}

function counts(renderActive = 1, captureActive = 1) {
  return {
    Render: {
      Active: renderActive,
      Disabled: 0,
      NotPresent: 2,
      Unplugged: 1,
      Total: renderActive + 3,
    },
    Capture: {
      Active: captureActive,
      Disabled: 1,
      NotPresent: 1,
      Unplugged: 0,
      Total: captureActive + 2,
    },
  };
}

function security() {
  return {
    readSucceeded: {
      secureBoot: true,
      bcd: true,
      hvci: true,
      codeIntegrityRuntime: true,
      bitLocker: true,
      pendingReboot: true,
    },
    secureBoot: true,
    testSigning: {
      elementPresent: false,
      value: null,
      runtimeEnabled: false,
    },
    noIntegrityChecks: {
      elementPresent: false,
      value: null,
    },
    hvci: {
      configured: true,
      running: true,
    },
    kmci: {
      enabled: true,
      strictModeEnabled: true,
      auditModeEnabled: false,
    },
    bitLocker: {
      volumeStatus: "FullyEncrypted",
      lockStatus: "Unlocked",
      encryptionPercentage: 100,
      protection: "On",
      recoveryPasswordProtectorReadSucceeded: true,
      recoveryPasswordProtectorCount: 1,
      recoveryProtectorDigest: digest("f"),
      recoveryMaterialAccessConfirmed: true,
    },
    pendingReboot: false,
  };
}

function manifest() {
  const baselineSnapshot = {
    defaultDigest: digest("8"),
    audioInventoryDigest: digest("9"),
    counts: counts(),
    security: security(),
  };
  return {
    schemaVersion: X64_RUN_LIFECYCLE_SCHEMA_VERSION,
    runId: "e5075e8b-e606-4f56-9c92-1d879cf36910",
    sourceCommit: "1".repeat(40),
    sourceTree: "2".repeat(40),
    sourceClean: true,
    ownerSidDigest: digest("a"),
    targetScopeDigest: digest("e"),
    packageSha256: {
      inf: digest("b"),
      sys: digest("c"),
      cat: digest("d"),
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
    initialResidue: cleanResidue(),
    baseline: {
      first: baselineSnapshot,
      second: structuredClone(baselineSnapshot),
    },
  };
}

function snapshotFromManifest(value = manifest()) {
  return {
    defaultDigest: value.baseline.first.defaultDigest,
    audioInventoryDigest: value.baseline.first.audioInventoryDigest,
    counts: structuredClone(value.baseline.first.counts),
    security: structuredClone(value.baseline.first.security),
  };
}

function cleanResidue(scopeDigest = digest("e")) {
  return {
    scopeDigest,
    readSucceeded: true,
    deviceCount: 0,
    driverPackageCount: 0,
    serviceCount: 0,
    serviceKeyCount: 0,
    driverStoreFolderCount: 0,
    legacyBinaryCount: 0,
    certificateCount: 0,
    privateKeyCount: 0,
    signedPackageCount: 0,
  };
}

function restorationInput() {
  const runManifest = manifest();
  const baseline = snapshotFromManifest(runManifest);
  return {
    manifest: runManifest,
    initialRecord: structuredClone(createInitialJournalRecord(runManifest)),
    after: {
      first: baseline,
      second: structuredClone(baseline),
    },
    phase: "final-restored",
    residue: cleanResidue(),
  };
}

test("fresh manifest is exact, detached, deeply frozen, and canonical", () => {
  const input = manifest();
  input.packageSha256.inf = input.packageSha256.inf.toUpperCase();
  const result = createFreshRunManifest(input);

  assert.equal(result.packageSha256.inf, digest("b"));
  assert.equal(Object.isFrozen(result), true);
  assert.equal(Object.isFrozen(result.baseline.first.security.bitLocker), true);
  input.baseline.first.counts.Render.Active = 99;
  assert.equal(result.baseline.first.counts.Render.Active, 1);
  assert.equal(
    canonicalSha256({ z: [1, true], a: "value" }),
    canonicalSha256({ a: "value", z: [1, true] }),
  );

  assert.throws(() => canonicalSha256(Array(1)), /dense/u);
  const hugeSparseArray = [];
  hugeSparseArray.length = 0xffffffff;
  assert.throws(() => canonicalSha256(hugeSparseArray), /dense/u);
  const extraArray = [1];
  extraArray.extra = true;
  assert.throws(() => canonicalSha256(extraArray), /extra properties/u);
  class CustomArray extends Array {}
  assert.throws(() => canonicalSha256(new CustomArray(1)), /Array\.prototype/u);
  const accessor = {};
  Object.defineProperty(accessor, "value", {
    enumerable: true,
    get() { return "unstable"; },
  });
  assert.throws(() => canonicalSha256(accessor), /enumerable string keys only/u);
  const nonEnumerable = {};
  Object.defineProperty(nonEnumerable, "hidden", { value: true });
  assert.throws(() => canonicalSha256(nonEnumerable), /enumerable string keys only/u);
  const cyclic = {};
  cyclic.self = cyclic;
  assert.throws(() => canonicalSha256(cyclic), /cyclic/u);
  assert.throws(() => canonicalSha256(1n), /JSON-compatible/u);
  assert.throws(() => canonicalSha256(Number.NaN), /finite/u);
  assert.throws(() => canonicalSha256(Object.create(null)), /plain objects/u);
});

test("manifest rejects unknown shape, missing fields, dirty source, and stale identities", () => {
  const extra = manifest();
  extra.privatePath = "forbidden";
  assert.throws(() => createFreshRunManifest(extra), /invalid shape/u);

  const symbolExtra = manifest();
  symbolExtra[Symbol("private")] = true;
  assert.throws(() => createFreshRunManifest(symbolExtra), /invalid shape/u);

  const missing = manifest();
  delete missing.toolPins.pnputil;
  assert.throws(() => createFreshRunManifest(missing), /invalid shape/u);

  const dirty = manifest();
  dirty.sourceClean = false;
  assert.throws(() => createFreshRunManifest(dirty), /clean source snapshot/u);

  const wrongRun = manifest();
  wrongRun.runId = "OLD-RUN-ID";
  assert.throws(() => createFreshRunManifest(wrongRun), /run id is invalid/u);

  const nonV4Run = manifest();
  nonV4Run.runId = "e5075e8b-e606-1f56-9c92-1d879cf36910";
  assert.throws(() => createFreshRunManifest(nonV4Run), /run id is invalid/u);

  const uppercaseV4Run = manifest();
  uppercaseV4Run.runId = "E5075E8B-E606-4F56-9C92-1D879CF36910";
  assert.throws(() => createFreshRunManifest(uppercaseV4Run), /run id is invalid/u);

  const wrongHash = manifest();
  wrongHash.packageSha256.sys = "not-a-hash";
  assert.throws(() => createFreshRunManifest(wrongHash), /SHA-256/u);
});

test("manifest requires two equal count snapshots and protected security", () => {
  const inconsistent = manifest();
  inconsistent.baseline.first.counts.Render.Total += 1;
  assert.throws(() => createFreshRunManifest(inconsistent), /total is inconsistent/u);

  const unstable = manifest();
  unstable.baseline.second.counts.Render.Active += 1;
  unstable.baseline.second.counts.Render.Total += 1;
  assert.throws(() => createFreshRunManifest(unstable), /samples are not stable/u);

  const explicitTestSigningOff = manifest();
  for (const sample of Object.values(explicitTestSigningOff.baseline)) {
    sample.security.testSigning.elementPresent = true;
    sample.security.testSigning.value = false;
  }
  assert.doesNotThrow(() => createFreshRunManifest(explicitTestSigningOff));

  for (const mutate of [
    (value) => { value.readSucceeded.bcd = false; },
    (value) => { value.secureBoot = false; },
    (value) => { value.testSigning.elementPresent = true; value.testSigning.value = true; },
    (value) => { value.noIntegrityChecks.elementPresent = true; value.noIntegrityChecks.value = false; },
    (value) => { value.hvci.running = false; },
    (value) => { value.kmci.strictModeEnabled = false; },
    (value) => { value.bitLocker.protection = "Off"; },
    (value) => { value.pendingReboot = true; },
  ]) {
    const unsafe = manifest();
    mutate(unsafe.baseline.first.security);
    assert.throws(() => createFreshRunManifest(unsafe), /protected baseline/u);
  }
});

test("manifest binds a clean target scope and usable recovery protector evidence", () => {
  const wrongScope = manifest();
  wrongScope.initialResidue.scopeDigest = digest("b");
  assert.throws(() => createFreshRunManifest(wrongScope), /residue scope is invalid/u);

  const dirtyTarget = manifest();
  dirtyTarget.initialResidue.deviceCount = 1;
  assert.throws(() => createFreshRunManifest(dirtyTarget), /not a clean target baseline/u);

  for (const mutate of [
    (value) => {
      value.recoveryPasswordProtectorReadSucceeded = false;
      value.recoveryPasswordProtectorCount = null;
      value.recoveryProtectorDigest = null;
      value.recoveryMaterialAccessConfirmed = false;
    },
    (value) => { value.recoveryPasswordProtectorCount = 0; },
    (value) => { value.recoveryMaterialAccessConfirmed = false; },
  ]) {
    const unsafe = manifest();
    mutate(unsafe.baseline.first.security.bitLocker);
    assert.throws(() => createFreshRunManifest(unsafe), /protected baseline/u);
  }
});

test("initial journal record binds only the canonical manifest and has no mutation authority", () => {
  const record = createInitialJournalRecord(manifest());
  assert.deepEqual(Object.keys(record), [
    "schemaVersion",
    "sequence",
    "phase",
    "previousRecordSha256",
    "manifestSha256",
    "mutationStarted",
    "restorationRequired",
    "installAttempts",
    "retryCount",
  ]);
  assert.equal(record.schemaVersion, 3);
  assert.equal(record.phase, "initialized");
  assert.equal(record.mutationStarted, false);
  assert.equal(record.restorationRequired, false);
  assert.equal(Object.isFrozen(record), true);
  assert.doesNotMatch(
    JSON.stringify(record),
    /endpoint|deviceInstance|thumbprint|certificateSubject|approvalToken|path|\\|:\\/iu,
  );
});

test("final restoration passes only with stable exact baselines and zero readable residue", () => {
  assert.deepEqual(evaluateFinalRestoration(restorationInput()), {
    verdict: "PASS",
    reasons: [],
  });

  const residue = restorationInput();
  residue.residue.driverPackageCount = 1;
  assert.deepEqual(evaluateFinalRestoration(residue), {
    verdict: "NOT_PROVEN",
    reasons: ["TARGET_RESIDUE_REMAINS"],
  });

  const unreadable = restorationInput();
  unreadable.residue = {
    scopeDigest: digest("e"),
    readSucceeded: false,
    ...Object.fromEntries(
      Object.keys(cleanResidue())
        .filter((key) => !["scopeDigest", "readSucceeded"].includes(key))
        .map((key) => [key, null]),
    ),
  };
  assert.deepEqual(evaluateFinalRestoration(unreadable), {
    verdict: "NOT_PROVEN",
    reasons: ["TARGET_RESIDUE_UNREADABLE"],
  });
});

test("equal counts cannot conceal default, inventory, or security drift", () => {
  const inventorySwap = restorationInput();
  inventorySwap.after.first.audioInventoryDigest = digest("a");
  inventorySwap.after.second.audioInventoryDigest = digest("a");
  assert.deepEqual(evaluateFinalRestoration(inventorySwap), {
    verdict: "NOT_PROVEN",
    reasons: ["AUDIO_INVENTORY_DIGEST_MISMATCH"],
  });

  const defaultsChanged = restorationInput();
  defaultsChanged.after.first.defaultDigest = digest("b");
  defaultsChanged.after.second.defaultDigest = digest("b");
  assert.deepEqual(evaluateFinalRestoration(defaultsChanged), {
    verdict: "NOT_PROVEN",
    reasons: ["DEFAULT_AUDIO_DIGEST_MISMATCH"],
  });

  const securityDrift = restorationInput();
  securityDrift.after.first.security.hvci.running = false;
  securityDrift.after.second.security.hvci.running = false;
  assert.deepEqual(evaluateFinalRestoration(securityDrift), {
    verdict: "NOT_PROVEN",
    reasons: ["SECURITY_BASELINE_MISMATCH"],
  });
});

test("final restoration fails closed on binding, phase, stability, scope, and unknown shape", () => {
  const wrongPhase = restorationInput();
  wrongPhase.phase = "driver-rolled-back";
  wrongPhase.after.second.counts.Render.Active += 1;
  wrongPhase.after.second.counts.Render.Total += 1;
  assert.deepEqual(evaluateFinalRestoration(wrongPhase), {
    verdict: "NOT_PROVEN",
    reasons: ["PHASE_NOT_FINAL_RESTORED", "READBACK_NOT_STABLE"],
  });

  const wrongInitial = restorationInput();
  wrongInitial.initialRecord.manifestSha256 = digest("a");
  assert.deepEqual(evaluateFinalRestoration(wrongInitial), {
    verdict: "NOT_PROVEN",
    reasons: ["INITIAL_RECORD_NOT_BOUND"],
  });

  const wrongScope = restorationInput();
  wrongScope.residue.scopeDigest = digest("b");
  assert.deepEqual(evaluateFinalRestoration(wrongScope), {
    verdict: "NOT_PROVEN",
    reasons: ["TARGET_SCOPE_MISMATCH"],
  });

  const falseZero = restorationInput();
  falseZero.residue.readSucceeded = false;
  assert.throws(() => evaluateFinalRestoration(falseZero), /must be null/u);

  const extra = restorationInput();
  extra.rollbackSelector = "forbidden";
  assert.throws(() => evaluateFinalRestoration(extra), /invalid shape/u);
});

test("the lifecycle reference has no runtime mutation or command surface", async () => {
  const source = await readFile(
    new URL("../src/reference/x64-run-lifecycle.mjs", import.meta.url),
    "utf8",
  );
  assert.doesNotMatch(
    source,
    /child_process|node:fs|powershell|pwsh|pnputil\.exe|bcdedit|Suspend-BitLocker|New-SelfSignedCertificate|devgen\.exe|signtool\.exe|registry|endpointId|deviceInstanceId/iu,
  );
  assert.doesNotMatch(source, /OLD-RUN-ID|AppData|WvacBuild|d79c12d/iu);
});
