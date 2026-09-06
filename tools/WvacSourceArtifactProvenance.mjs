import { createHash, randomBytes } from "node:crypto";
import { execFileSync, spawnSync } from "node:child_process";
import {
  closeSync,
  existsSync,
  fsyncSync,
  linkSync,
  lstatSync,
  openSync,
  readFileSync,
  readdirSync,
  realpathSync,
  unlinkSync,
  writeFileSync,
} from "node:fs";
import { basename, dirname, isAbsolute, join, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";

export const PROVENANCE_SCHEMA = "WVAC_SOURCE_ARTIFACT_PROVENANCE_V2";
export const PROVENANCE_DOMAIN = "WVAC_SOURCE_ARTIFACT_PROVENANCE_V2\0";
export const PROVENANCE_POLICY_DOMAIN = "WVAC_SOURCE_POLICY_V2\0";
export const PROVENANCE_SNAPSHOT_DOMAIN = "WVAC_CONTROLLED_SNAPSHOT_V1\0";

export const PROVENANCE_AUTHORITY_SCOPE = Object.freeze({
  exactSourceTree: "VERIFIED",
  controlledSnapshotToFixedBuild: "PROCESS_ATTESTED",
  artifactEvidence: "VERIFIED",
  external: "NOT_PROVEN",
  hardware: "NOT_PROVEN",
  realOperations: "NOT_PROVEN",
});

export const PROVENANCE_CLAIM_LIMITATIONS = Object.freeze([
  "COMPILER_READ_SET_NOT_PROVEN",
  "TRANSIENT_MUTATION_ABSENCE_NOT_PROVEN",
  "HERMETIC_BUILD_NOT_PROVEN",
  "REPRODUCIBLE_BUILD_NOT_PROVEN",
  "EXTERNAL_INPUT_TRANSITIVE_CLOSURE_NOT_PROVEN",
  "MALICIOUS_PEER_ABSENCE_NOT_PROVEN",
]);

export const PROVENANCE_BUILD_ENTRYPOINTS = Object.freeze([
  "driver/VirtualAudioCable.sln#Package",
  "tests/run-csharp-selftests.ps1",
]);

const PACKAGE_NAMES = Object.freeze([
  "VirtualAudioCable.inf",
  "wvac.sys",
  "wvac.cat",
]);
const CSHARP_PROJECTS = Object.freeze([
  "Wvac.LiveAudio",
  "Wvac.ProtectedReceipts",
  "Wvac.ProofOperator",
]);
const EXPECTED_SELFTEST_MARKERS = Object.freeze({
  "Wvac.LiveAudio": "selftest_pass",
  "Wvac.ProtectedReceipts": "WVAC_PROTECTED_RECEIPTS_V2:selftest_pass",
  "Wvac.ProofOperator": "WVAC_PROOF_OPERATOR_V2:selftest_pass",
});
export const PROVENANCE_CSHARP_RUNTIME_FILES = Object.freeze({
  "Wvac.LiveAudio": Object.freeze([
    "Microsoft.Windows.SDK.NET.dll",
    "NAudio.Core.dll",
    "NAudio.Wasapi.dll",
    "WinRT.Runtime.dll",
    "Wvac.LiveAudio.deps.json",
    "Wvac.LiveAudio.dll",
    "Wvac.LiveAudio.exe",
    "Wvac.LiveAudio.runtimeconfig.json",
  ]),
  "Wvac.ProtectedReceipts": Object.freeze([
    "Microsoft.Windows.SDK.NET.dll",
    "WinRT.Runtime.dll",
    "Wvac.ProtectedReceipts.deps.json",
    "Wvac.ProtectedReceipts.dll",
    "Wvac.ProtectedReceipts.exe",
    "Wvac.ProtectedReceipts.runtimeconfig.json",
  ]),
  "Wvac.ProofOperator": Object.freeze([
    "Microsoft.Windows.SDK.NET.dll",
    "WinRT.Runtime.dll",
    "Wvac.ProofOperator.deps.json",
    "Wvac.ProofOperator.dll",
    "Wvac.ProofOperator.exe",
    "Wvac.ProofOperator.runtimeconfig.json",
    "Wvac.ProtectedReceipts.deps.json",
    "Wvac.ProtectedReceipts.dll",
    "Wvac.ProtectedReceipts.exe",
    "Wvac.ProtectedReceipts.runtimeconfig.json",
  ]),
});
export const PROVENANCE_POLICY_PATHS = Object.freeze([
  "Directory.Build.props",
  "packages.config",
  "driver/VirtualAudioCable.sln",
  "driver/VirtualAudioCable.vcxproj",
  "driver/Package/Package.vcxproj",
  "driver/Package/VirtualAudioCable.inx",
  // Explicit source-to-publication closure. This mirrors every product source
  // and header admitted by VirtualAudioCable.vcxproj rather than relying only
  // on the repository tree hash to make transport/publication drift visible.
  "driver/sysvad/adapter.cpp",
  "driver/sysvad/basetopo.cpp",
  "driver/sysvad/basetopo.h",
  "driver/sysvad/cabletoptable.h",
  "driver/sysvad/cablewavetable.h",
  "driver/sysvad/common.cpp",
  "driver/sysvad/common.h",
  "driver/sysvad/ContosoKeywordDetector.h",
  "driver/sysvad/hw.cpp",
  "driver/sysvad/hw.h",
  "driver/sysvad/ihvprivatepropertyset.h",
  "driver/sysvad/kshelper.cpp",
  "driver/sysvad/kshelper.h",
  "driver/sysvad/minipairs.h",
  "driver/sysvad/sysvad.h",
  "driver/sysvad/SysVadShared.h",
  "driver/sysvad/UnittestData.h",
  "driver/sysvad/EndpointsCommon/AudioModuleHelper.cpp",
  "driver/sysvad/EndpointsCommon/AudioModuleHelper.h",
  "driver/sysvad/EndpointsCommon/MiniportAudioEngineNode.cpp",
  "driver/sysvad/EndpointsCommon/MiniportStreamAudioEngineNode.cpp",
  "driver/sysvad/EndpointsCommon/mintopo.cpp",
  "driver/sysvad/EndpointsCommon/mintopo.h",
  "driver/sysvad/EndpointsCommon/minwavert.cpp",
  "driver/sysvad/EndpointsCommon/minwavert.h",
  "driver/sysvad/EndpointsCommon/minwavertstream.cpp",
  "driver/sysvad/EndpointsCommon/minwavertstream.h",
  "driver/sysvad/EndpointsCommon/NewDelete.cpp",
  "driver/sysvad/EndpointsCommon/NewDelete.h",
  "driver/sysvad/EndpointsCommon/simple.h",
  "driver/transport/VirtualCableTransport.cpp",
  "driver/transport/VirtualCableTransport.h",
  "shared/CableRingCore.h",
  "tests/live/Wvac.LiveAudio/DigestKeyChannel.cs",
  "tests/live/Wvac.LiveAudio/EndpointAttestation.cs",
  "tests/live/Wvac.LiveAudio/EndpointSet.cs",
  "tests/live/Wvac.LiveAudio/FirstSound.cs",
  "tests/live/Wvac.LiveAudio/LiveAudioRunner.cs",
  "tests/live/Wvac.LiveAudio/OrdinaryAudioSmoke.cs",
  "tests/live/Wvac.LiveAudio/Program.cs",
  "tests/live/Wvac.LiveAudio/SignalAnalysis.cs",
  "tests/live/Wvac.LiveAudio/SnapshotDigest.cs",
  "tests/live/Wvac.LiveAudio/StreamingSignalAnalysis.cs",
  "tests/live/Wvac.LiveAudio/TargetAbsentAttestorSmoke.cs",
  "tests/live/Wvac.LiveAudio/WindowsEndpointAttestationCollector.cs",
  "tests/live/Wvac.LiveAudio/Wvac.LiveAudio.csproj",
  "tests/live/Wvac.LiveAudio/packages.lock.json",
  "tests/live/Wvac.ProtectedReceipts/AssemblyInfo.cs",
  "tests/live/Wvac.ProtectedReceipts/Contracts.cs",
  "tests/live/Wvac.ProtectedReceipts/ManifestV2.cs",
  "tests/live/Wvac.ProtectedReceipts/Program.cs",
  "tests/live/Wvac.ProtectedReceipts/ReceiptOperatorFacade.cs",
  "tests/live/Wvac.ProtectedReceipts/ReceiptStore.cs",
  "tests/live/Wvac.ProtectedReceipts/SelfTests.cs",
  "tests/live/Wvac.ProtectedReceipts/StateMachine.cs",
  "tests/live/Wvac.ProtectedReceipts/StrictJson.cs",
  "tests/live/Wvac.ProtectedReceipts/WindowsSecurity.cs",
  "tests/live/Wvac.ProtectedReceipts/Wvac.ProtectedReceipts.csproj",
  "tests/live/Wvac.ProofOperator/Adapters.cs",
  "tests/live/Wvac.ProofOperator/CertificateRollbackPort.cs",
  "tests/live/Wvac.ProofOperator/CommandLineHost.cs",
  "tests/live/Wvac.ProofOperator/Contracts.cs",
  "tests/live/Wvac.ProofOperator/DriverPackageRollbackPort.cs",
  "tests/live/Wvac.ProofOperator/FinalRestorationPort.cs",
  "tests/live/Wvac.ProofOperator/FirstSoundProcessPort.cs",
  "tests/live/Wvac.ProofOperator/FirstSoundProcessPortSelfTests.cs",
  "tests/live/Wvac.ProofOperator/FixedProcessRunner.cs",
  "tests/live/Wvac.ProofOperator/NativeProcessSmoke.cs",
  "tests/live/Wvac.ProofOperator/OwnerTrustAdministrationV1.cs",
  "tests/live/Wvac.ProofOperator/OwnerTrustAdministrationV1SelfTests.cs",
  "tests/live/Wvac.ProofOperator/OwnerTrustProductionInspectionV1.cs",
  "tests/live/Wvac.ProofOperator/ProductionEphemeralProcessSafetyState.cs",
  "tests/live/Wvac.ProofOperator/ProductionPreflightEvidenceCollector.cs",
  "tests/live/Wvac.ProofOperator/ProductionProcessBindings.cs",
  "tests/live/Wvac.ProofOperator/ProductionProofWorkflowDriver.cs",
  "tests/live/Wvac.ProofOperator/ProductionProofWorkflowDriverSelfTests.cs",
  "tests/live/Wvac.ProofOperator/Program.cs",
  "tests/live/Wvac.ProofOperator/RootDeviceRollbackPort.cs",
  "tests/live/Wvac.ProofOperator/SecurityRestorationPort.cs",
  "tests/live/Wvac.ProofOperator/SelfTests.cs",
  "tests/live/Wvac.ProofOperator/StateCoordinator.cs",
  "tests/live/Wvac.ProofOperator/StrictJson.cs",
  "tests/live/Wvac.ProofOperator/Wvac.ProofOperator.csproj",
  "tests/run-csharp-selftests.ps1",
  "tools/Invoke-WvacProvenanceBuild.ps1",
  "tools/WvacSourceArtifactProvenance.mjs",
].sort());
const SHA256 = /^[a-f0-9]{64}$/u;
const GIT_OBJECT = /^[a-f0-9]{40}$/u;
const SAFE_VERSION = /^[0-9A-Za-z][0-9A-Za-z.+_-]{0,63}$/u;
const MAX_SELFTEST_OUTPUT_BYTES = 1024 * 1024;
// ProtectedReceipts exercises the complete software receipt state machine and
// takes about six minutes on the pinned Windows build host. Keep the child
// bounded while allowing the measured suite to finish.
const SELFTEST_TIMEOUT_MILLISECONDS = 10 * 60 * 1000;

function fail(message) {
  throw new Error(message);
}

export function canonicalJson(value) {
  if (value === null || typeof value === "boolean" || typeof value === "string") {
    return JSON.stringify(value);
  }
  if (typeof value === "number") {
    if (!Number.isSafeInteger(value)) fail("non-canonical number");
    return String(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map(canonicalJson).join(",")}]`;
  }
  if (typeof value !== "object") fail("unsupported canonical value");
  const keys = Object.keys(value).sort();
  return `{${keys.map((key) => `${JSON.stringify(key)}:${canonicalJson(value[key])}`).join(",")}}`;
}

function sha256Bytes(bytes) {
  return createHash("sha256").update(bytes).digest("hex");
}

function sha256File(path) {
  const stat = lstatSync(path, { throwIfNoEntry: false });
  if (!stat?.isFile() || stat.isSymbolicLink()) fail("required regular file missing");
  return sha256Bytes(readFileSync(path));
}

function isWithin(parent, candidate) {
  const child = relative(parent, candidate);
  return child === "" || (!child.startsWith("..") && !isAbsolute(child));
}

export function writeProvenanceRecordAtomic(outputPath, repository, record) {
  if (!isAbsolute(outputPath)) fail("--output must be an absolute path");
  const repositoryRoot = realpathSync(resolve(repository));
  const parent = realpathSync(dirname(outputPath));
  const output = join(parent, basename(outputPath));
  if (isWithin(repositoryRoot, output)) fail("--output must be outside the repository");
  if (existsSync(output)) fail("--output already exists");

  const validated = validateProvenanceRecord(record);
  const bytes = `${canonicalJson(validated)}\n`;
  const temporary = `${output}.tmp-${process.pid}-${randomBytes(8).toString("hex")}`;
  let descriptor;
  try {
    descriptor = openSync(temporary, "wx", 0o600);
    writeFileSync(descriptor, bytes, { encoding: "utf8" });
    fsyncSync(descriptor);
    closeSync(descriptor);
    descriptor = undefined;
    // A same-directory hard link gives us an atomic, no-overwrite publication.
    linkSync(temporary, output);
  } finally {
    if (descriptor !== undefined) closeSync(descriptor);
    if (existsSync(temporary)) unlinkSync(temporary);
  }
  return output;
}

function exactKeys(value, expected, label) {
  if (value === null || Array.isArray(value) || typeof value !== "object") {
    fail(`${label} must be an object`);
  }
  const actual = Object.keys(value).sort();
  const wanted = [...expected].sort();
  if (canonicalJson(actual) !== canonicalJson(wanted)) fail(`${label} shape mismatch`);
}

function requireSha(value, label) {
  if (typeof value !== "string" || !SHA256.test(value)) fail(`${label} is not sha256`);
  return value;
}

function requireGitObject(value, label) {
  if (typeof value !== "string" || !GIT_OBJECT.test(value)) fail(`${label} is not a git object`);
  return value;
}

function git(repository, args) {
  return execFileSync("git", ["-C", repository, ...args], {
    encoding: "utf8",
    timeout: 30_000,
    maxBuffer: 1024 * 1024,
    windowsHide: true,
    stdio: ["ignore", "pipe", "pipe"],
  }).trim();
}

function gitBytes(repository, args, maxBuffer = 64 * 1024 * 1024) {
  return execFileSync("git", ["-C", repository, ...args], {
    encoding: null,
    timeout: 30_000,
    maxBuffer,
    windowsHide: true,
    stdio: ["ignore", "pipe", "pipe"],
  });
}

function repositoryIdentity(repository) {
  const root = realpathSync(resolve(repository));
  const commit = git(root, ["rev-parse", "HEAD"]);
  const tree = git(root, ["rev-parse", "HEAD^{tree}"]);
  const status = git(root, ["status", "--porcelain=v1", "--untracked-files=all"]);
  if (!GIT_OBJECT.test(commit) || !GIT_OBJECT.test(tree) || status !== "") {
    fail("repository must be a clean exact commit");
  }
  return { commit, tree, clean: true };
}

function parseTreeEntries(repository, tree) {
  const fields = gitBytes(repository, ["ls-tree", "-r", "-z", "--full-tree", tree])
    .toString("utf8").split("\0");
  fields.pop();
  const entries = fields.map((field) => {
    const match = /^([0-9]{6}) ([a-z]+) ([a-f0-9]{40})\t(.+)$/u.exec(field);
    if (!match) fail("git tree entry is not canonical");
    return { mode: match[1], objectType: match[2], blobOid: match[3], path: match[4] };
  });
  const aliases = new Map();
  for (const entry of entries) {
    const alias = entry.path.toLowerCase();
    if (aliases.has(alias)) fail("git tree contains a case-fold path collision");
    aliases.set(alias, entry.path);
    if (entry.mode !== "100644" || entry.objectType !== "blob") {
      fail("git tree contains an unsupported mode or object type");
    }
    const prefix = gitBytes(repository, ["cat-file", "blob", entry.blobOid], 128 * 1024 * 1024)
      .subarray(0, 256).toString("utf8");
    if (prefix.startsWith("version https://git-lfs.github.com/spec/v1\n") ||
        prefix.startsWith("version https://git-lfs.github.com/spec/v1\r\n")) {
      fail("git tree contains a Git LFS pointer");
    }
  }
  return entries;
}

export function deriveSourcePolicySha256(entries) {
  return sha256Bytes(Buffer.from(
    `${PROVENANCE_POLICY_DOMAIN}entries\0${canonicalJson(entries)}`,
    "utf8",
  ));
}

export function sourcePolicyFromGit(repository, expectedIdentity = undefined) {
  const root = realpathSync(resolve(repository));
  const identity = expectedIdentity || repositoryIdentity(root);
  const observedTree = git(root, ["rev-parse", `${identity.commit}^{tree}`]);
  if (observedTree !== identity.tree) fail("commit and tree identity mismatch");
  const treeEntries = parseTreeEntries(root, identity.tree);
  const byPath = new Map(treeEntries.map((entry) => [entry.path, entry]));
  const entries = PROVENANCE_POLICY_PATHS.map((path) => {
    const entry = byPath.get(path);
    if (!entry) fail("policy path is missing from the pinned git tree");
    const bytes = gitBytes(root, ["cat-file", "blob", entry.blobOid], 128 * 1024 * 1024);
    return {
      path,
      mode: entry.mode,
      objectType: entry.objectType,
      blobOid: entry.blobOid,
      rawBlobSha256: sha256Bytes(bytes),
    };
  });
  return {
    algorithm: "SHA-256",
    domain: PROVENANCE_POLICY_DOMAIN,
    entries,
    sha256: deriveSourcePolicySha256(entries),
  };
}

export function trackedSnapshotState(repository) {
  const root = realpathSync(resolve(repository));
  const identity = repositoryIdentity(root);
  const fields = gitBytes(root, ["ls-files", "-z"]).toString("utf8").split("\0");
  fields.pop();
  fields.sort();
  const entries = fields.map((path) => ({
    path,
    rawWorkingFileSha256: sha256File(join(root, path)),
  }));
  return {
    commit: identity.commit,
    tree: identity.tree,
    trackedFileCount: entries.length,
    trackedSnapshotSha256: sha256Bytes(Buffer.from(
      `${PROVENANCE_SNAPSHOT_DOMAIN}entries\0${canonicalJson(entries)}`,
      "utf8",
    )),
  };
}

function exactBuildPath(sourceRoot, suppliedPath, relativePath, label) {
  const supplied = realpathSync(resolve(suppliedPath));
  const expected = realpathSync(join(sourceRoot, relativePath));
  if (supplied !== expected || !isWithin(sourceRoot, supplied)) {
    fail(`${label} is not the fixed source-local build path`);
  }
  return supplied;
}

function hashExactDirectory(directory, names) {
  const root = resolve(directory);
  const actual = readdirSync(root, { withFileTypes: true });
  if (actual.some((entry) => !entry.isFile() || entry.isSymbolicLink())) {
    fail("artifact directory contains a non-regular entry");
  }
  const actualNames = actual.map(({ name }) => name).sort();
  if (canonicalJson(actualNames) !== canonicalJson([...names].sort())) {
    fail("artifact directory does not match the exact allowlist");
  }
  return Object.fromEntries(names.map((name) => [name, sha256File(join(root, name))]));
}

function parseSelftest(project, stdout) {
  const trimmed = stdout.trim();
  if (trimmed === "" || trimmed.includes("\n") || trimmed.includes("\r")) {
    fail("selftest output is not exactly one line");
  }
  let value;
  try {
    value = JSON.parse(trimmed);
  } catch {
    fail("selftest output is not json");
  }
  if (project === "Wvac.LiveAudio") {
    exactKeys(value, ["status", "defaults_unchanged", "details"], "LiveAudio selftest");
    if (value.status !== "selftest_pass" || value.defaults_unchanged !== false ||
        value.details === null || typeof value.details !== "object") fail("LiveAudio selftest rejected");
    return EXPECTED_SELFTEST_MARKERS[project];
  }
  if (project === "Wvac.ProtectedReceipts") {
    exactKeys(value, ["code", "operation", "ok", "forward_allowed", "restoration_required",
      "state", "reason", "receipt_store_mutated", "system_mutated"], "ProtectedReceipts selftest");
    if (value.code !== "WVAC_PROTECTED_RECEIPTS_V2" || value.operation !== "selftest" ||
        value.ok !== true || value.forward_allowed !== false ||
        value.restoration_required !== false || value.state !== "selftest_pass" ||
        value.reason !== "selftest_pass" || value.receipt_store_mutated !== false ||
        value.system_mutated !== false) fail("ProtectedReceipts selftest rejected");
    return EXPECTED_SELFTEST_MARKERS[project];
  }
  exactKeys(value, ["code", "operation", "ok", "gatePassed", "forwardAllowed",
    "restorationRequired", "state", "reason", "systemMutated"], "ProofOperator selftest");
  if (value.code !== "WVAC_PROOF_OPERATOR_V2" || value.operation !== "selftest" ||
      value.ok !== true || value.gatePassed !== false || value.forwardAllowed !== false ||
      value.restorationRequired !== false || value.state !== "selftest_pass" ||
      value.reason !== "selftest_pass" || value.systemMutated !== false) {
    fail("ProofOperator selftest rejected");
  }
  return EXPECTED_SELFTEST_MARKERS[project];
}

function inspectSoftwareBuild(buildRoot) {
  const runtimeSha256 = {};
  const selftests = {};
  for (const project of CSHARP_PROJECTS) {
    const directory = join(resolve(buildRoot), project);
    const executable = join(directory, `${project}.exe`);
    const expectedFiles = PROVENANCE_CSHARP_RUNTIME_FILES[project];
    const actual = readdirSync(directory, { withFileTypes: true });
    if (actual.some((entry) => !entry.isFile() || entry.isSymbolicLink())) {
      fail(`${project} runtime directory contains a non-regular entry`);
    }
    const actualRuntimeFiles = actual.map(({ name }) => name)
      .filter((name) => !name.endsWith(".pdb")).sort();
    if (canonicalJson(actualRuntimeFiles) !== canonicalJson([...expectedFiles].sort())) {
      fail(`${project} runtime directory does not match the exact allowlist`);
    }
    const before = Object.fromEntries(expectedFiles.map((name) =>
      [name, sha256File(join(directory, name))]));
    const beforeBundleSha256 = sha256Bytes(Buffer.from(
      `${PROVENANCE_DOMAIN}runtime-bundle\0${project}\0${canonicalJson(before)}`,
      "utf8",
    ));
    const child = spawnSync(executable, ["selftest"], {
      encoding: "utf8",
      timeout: SELFTEST_TIMEOUT_MILLISECONDS,
      maxBuffer: MAX_SELFTEST_OUTPUT_BYTES,
      windowsHide: true,
      stdio: ["ignore", "pipe", "pipe"],
    });
    if (child.error || child.signal !== null || child.status !== 0 || child.stderr.trim() !== "") {
      fail(`${project} exact-binary selftest failed`);
    }
    const marker = parseSelftest(project, child.stdout);
    const after = Object.fromEntries(expectedFiles.map((name) =>
      [name, sha256File(join(directory, name))]));
    const afterBundleSha256 = sha256Bytes(Buffer.from(
      `${PROVENANCE_DOMAIN}runtime-bundle\0${project}\0${canonicalJson(after)}`,
      "utf8",
    ));
    if (canonicalJson(before) !== canonicalJson(after) ||
        beforeBundleSha256 !== afterBundleSha256) {
      fail(`${project} runtime bundle changed during selftest`);
    }
    runtimeSha256[project] = before;
    selftests[project] = {
      exitCode: 0,
      marker,
      preSelftestBundleSha256: beforeBundleSha256,
      postSelftestBundleSha256: afterBundleSha256,
      sameRuntimeBundle: true,
    };
  }
  return { runtimeSha256, selftests };
}

function toolIdentity(path, versionArgs, versionPattern) {
  const absolute = resolve(path);
  const result = spawnSync(absolute, versionArgs, {
    encoding: "utf8",
    timeout: 30_000,
    maxBuffer: 256 * 1024,
    windowsHide: true,
    stdio: ["ignore", "pipe", "pipe"],
  });
  if (result.error || result.signal !== null || result.status !== 0) fail("tool identity failed");
  const match = result.stdout.match(versionPattern);
  if (!match || !SAFE_VERSION.test(match[1])) fail("tool version is not canonical");
  return { version: match[1], sha256: sha256File(absolute) };
}

export function finalizeProvenanceRecord(unsigned) {
  validateUnsigned(unsigned);
  const recordSha256 = sha256Bytes(Buffer.from(
    `${PROVENANCE_DOMAIN}record\0${canonicalJson(unsigned)}`, "utf8"));
  return { ...unsigned, recordSha256 };
}

function validateHashMap(value, names, label) {
  exactKeys(value, names, label);
  for (const name of names) requireSha(value[name], `${label}.${name}`);
}

function validateRuntimeMap(value, label) {
  exactKeys(value, CSHARP_PROJECTS, label);
  for (const project of CSHARP_PROJECTS) {
    validateHashMap(value[project], PROVENANCE_CSHARP_RUNTIME_FILES[project],
      `${label}.${project}`);
  }
}

function validateSelftestMap(value, expectedRuntime, label) {
  exactKeys(value, CSHARP_PROJECTS, label);
  for (const project of CSHARP_PROJECTS) {
    const item = value[project];
    exactKeys(item, ["exitCode", "marker", "preSelftestBundleSha256",
      "postSelftestBundleSha256", "sameRuntimeBundle"], `${label}.${project}`);
    const expectedBundle = sha256Bytes(Buffer.from(
      `${PROVENANCE_DOMAIN}runtime-bundle\0${project}\0${canonicalJson(expectedRuntime[project])}`,
      "utf8",
    ));
    if (item.exitCode !== 0 || item.sameRuntimeBundle !== true ||
        item.preSelftestBundleSha256 !== item.postSelftestBundleSha256 ||
        item.preSelftestBundleSha256 !== expectedBundle ||
        item.marker !== EXPECTED_SELFTEST_MARKERS[project]) {
      fail(`${label}.${project} is not exact-binary PASS`);
    }
  }
}

function validatePolicy(value) {
  exactKeys(value, ["algorithm", "domain", "entries", "sha256"], "policy");
  if (value.algorithm !== "SHA-256" || value.domain !== PROVENANCE_POLICY_DOMAIN ||
      !Array.isArray(value.entries)) fail("policy metadata mismatch");
  const observedPaths = [];
  for (const entry of value.entries) {
    exactKeys(entry, ["path", "mode", "objectType", "blobOid", "rawBlobSha256"],
      "policy entry");
    if (typeof entry.path !== "string" || entry.mode !== "100644" ||
        entry.objectType !== "blob") fail("policy entry metadata mismatch");
    requireGitObject(entry.blobOid, "policy entry blobOid");
    requireSha(entry.rawBlobSha256, "policy entry rawBlobSha256");
    observedPaths.push(entry.path);
  }
  if (canonicalJson(observedPaths) !== canonicalJson(PROVENANCE_POLICY_PATHS)) {
    fail("policy paths mismatch");
  }
  requireSha(value.sha256, "policy.sha256");
  if (value.sha256 !== deriveSourcePolicySha256(value.entries)) {
    fail("policy digest mismatch");
  }
}

function validateSnapshot(value, source, label) {
  exactKeys(value, [
    "sourceCommit",
    "sourceTree",
    "trackedFileCount",
    "preTrackedSnapshotSha256",
    "postTrackedSnapshotSha256",
    "persistentTrackedChange",
    "fixedBuildEntrypoints",
  ], label);
  if (value.sourceCommit !== source.commit || value.sourceTree !== source.tree ||
      !Number.isSafeInteger(value.trackedFileCount) || value.trackedFileCount < 1 ||
      value.persistentTrackedChange !== false || value.fixedBuildEntrypoints !== true ||
      value.preTrackedSnapshotSha256 !== value.postTrackedSnapshotSha256) {
    fail(`${label} is not a stable controlled snapshot`);
  }
  requireSha(value.preTrackedSnapshotSha256, `${label}.preTrackedSnapshotSha256`);
  requireSha(value.postTrackedSnapshotSha256, `${label}.postTrackedSnapshotSha256`);
}

function validateSnapshotEquivalence(buildA, buildB) {
  if (buildA.trackedFileCount !== buildB.trackedFileCount ||
      buildA.preTrackedSnapshotSha256 !== buildB.preTrackedSnapshotSha256 ||
      buildA.postTrackedSnapshotSha256 !== buildB.postTrackedSnapshotSha256) {
    fail("build A/B snapshots are not equivalent");
  }
}

function validateAuthorityScope(value) {
  exactKeys(value, Object.keys(PROVENANCE_AUTHORITY_SCOPE), "authorityScope");
  if (canonicalJson(value) !== canonicalJson(PROVENANCE_AUTHORITY_SCOPE)) {
    fail("authority scope exceeds the software-only claim boundary");
  }
}

function validateUnsigned(value) {
  exactKeys(value, ["schema", "source", "build", "toolchain", "policy",
    "artifacts", "selftests", "authorityScope", "claimLimitations"], "provenance");
  if (value.schema !== PROVENANCE_SCHEMA) fail("provenance schema mismatch");
  exactKeys(value.source, ["commit", "tree"], "source");
  requireGitObject(value.source.commit, "source.commit");
  requireGitObject(value.source.tree, "source.tree");
  exactKeys(value.build, ["configuration", "platform", "cleanBuildCount",
    "sourceRootsDistinct", "fixedBuildEntrypoints", "snapshots", "artifactPathsFixed",
    "deterministicPackageNames", "nondeterministicPackageNames",
    "catalogBytesEqual", "catalogNonDeterminism", "csharpRuntimeBytesEqual"], "build");
  if (value.build.configuration !== "Release" || value.build.platform !== "x64" ||
      value.build.cleanBuildCount !== 2 || value.build.sourceRootsDistinct !== true ||
      canonicalJson(value.build.fixedBuildEntrypoints) !==
        canonicalJson(PROVENANCE_BUILD_ENTRYPOINTS) ||
      value.build.artifactPathsFixed !== true || value.build.csharpRuntimeBytesEqual !== true ||
      canonicalJson(value.build.deterministicPackageNames) !==
        canonicalJson(["VirtualAudioCable.inf", "wvac.sys"]) ||
      (value.build.catalogBytesEqual === true &&
        (canonicalJson(value.build.nondeterministicPackageNames) !== "[]" ||
         value.build.catalogNonDeterminism !== "NONE")) ||
      (value.build.catalogBytesEqual === false &&
        (canonicalJson(value.build.nondeterministicPackageNames) !== canonicalJson(["wvac.cat"]) ||
         value.build.catalogNonDeterminism !== "INF2CAT_CTL_IDENTIFIER_AND_THIS_UPDATE"))) {
    fail("build evidence policy mismatch");
  }
  exactKeys(value.build.snapshots, ["buildA", "buildB"], "build.snapshots");
  validateSnapshot(value.build.snapshots.buildA, value.source, "build.snapshots.buildA");
  validateSnapshot(value.build.snapshots.buildB, value.source, "build.snapshots.buildB");
  validateSnapshotEquivalence(value.build.snapshots.buildA, value.build.snapshots.buildB);
  exactKeys(value.toolchain, ["dotnet", "msbuild", "wdkNugetVersion"], "toolchain");
  for (const name of ["dotnet", "msbuild"]) {
    exactKeys(value.toolchain[name], ["version", "sha256"], `toolchain.${name}`);
    if (!SAFE_VERSION.test(value.toolchain[name].version)) fail("toolchain version invalid");
    requireSha(value.toolchain[name].sha256, `toolchain.${name}.sha256`);
  }
  if (value.toolchain.wdkNugetVersion !== "10.0.26100.6584") fail("WDK version mismatch");
  validatePolicy(value.policy);
  exactKeys(value.artifacts, ["packageBuildASha256", "packageBuildBSha256",
    "csharpBuildARuntimeSha256", "csharpBuildBRuntimeSha256"], "artifacts");
  validateHashMap(value.artifacts.packageBuildASha256, PACKAGE_NAMES, "packageBuildASha256");
  validateHashMap(value.artifacts.packageBuildBSha256, PACKAGE_NAMES, "packageBuildBSha256");
  for (const name of ["VirtualAudioCable.inf", "wvac.sys"]) {
    if (value.artifacts.packageBuildASha256[name] !==
        value.artifacts.packageBuildBSha256[name]) fail("deterministic package drift");
  }
  if (value.build.catalogBytesEqual !==
      (value.artifacts.packageBuildASha256["wvac.cat"] ===
       value.artifacts.packageBuildBSha256["wvac.cat"])) fail("catalog equality mismatch");
  validateRuntimeMap(value.artifacts.csharpBuildARuntimeSha256,
    "csharpBuildARuntimeSha256");
  validateRuntimeMap(value.artifacts.csharpBuildBRuntimeSha256,
    "csharpBuildBRuntimeSha256");
  if (canonicalJson(value.artifacts.csharpBuildARuntimeSha256) !==
      canonicalJson(value.artifacts.csharpBuildBRuntimeSha256)) fail("C# runtime drift");
  exactKeys(value.selftests, ["buildA", "buildB"], "selftests");
  validateSelftestMap(value.selftests.buildA, value.artifacts.csharpBuildARuntimeSha256,
    "selftests.buildA");
  validateSelftestMap(value.selftests.buildB, value.artifacts.csharpBuildBRuntimeSha256,
    "selftests.buildB");
  validateAuthorityScope(value.authorityScope);
  if (canonicalJson(value.claimLimitations) !== canonicalJson(PROVENANCE_CLAIM_LIMITATIONS)) {
    fail("claim limitations mismatch");
  }
}

export function validateProvenanceRecord(value) {
  exactKeys(value, ["schema", "source", "build", "toolchain", "policy",
    "artifacts", "selftests", "authorityScope", "claimLimitations", "recordSha256"],
  "record");
  requireSha(value.recordSha256, "recordSha256");
  const { recordSha256, ...unsigned } = value;
  const expected = finalizeProvenanceRecord(unsigned).recordSha256;
  if (recordSha256 !== expected) fail("record digest mismatch");
  return structuredClone(value);
}

function parseArguments(argv) {
  if (argv.length === 0) fail("operation required");
  const operation = argv[0];
  const values = new Map();
  for (let index = 1; index < argv.length; index += 2) {
    const name = argv[index];
    const value = argv[index + 1];
    if (!name?.startsWith("--") || value === undefined || values.has(name)) fail("invalid arguments");
    values.set(name, value);
  }
  const allowed = {
    generate: [
      "--repository", "--output", "--source-build-a", "--source-build-b",
      "--package-build-a", "--package-build-b", "--software-build-a",
      "--software-build-b", "--dotnet", "--msbuild", "--wdk-packages-root",
      "--build-log-a", "--build-log-b",
    ],
    verify: [
      "--repository", "--record", "--expected-file-sha256",
      "--expected-commit", "--expected-tree",
    ],
    "verify-evidence": [
      "--repository", "--record", "--expected-file-sha256",
      "--expected-commit", "--expected-tree", "--source-build-a", "--source-build-b",
      "--package-build-a", "--package-build-b", "--software-build-a",
      "--software-build-b",
    ],
    "snapshot-state": ["--repository"],
  }[operation];
  if (!allowed || values.size !== allowed.length ||
      [...values.keys()].some((name) => !allowed.includes(name))) {
    fail("operation arguments do not match the exact contract");
  }
  return { operation, values };
}

function required(values, name) {
  const value = values.get(name);
  if (value === undefined || value === "") fail(`missing ${name}`);
  return value;
}

function parseBuildAdapterResult(stdout) {
  const text = stdout.trim();
  if (text === "" || text.includes("\n") || text.includes("\r")) {
    fail("build adapter output is not exactly one line");
  }
  let value;
  try {
    value = JSON.parse(text);
  } catch {
    fail("build adapter output is not json");
  }
  exactKeys(value, ["schema", "ok", "configuration", "platform", "entrypoints"],
    "build adapter result");
  if (value.schema !== "WVAC_PROVENANCE_BUILD_ADAPTER_V1" || value.ok !== true ||
      value.configuration !== "Release" || value.platform !== "x64" ||
      canonicalJson(value.entrypoints) !== canonicalJson(PROVENANCE_BUILD_ENTRYPOINTS)) {
    fail("build adapter result rejected");
  }
}

function runCanonicalBuild(sourceRoot, values, logArgument) {
  const source = realpathSync(resolve(sourceRoot));
  const adapter = realpathSync(join(source, "tools", "Invoke-WvacProvenanceBuild.ps1"));
  const logPath = resolve(required(values, logArgument));
  if (!isAbsolute(logPath) || isWithin(source, logPath) || existsSync(logPath)) {
    fail("build log must be a new external absolute path");
  }
  const systemRoot = process.env.SystemRoot;
  if (typeof systemRoot !== "string" || systemRoot === "") fail("system root unavailable");
  const powershell = join(systemRoot, "System32", "WindowsPowerShell", "v1.0", "powershell.exe");
  const before = trackedSnapshotState(source);
  const child = spawnSync(powershell, [
    "-NoLogo",
    "-NoProfile",
    "-NonInteractive",
    "-ExecutionPolicy", "Bypass",
    "-File", adapter,
    "-SourceRoot", source,
    "-MsBuildPath", resolve(required(values, "--msbuild")),
    "-DotnetPath", resolve(required(values, "--dotnet")),
    "-WdkPackagesRoot", resolve(required(values, "--wdk-packages-root")),
    "-LogPath", logPath,
  ], {
    encoding: "utf8",
    timeout: 45 * 60 * 1000,
    maxBuffer: MAX_SELFTEST_OUTPUT_BYTES,
    windowsHide: true,
    stdio: ["ignore", "pipe", "pipe"],
  });
  if (child.error || child.signal !== null || child.status !== 0 || child.stderr.trim() !== "") {
    fail("canonical build adapter failed");
  }
  parseBuildAdapterResult(child.stdout);
  const after = trackedSnapshotState(source);
  if (before.commit !== after.commit || before.tree !== after.tree ||
      before.trackedFileCount !== after.trackedFileCount ||
      before.trackedSnapshotSha256 !== after.trackedSnapshotSha256) {
    fail("controlled tracked snapshot changed during build");
  }
  return {
    sourceCommit: before.commit,
    sourceTree: before.tree,
    trackedFileCount: before.trackedFileCount,
    preTrackedSnapshotSha256: before.trackedSnapshotSha256,
    postTrackedSnapshotSha256: after.trackedSnapshotSha256,
    persistentTrackedChange: false,
    fixedBuildEntrypoints: true,
  };
}

function generate(values) {
  const repository = realpathSync(resolve(required(values, "--repository")));
  const output = required(values, "--output");
  const sourceIdentity = repositoryIdentity(repository);
  const sourceA = realpathSync(resolve(required(values, "--source-build-a")));
  const sourceB = realpathSync(resolve(required(values, "--source-build-b")));
  if (sourceA === sourceB || canonicalJson(repositoryIdentity(sourceA)) !==
      canonicalJson(sourceIdentity) || canonicalJson(repositoryIdentity(sourceB)) !==
      canonicalJson(sourceIdentity)) fail("clean build source roots are not distinct exact snapshots");
  const snapshotA = runCanonicalBuild(sourceA, values, "--build-log-a");
  const snapshotB = runCanonicalBuild(sourceB, values, "--build-log-b");
  const packageA = hashExactDirectory(exactBuildPath(
    sourceA, required(values, "--package-build-a"), "driver/out/package/Release/Package",
    "package build A"), PACKAGE_NAMES);
  const packageB = hashExactDirectory(exactBuildPath(
    sourceB, required(values, "--package-build-b"), "driver/out/package/Release/Package",
    "package build B"), PACKAGE_NAMES);
  const softwareA = inspectSoftwareBuild(exactBuildPath(
    sourceA, required(values, "--software-build-a"), "out/software/Release",
    "software build A"));
  const softwareB = inspectSoftwareBuild(exactBuildPath(
    sourceB, required(values, "--software-build-b"), "out/software/Release",
    "software build B"));
  for (const name of ["VirtualAudioCable.inf", "wvac.sys"]) {
    if (packageA[name] !== packageB[name]) fail(`${name} clean builds differ`);
  }
  if (canonicalJson(softwareA.runtimeSha256) !== canonicalJson(softwareB.runtimeSha256)) {
    fail("C# runtime clean builds differ");
  }
  const catalogBytesEqual = packageA["wvac.cat"] === packageB["wvac.cat"];
  const dotnet = toolIdentity(required(values, "--dotnet"), ["--version"], /^([^\r\n]+)\r?\n?$/u);
  const msbuild = toolIdentity(required(values, "--msbuild"), ["-version", "-nologo"],
    /(?:^|\r?\n)([0-9]+\.[0-9.]+)(?:\r?\n|$)/u);
  const record = finalizeProvenanceRecord({
    schema: PROVENANCE_SCHEMA,
    source: { commit: sourceIdentity.commit, tree: sourceIdentity.tree },
    build: {
      configuration: "Release",
      platform: "x64",
      cleanBuildCount: 2,
      sourceRootsDistinct: true,
      fixedBuildEntrypoints: [...PROVENANCE_BUILD_ENTRYPOINTS],
      snapshots: { buildA: snapshotA, buildB: snapshotB },
      artifactPathsFixed: true,
      deterministicPackageNames: ["VirtualAudioCable.inf", "wvac.sys"],
      nondeterministicPackageNames: catalogBytesEqual ? [] : ["wvac.cat"],
      catalogBytesEqual,
      catalogNonDeterminism: catalogBytesEqual ? "NONE" :
        "INF2CAT_CTL_IDENTIFIER_AND_THIS_UPDATE",
      csharpRuntimeBytesEqual: true,
    },
    toolchain: { dotnet, msbuild, wdkNugetVersion: "10.0.26100.6584" },
    policy: sourcePolicyFromGit(repository, sourceIdentity),
    artifacts: {
      packageBuildASha256: packageA,
      packageBuildBSha256: packageB,
      csharpBuildARuntimeSha256: softwareA.runtimeSha256,
      csharpBuildBRuntimeSha256: softwareB.runtimeSha256,
    },
    selftests: { buildA: softwareA.selftests, buildB: softwareB.selftests },
    authorityScope: { ...PROVENANCE_AUTHORITY_SCOPE },
    claimLimitations: [...PROVENANCE_CLAIM_LIMITATIONS],
  });
  const written = writeProvenanceRecordAtomic(output, repository, record);
  const fileSha256 = sha256File(written);
  process.stdout.write(`${canonicalJson({
    schema: PROVENANCE_SCHEMA,
    generated: true,
    recordFile: basename(written),
    sourceCommit: record.source.commit,
    sourceTree: record.source.tree,
    fileSha256,
    recordSha256: record.recordSha256,
  })}\n`);
}

function loadVerifiedRecord(values) {
  const repository = resolve(required(values, "--repository"));
  const recordPath = resolve(required(values, "--record"));
  const bytes = readFileSync(recordPath);
  const expectedFileSha256 = required(values, "--expected-file-sha256");
  const expectedCommit = required(values, "--expected-commit");
  const expectedTree = required(values, "--expected-tree");
  requireSha(expectedFileSha256, "expected file sha256");
  requireGitObject(expectedCommit, "expected commit");
  requireGitObject(expectedTree, "expected tree");
  const fileSha256 = sha256Bytes(bytes);
  if (fileSha256 !== expectedFileSha256) fail("record file pin mismatch");
  const text = bytes.toString("utf8");
  if (`${text.trimEnd()}\n` !== text || text.trimEnd().includes("\n") || text.includes("\r")) {
    fail("record must be one canonical LF-terminated line");
  }
  const value = validateProvenanceRecord(JSON.parse(text));
  if (canonicalJson(value) !== text.trimEnd()) fail("record is not canonical");
  const identity = repositoryIdentity(repository);
  if (value.source.commit !== identity.commit || value.source.tree !== identity.tree) {
    fail("record source identity mismatch");
  }
  if (value.source.commit !== expectedCommit || value.source.tree !== expectedTree) {
    fail("record expected source mismatch");
  }
  if (canonicalJson(value.policy) !== canonicalJson(sourcePolicyFromGit(repository, identity))) {
    fail("record policy mismatch");
  }
  return { repository, value, fileSha256 };
}

function verify(values) {
  const { value, fileSha256 } = loadVerifiedRecord(values);
  process.stdout.write(`${canonicalJson({
    schema: PROVENANCE_SCHEMA,
    verified: true,
    sourceCommit: value.source.commit,
    sourceTree: value.source.tree,
    fileSha256,
    recordSha256: value.recordSha256,
  })}\n`);
}

function verifyEvidence(values) {
  const { value, fileSha256 } = loadVerifiedRecord(values);
  const sourceA = realpathSync(resolve(required(values, "--source-build-a")));
  const sourceB = realpathSync(resolve(required(values, "--source-build-b")));
  if (sourceA === sourceB) fail("evidence source roots are not distinct");
  const states = [trackedSnapshotState(sourceA), trackedSnapshotState(sourceB)];
  const expectedSnapshots = [value.build.snapshots.buildA, value.build.snapshots.buildB];
  for (let index = 0; index < states.length; index += 1) {
    const state = states[index];
    const expected = expectedSnapshots[index];
    if (state.commit !== expected.sourceCommit || state.tree !== expected.sourceTree ||
        state.trackedFileCount !== expected.trackedFileCount ||
        state.trackedSnapshotSha256 !== expected.preTrackedSnapshotSha256 ||
        state.trackedSnapshotSha256 !== expected.postTrackedSnapshotSha256) {
      fail("retained controlled snapshot evidence mismatch");
    }
  }
  const packageA = hashExactDirectory(exactBuildPath(
    sourceA, required(values, "--package-build-a"), "driver/out/package/Release/Package",
    "package build A"), PACKAGE_NAMES);
  const packageB = hashExactDirectory(exactBuildPath(
    sourceB, required(values, "--package-build-b"), "driver/out/package/Release/Package",
    "package build B"), PACKAGE_NAMES);
  if (canonicalJson(packageA) !== canonicalJson(value.artifacts.packageBuildASha256) ||
      canonicalJson(packageB) !== canonicalJson(value.artifacts.packageBuildBSha256)) {
    fail("retained package artifact evidence mismatch");
  }
  const softwareA = inspectSoftwareBuild(exactBuildPath(
    sourceA, required(values, "--software-build-a"), "out/software/Release",
    "software build A"));
  const softwareB = inspectSoftwareBuild(exactBuildPath(
    sourceB, required(values, "--software-build-b"), "out/software/Release",
    "software build B"));
  if (canonicalJson(softwareA.runtimeSha256) !==
        canonicalJson(value.artifacts.csharpBuildARuntimeSha256) ||
      canonicalJson(softwareB.runtimeSha256) !==
        canonicalJson(value.artifacts.csharpBuildBRuntimeSha256) ||
      canonicalJson(softwareA.selftests) !== canonicalJson(value.selftests.buildA) ||
      canonicalJson(softwareB.selftests) !== canonicalJson(value.selftests.buildB)) {
    fail("retained exact selftest evidence mismatch");
  }
  process.stdout.write(`${canonicalJson({
    schema: PROVENANCE_SCHEMA,
    evidenceVerified: true,
    sourceCommit: value.source.commit,
    sourceTree: value.source.tree,
    fileSha256,
    recordSha256: value.recordSha256,
    authorityScope: value.authorityScope,
  })}\n`);
}

function main() {
  const { operation, values } = parseArguments(process.argv.slice(2));
  if (operation === "generate") generate(values);
  else if (operation === "verify") verify(values);
  else if (operation === "verify-evidence") verifyEvidence(values);
  else if (operation === "snapshot-state") {
    const state = trackedSnapshotState(resolve(required(values, "--repository")));
    process.stdout.write(`${canonicalJson({ schema: "WVAC_CONTROLLED_SNAPSHOT_STATE_V1", ...state })}\n`);
  }
  else fail("unsupported operation");
}

const isMain = process.argv[1] && resolve(process.argv[1]) === resolve(fileURLToPath(import.meta.url));
if (isMain) {
  try {
    main();
  } catch {
    process.stderr.write("WVAC provenance operation failed.\n");
    process.exitCode = 1;
  }
}
