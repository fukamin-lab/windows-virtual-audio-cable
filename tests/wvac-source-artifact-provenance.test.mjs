import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import {
  PROVENANCE_SCHEMA,
  PROVENANCE_DOMAIN,
  PROVENANCE_CSHARP_RUNTIME_FILES,
  PROVENANCE_POLICY_PATHS,
  PROVENANCE_AUTHORITY_SCOPE,
  PROVENANCE_BUILD_ENTRYPOINTS,
  PROVENANCE_CLAIM_LIMITATIONS,
  canonicalJson,
  deriveSourcePolicySha256,
  finalizeProvenanceRecord,
  sourcePolicyFromGit,
  validateProvenanceRecord,
  writeProvenanceRecordAtomic,
} from "../tools/WvacSourceArtifactProvenance.mjs";

const sha = (character) => character.repeat(64);
const git = (character) => character.repeat(40);
const projects = ["Wvac.LiveAudio", "Wvac.ProtectedReceipts", "Wvac.ProofOperator"];
const markers = {
  "Wvac.LiveAudio": "selftest_pass",
  "Wvac.ProtectedReceipts": "WVAC_PROTECTED_RECEIPTS_V2:selftest_pass",
  "Wvac.ProofOperator": "WVAC_PROOF_OPERATOR_V2:selftest_pass",
};

function syntheticCommit(repository, entries) {
  execFileSync("git", ["init", "-q", repository]);
  execFileSync("git", ["-C", repository, "config", "user.name", "WVAC Test"]);
  execFileSync("git", ["-C", repository, "config", "user.email", "wvac-test.invalid"]);
  const lines = entries.map(({ mode, path, bytes }) => {
    const oid = execFileSync("git", ["-C", repository, "hash-object", "-w", "--stdin"], {
      input: bytes,
      encoding: "utf8",
    }).trim();
    return `${mode} blob ${oid}\t${path}`;
  }).join("\n") + "\n";
  const tree = execFileSync("git", ["-C", repository, "mktree"], {
    input: lines,
    encoding: "utf8",
  }).trim();
  const commit = execFileSync("git", ["-C", repository, "commit-tree", tree, "-m", "fixture"], {
    encoding: "utf8",
  }).trim();
  return { commit, tree };
}

function fixture() {
  const runtimes = Object.fromEntries(projects.map((project, projectIndex) => [
    project,
    Object.fromEntries(PROVENANCE_CSHARP_RUNTIME_FILES[project].map((name, fileIndex) => [
      name,
      createHash("sha256").update(`${projectIndex}:${fileIndex}:${name}`).digest("hex"),
    ])),
  ]));
  const selftests = Object.fromEntries(projects.map((project) => [project, {
    exitCode: 0,
    marker: markers[project],
    preSelftestBundleSha256: createHash("sha256").update(
      `${PROVENANCE_DOMAIN}runtime-bundle\0${project}\0${canonicalJson(runtimes[project])}`,
    ).digest("hex"),
    postSelftestBundleSha256: createHash("sha256").update(
      `${PROVENANCE_DOMAIN}runtime-bundle\0${project}\0${canonicalJson(runtimes[project])}`,
    ).digest("hex"),
    sameRuntimeBundle: true,
  }]));
  const policyEntries = PROVENANCE_POLICY_PATHS.map((path) => ({
    path,
    mode: "100644",
    objectType: "blob",
    blobOid: createHash("sha1").update(`blob:${path}`).digest("hex"),
    rawBlobSha256: createHash("sha256").update(`raw:${path}`).digest("hex"),
  }));
  const snapshot = {
    sourceCommit: git("a"),
    sourceTree: git("b"),
    trackedFileCount: 142,
    preTrackedSnapshotSha256: sha("4"),
    postTrackedSnapshotSha256: sha("4"),
    persistentTrackedChange: false,
    fixedBuildEntrypoints: true,
  };
  return finalizeProvenanceRecord({
    schema: PROVENANCE_SCHEMA,
    source: { commit: git("a"), tree: git("b") },
    build: {
      configuration: "Release",
      platform: "x64",
      cleanBuildCount: 2,
      sourceRootsDistinct: true,
      fixedBuildEntrypoints: [...PROVENANCE_BUILD_ENTRYPOINTS],
      snapshots: { buildA: structuredClone(snapshot), buildB: structuredClone(snapshot) },
      artifactPathsFixed: true,
      deterministicPackageNames: ["VirtualAudioCable.inf", "wvac.sys"],
      nondeterministicPackageNames: ["wvac.cat"],
      catalogBytesEqual: false,
      catalogNonDeterminism: "INF2CAT_CTL_IDENTIFIER_AND_THIS_UPDATE",
      csharpRuntimeBytesEqual: true,
    },
    toolchain: {
      dotnet: { version: "10.0.400", sha256: sha("c") },
      msbuild: { version: "17.14.23", sha256: sha("d") },
      wdkNugetVersion: "10.0.26100.6584",
    },
    policy: {
      algorithm: "SHA-256",
      domain: "WVAC_SOURCE_POLICY_V2\0",
      entries: policyEntries,
      sha256: deriveSourcePolicySha256(policyEntries),
    },
    artifacts: {
      packageBuildASha256: {
        "VirtualAudioCable.inf": sha("f"),
        "wvac.sys": sha("1"),
        "wvac.cat": sha("2"),
      },
      packageBuildBSha256: {
        "VirtualAudioCable.inf": sha("f"),
        "wvac.sys": sha("1"),
        "wvac.cat": sha("3"),
      },
      csharpBuildARuntimeSha256: structuredClone(runtimes),
      csharpBuildBRuntimeSha256: structuredClone(runtimes),
    },
    selftests: { buildA: structuredClone(selftests), buildB: structuredClone(selftests) },
    authorityScope: { ...PROVENANCE_AUTHORITY_SCOPE },
    claimLimitations: [...PROVENANCE_CLAIM_LIMITATIONS],
  });
}

function resealUnchecked(record) {
  const unsigned = structuredClone(record);
  delete unsigned.recordSha256;
  return {
    ...unsigned,
    recordSha256: createHash("sha256").update(
      `${PROVENANCE_DOMAIN}record\0${canonicalJson(unsigned)}`,
      "utf8",
    ).digest("hex"),
  };
}

test("external provenance record is canonical, domain-bound, and exact", () => {
  const record = fixture();
  assert.deepEqual(validateProvenanceRecord(record), record);
  assert.match(record.recordSha256, /^[a-f0-9]{64}$/u);
  assert.equal(canonicalJson(JSON.parse(canonicalJson(record))), canonicalJson(record));
});

test("source, clean-build, and record mutations are rejected", () => {
  const record = fixture();
  assert.throws(() => validateProvenanceRecord({
    ...record,
    source: { ...record.source, tree: "not-a-tree" },
  }));
  assert.throws(() => validateProvenanceRecord({
    ...record,
    build: { ...record.build, csharpRuntimeBytesEqual: false },
  }));
  assert.throws(() => validateProvenanceRecord({ ...record, recordSha256: sha("0") }));
});

test("A/B snapshots remain equivalent after a mutated record digest is recomputed", () => {
  const cases = [
    {
      mutate(record) {
        record.build.snapshots.buildB.preTrackedSnapshotSha256 = sha("5");
      },
      expected: /build\.snapshots\.buildB is not a stable controlled snapshot/u,
    },
    {
      mutate(record) {
        record.build.snapshots.buildB.trackedFileCount += 1;
      },
      expected: /build A\/B snapshots are not equivalent/u,
    },
    {
      mutate(record) {
        record.build.snapshots.buildB.preTrackedSnapshotSha256 = sha("6");
        record.build.snapshots.buildB.postTrackedSnapshotSha256 = sha("6");
      },
      expected: /build A\/B snapshots are not equivalent/u,
    },
  ];
  for (const { mutate, expected } of cases) {
    const record = structuredClone(fixture());
    mutate(record);
    const resealed = resealUnchecked(record);
    assert.notEqual(resealed.recordSha256, record.recordSha256);
    assert.throws(() => validateProvenanceRecord(resealed), expected);
  }
});

test("V1 records and overbroad authority scope are rejected", () => {
  const record = fixture();
  assert.throws(() => validateProvenanceRecord({
    ...record,
    schema: "WVAC_SOURCE_ARTIFACT_PROVENANCE_V1",
  }), /schema mismatch/u);
  assert.throws(() => finalizeProvenanceRecord({
    ...((({ recordSha256: _, ...value }) => value)(record)),
    authorityScope: { ...record.authorityScope, hardware: "VERIFIED" },
  }), /authority scope/u);
});

test("static golden source-policy vector has a fixed independent digest", () => {
  const golden = JSON.parse(readFileSync(
    new URL("./fixtures/wvac-source-policy-v2-golden.json", import.meta.url),
    "utf8",
  ));
  assert.equal(golden.schema, "WVAC_SOURCE_POLICY_GOLDEN_V1");
  assert.equal(golden.domain, "WVAC_SOURCE_POLICY_V2");
  assert.equal(golden.expectedPolicySha256,
    "c661e8f117efc84e63cf10789a26866e56f7047f66d1cc57d8ba2cd044828f08");
  assert.equal(deriveSourcePolicySha256(golden.entries), golden.expectedPolicySha256);
});

test("Git-object policy is independent of checkout line endings", () => {
  const temporary = mkdtempSync(join(tmpdir(), "wvac-policy-git-test-"));
  try {
    execFileSync("git", ["init", "-q", temporary]);
    execFileSync("git", ["-C", temporary, "config", "user.name", "WVAC Test"]);
    execFileSync("git", ["-C", temporary, "config", "user.email", "wvac-test.invalid"]);
    for (const path of PROVENANCE_POLICY_PATHS) {
      const absolute = join(temporary, path);
      mkdirSync(join(absolute, ".."), { recursive: true });
      writeFileSync(absolute, `fixture:${path}\n`, "utf8");
    }
    execFileSync("git", ["-C", temporary, "add", "."]);
    execFileSync("git", ["-C", temporary, "commit", "-q", "-m", "fixture"]);
    const commit = execFileSync("git", ["-C", temporary, "rev-parse", "HEAD"],
      { encoding: "utf8" }).trim();
    const tree = execFileSync("git", ["-C", temporary, "rev-parse", "HEAD^{tree}"],
      { encoding: "utf8" }).trim();
    const before = sourcePolicyFromGit(temporary, { commit, tree });
    const changedPath = join(temporary, PROVENANCE_POLICY_PATHS[0]);
    writeFileSync(changedPath, readFileSync(changedPath, "utf8").replaceAll("\n", "\r\n"),
      "utf8");
    const after = sourcePolicyFromGit(temporary, { commit, tree });
    assert.deepEqual(after, before);
  } finally {
    rmSync(temporary, { recursive: true, force: true });
  }
});

test("Git-object authority fails closed on aliases, modes, and LFS pointers", () => {
  const cases = [
    [
      { mode: "100644", path: "Case.txt", bytes: "one\n" },
      { mode: "100644", path: "case.txt", bytes: "two\n" },
    ],
    [{ mode: "100755", path: "executable.txt", bytes: "x\n" }],
    [{
      mode: "100644",
      path: "pointer.txt",
      bytes: "version https://git-lfs.github.com/spec/v1\noid sha256:" + "0".repeat(64) + "\nsize 1\n",
    }],
  ];
  for (const entries of cases) {
    const temporary = mkdtempSync(join(tmpdir(), "wvac-policy-reject-test-"));
    try {
      const identity = syntheticCommit(temporary, entries);
      assert.throws(() => sourcePolicyFromGit(temporary, identity));
    } finally {
      rmSync(temporary, { recursive: true, force: true });
    }
  }
});

test("a different or modified selftested binary is rejected", () => {
  const record = fixture();
  const drifted = structuredClone(record);
  drifted.selftests.buildB["Wvac.LiveAudio"].postSelftestBundleSha256 = sha("9");
  assert.throws(() => finalizeProvenanceRecord((({ recordSha256: _, ...value }) => value)(drifted)));

  const failed = structuredClone(record);
  failed.selftests.buildA["Wvac.ProofOperator"].exitCode = 1;
  assert.throws(() => finalizeProvenanceRecord((({ recordSha256: _, ...value }) => value)(failed)));
});

test("each selftest marker is an exact project-specific value", () => {
  const cases = [
    ["Wvac.LiveAudio", ""],
    ["Wvac.ProtectedReceipts", markers["Wvac.LiveAudio"]],
    ["Wvac.ProofOperator", "WVAC_PROOF_OPERATOR_V2:selftest_pass_like"],
  ];
  for (const [project, marker] of cases) {
    const record = structuredClone(fixture());
    record.selftests.buildA[project].marker = marker;
    const resealed = resealUnchecked(record);
    assert.notEqual(resealed.recordSha256, record.recordSha256);
    assert.throws(
      () => validateProvenanceRecord(resealed),
      new RegExp(`selftests\\.buildA\\.${project} is not exact-binary PASS`, "u"),
    );
  }
});

test("tracked policy never embeds the final WVAC commit", () => {
  const record = fixture();
  assert.equal(canonicalJson(record).includes("finalCommit"), false);
  assert.equal(canonicalJson(record).includes("finalTree"), false);
});

test("exact-binary selftests retain a finite bound above the measured protected suite", () => {
  const source = readFileSync(
    new URL("../tools/WvacSourceArtifactProvenance.mjs", import.meta.url),
    "utf8",
  );
  assert.match(source, /SELFTEST_TIMEOUT_MILLISECONDS = 10 \* 60 \* 1000/u);
  assert.match(source, /timeout: SELFTEST_TIMEOUT_MILLISECONDS/u);
});

test("generation atomically publishes one external canonical record without overwrite", () => {
  const temporary = mkdtempSync(join(tmpdir(), "wvac-provenance-test-"));
  try {
    const repository = join(temporary, "repository");
    const external = join(temporary, "evidence");
    mkdirSync(repository);
    mkdirSync(external);
    const output = join(external, "wvac-source-artifact-provenance-v2.json");
    const record = fixture();
    assert.equal(writeProvenanceRecordAtomic(output, repository, record), output);
    assert.equal(readFileSync(output, "utf8"), `${canonicalJson(record)}\n`);
    assert.throws(() => writeProvenanceRecordAtomic(output, repository, record),
      /already exists/u);
    assert.throws(() => writeProvenanceRecordAtomic("relative.json", repository, record),
      /absolute/u);
    assert.throws(() => writeProvenanceRecordAtomic(join(repository, "inside.json"),
      repository, record), /outside/u);
  } finally {
    rmSync(temporary, { recursive: true, force: true });
  }
});
