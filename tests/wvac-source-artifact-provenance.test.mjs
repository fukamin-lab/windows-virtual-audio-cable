import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdirSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import {
  PROVENANCE_SCHEMA,
  PROVENANCE_DOMAIN,
  PROVENANCE_CSHARP_RUNTIME_FILES,
  PROVENANCE_POLICY_PATHS,
  canonicalJson,
  finalizeProvenanceRecord,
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
  return finalizeProvenanceRecord({
    schema: PROVENANCE_SCHEMA,
    source: { commit: git("a"), tree: git("b"), clean: true },
    build: {
      configuration: "Release",
      platform: "x64",
      cleanBuildCount: 2,
      sourceRootsDistinct: true,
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
      paths: [...PROVENANCE_POLICY_PATHS],
      sha256: sha("e"),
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
  });
}

test("external provenance record is canonical, domain-bound, and exact", () => {
  const record = fixture();
  assert.deepEqual(validateProvenanceRecord(record), record);
  assert.match(record.recordSha256, /^[a-f0-9]{64}$/u);
  assert.equal(canonicalJson(JSON.parse(canonicalJson(record))), canonicalJson(record));
});

test("source, clean-build, and record mutations are rejected", () => {
  const record = fixture();
  assert.throws(() => validateProvenanceRecord({ ...record, source: { ...record.source, clean: false } }));
  assert.throws(() => validateProvenanceRecord({
    ...record,
    build: { ...record.build, csharpRuntimeBytesEqual: false },
  }));
  assert.throws(() => validateProvenanceRecord({ ...record, recordSha256: sha("0") }));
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
    const output = join(external, "wvac-source-artifact-provenance-v1.json");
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
