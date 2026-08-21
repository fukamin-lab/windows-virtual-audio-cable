import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { lstat, readFile, readdir } from "node:fs/promises";
import test from "node:test";

const expected = Object.freeze({
  repositoryCommit: "717778a20ba4dd2440fe609f69153a1f8a64f597",
  sysvadReferenceCommit: "1fd430c78971c31b624b0773bbea825d8b480d55",
  sysvadTree: "6fa502f5bfb3de1395a6c9ffe71e322fd9e28926",
  wilCommit: "3c00e7f1d8cf9930bbb8e5be3ef0df65c84e8928",
  licenseSha256: "507cee67cffb838349ee0e6209debd40686f81d5d1073088ab80c5fd8a17c5eb",
});

async function collectVendorFiles(directoryUrl, relativePrefix = "") {
  const results = [];
  const entries = await readdir(directoryUrl, { withFileTypes: true });
  for (const entry of entries) {
    const relativePath = `${relativePrefix}${entry.name}`;
    const entryUrl = new URL(entry.name, directoryUrl);
    if (entry.isDirectory()) {
      results.push(...(await collectVendorFiles(new URL(`${entry.name}/`, directoryUrl), `${relativePath}/`)));
      continue;
    }
    const item = await lstat(entryUrl);
    assert.equal(item.isSymbolicLink(), false, relativePath);
    assert.equal(item.isFile(), true, relativePath);
    results.push(`third_party/sysvad/${relativePath}`);
  }
  return results.sort();
}

test("SysVAD provenance is exact and the import allowlist is closed", async () => {
  const provenance = JSON.parse(
    await readFile(new URL("../third_party/sysvad-provenance.json", import.meta.url), "utf8"),
  );
  assert.equal(provenance.schemaVersion, 1);
  assert.equal(provenance.repositoryCommit, expected.repositoryCommit);
  assert.equal(provenance.sysvadReferenceCommit, expected.sysvadReferenceCommit);
  assert.equal(provenance.sysvadTree, expected.sysvadTree);
  assert.equal(provenance.wilCommit, expected.wilCommit);
  assert.equal(provenance.wilImported, false);
  assert.equal(provenance.license, "MS-PL");
  assert.equal(provenance.upstreamLicenseSha256, expected.licenseSha256);
  assert.equal(provenance.status, "exact-pinned-source-imported-unmodified");
  assert.equal(provenance.importedFiles.length, 27);
  assert.equal(new Set(provenance.importedFiles.map((entry) => entry.path)).size, 27);
  assert.equal(new Set(provenance.importedFiles.map((entry) => entry.localPath)).size, 27);

  const actualVendorFiles = await collectVendorFiles(
    new URL("../third_party/sysvad/", import.meta.url),
  );
  const allowedVendorFiles = provenance.importedFiles
    .map((entry) => entry.localPath)
    .sort();
  assert.deepEqual(actualVendorFiles, allowedVendorFiles);

  for (const entry of provenance.importedFiles) {
    assert.match(entry.path, /^audio\/sysvad\//);
    assert.match(entry.localPath, /^third_party\/sysvad\//);
    assert.match(entry.sha256, /^[0-9a-f]{64}$/);
    const contents = await readFile(new URL(`../${entry.localPath}`, import.meta.url));
    const digest = createHash("sha256").update(contents).digest("hex");
    assert.equal(digest, entry.sha256, entry.localPath);
  }
});

test("the retained MS-PL text matches the pinned upstream hash", async () => {
  const license = await readFile(new URL("../LICENSE", import.meta.url));
  const digest = createHash("sha256").update(license).digest("hex");
  assert.equal(digest, expected.licenseSha256);
});

test("Git attributes preserve raw blobs and bound fork whitespace exceptions", async () => {
  const attributes = (
    await readFile(new URL("../.gitattributes", import.meta.url), "utf8")
  ).replace(/\r\n?/g, "\n");
  const expectedAttributes = [
    "LICENSE -text -whitespace",
    "third_party/sysvad/** text eol=lf -whitespace",
    "driver/sysvad/** text eol=lf",
    "",
    "# Preserve Microsoft formatting in the upstream-derived product fork so that",
    "# its semantic delta remains reviewable. Product-owned cable tables are not",
    "# covered by these whitespace exceptions.",
    "driver/sysvad/EndpointsCommon/** -whitespace",
    "driver/sysvad/ContosoKeywordDetector.h -whitespace",
    "driver/sysvad/SysVadShared.h -whitespace",
    "driver/sysvad/UnittestData.h -whitespace",
    "driver/sysvad/adapter.cpp -whitespace",
    "driver/sysvad/basetopo.* -whitespace",
    "driver/sysvad/common.* -whitespace",
    "driver/sysvad/hw.* -whitespace",
    "driver/sysvad/ihvprivatepropertyset.h -whitespace",
    "driver/sysvad/kshelper.* -whitespace",
    "driver/sysvad/sysvad.h -whitespace",
    "",
  ].join("\n");
  assert.equal(attributes, expectedAttributes);
});
