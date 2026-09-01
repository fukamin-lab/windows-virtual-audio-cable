import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import test from "node:test";

const sourceUrl = new URL(
  "./live/Wvac.ProofOperator/FixedTpmNvRetirementAnchorV1.cs",
  import.meta.url,
);
const selftestUrl = new URL(
  "./live/Wvac.ProofOperator/FixedTpmNvRetirementAnchorV1SelfTests.cs",
  import.meta.url,
);
const docsUrl = new URL(
  "../docs/WVAC_TPM_NV_RETIREMENT_ANCHOR_V1.md",
  import.meta.url,
);

test("fixed TPM NV retirement anchor has no generic command/index/auth surface", async () => {
  const source = await readFile(sourceUrl, "utf8");

  assert.match(source, /ProductionIndex\s*=\s*0x01B3D20F/);
  assert.match(source, /ProbeIndex\s*=\s*0x018ECDB7/);
  assert.match(source, /TPMA_NV_OWNERWRITE/);
  assert.match(source, /TPMA_NV_AUTHREAD/);
  assert.match(source, /TPMA_NV_NO_DA/);
  assert.match(source, /TBS_OWNERAUTH_TYPE_STORAGE_20/);
  assert.match(source, /Tbsip_Submit_Command/);
  assert.match(source, /TpmResponseCode/);
  assert.match(source, /TPM_CC_GET_CAPABILITY/);
  assert.match(source, /TPM_CAP_HANDLES/);
  assert.match(source, /ReadProductionHandleCapability/);
  assert.match(source, /ReadProbeHandleCapability/);
  assert.doesNotMatch(source, /public\s+.*(?:byte\[\]|ReadOnlySpan<byte>).*command/i);
  assert.doesNotMatch(source, /public\s+.*commandCode/i);
  assert.doesNotMatch(source, /public\s+.*(?:uint|int)\s+.*index/i);
}
);

test("synthetic transport proves strict response and no-retry crash semantics", async () => {
  const selftests = await readFile(selftestUrl, "utf8");

  for (const evidence of [
    "CounterUsesOpaqueInitialValue",
    "WrongIndexIsRejected",
    "TruncatedResponseIsUnknown",
    "TpmErrorIsSeparatedFromTbsSuccess",
    "MalformedTpmErrorsAreUnknown",
    "HandleErrorsRequireCapabilityProof",
    "ProcessCrashDoesNotDoubleIncrement",
    "DoubleIncrementIsRejected",
    "MutationGuardIsRequired",
    "UndefineAmbiguityIsUnknown",
  ]) {
    assert.match(selftests, new RegExp(evidence));
  }
}
);

test("allocation and irreversible probe history are documented", async () => {
  const docs = await readFile(docsUrl, "utf8");

  assert.match(docs, /0x01B3D20F/);
  assert.match(docs, /0x018ECDB7/);
  assert.match(docs, /Owner.*0x01800000.*0x01BFFFFF/s);
  assert.match(docs, /既存.*上書き.*再利用/s);
  assert.match(docs, /largest.*counter.*history/is);
  assert.match(docs, /完全.*rollback.*ではない/is);
  assert.match(docs, /TBS_SUCCESS.*TPM_RC_SUCCESS/s);
  assert.match(docs, /0x0000008B.*0x0000018B/s);
  assert.match(docs, /GetCapability\(TPM_CAP_HANDLES\)/);
  assert.match(docs, /Version 185/);
}
);
