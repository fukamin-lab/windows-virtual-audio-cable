#!/usr/bin/env node

import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";

import {
  createVerifiedX64ProofPinSet,
} from "../src/reference/x64-proof-pins.mjs";

const MAXIMUM_CAPTURE_BYTES = 512 * 1024;
const SHA256_PATTERN = /^[a-f0-9]{64}$/iu;

async function readBoundedStdin() {
  const chunks = [];
  let byteCount = 0;
  for await (const chunk of process.stdin) {
    const bytes = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    byteCount += bytes.length;
    if (byteCount > MAXIMUM_CAPTURE_BYTES) {
      throw new Error("Pin capture input exceeded its bound");
    }
    chunks.push(bytes);
  }
  if (byteCount === 0) throw new Error("Pin capture input is missing");
  return Buffer.concat(chunks, byteCount).toString("utf8");
}

function parseOptions(values) {
  if (values.length === 1 && values[0] === "verify") {
    return { expectedPinSetSha256: null };
  }
  if (
    values.length === 3 &&
    values[0] === "verify" &&
    values[1] === "--expected-pin-set-sha256" &&
    SHA256_PATTERN.test(values[2])
  ) {
    return { expectedPinSetSha256: values[2].toLowerCase() };
  }
  throw new Error("Unsupported pin verifier arguments");
}

function verifyExecutingNode(rawCapture) {
  const executableSha256 = createHash("sha256")
    .update(readFileSync(process.execPath))
    .digest("hex");
  if (
    rawCapture?.runtimes?.node?.sha256?.toLowerCase?.() !== executableSha256 ||
    rawCapture?.runtimes?.node?.version !== process.versions.node ||
    rawCapture?.runtimes?.node?.architecture !== process.arch
  ) {
    throw new Error("Executing Node runtime does not match the pin capture");
  }
}

try {
  const options = parseOptions(process.argv.slice(2));
  const rawText = await readBoundedStdin();
  const rawCapture = JSON.parse(rawText);
  verifyExecutingNode(rawCapture);
  const verified = createVerifiedX64ProofPinSet(rawCapture);
  if (
    options.expectedPinSetSha256 !== null &&
    verified.pinSetSha256 !== options.expectedPinSetSha256
  ) {
    process.stderr.write("WVAC x64 verified pin set did not match the expected digest.\n");
    process.exitCode = 2;
  } else {
    process.stdout.write(`${JSON.stringify(verified)}\n`);
  }
} catch {
  process.stderr.write("WVAC x64 pin verification failed.\n");
  process.exitCode = 1;
}
