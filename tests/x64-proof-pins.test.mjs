import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import {
  createVerifiedX64ProofPinSet,
  normalizeVerifiedX64ProofPinSet,
  X64_PROOF_FIXED_DIRECT_TOOL_SHA256,
  X64_PROOF_FIXED_PACKAGE_SHA256,
  X64_PROOF_PIN_CAPTURE_SCHEMA,
  X64_PROOF_PIN_COMPONENT_IDS,
  X64_PROOF_TOOL_PIN_NAMES,
  X64_VERIFIED_PIN_SET_SCHEMA,
} from "../src/reference/x64-proof-pins.mjs";

const collectorUrl = new URL("../tools/Get-WvacX64ProofPins.ps1", import.meta.url);
const collectorPath = fileURLToPath(collectorUrl);
const collectorSource = await readFile(collectorUrl, "utf8");
const verifierSource = await readFile(
  new URL("../tools/Verify-WvacX64ProofPins.mjs", import.meta.url),
  "utf8",
);

function digest(character) {
  return character.repeat(64);
}

function powershellLiteral(value) {
  return `'${value.replaceAll("'", "''")}'`;
}

function components(ids, character = "a") {
  return ids.map((id, index) => ({
    id,
    sha256: digest(((Number.parseInt(character, 16) + index) % 16).toString(16)),
  }));
}

function loaderSearchComponents() {
  const roots = [
    "output/live-audio",
    "output/protected-receipts",
    "output/proof-operator",
    "dotnet/runtime-parent",
    "dotnet/hostfxr-parent",
    "dotnet/runtime",
    "dotnet/hostfxr",
    "app/node",
    "app/windows-powershell",
    "app/csc",
    "app/devgen",
    "app/inf2cat",
    "app/signtool",
    "app/git",
    "app/git-remote-https",
    "app/gh",
    "cwd/wvac",
    "cwd/observer",
  ];
  const ids = roots.map((root) => `loader/${root}/membership`);
  ids.push(...roots.filter((root) => root.startsWith("app/"))
    .map((root) => `loader/${root}/file/0000`));
  return components(ids, "d");
}

function powershellStringArray(variableName) {
  const assignment = collectorSource.match(new RegExp(
    `\\$${variableName}\\s*=\\s*@\\(([\\s\\S]*?)\\r?\\n\\s*\\)`,
    "u",
  ));
  assert.ok(assignment, `PowerShell array ${variableName} must exist`);
  return [...assignment[1].matchAll(/'([^']+)'/gu)].map((match) => match[1]);
}

function repository(head, tree) {
  return {
    branch: "main",
    head,
    tree,
    trackingHead: head,
    remoteHead: head,
    clean: true,
    canonicalOrigin: true,
    privateRemote: true,
    liveRemoteRead: true,
  };
}

function rawCapture() {
  return {
    schema: X64_PROOF_PIN_CAPTURE_SCHEMA,
    mutatesSystem: false,
    repositories: {
      wvac: repository("1".repeat(40), "2".repeat(40)),
      observer: repository("3".repeat(40), "4".repeat(40)),
    },
    packageSha256: structuredClone(X64_PROOF_FIXED_PACKAGE_SHA256),
    closures: {
      readiness: components(X64_PROOF_PIN_COMPONENT_IDS.readiness, "1"),
      observer: components(X64_PROOF_PIN_COMPONENT_IDS.observer, "2"),
      liveHarness: components(X64_PROOF_PIN_COMPONENT_IDS.liveHarness, "3"),
      protectedReceipts: components(
        X64_PROOF_PIN_COMPONENT_IDS.protectedReceipts,
        "4",
      ),
      loaderSearch: loaderSearchComponents(),
    },
    runtimes: {
      node: {
        version: "22.14.0",
        architecture: "x64",
        sha256: digest("5"),
      },
      windowsPowerShell: {
        version: "5.1",
        architecture: "x64",
        sha256: digest("6"),
      },
      dotnet: {
        runtimeVersion: "10.0.11",
        hostFxrVersion: "10.0.11",
        architecture: "x64",
        registeredInstallRootMatches: true,
        executableSha256: digest("7"),
        hostFxrComponents: [{ id: "hostfxr.dll", sha256: digest("8") }],
        netCoreComponents: [
          { id: "System.Private.CoreLib.dll", sha256: digest("9") },
          { id: "coreclr.dll", sha256: digest("a") },
          { id: "hostpolicy.dll", sha256: digest("b") },
        ],
      },
    },
    directTools: {
      ...structuredClone(X64_PROOF_FIXED_DIRECT_TOOL_SHA256),
      pnputil: digest("c"),
    },
  };
}

test("verified pin sets are deterministic, ordered, domain-separated, and privacy-safe", () => {
  assert.deepEqual(X64_PROOF_PIN_COMPONENT_IDS.readiness.slice(-5), [
    "system/bitlocker/BitLocker.Format.ps1xml",
    "system/bitlocker/BitLocker.psd1",
    "system/bitlocker/BitLocker.psm1",
    "system/bitlocker/Microsoft.BitLocker.Structures.dll",
    "system/bitlocker/ja-JP/BitLocker.psd1",
  ]);
  const input = rawCapture();
  const expected = createVerifiedX64ProofPinSet(input);
  const reordered = structuredClone(input);
  for (const name of Object.keys(reordered.closures)) reordered.closures[name].reverse();
  reordered.runtimes.dotnet.netCoreComponents.reverse();
  const actual = createVerifiedX64ProofPinSet(reordered);

  assert.deepEqual(actual, expected);
  assert.equal(actual.schema, X64_VERIFIED_PIN_SET_SCHEMA);
  assert.equal(actual.mutatesSystem, false);
  assert.equal(actual.sourceCommit, input.repositories.wvac.head);
  assert.equal(actual.observerSourceCommit, input.repositories.observer.head);
  assert.notEqual(actual.toolPins.readiness, actual.toolPins.observer);
  assert.notEqual(actual.toolPins.liveHarness, actual.toolPins.protectedReceipts);
  assert.match(actual.pinSetSha256, /^[a-f0-9]{64}$/u);
  assert.doesNotMatch(
    JSON.stringify(actual),
    /(?:[A-Z]:\\|RunId|runId|authority|approval|privateKey|thumbprint)/u,
  );
  assert.ok(Object.isFrozen(actual));
  assert.ok(Object.isFrozen(actual.toolPins));
});

test("fixed closure policy rejects missing, extra, and duplicate components", () => {
  const missing = rawCapture();
  missing.closures.observer.pop();
  assert.throws(
    () => createVerifiedX64ProofPinSet(missing),
    /fixed component policy/u,
  );

  const extra = rawCapture();
  extra.closures.liveHarness.push({ id: "output/unreviewed.dll", sha256: digest("d") });
  assert.throws(
    () => createVerifiedX64ProofPinSet(extra),
    /fixed component policy/u,
  );

  const duplicate = rawCapture();
  duplicate.runtimes.dotnet.netCoreComponents.push({
    id: "CORECLR.DLL",
    sha256: digest("d"),
  });
  assert.throws(
    () => createVerifiedX64ProofPinSet(duplicate),
    /duplicate component id/u,
  );
});

test("the exact eight logical pins retain names while protectedReceipts binds two roots", () => {
  assert.deepEqual(X64_PROOF_TOOL_PIN_NAMES, [
    "readiness",
    "observer",
    "liveHarness",
    "protectedReceipts",
    "devgen",
    "inf2cat",
    "signtool",
    "pnputil",
  ]);

  const helperId = "output/protected-receipts/Wvac.ProtectedReceipts.dll";
  const operatorId = "output/proof-operator/Wvac.ProofOperator.dll";
  const baseline = createVerifiedX64ProofPinSet(rawCapture());

  for (const id of [helperId, operatorId]) {
    const missing = rawCapture();
    missing.closures.protectedReceipts = missing.closures.protectedReceipts.filter(
      (component) => component.id !== id,
    );
    assert.throws(
      () => createVerifiedX64ProofPinSet(missing),
      /fixed component policy/u,
    );
  }

  const extra = rawCapture();
  extra.closures.protectedReceipts.push({
    id: "output/proof-operator/unreviewed.dll",
    sha256: digest("d"),
  });
  assert.throws(
    () => createVerifiedX64ProofPinSet(extra),
    /fixed component policy/u,
  );

  const duplicate = rawCapture();
  duplicate.closures.protectedReceipts.push({
    id: operatorId.toUpperCase(),
    sha256: digest("e"),
  });
  assert.throws(
    () => createVerifiedX64ProofPinSet(duplicate),
    /duplicate component id/u,
  );

  for (const id of [helperId, operatorId]) {
    const drift = rawCapture();
    drift.closures.protectedReceipts.find((component) => component.id === id).sha256 =
      digest("f");
    const repinned = createVerifiedX64ProofPinSet(drift);
    assert.notEqual(repinned.toolPins.protectedReceipts, baseline.toolPins.protectedReceipts);
    assert.notEqual(repinned.pinSetSha256, baseline.pinSetSha256);
    assert.equal(repinned.toolPins.liveHarness, baseline.toolPins.liveHarness);
  }
});

test("the loader namespace closure is exact and transitively bound by readiness", () => {
  const baseline = createVerifiedX64ProofPinSet(rawCapture());

  const missingRoot = rawCapture();
  missingRoot.closures.loaderSearch = missingRoot.closures.loaderSearch.filter(
    (component) => component.id !== "loader/cwd/wvac/membership",
  );
  assert.throws(
    () => createVerifiedX64ProofPinSet(missingRoot),
    /incomplete root membership/u,
  );

  const missingApplicationFile = rawCapture();
  missingApplicationFile.closures.loaderSearch =
    missingApplicationFile.closures.loaderSearch.filter(
      (component) => component.id !== "loader/app/signtool/file/0000",
    );
  assert.throws(
    () => createVerifiedX64ProofPinSet(missingApplicationFile),
    /omits an application executable/u,
  );

  const unknownRoot = rawCapture();
  unknownRoot.closures.loaderSearch.push({
    id: "loader/app/unreviewed/file/0000",
    sha256: digest("e"),
  });
  assert.throws(
    () => createVerifiedX64ProofPinSet(unknownRoot),
    /unknown component/u,
  );

  const membershipDrift = rawCapture();
  const membership = membershipDrift.closures.loaderSearch.find(
    (component) => component.id === "loader/output/proof-operator/membership",
  );
  assert.ok(membership);
  const driftSha256 = membership.sha256 === digest("0") ? digest("1") : digest("0");
  assert.notEqual(driftSha256, membership.sha256);
  membership.sha256 = driftSha256;
  const repinned = createVerifiedX64ProofPinSet(membershipDrift);
  assert.notEqual(repinned.toolPins.readiness, baseline.toolPins.readiness);
  assert.notEqual(repinned.pinSetSha256, baseline.pinSetSha256);
  assert.equal(repinned.toolPins.observer, baseline.toolPins.observer);
  assert.equal(repinned.toolPins.liveHarness, baseline.toolPins.liveHarness);
  assert.equal(
    repinned.toolPins.protectedReceipts,
    baseline.toolPins.protectedReceipts,
  );
});

test("repository cleanliness, canonical identity, and live remote equality are mandatory", () => {
  for (const mutate of [
    (input) => { input.repositories.wvac.clean = false; },
    (input) => { input.repositories.wvac.canonicalOrigin = false; },
    (input) => { input.repositories.wvac.privateRemote = false; },
    (input) => { input.repositories.wvac.liveRemoteRead = false; },
    (input) => { input.repositories.wvac.trackingHead = "5".repeat(40); },
    (input) => { input.repositories.observer.remoteHead = "6".repeat(40); },
    (input) => { input.repositories.observer.branch = "feature"; },
  ]) {
    const input = rawCapture();
    mutate(input);
    assert.throws(() => createVerifiedX64ProofPinSet(input));
  }
});

test("fixed package and WDK tools reject drift while runtime and pnputil drift repin", () => {
  const baseline = createVerifiedX64ProofPinSet(rawCapture());

  const packageDrift = rawCapture();
  packageDrift.packageSha256.sys = digest("d");
  assert.throws(
    () => createVerifiedX64ProofPinSet(packageDrift),
    /fixed SHA-256/u,
  );

  const toolDrift = rawCapture();
  toolDrift.directTools.inf2cat = digest("e");
  assert.throws(
    () => createVerifiedX64ProofPinSet(toolDrift),
    /fixed SHA-256/u,
  );

  const pnputilDrift = rawCapture();
  pnputilDrift.directTools.pnputil = digest("d");
  const repinnedPnputil = createVerifiedX64ProofPinSet(pnputilDrift);
  assert.notEqual(repinnedPnputil.toolPins.pnputil, baseline.toolPins.pnputil);
  assert.notEqual(repinnedPnputil.pinSetSha256, baseline.pinSetSha256);

  const runtimeDrift = rawCapture();
  runtimeDrift.runtimes.dotnet.netCoreComponents[0].sha256 = digest("e");
  const repinnedRuntime = createVerifiedX64ProofPinSet(runtimeDrift);
  assert.notEqual(repinnedRuntime.toolPins.liveHarness, baseline.toolPins.liveHarness);
  assert.notEqual(
    repinnedRuntime.toolPins.protectedReceipts,
    baseline.toolPins.protectedReceipts,
  );

  const unregisteredRuntime = rawCapture();
  unregisteredRuntime.runtimes.dotnet.registeredInstallRootMatches = false;
  assert.throws(
    () => createVerifiedX64ProofPinSet(unregisteredRuntime),
    /install root is not the registered x64 root/u,
  );
});

test("verified pin set normalization rejects content, digest, and shape drift", () => {
  const verified = createVerifiedX64ProofPinSet(rawCapture());
  assert.deepEqual(normalizeVerifiedX64ProofPinSet(structuredClone(verified)), verified);

  const contentDrift = structuredClone(verified);
  contentDrift.toolPins.pnputil = digest("d");
  assert.throws(
    () => normalizeVerifiedX64ProofPinSet(contentDrift),
    /digest does not match/u,
  );

  const digestDrift = structuredClone(verified);
  digestDrift.pinSetSha256 = digest("e");
  assert.throws(
    () => normalizeVerifiedX64ProofPinSet(digestDrift),
    /digest does not match/u,
  );

  const extra = structuredClone(verified);
  extra.absolutePath = "C:\\private";
  assert.throws(() => normalizeVerifiedX64ProofPinSet(extra), /invalid shape/u);
});

test("collector and verifier source fix the reviewed closures and expose no mutation surface", () => {
  assert.match(collectorSource, /WVAC_X64_PIN_CAPTURE_V1/u);
  assert.match(collectorSource, /git\.exe/iu);
  assert.match(collectorSource, /gh\.exe/iu);
  assert.match(collectorSource, /Git\\cmd\\git\.exe/u);
  assert.match(collectorSource, /GitHub CLI\\gh\.exe/u);
  assert.match(collectorSource, /nodejs\\node\.exe/u);
  assert.match(collectorSource, /\[Environment\]::SystemDirectory/u);
  assert.doesNotMatch(collectorSource, /Get-Command\s+'(?:git|gh|node)\.exe'/iu);
  assert.match(collectorSource, /nameWithOwner,isPrivate,isArchived/u);
  assert.match(collectorSource, /ls-remote.*refs\/heads\/main/isu);
  assert.match(collectorSource, /status.*--porcelain=v1.*--untracked-files=all/isu);
  assert.match(collectorSource, /ls-files.*-v/isu);
  assert.match(collectorSource, /hidden-worktree flag/u);
  assert.match(collectorSource, /ConvertTo-Json -Compress/u);
  assert.match(collectorSource, /mutatesSystem = \$false/u);
  assert.match(collectorSource, /DOTNET_ROOT_X64/u);
  assert.match(collectorSource, /DOTNET_STARTUP_HOOKS/u);
  assert.match(collectorSource, /CORECLR_\*PROFIL\*/u);
  assert.match(collectorSource, /COR_\*PROFIL\*/u);
  assert.match(collectorSource, /GetCurrentProcess\(\)\.MainModule\.FileName/u);
  assert.match(collectorSource, /InstalledVersions\\x64/u);
  assert.match(collectorSource, /registeredInstallRootMatches = \$true/u);
  assert.match(collectorSource, /EnvironmentVariables\.Remove/u);
  assert.match(collectorSource, /\[string\]\$environmentName -like 'NODE_\*'/u);
  assert.match(collectorSource, /ReadToEndAsync/u);
  assert.doesNotMatch(collectorSource, /\.ReadToEnd\(\)/u);
  assert.match(collectorSource, /WaitForExit\(\$TimeoutMilliseconds\)/u);
  assert.match(collectorSource, /MaximumOutputCharacters/u);
  assert.match(collectorSource, /\.Kill\(\)/u);
  assert.match(collectorSource, /Invoke-VerifiedPinCanonicalizer/u);
  assert.match(collectorSource, /WVAC_LOADER_DIRECTORY_MEMBERSHIP_V1/u);
  assert.match(collectorSource, /Get-LoaderRootClosure/u);
  assert.match(collectorSource, /loaderSearch = @\(\$loaderSearchComponents\)/u);
  assert.doesNotMatch(
    collectorSource,
    /Get-LoaderRootClosure[^\r\n]*\[Environment\]::SystemDirectory/u,
  );
  assert.match(collectorSource, /ExpectedPinSetSha256/u);
  assert.match(collectorSource, /Repository state changed during pin capture\./u);
  assert.equal(
    (collectorSource.match(/Get-RepositoryCapture -GitPath \$gitPath/gmu) ?? []).length,
    4,
  );
  assert.match(collectorSource, /Wvac\.LiveAudio\.pdb/u);
  assert.match(collectorSource, /Wvac\.ProtectedReceipts\.pdb/u);
  assert.match(collectorSource, /Wvac\.ProofOperator\.pdb/u);
  assert.match(collectorSource, /-cne 'Wvac\.LiveAudio\.pdb'/u);
  assert.match(collectorSource, /-cne 'Wvac\.ProtectedReceipts\.pdb'/u);
  assert.match(collectorSource, /-cne 'Wvac\.ProofOperator\.pdb'/u);
  assert.match(collectorSource, /tests\\live\\Wvac\.ProofOperator\\bin\\Release/u);
  assert.match(
    collectorSource,
    /\$ComponentIdPrefix \+ '\/' \+ \$name/u,
  );
  for (const ids of Object.values(X64_PROOF_PIN_COMPONENT_IDS)) {
    for (const id of ids) {
      const collectorLiteral = id.startsWith("output/") ? id.split("/").at(-1) : id;
      assert.ok(collectorSource.includes(`'${collectorLiteral}'`));
    }
  }
  for (const forbidden of [
    /\bNew-Item\b/iu,
    /\bSet-Content\b/iu,
    /\bAdd-Content\b/iu,
    /\bRemove-Item\b/iu,
    /\bCopy-Item\b/iu,
    /\bMove-Item\b/iu,
    /\bStart-Process\b/iu,
    /\bResume-BitLocker\b/iu,
    /\bSuspend-BitLocker\b/iu,
    /\bbcdedit(?:\.exe)?\s+\/(?:set|deletevalue)\b/iu,
    /\bpnputil(?:\.exe)?\s+\/(?:add-driver|delete-driver)\b/iu,
  ]) {
    assert.doesNotMatch(collectorSource, forbidden);
  }
  assert.match(verifierSource, /MAXIMUM_CAPTURE_BYTES/u);
  assert.match(verifierSource, /process\.execPath/u);
  assert.match(verifierSource, /--expected-pin-set-sha256/u);
  assert.doesNotMatch(verifierSource, /node:child_process|spawn|execFile|writeFile/iu);
});

test("collector and verifier have the same exact two-root protected output policy", () => {
  const protectedReceiptsAllowedNames = [
    "Microsoft.Windows.SDK.NET.dll",
    "WinRT.Runtime.dll",
    "Wvac.ProtectedReceipts.deps.json",
    "Wvac.ProtectedReceipts.dll",
    "Wvac.ProtectedReceipts.exe",
    "Wvac.ProtectedReceipts.pdb",
    "Wvac.ProtectedReceipts.runtimeconfig.json",
  ];
  const proofOperatorAllowedNames = [
    "Microsoft.Windows.SDK.NET.dll",
    "WinRT.Runtime.dll",
    "Wvac.ProofOperator.deps.json",
    "Wvac.ProofOperator.dll",
    "Wvac.ProofOperator.exe",
    "Wvac.ProofOperator.pdb",
    "Wvac.ProofOperator.runtimeconfig.json",
    "Wvac.ProtectedReceipts.deps.json",
    "Wvac.ProtectedReceipts.dll",
    "Wvac.ProtectedReceipts.exe",
    "Wvac.ProtectedReceipts.pdb",
    "Wvac.ProtectedReceipts.runtimeconfig.json",
  ];
  assert.deepEqual(
    powershellStringArray("protectedReceiptsAllowedNames"),
    protectedReceiptsAllowedNames,
  );
  assert.deepEqual(
    powershellStringArray("proofOperatorAllowedNames"),
    proofOperatorAllowedNames,
  );
  assert.match(
    collectorSource,
    /Get-FixedOutputClosure -Root \$receiptsOutputRoot -AllowedNames \$protectedReceiptsAllowedNames -RuntimeNames \$protectedReceiptsRuntimeNames -ComponentIdPrefix 'output\/protected-receipts'/u,
  );
  assert.match(
    collectorSource,
    /Get-FixedOutputClosure -Root \$operatorOutputRoot -AllowedNames \$proofOperatorAllowedNames -RuntimeNames \$proofOperatorRuntimeNames -ComponentIdPrefix 'output\/proof-operator'/u,
  );
  assert.match(
    collectorSource,
    /\$protectedReceiptsRuntimeNames = @\(\$protectedReceiptsAllowedNames \| Where-Object \{ \$_ -cne 'Wvac\.ProtectedReceipts\.pdb' \}\)/u,
  );
  assert.match(
    collectorSource,
    /\$proofOperatorRuntimeNames = @\(\$proofOperatorAllowedNames \| Where-Object \{\s*\$_ -cne 'Wvac\.ProofOperator\.pdb' -and \$_ -cne 'Wvac\.ProtectedReceipts\.pdb'\s*\}\)/u,
  );

  const collectorDigestIds = [
    ...protectedReceiptsAllowedNames
      .filter((name) => !name.endsWith(".pdb"))
      .map((name) => `output/protected-receipts/${name}`),
    ...proofOperatorAllowedNames
      .filter((name) => !name.endsWith(".pdb"))
      .map((name) => `output/proof-operator/${name}`),
  ].sort();
  assert.deepEqual(
    collectorDigestIds,
    [...X64_PROOF_PIN_COMPONENT_IDS.protectedReceipts].sort(),
  );
  assert.equal(
    collectorDigestIds.filter((id) => id.startsWith("output/proof-operator/")).length,
    proofOperatorAllowedNames.filter((name) => !name.endsWith(".pdb")).length,
  );
  assert.ok(proofOperatorAllowedNames.includes("Wvac.ProtectedReceipts.dll"));
  assert.ok(proofOperatorAllowedNames.includes("Wvac.ProtectedReceipts.deps.json"));
  assert.ok(proofOperatorAllowedNames.includes("Wvac.ProtectedReceipts.exe"));
  assert.ok(proofOperatorAllowedNames.includes("Wvac.ProtectedReceipts.runtimeconfig.json"));
});

test("Windows PowerShell sends verifier JSON through the bounded concurrent runner", {
  skip: process.platform !== "win32",
}, async () => {
  const temporaryRoot = await mkdtemp(join(tmpdir(), "wvac-pin-stdin-"));
  try {
    const probeVerifierPath = join(temporaryRoot, "probe-verifier.mjs");
    const missingVerifierPath = join(temporaryRoot, "missing-verifier.mjs");
    await writeFile(probeVerifierPath, [
      "const chunks = [];",
      "for await (const chunk of process.stdin) chunks.push(chunk);",
      "const input = Buffer.concat(chunks);",
      "if (input[0] !== 0x7b) process.exitCode = 1;",
      "else process.stdout.write(`${JSON.stringify({ firstByte: input[0] })}\\n`);",
    ].join("\n"), "utf8");

    const powershellPath = join(
      process.env.SystemRoot ?? "C:\\Windows",
      "System32",
      "WindowsPowerShell",
      "v1.0",
      "powershell.exe",
    );
    const script = [
      "Set-StrictMode -Version 2.0",
      `$collectorPath = ${powershellLiteral(collectorPath)}`,
      `$nodePath = ${powershellLiteral(process.execPath)}`,
      `$probeVerifierPath = ${powershellLiteral(probeVerifierPath)}`,
      `$missingVerifierPath = ${powershellLiteral(missingVerifierPath)}`,
      "$tokens = $null",
      "$errors = $null",
      "$ast = [Management.Automation.Language.Parser]::ParseFile($collectorPath, [ref]$tokens, [ref]$errors)",
      "if ($errors.Count -ne 0) { throw 'Collector parse failed.' }",
      "$requiredFunctions = @('Test-ReparsePoint', 'Get-StrictLeaf', 'ConvertTo-StrictProcessArguments', 'Invoke-BoundedProcess', 'Invoke-VerifiedPinCanonicalizer')",
      "foreach ($functionName in $requiredFunctions) {",
      "  $definition = $ast.Find({ param($candidate) $candidate -is [Management.Automation.Language.FunctionDefinitionAst] -and $candidate.Name -ceq $functionName }, $true)",
      "  if ($null -eq $definition) { throw 'Collector function is missing.' }",
      "  Invoke-Expression $definition.Extent.Text",
      "}",
      "$originalEncoding = [Console]::InputEncoding",
      "try {",
      "  [Console]::InputEncoding = [Text.UTF8Encoding]::new($true)",
      "  $before = ([BitConverter]::ToString([Console]::InputEncoding.GetPreamble())).Replace('-', '')",
      "  $success = Invoke-VerifiedPinCanonicalizer -NodePath $nodePath -VerifierPath $probeVerifierPath -CaptureJson '{\"schema\":\"probe\"}'",
      "  $afterSuccess = ([BitConverter]::ToString([Console]::InputEncoding.GetPreamble())).Replace('-', '')",
      "  $failureCaught = $false",
      "  try {",
      "    [void](Invoke-VerifiedPinCanonicalizer -NodePath $nodePath -VerifierPath $missingVerifierPath -CaptureJson '{\"schema\":\"probe\"}')",
      "  } catch {",
      "    $failureCaught = $true",
      "  }",
      "  $afterFailure = ([BitConverter]::ToString([Console]::InputEncoding.GetPreamble())).Replace('-', '')",
      "  [pscustomobject][ordered]@{ before = $before; afterSuccess = $afterSuccess; afterFailure = $afterFailure; failureCaught = $failureCaught; success = $success } | ConvertTo-Json -Compress",
      "} finally {",
      "  [Console]::InputEncoding = $originalEncoding",
      "}",
    ].join("\r\n");
    const encodedCommand = Buffer.from(script, "utf16le").toString("base64");
    const result = spawnSync(powershellPath, [
      "-NoLogo",
      "-NoProfile",
      "-NonInteractive",
      "-EncodedCommand",
      encodedCommand,
    ], {
      encoding: "utf8",
      windowsHide: true,
    });
    assert.equal(result.status, 0, result.stderr);
    const probe = JSON.parse(result.stdout.trim());
    assert.equal(probe.before, "EFBBBF");
    assert.equal(probe.afterSuccess, probe.before);
    assert.equal(probe.afterFailure, probe.before);
    assert.equal(probe.failureCaught, true);
    assert.equal(probe.success, '{"firstByte":123}');
  } finally {
    await rm(temporaryRoot, { recursive: true, force: true });
  }
});
