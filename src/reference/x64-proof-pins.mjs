import { createHash } from "node:crypto";

export const X64_PROOF_PIN_CAPTURE_SCHEMA = "WVAC_X64_PIN_CAPTURE_V1";
export const X64_VERIFIED_PIN_SET_SCHEMA = "WVAC_X64_VERIFIED_PIN_SET_V1";

const TOOL_CLOSURE_DOMAIN = "WVAC_X64_TOOL_CLOSURE_V1";
const RUNTIME_CLOSURE_DOMAIN = "WVAC_X64_RUNTIME_CLOSURE_V1";
const FACT_DOMAIN = "WVAC_X64_PIN_FACT_V1";
const PIN_SET_DOMAIN = "WVAC_X64_PIN_SET_V1";
const GIT_OBJECT_PATTERN = /^[a-f0-9]{40}$/u;
const SHA256_PATTERN = /^[a-f0-9]{64}$/iu;
const COMPONENT_ID_PATTERN = /^[A-Za-z0-9.][A-Za-z0-9._/-]*$/u;
const SEMVER_PATTERN = /^\d+\.\d+\.\d+$/u;

export const X64_PROOF_TOOL_PIN_NAMES = Object.freeze([
  "readiness",
  "observer",
  "liveHarness",
  "protectedReceipts",
  "devgen",
  "inf2cat",
  "signtool",
  "pnputil",
]);

const LOADER_ROOT_IDS = Object.freeze([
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
]);

const LOADER_FILE_ROOT_IDS = new Set(LOADER_ROOT_IDS.filter((id) => id.startsWith("app/")));

export const X64_PROOF_PIN_COMPONENT_IDS = deepFreeze({
  readiness: [
    "source/tools/Get-WvacV1Readiness.ps1",
    "system/bcdedit.exe",
    "system/bitlocker/BitLocker.Format.ps1xml",
    "system/bitlocker/BitLocker.psd1",
    "system/bitlocker/BitLocker.psm1",
    "system/bitlocker/Microsoft.BitLocker.Structures.dll",
    "system/bitlocker/ja-JP/BitLocker.psd1",
  ],
  observer: [
    "source/scripts/core/audio-routing-plan.mjs",
    "source/scripts/core/default-endpoint-observer-containment.mjs",
    "source/scripts/core/default-endpoint-observer.mjs",
    "source/scripts/core/diagnostic-redaction.mjs",
    "source/scripts/windows/audio-poc.mjs",
    "source/scripts/windows/CoreAudioEndpointObserver.cs",
    "source/scripts/windows/default-endpoint-observer.mjs",
    "source/scripts/windows/JobContainedProcessHost.cs",
    "source/scripts/windows/job-contained-default-endpoint-observer.mjs",
    "source/scripts/windows/Start-JobContainedDefaultEndpointObserver.ps1",
    "source/scripts/windows/Watch-DefaultAudioEndpoints.ps1",
  ],
  liveHarness: [
    "output/Microsoft.Windows.SDK.NET.dll",
    "output/NAudio.Core.dll",
    "output/NAudio.Wasapi.dll",
    "output/WinRT.Runtime.dll",
    "output/Wvac.LiveAudio.deps.json",
    "output/Wvac.LiveAudio.dll",
    "output/Wvac.LiveAudio.exe",
    "output/Wvac.LiveAudio.runtimeconfig.json",
  ],
  protectedReceipts: [
    "output/protected-receipts/Microsoft.Windows.SDK.NET.dll",
    "output/protected-receipts/WinRT.Runtime.dll",
    "output/protected-receipts/Wvac.ProtectedReceipts.deps.json",
    "output/protected-receipts/Wvac.ProtectedReceipts.dll",
    "output/protected-receipts/Wvac.ProtectedReceipts.exe",
    "output/protected-receipts/Wvac.ProtectedReceipts.runtimeconfig.json",
    "output/proof-operator/Microsoft.Windows.SDK.NET.dll",
    "output/proof-operator/WinRT.Runtime.dll",
    "output/proof-operator/Wvac.ProofOperator.deps.json",
    "output/proof-operator/Wvac.ProofOperator.dll",
    "output/proof-operator/Wvac.ProofOperator.exe",
    "output/proof-operator/Wvac.ProofOperator.runtimeconfig.json",
    "output/proof-operator/Wvac.ProtectedReceipts.deps.json",
    "output/proof-operator/Wvac.ProtectedReceipts.dll",
    "output/proof-operator/Wvac.ProtectedReceipts.exe",
    "output/proof-operator/Wvac.ProtectedReceipts.runtimeconfig.json",
  ],
});

export const X64_PROOF_FIXED_PACKAGE_SHA256 = deepFreeze({
  inf: "731f25e1e30ee649307cb47bb9d0f2051c2cb8a14a35f62bbdbdf377c65d954f",
  sys: "ee8cea668f2b76ce5417739c1eb664f6ecfa26a926aa161e946306be71c22b2f",
  cat: "eaf3cd955b8275f79967e05d7704a876877c7b50edda8849f4fc1b3d2825aa5c",
});

export const X64_PROOF_FIXED_DIRECT_TOOL_SHA256 = deepFreeze({
  devgen: "ad37b38853566b750bf4b6cb21eefe771e567e6cdb9c7a79c716a0e64bd23170",
  inf2cat: "b594728d38b271979367abc8060a971b8e42422738009be126710b1f5dd0fcbc",
  signtool: "010b6a17fd7803e3fc74af1f2e89bbd2bd225aab5f3368f4ed7d7ea4a09eb287",
});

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

function requireGitObject(value, label) {
  if (typeof value !== "string" || !GIT_OBJECT_PATTERN.test(value)) {
    throw new TypeError(`${label} must be a lowercase Git object id`);
  }
  return value;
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
    if (ownKeys.some((key) => (
      typeof key !== "string" || !isEnumerableDataProperty(value, key)
    ))) {
      throw new TypeError("Canonical objects must have enumerable string keys only");
    }
    return `{${ownKeys.sort().map((key) => (
      `${JSON.stringify(key)}:${canonicalJson(value[key], ancestors)}`
    )).join(",")}}`;
  } finally {
    ancestors.delete(value);
  }
}

function domainSeparatedSha256(domain, name, value) {
  return createHash("sha256")
    .update(domain, "utf8")
    .update(Buffer.from([0]))
    .update(name, "utf8")
    .update(Buffer.from([0]))
    .update(canonicalJson(value), "utf8")
    .digest("hex");
}

function normalizeComponentId(value, label) {
  const id = requireString(value, label);
  if (
    !COMPONENT_ID_PATTERN.test(id) ||
    id.includes("//") ||
    id.split("/").some((segment) => segment === "." || segment === "..")
  ) {
    throw new TypeError(`${label} is invalid`);
  }
  return id;
}

function normalizeComponents(value, label, expectedIds = null) {
  if (!Array.isArray(value) || Object.getPrototypeOf(value) !== Array.prototype) {
    throw new TypeError(`${label} must be an array`);
  }
  if (value.length === 0 || value.length > 512) {
    throw new TypeError(`${label} has an invalid component count`);
  }
  const components = value.map((component, index) => {
    requirePlainObject(component, ["id", "sha256"], `${label}[${index}]`);
    return {
      id: normalizeComponentId(component.id, `${label}[${index}].id`),
      sha256: normalizeSha256(component.sha256, `${label}[${index}].sha256`),
    };
  });
  const caseSensitiveIds = new Set();
  const caseInsensitiveIds = new Set();
  for (const component of components) {
    const folded = component.id.toLowerCase();
    if (caseSensitiveIds.has(component.id) || caseInsensitiveIds.has(folded)) {
      throw new TypeError(`${label} contains a duplicate component id`);
    }
    caseSensitiveIds.add(component.id);
    caseInsensitiveIds.add(folded);
  }
  components.sort((left, right) => left.id.localeCompare(right.id, "en"));
  if (expectedIds !== null) {
    const sortedExpected = [...expectedIds].sort((left, right) => left.localeCompare(right, "en"));
    if (
      components.length !== sortedExpected.length ||
      components.some((component, index) => component.id !== sortedExpected[index])
    ) {
      throw new TypeError(`${label} does not match the fixed component policy`);
    }
  }
  return components;
}

function normalizeLoaderSearchComponents(value) {
  const components = normalizeComponents(value, "Pin capture loader search closure");
  const ids = new Set(components.map((component) => component.id));
  const expectedMembershipIds = LOADER_ROOT_IDS.map((root) => `loader/${root}/membership`);
  if (
    expectedMembershipIds.some((id) => !ids.has(id)) ||
    components.filter((component) => component.id.endsWith("/membership")).length !==
      expectedMembershipIds.length
  ) {
    throw new TypeError("Pin capture loader search closure has incomplete root membership");
  }
  for (const root of LOADER_ROOT_IDS) {
    const prefix = `loader/${root}/file/`;
    const fileIds = components.filter((component) => component.id.startsWith(prefix))
      .map((component) => component.id)
      .sort();
    if (!LOADER_FILE_ROOT_IDS.has(root) && fileIds.length !== 0) {
      throw new TypeError("Pin capture loader search closure pins an unsupported root file");
    }
    if (LOADER_FILE_ROOT_IDS.has(root) && fileIds.length === 0) {
      throw new TypeError("Pin capture loader search closure omits an application executable");
    }
    if (fileIds.some((id, index) => id !== `${prefix}${String(index).padStart(4, "0")}`)) {
      throw new TypeError("Pin capture loader search closure file indices are not contiguous");
    }
  }
  if (components.some((component) => {
    if (expectedMembershipIds.includes(component.id)) return false;
    return !LOADER_ROOT_IDS.some((root) => component.id.startsWith(`loader/${root}/file/`));
  })) {
    throw new TypeError("Pin capture loader search closure contains an unknown component");
  }
  return components;
}

function normalizeRepository(value, label) {
  requirePlainObject(value, [
    "branch",
    "head",
    "tree",
    "trackingHead",
    "remoteHead",
    "clean",
    "canonicalOrigin",
    "privateRemote",
    "liveRemoteRead",
  ], label);
  if (value.branch !== "main") throw new TypeError(`${label}.branch must be main`);
  const head = requireGitObject(value.head, `${label}.head`);
  const tree = requireGitObject(value.tree, `${label}.tree`);
  const trackingHead = requireGitObject(value.trackingHead, `${label}.trackingHead`);
  const remoteHead = requireGitObject(value.remoteHead, `${label}.remoteHead`);
  if (head !== trackingHead || head !== remoteHead) {
    throw new TypeError(`${label} local, tracking, and live remote heads must match`);
  }
  if (
    requireBoolean(value.clean, `${label}.clean`) !== true ||
    requireBoolean(value.canonicalOrigin, `${label}.canonicalOrigin`) !== true ||
    requireBoolean(value.privateRemote, `${label}.privateRemote`) !== true ||
    requireBoolean(value.liveRemoteRead, `${label}.liveRemoteRead`) !== true
  ) {
    throw new TypeError(`${label} is not a clean live canonical snapshot`);
  }
  return { head, tree };
}

function normalizeHashMap(value, keys, label) {
  requirePlainObject(value, keys, label);
  return Object.fromEntries(keys.map((key) => [
    key,
    normalizeSha256(value[key], `${label}.${key}`),
  ]));
}

function requireFixedHashes(actual, expected, label) {
  for (const [name, expectedSha256] of Object.entries(expected)) {
    if (actual[name] !== expectedSha256) {
      throw new TypeError(`${label}.${name} does not match the fixed SHA-256`);
    }
  }
}

function normalizeRuntimeFacts(value) {
  requirePlainObject(value, ["node", "windowsPowerShell", "dotnet"], "Pin capture runtimes");

  requirePlainObject(value.node, ["version", "architecture", "sha256"], "Pin capture Node runtime");
  const nodeVersion = requireString(value.node.version, "Pin capture Node runtime.version");
  if (!/^(?:22|24)\.\d+\.\d+$/u.test(nodeVersion)) {
    throw new TypeError("Pin capture Node runtime version is outside the repository engine policy");
  }
  if (value.node.architecture !== "x64") {
    throw new TypeError("Pin capture Node runtime architecture must be x64");
  }
  const node = {
    version: nodeVersion,
    architecture: "x64",
    sha256: normalizeSha256(value.node.sha256, "Pin capture Node runtime.sha256"),
  };

  requirePlainObject(
    value.windowsPowerShell,
    ["version", "architecture", "sha256"],
    "Pin capture Windows PowerShell runtime",
  );
  if (value.windowsPowerShell.version !== "5.1") {
    throw new TypeError("Pin capture Windows PowerShell runtime version must be 5.1");
  }
  if (value.windowsPowerShell.architecture !== "x64") {
    throw new TypeError("Pin capture Windows PowerShell runtime architecture must be x64");
  }
  const windowsPowerShell = {
    version: "5.1",
    architecture: "x64",
    sha256: normalizeSha256(
      value.windowsPowerShell.sha256,
      "Pin capture Windows PowerShell runtime.sha256",
    ),
  };

  requirePlainObject(value.dotnet, [
    "runtimeVersion",
    "hostFxrVersion",
    "architecture",
    "registeredInstallRootMatches",
    "executableSha256",
    "hostFxrComponents",
    "netCoreComponents",
  ], "Pin capture .NET runtime");
  const runtimeVersion = requireString(
    value.dotnet.runtimeVersion,
    "Pin capture .NET runtime.runtimeVersion",
  );
  const hostFxrVersion = requireString(
    value.dotnet.hostFxrVersion,
    "Pin capture .NET runtime.hostFxrVersion",
  );
  if (
    !SEMVER_PATTERN.test(runtimeVersion) ||
    !runtimeVersion.startsWith("10.0.") ||
    !SEMVER_PATTERN.test(hostFxrVersion) ||
    !hostFxrVersion.startsWith("10.0.")
  ) {
    throw new TypeError("Pin capture .NET runtime versions must be 10.0 patch versions");
  }
  if (value.dotnet.architecture !== "x64") {
    throw new TypeError("Pin capture .NET runtime architecture must be x64");
  }
  if (
    requireBoolean(
      value.dotnet.registeredInstallRootMatches,
      "Pin capture .NET runtime.registeredInstallRootMatches",
    ) !== true
  ) {
    throw new TypeError("Pin capture .NET runtime install root is not the registered x64 root");
  }
  const hostFxrComponents = normalizeComponents(
    value.dotnet.hostFxrComponents,
    "Pin capture .NET hostfxr closure",
  );
  if (!hostFxrComponents.some((component) => component.id === "hostfxr.dll")) {
    throw new TypeError("Pin capture .NET hostfxr closure is incomplete");
  }
  const netCoreComponents = normalizeComponents(
    value.dotnet.netCoreComponents,
    "Pin capture .NET runtime closure",
  );
  for (const requiredId of ["System.Private.CoreLib.dll", "coreclr.dll", "hostpolicy.dll"]) {
    if (!netCoreComponents.some((component) => component.id === requiredId)) {
      throw new TypeError("Pin capture .NET runtime closure is incomplete");
    }
  }
  const dotnet = {
    runtimeVersion,
    hostFxrVersion,
    architecture: "x64",
    executableSha256: normalizeSha256(
      value.dotnet.executableSha256,
      "Pin capture .NET runtime.executableSha256",
    ),
    hostFxrComponents,
    netCoreComponents,
  };
  return { node, windowsPowerShell, dotnet };
}

function factSha256(name, value) {
  return domainSeparatedSha256(FACT_DOMAIN, name, value);
}

function closureSha256(name, components) {
  return domainSeparatedSha256(TOOL_CLOSURE_DOMAIN, name, { components });
}

function runtimeClosureSha256(name, components) {
  return domainSeparatedSha256(RUNTIME_CLOSURE_DOMAIN, name, { components });
}

function appendComponent(components, id, sha256) {
  components.push({ id, sha256 });
}

export function createVerifiedX64ProofPinSet(rawCapture) {
  requirePlainObject(rawCapture, [
    "schema",
    "mutatesSystem",
    "repositories",
    "packageSha256",
    "closures",
    "runtimes",
    "directTools",
  ], "X64 proof pin capture");
  if (rawCapture.schema !== X64_PROOF_PIN_CAPTURE_SCHEMA) {
    throw new TypeError("X64 proof pin capture schema is invalid");
  }
  if (requireBoolean(rawCapture.mutatesSystem, "X64 proof pin capture.mutatesSystem") !== false) {
    throw new TypeError("X64 proof pin capture must be read-only");
  }

  requirePlainObject(rawCapture.repositories, ["wvac", "observer"], "Pin capture repositories");
  const repositories = {
    wvac: normalizeRepository(rawCapture.repositories.wvac, "Pin capture WVAC repository"),
    observer: normalizeRepository(
      rawCapture.repositories.observer,
      "Pin capture observer repository",
    ),
  };

  const packageSha256 = normalizeHashMap(
    rawCapture.packageSha256,
    ["inf", "sys", "cat"],
    "Pin capture package hashes",
  );
  requireFixedHashes(
    packageSha256,
    X64_PROOF_FIXED_PACKAGE_SHA256,
    "Pin capture package hashes",
  );

  requirePlainObject(
    rawCapture.closures,
    ["readiness", "observer", "liveHarness", "protectedReceipts", "loaderSearch"],
    "Pin capture closures",
  );
  const closures = Object.fromEntries([
    "readiness",
    "observer",
    "liveHarness",
    "protectedReceipts",
  ].map((name) => [
    name,
    normalizeComponents(
      rawCapture.closures[name],
      `Pin capture ${name} closure`,
      X64_PROOF_PIN_COMPONENT_IDS[name],
    ),
  ]));
  closures.loaderSearch = normalizeLoaderSearchComponents(rawCapture.closures.loaderSearch);

  const runtimes = normalizeRuntimeFacts(rawCapture.runtimes);
  const directTools = normalizeHashMap(
    rawCapture.directTools,
    ["devgen", "inf2cat", "signtool", "pnputil"],
    "Pin capture direct tools",
  );
  requireFixedHashes(
    directTools,
    X64_PROOF_FIXED_DIRECT_TOOL_SHA256,
    "Pin capture direct tools",
  );

  const readinessComponents = structuredClone(closures.readiness);
  appendComponent(
    readinessComponents,
    "runtime/windows-powershell.exe",
    runtimes.windowsPowerShell.sha256,
  );
  appendComponent(
    readinessComponents,
    "runtime/windows-powershell-facts",
    factSha256("windows-powershell", {
      version: runtimes.windowsPowerShell.version,
      architecture: runtimes.windowsPowerShell.architecture,
    }),
  );
  appendComponent(
    readinessComponents,
    "runtime/loader-search-closure",
    closureSha256("loaderSearch", closures.loaderSearch),
  );

  const observerComponents = structuredClone(closures.observer);
  appendComponent(observerComponents, "runtime/node.exe", runtimes.node.sha256);
  appendComponent(
    observerComponents,
    "runtime/node-facts",
    factSha256("node", {
      version: runtimes.node.version,
      architecture: runtimes.node.architecture,
    }),
  );
  appendComponent(
    observerComponents,
    "runtime/windows-powershell.exe",
    runtimes.windowsPowerShell.sha256,
  );
  appendComponent(
    observerComponents,
    "runtime/windows-powershell-facts",
    factSha256("windows-powershell", {
      version: runtimes.windowsPowerShell.version,
      architecture: runtimes.windowsPowerShell.architecture,
    }),
  );
  appendComponent(
    observerComponents,
    "source/chappyjoin-commit",
    factSha256("chappyjoin-commit", repositories.observer.head),
  );
  appendComponent(
    observerComponents,
    "source/chappyjoin-tree",
    factSha256("chappyjoin-tree", repositories.observer.tree),
  );

  const hostFxrClosureSha256 = runtimeClosureSha256(
    "dotnet-hostfxr",
    runtimes.dotnet.hostFxrComponents,
  );
  const netCoreClosureSha256 = runtimeClosureSha256(
    "dotnet-microsoft-netcore-app",
    runtimes.dotnet.netCoreComponents,
  );
  const dotnetFactsSha256 = factSha256("dotnet", {
    runtimeVersion: runtimes.dotnet.runtimeVersion,
    hostFxrVersion: runtimes.dotnet.hostFxrVersion,
    architecture: runtimes.dotnet.architecture,
    registeredInstallRootMatches: true,
  });
  const appendDotnetRuntime = (components) => {
    appendComponent(components, "runtime/dotnet.exe", runtimes.dotnet.executableSha256);
    appendComponent(components, "runtime/dotnet-hostfxr-closure", hostFxrClosureSha256);
    appendComponent(components, "runtime/dotnet-netcore-closure", netCoreClosureSha256);
    appendComponent(components, "runtime/dotnet-facts", dotnetFactsSha256);
  };
  const liveHarnessComponents = structuredClone(closures.liveHarness);
  appendDotnetRuntime(liveHarnessComponents);
  const protectedReceiptsComponents = structuredClone(closures.protectedReceipts);
  appendDotnetRuntime(protectedReceiptsComponents);

  const toolPins = {
    readiness: closureSha256("readiness", normalizeComponents(
      readinessComponents,
      "Verified readiness closure",
    )),
    observer: closureSha256("observer", normalizeComponents(
      observerComponents,
      "Verified observer closure",
    )),
    liveHarness: closureSha256("liveHarness", normalizeComponents(
      liveHarnessComponents,
      "Verified live harness closure",
    )),
    protectedReceipts: closureSha256("protectedReceipts", normalizeComponents(
      protectedReceiptsComponents,
      "Verified protected receipts closure",
    )),
    devgen: directTools.devgen,
    inf2cat: directTools.inf2cat,
    signtool: directTools.signtool,
    pnputil: directTools.pnputil,
  };

  const verified = {
    schema: X64_VERIFIED_PIN_SET_SCHEMA,
    mutatesSystem: false,
    sourceCommit: repositories.wvac.head,
    sourceTree: repositories.wvac.tree,
    observerSourceCommit: repositories.observer.head,
    observerSourceTree: repositories.observer.tree,
    packageSha256,
    toolPins,
  };
  return deepFreeze({
    ...verified,
    pinSetSha256: domainSeparatedSha256(PIN_SET_DOMAIN, "pin-set", verified),
  });
}

export function normalizeVerifiedX64ProofPinSet(value) {
  requirePlainObject(value, [
    "schema",
    "mutatesSystem",
    "sourceCommit",
    "sourceTree",
    "observerSourceCommit",
    "observerSourceTree",
    "packageSha256",
    "toolPins",
    "pinSetSha256",
  ], "Verified X64 proof pin set");
  if (value.schema !== X64_VERIFIED_PIN_SET_SCHEMA) {
    throw new TypeError("Verified X64 proof pin set schema is invalid");
  }
  if (value.mutatesSystem !== false) {
    throw new TypeError("Verified X64 proof pin set must be read-only");
  }
  const verified = {
    schema: X64_VERIFIED_PIN_SET_SCHEMA,
    mutatesSystem: false,
    sourceCommit: requireGitObject(value.sourceCommit, "Verified pin set sourceCommit"),
    sourceTree: requireGitObject(value.sourceTree, "Verified pin set sourceTree"),
    observerSourceCommit: requireGitObject(
      value.observerSourceCommit,
      "Verified pin set observerSourceCommit",
    ),
    observerSourceTree: requireGitObject(
      value.observerSourceTree,
      "Verified pin set observerSourceTree",
    ),
    packageSha256: normalizeHashMap(
      value.packageSha256,
      ["inf", "sys", "cat"],
      "Verified pin set package hashes",
    ),
    toolPins: normalizeHashMap(
      value.toolPins,
      X64_PROOF_TOOL_PIN_NAMES,
      "Verified pin set tool pins",
    ),
  };
  requireFixedHashes(
    verified.packageSha256,
    X64_PROOF_FIXED_PACKAGE_SHA256,
    "Verified pin set package hashes",
  );
  requireFixedHashes(
    verified.toolPins,
    X64_PROOF_FIXED_DIRECT_TOOL_SHA256,
    "Verified pin set tool pins",
  );
  const expectedDigest = domainSeparatedSha256(PIN_SET_DOMAIN, "pin-set", verified);
  if (normalizeSha256(value.pinSetSha256, "Verified pin set pinSetSha256") !== expectedDigest) {
    throw new TypeError("Verified X64 proof pin set digest does not match its contents");
  }
  return deepFreeze({ ...verified, pinSetSha256: expectedDigest });
}
