#!/usr/bin/env node

import { execFileSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

export const GATE_S2_PINS = Object.freeze({
  canonicalRemote: 'https://github.com/fukamin-lab/windows-virtual-audio-cable.git',
  s1Source: Object.freeze({
    commit: '8e6143ddbdb6baedd9605ff70b62ca1c2c803c54',
    tree: 'eb92ebdd09ee4f124089e66ea6daeb3d5f59c6c0',
  }),
  s0Artifact: Object.freeze({
    commit: 'd00cef917eb16c1c248002acaf58c623255f7795',
    tree: '4bbfbec0be7328f2d1e8eac138001f889bfbc735',
    manifestSha256: '4067934ffadb44966728fec22664f81797ba9f787b311f5fd7d6dabbd2e14d22',
    files: Object.freeze([
      Object.freeze({
        name: 'VirtualAudioCable.inf',
        bytes: 8661,
        sha256: 'e5b5d5974a845c7bfb6dde036d2d48b79656e54d14b3e3cad26a909d80ef0b75',
      }),
      Object.freeze({
        name: 'wvac.cat',
        bytes: 1323,
        sha256: 'd14457099d7aa1edab8c59bdb719ff51f528fe81e72d3efe721ab7a03cb2a07d',
      }),
      Object.freeze({
        name: 'wvac.sys',
        bytes: 60928,
        sha256: '26d969b2dbb8cadbe0c2f5e1343a6371d4d59e6a82eb9a60f4ca54c11b38f5fa',
      }),
    ]),
  }),
  tools: Object.freeze([
    Object.freeze({
      name: 'devgen',
      relativePath: 'packages/Microsoft.Windows.WDK.x64.10.0.26100.6584/c/tools/10.0.26100.0/x64/devgen.exe',
      sha256: 'ad37b38853566b750bf4b6cb21eefe771e567e6cdb9c7a79c716a0e64bd23170',
    }),
    Object.freeze({
      name: 'inf2cat',
      relativePath: 'packages/Microsoft.Windows.WDK.x64.10.0.26100.6584/c/bin/10.0.26100.0/x86/Inf2Cat.exe',
      sha256: 'b594728d38b271979367abc8060a971b8e42422738009be126710b1f5dd0fcbc',
    }),
    Object.freeze({
      name: 'signtool',
      relativePath: 'packages/Microsoft.Windows.SDK.CPP.10.0.26100.6584/c/bin/10.0.26100.0/x64/signtool.exe',
      sha256: '010b6a17fd7803e3fc74af1f2e89bbd2bd225aab5f3368f4ed7d7ea4a09eb287',
    }),
  ]),
});

const CRITICAL_S1_PATHS = Object.freeze([
  'driver',
  'tests/live/Wvac.LiveAudio',
]);

export class BindingError extends Error {
  constructor(reason) {
    super(reason);
    this.name = 'BindingError';
    this.reason = reason;
  }
}

function fail(reason) {
  throw new BindingError(reason);
}

function sha256File(file) {
  return crypto.createHash('sha256').update(fs.readFileSync(file)).digest('hex');
}

export function canonicalJson(value) {
  if (value === null || typeof value !== 'object') return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(',')}]`;
  const properties = Object.keys(value).sort((left, right) => left.localeCompare(right));
  return `{${properties.map((name) => `${JSON.stringify(name)}:${canonicalJson(value[name])}`).join(',')}}`;
}

function sameWindowsPath(left, right) {
  const normalize = (value) => path.resolve(value).replaceAll('/', '\\').toLowerCase();
  return normalize(left) === normalize(right);
}

export function requireAbsoluteRealDirectory(candidate, reason = 'invalid_absolute_directory') {
  if (typeof candidate !== 'string' || !path.isAbsolute(candidate)) fail(reason);
  const resolved = path.resolve(candidate);
  let real;
  try {
    if (!fs.statSync(resolved).isDirectory()) fail(reason);
    real = fs.realpathSync.native(resolved);
  } catch (error) {
    if (error instanceof BindingError) throw error;
    fail(reason);
  }
  if (!sameWindowsPath(resolved, real)) fail('symbolic_link_or_reparse');
  return resolved;
}

export function requireAbsoluteRealFile(candidate, reason = 'invalid_absolute_file') {
  if (typeof candidate !== 'string' || !path.isAbsolute(candidate)) fail(reason);
  const resolved = path.resolve(candidate);
  let real;
  try {
    if (!fs.statSync(resolved).isFile()) fail(reason);
    real = fs.realpathSync.native(resolved);
  } catch (error) {
    if (error instanceof BindingError) throw error;
    fail(reason);
  }
  if (!sameWindowsPath(resolved, real)) fail('symbolic_link_or_reparse');
  rejectReparseComponents(resolved);
  return resolved;
}

export function rejectReparseComponents(candidate) {
  const resolved = path.resolve(candidate);
  const parsed = path.parse(resolved);
  const relative = path.relative(parsed.root, resolved);
  let cursor = parsed.root;
  for (const component of relative.split(path.sep).filter(Boolean)) {
    cursor = path.join(cursor, component);
    let item;
    try {
      item = fs.lstatSync(cursor);
    } catch {
      fail('artifact_path_unreadable');
    }
    if (item.isSymbolicLink()) fail('symbolic_link_or_reparse');
    let real;
    try {
      real = fs.realpathSync.native(cursor);
    } catch {
      fail('artifact_path_unreadable');
    }
    if (!sameWindowsPath(cursor, real)) fail('symbolic_link_or_reparse');
  }
}

export function verifyArtifactSet(artifactRoot, pins = GATE_S2_PINS.s0Artifact.files) {
  const root = requireAbsoluteRealDirectory(artifactRoot, 'artifact_root_invalid');
  rejectReparseComponents(root);
  const entries = fs.readdirSync(root, { withFileTypes: true });
  const expected = new Map(pins.map((file) => [file.name, file]));
  if (entries.length !== expected.size) fail('unexpected_artifact');

  const observed = [];
  for (const entry of entries) {
    if (entry.isSymbolicLink()) fail('symbolic_link_or_reparse');
    if (!entry.isFile() || !expected.has(entry.name)) {
      fail('unexpected_artifact');
    }
    const expectedFile = expected.get(entry.name);
    const file = path.join(root, entry.name);
    const attributes = fs.lstatSync(file);
    if (attributes.isSymbolicLink()) fail('symbolic_link_or_reparse');
    const digest = sha256File(file);
    if (attributes.size !== expectedFile.bytes || digest !== expectedFile.sha256) {
      fail('artifact_hash_or_size_mismatch');
    }
    observed.push({
      name: entry.name,
      bytes: attributes.size,
      sha256: digest,
    });
  }
  observed.sort((left, right) => left.name.localeCompare(right.name));
  return observed;
}

function runGit(repository, args, options = {}, gitExecutable = 'git.exe') {
  try {
    return execFileSync(gitExecutable, ['-C', repository, ...args], {
      encoding: 'utf8',
      windowsHide: true,
      stdio: ['ignore', 'pipe', 'pipe'],
      env: { ...process.env, GIT_TERMINAL_PROMPT: '0' },
      ...options,
    }).trim();
  } catch {
    fail('git_readback_failure');
  }
}

function runGitReadback(repository, args, reason, gitExecutable = 'git.exe') {
  try {
    return execFileSync(gitExecutable, ['-C', repository, ...args], {
      encoding: 'utf8',
      windowsHide: true,
      stdio: ['ignore', 'pipe', 'pipe'],
      env: { ...process.env, GIT_TERMINAL_PROMPT: '0' },
    }).trim();
  } catch {
    fail(reason);
  }
}

export function verifyCanonicalMainBinding({ currentCommit, symbolicRef, trackingCommit,
  remoteLine = null, requireRemote = true }) {
  if (symbolicRef !== 'refs/heads/main') fail('repository_not_main');
  if (trackingCommit !== currentCommit) fail('local_origin_main_mismatch');
  if (requireRemote) {
    const fields = String(remoteLine ?? '').split(/\s+/u);
    if (fields.length !== 2 || fields[0] !== currentCommit || fields[1] !== 'refs/heads/main') {
      fail('remote_main_mismatch');
    }
  }
  return {
    mainBranchMatched: true,
    localMainMatched: true,
    remoteMainMatched: requireRemote,
  };
}

function requireCommitTree(repository, identity, label, gitExecutable) {
  if (runGit(repository, ['cat-file', '-t', identity.commit], {}, gitExecutable) !== 'commit') {
    fail(`${label}_commit_missing`);
  }
  if (runGit(repository, ['show', '-s', '--format=%T', identity.commit], {}, gitExecutable) !== identity.tree) {
    fail(`${label}_tree_mismatch`);
  }
}

function requireGitSuccess(repository, args, reason, gitExecutable) {
  try {
    execFileSync(gitExecutable, ['-C', repository, ...args], {
      windowsHide: true,
      stdio: ['ignore', 'ignore', 'ignore'],
      env: { ...process.env, GIT_TERMINAL_PROMPT: '0' },
    });
  } catch {
    fail(reason);
  }
}

function verifyTools(artifactRoot) {
  const artifactRepository = path.resolve(artifactRoot, '..', '..', '..', '..', '..');
  const results = [];
  for (const tool of GATE_S2_PINS.tools) {
    const candidate = path.resolve(artifactRepository, ...tool.relativePath.split('/'));
    if (!candidate.toLowerCase().startsWith(`${artifactRepository.toLowerCase()}${path.sep}`)) {
      fail('tool_path_escape');
    }
    let attributes;
    try {
      attributes = fs.lstatSync(candidate);
    } catch {
      fail('pinned_tool_missing');
    }
    if (!attributes.isFile() || attributes.isSymbolicLink()) fail('pinned_tool_invalid');
    rejectReparseComponents(candidate);
    if (sha256File(candidate) !== tool.sha256) fail('pinned_tool_hash_mismatch');
    results.push({ name: tool.name, sha256: tool.sha256 });
  }
  return results;
}

export function verifyGateS2Binding({ repository, artifactRoot, requireClean = true,
  requireRemote = true, gitExecutable = 'git.exe', expectedGitSha256 = null }) {
  const repo = requireAbsoluteRealDirectory(repository, 'repository_invalid');
  if (expectedGitSha256 !== null) {
    const git = requireAbsoluteRealFile(gitExecutable, 'git_executable_invalid');
    if (!/^[0-9a-f]{64}$/u.test(expectedGitSha256) ||
        sha256File(git) !== expectedGitSha256) fail('git_executable_hash_mismatch');
    gitExecutable = git;
  }
  const artifacts = verifyArtifactSet(artifactRoot);
  requireCommitTree(repo, GATE_S2_PINS.s1Source, 's1_source', gitExecutable);
  requireCommitTree(repo, GATE_S2_PINS.s0Artifact, 's0_artifact', gitExecutable);

  // Exact git diff scopes: S0->S1 driver and S1->current driver/LiveAudio must be empty.
  if (runGit(repo, ['diff', '--name-only', GATE_S2_PINS.s0Artifact.commit,
    GATE_S2_PINS.s1Source.commit, '--', 'driver'], {}, gitExecutable) !== '') {
    fail('s0_s1_driver_drift');
  }
  requireGitSuccess(repo, ['merge-base', '--is-ancestor', GATE_S2_PINS.s1Source.commit, 'HEAD'],
    'current_source_not_descendant_of_s1', gitExecutable);
  if (runGit(repo, ['diff', '--name-only', GATE_S2_PINS.s1Source.commit, 'HEAD', '--',
    ...CRITICAL_S1_PATHS], {}, gitExecutable) !== '') {
    fail('s1_critical_source_drift');
  }
  if (requireClean && runGit(repo, ['status', '--porcelain=v1', '--untracked-files=all'], {},
    gitExecutable) !== '') {
    fail('worktree_not_clean');
  }

  const origin = runGit(repo, ['remote', 'get-url', 'origin'], {}, gitExecutable);
  if (origin !== GATE_S2_PINS.canonicalRemote) fail('canonical_remote_mismatch');
  const currentCommit = runGit(repo, ['rev-parse', 'HEAD'], {}, gitExecutable);
  const currentTree = runGit(repo, ['show', '-s', '--format=%T', 'HEAD'], {}, gitExecutable);
  const symbolicRef = runGitReadback(repo, ['rev-parse', '--symbolic-full-name', 'HEAD'],
    'repository_not_main', gitExecutable);
  const trackingCommit = runGitReadback(repo, ['rev-parse', 'refs/remotes/origin/main'],
    'local_origin_main_mismatch', gitExecutable);
  let remoteLine = null;
  if (requireRemote) {
    remoteLine = runGitReadback(repo,
      ['ls-remote', '--exit-code', 'origin', 'refs/heads/main'], 'remote_main_mismatch',
      gitExecutable);
  }
  const mainBinding = verifyCanonicalMainBinding({
    currentCommit, symbolicRef, trackingCommit, remoteLine, requireRemote,
  });
  const tools = verifyTools(artifactRoot);

  const bound = {
    source: {
      s1Commit: GATE_S2_PINS.s1Source.commit,
      s1Tree: GATE_S2_PINS.s1Source.tree,
      currentCommit,
      currentTree,
      criticalSourceUnchangedSinceS1: true,
    },
    artifact: {
      s0Commit: GATE_S2_PINS.s0Artifact.commit,
      s0Tree: GATE_S2_PINS.s0Artifact.tree,
      s0ManifestSha256: GATE_S2_PINS.s0Artifact.manifestSha256,
      files: artifacts,
    },
    tools,
  };
  const bindingSha256 = crypto.createHash('sha256').update(canonicalJson(bound)).digest('hex');
  return {
    code: 'WVAC_FIRST_SOUND_GATE_S2_BINDING_V1',
    status: 'pass',
    bindingSha256,
    ...bound,
    worktreeClean: requireClean,
    ...mainBinding,
    realOperationsPerformed: false,
  };
}

function parseCli(args) {
  if (args.length !== 8 || args[0] !== '--repository' || args[2] !== '--artifact-root' ||
      args[4] !== '--git-executable' || args[6] !== '--git-sha256') {
    fail('invalid_arguments');
  }
  return {
    repository: args[1], artifactRoot: args[3], gitExecutable: args[5],
    expectedGitSha256: args[7],
  };
}

const isMain = process.argv[1] &&
  path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url));
if (isMain) {
  try {
    const options = parseCli(process.argv.slice(2));
    process.stdout.write(`${JSON.stringify(verifyGateS2Binding(options))}\n`);
  } catch (error) {
    const reason = error instanceof BindingError ? error.reason : 'binding_internal_failure';
    process.stdout.write(`${JSON.stringify({
      code: 'WVAC_FIRST_SOUND_GATE_S2_BINDING_V1',
      status: 'fail',
      reason,
      realOperationsPerformed: false,
    })}\n`);
    process.exitCode = 1;
  }
}
