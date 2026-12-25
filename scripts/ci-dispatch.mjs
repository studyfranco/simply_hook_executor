#!/usr/bin/env node
// Dispatch Forgejo workflow(s) once all expected peer Layer checks/runs are success.
import { execFileSync } from 'node:child_process';

const {
  GITHUB_SERVER_URL,
  GITHUB_REPOSITORY,
  HEAD_SHA,
  GITHUB_SHA,
  EVENT_BEFORE = '',
  API_TOKEN,
  REG_TOKEN,
  WAIT_CONTEXTS = '',
  WAIT_RUN_TITLES = '',
  SELF_CONTEXT = '',
  AUTO_FILTER_PEERS = '0',
  FORCE_ALL = '0',
  DISPATCH_WORKFLOWS = '',
  DISPATCH_TARGET_CONTEXTS = '',
  DISPATCH_TARGET_RUN_TITLES = '',
  DISPATCH_REF = 'master',
} = process.env;

const sha = (HEAD_SHA || GITHUB_SHA || '').trim();
const beforeSha = EVENT_BEFORE.trim();
const staticWaitCtxs = WAIT_CONTEXTS.split(',').map((s) => s.trim()).filter(Boolean);
const waitTitles = WAIT_RUN_TITLES.split(',').map((s) => s.trim()).filter(Boolean);
const targets = DISPATCH_WORKFLOWS.split(',').map((s) => s.trim()).filter(Boolean);
const targetCtxs = DISPATCH_TARGET_CONTEXTS.split(',').map((s) => s.trim());
const targetTitles = DISPATCH_TARGET_RUN_TITLES.split(',').map((s) => s.trim());
const tokens = [API_TOKEN, REG_TOKEN].filter(Boolean);
const autoFilter = AUTO_FILTER_PEERS === '1' || AUTO_FILTER_PEERS === 'true';
const forceAll = FORCE_ALL === '1' || FORCE_ALL === 'true';

const FMT_AUDIT_PATTERNS = [
  /^src\//,
  /^tests\//,
  /^Cargo\.toml$/,
  /^Cargo\.lock$/,
  /^\.cargo\//,
  /^\.forgejo\/workflows\//,
  /^\.github\/workflows\//,
  /^scripts\//,
  /^Dockerfile/,
];
const RUST_PATTERNS = [
  ...FMT_AUDIT_PATTERNS,
  /^static\//,
];
const WEB_PATTERNS = [
  /^static\//,
  /^public\//,
  /^frontend\//,
  /\.html$/,
  /\.css$/,
  /\.js$/,
  /^tests_blackbox\//,
  /^\.forgejo\/workflows\//,
  /^\.github\/workflows\//,
];

const RUST_CONTEXT = 'CI Rust / rust (push)';
const FMT_AUDIT_CONTEXTS = [
  'CI Fmt / fmt (push)',
  'CI Audit / audit (push)',
];
const WEB_CONTEXT = 'CI Web / web (push)';

if (!GITHUB_SERVER_URL || !GITHUB_REPOSITORY || !sha || targets.length === 0) {
  console.error('Missing required env vars for ci-dispatch.mjs');
  process.exit(1);
}
let serverOrigin;
try {
  const parsed = new URL(GITHUB_SERVER_URL);
  if (
    parsed.protocol !== 'https:'
    || parsed.username
    || parsed.password
    || parsed.search
    || parsed.hash
    || (parsed.pathname && parsed.pathname !== '/')
  ) {
    throw new Error('disallowed URL components');
  }
  serverOrigin = parsed.origin;
} catch {
  console.error('Invalid GITHUB_SERVER_URL for ci-dispatch.mjs (must be an https:// origin)');
  process.exit(1);
}
const repoParts = GITHUB_REPOSITORY.split('/');
if (
  repoParts.length !== 2
  || !/^[A-Za-z0-9._-]+$/.test(repoParts[0])
  || !/^[A-Za-z0-9._-]+$/.test(repoParts[1])
  || repoParts[0] === '.' || repoParts[0] === '..'
  || repoParts[1] === '.' || repoParts[1] === '..'
) {
  console.error(`Invalid GITHUB_REPOSITORY for ci-dispatch.mjs: ${GITHUB_REPOSITORY}`);
  process.exit(1);
}
if (!DISPATCH_REF || !/^[A-Za-z0-9._/-]+$/.test(DISPATCH_REF) || DISPATCH_REF.includes('..')) {
  console.error(`Invalid DISPATCH_REF for ci-dispatch.mjs: ${DISPATCH_REF}`);
  process.exit(1);
}
if (!/^[0-9a-f]{40}$/i.test(sha)) {
  console.error(`Invalid commit SHA for ci-dispatch.mjs: ${sha}`);
  process.exit(1);
}
if (tokens.length === 0) {
  console.error('Missing API_TOKEN / REG_TOKEN for ci-dispatch.mjs');
  process.exit(1);
}
for (const file of targets) {
  if (!/^[A-Za-z0-9._-]+\.yml$/.test(file)) {
    console.error(`Invalid workflow filename: ${file}`);
    process.exit(1);
  }
}

const ACTIVE_OR_DONE = new Set([
  'waiting', 'pending', 'queued', 'running', 'in_progress', 'success', 'blocked',
]);
const ZERO_SHA = '0'.repeat(40);

function matchesAny(file, patterns) {
  return patterns.some((re) => re.test(file));
}

async function fetchJsonWithFallback(url) {
  let lastErr;
  for (const tok of tokens) {
    const res = await fetch(url, {
      headers: { Authorization: `token ${tok}`, Accept: 'application/json' },
      redirect: 'error',
      signal: AbortSignal.timeout(30_000),
    });
    if (res.ok) {
      return res.status === 204 ? null : res.json();
    }
    const text = await res.text().catch(() => '');
    lastErr = new Error(`HTTP ${res.status} for ${url}: ${text.slice(0, 200)}`);
    if (res.status !== 401 && res.status !== 403) {
      throw lastErr;
    }
  }
  throw lastErr || new Error(`Failed GET ${url}`);
}

async function detectChangedFiles() {
  if (/^[0-9a-f]{40}$/i.test(beforeSha) && beforeSha !== ZERO_SHA) {
    try {
      const compareUrl = `${serverOrigin}/api/v1/repos/${GITHUB_REPOSITORY}/compare/${beforeSha}...${sha}`;
      const body = await fetchJsonWithFallback(compareUrl);
      if (Array.isArray(body?.files)) {
        return body.files
          .map((f) => (typeof f?.filename === 'string' ? f.filename : ''))
          .filter(Boolean);
      }
    } catch (err) {
      console.warn(`Compare API unavailable (${err.message}); falling back to local git diff.`);
    }
    try {
      const out = execFileSync(
        'git',
        ['-c', 'core.quotepath=false', 'diff', '--name-only', `${beforeSha}..${sha}`],
        { encoding: 'utf8' },
      );
      return out.split('\n').map((s) => s.trim()).filter(Boolean);
    } catch {
      // Do not fall back to diff-tree on multi-commit pushes; fail safe to all peers.
      return null;
    }
  }
  try {
    const out = execFileSync(
      'git',
      ['-c', 'core.quotepath=false', 'diff-tree', '--no-commit-id', '--name-only', '-r', '-m', sha],
      { encoding: 'utf8' },
    );
    return out.split('\n').map((s) => s.trim()).filter(Boolean);
  } catch {
    return null;
  }
}

async function resolveExpectedPeers() {
  if (forceAll) {
    console.log('FORCE_ALL enabled (manual workflow_dispatch); dispatching Layer 2 directly.');
    return { waitCtxs: [], shouldDispatch: true };
  }
  if (!autoFilter) {
    return { waitCtxs: staticWaitCtxs, shouldDispatch: true };
  }
  const files = await detectChangedFiles();
  if (!files || files.length === 0) {
    console.log('Could not determine changed files; failing safe to all configured peers.');
    return { waitCtxs: staticWaitCtxs, shouldDispatch: true };
  }
  const needsRust = files.some((f) => matchesAny(f, RUST_PATTERNS));
  const needsFmtAudit = files.some((f) => matchesAny(f, FMT_AUDIT_PATTERNS));
  const needsWeb = files.some((f) => matchesAny(f, WEB_PATTERNS));
  console.log(
    `Changed files (${files.length}): needsRust=${needsRust}, needsFmtAudit=${needsFmtAudit}, needsWeb=${needsWeb}`,
  );
  if (!needsRust) {
    console.log('No Rust/static/CI/script/Dockerfile changes; skipping Layer 2 CI E2E dispatch (no new release binary).');
    return { waitCtxs: [], shouldDispatch: false };
  }
  const expected = [
    RUST_CONTEXT,
    ...(needsFmtAudit ? FMT_AUDIT_CONTEXTS : []),
    ...(needsWeb ? [WEB_CONTEXT] : []),
  ];
  const waitCtxs = expected.filter((ctx) => ctx !== SELF_CONTEXT);
  return { waitCtxs, shouldDispatch: true };
}

async function fetchRunsByTitle(targetSha, neededTitles) {
  const shaLower = targetSha.toLowerCase();
  const needed = new Set(neededTitles.filter(Boolean));
  const latest = new Map();
  const maxPages = 5;
  for (let page = 1; page <= maxPages; page++) {
    const url = `${serverOrigin}/api/v1/repos/${GITHUB_REPOSITORY}/actions/runs?limit=50&page=${page}`;
    const body = await fetchJsonWithFallback(url);
    const runs = Array.isArray(body?.workflow_runs) ? body.workflow_runs : [];
    for (const r of runs) {
      const rsha = (r.commit_sha || r.head_sha || '').toLowerCase();
      if (rsha !== shaLower) continue;
      const title = (r.title || '').trim();
      if (!title) continue;
      const prev = latest.get(title);
      if (!prev || (r.id || 0) > (prev.id || 0)) {
        latest.set(title, r);
      }
    }
    if (runs.length < 50) break;
    if (needed.size > 0 && [...needed].every((t) => latest.has(t))) break;
  }
  return new Map([...latest.entries()].map(([k, v]) => [k, (v.status || 'missing').toLowerCase()]));
}

async function dispatchOne(file) {
  const url = `${serverOrigin}/api/v1/repos/${GITHUB_REPOSITORY}/actions/workflows/${file}/dispatches`;
  const payload = JSON.stringify({ ref: DISPATCH_REF, inputs: { head_sha: sha } });
  let lastErr;
  for (const tok of tokens) {
    const res = await fetch(url, {
      method: 'POST',
      headers: {
        Authorization: `token ${tok}`,
        'Content-Type': 'application/json',
        Accept: 'application/json',
      },
      body: payload,
      redirect: 'error',
      signal: AbortSignal.timeout(30_000),
    });
    if (res.ok || res.status === 204) {
      console.log(`Dispatched ${file} for ${sha} (HTTP ${res.status})`);
      return;
    }
    const text = await res.text().catch(() => '');
    lastErr = new Error(`HTTP ${res.status} dispatching ${file}: ${text.slice(0, 200)}`);
    if (res.status !== 401 && res.status !== 403) {
      throw lastErr;
    }
  }
  throw lastErr || new Error(`Failed to dispatch ${file}`);
}

async function main() {
  const { waitCtxs, shouldDispatch } = await resolveExpectedPeers();
  if (!shouldDispatch) {
    return;
  }

  let byCtx = new Map();
  let byTitle = new Map();

  if (waitCtxs.length > 0 || targetCtxs.some(Boolean)) {
    const statusUrl = `${serverOrigin}/api/v1/repos/${GITHUB_REPOSITORY}/commits/${sha}/status`;
    const body = await fetchJsonWithFallback(statusUrl);
    const statuses = Array.isArray(body?.statuses) ? body.statuses : [];
    byCtx = new Map(statuses.map((s) => [s.context, (s.status || 'missing').toLowerCase()]));
  }
  if (waitTitles.length > 0 || targetTitles.some(Boolean)) {
    byTitle = await fetchRunsByTitle(sha, [...waitTitles, ...targetTitles]);
  }

  for (const ctx of waitCtxs) {
    const st = byCtx.get(ctx) || 'missing';
    console.log(`Peer status ${ctx}: ${st}`);
    if (st !== 'success') {
      console.log('Not all peer checks are success yet; skipping dispatch.');
      return;
    }
  }
  for (const title of waitTitles) {
    const st = byTitle.get(title) || 'missing';
    console.log(`Peer run ${title}: ${st}`);
    if (st !== 'success') {
      console.log('Not all peer workflow_dispatch runs are success yet; skipping dispatch.');
      return;
    }
  }

  for (let i = 0; i < targets.length; i++) {
    const file = targets[i];
    const tctx = targetCtxs[i] || '';
    const ttitle = targetTitles[i] || '';
    if (tctx) {
      const st = byCtx.get(tctx) || 'missing';
      if (ACTIVE_OR_DONE.has(st)) {
        console.log(`Target ${file} (status ${tctx}) is already ${st}; skipping duplicate dispatch.`);
        continue;
      }
    }
    if (ttitle) {
      const st = byTitle.get(ttitle) || 'missing';
      if (ACTIVE_OR_DONE.has(st)) {
        console.log(`Target ${file} (run ${ttitle}) is already ${st}; skipping duplicate dispatch.`);
        continue;
      }
    }
    await dispatchOne(file);
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
