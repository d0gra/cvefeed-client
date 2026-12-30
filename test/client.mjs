import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { writeFileSync, mkdtempSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { spawn } from 'node:child_process';
import { checkManifest, shouldFail, format, markdown, runSource, keyPage, vulnerableCount, setting, DEFAULT_API, VERSION, ciContext, repoFromUrl, projectFor } from '../src/index.js';

const GOOD = 'cvf_live_good';
let seen;
const server = createServer((req, res) => {
  let b = ''; req.on('data', (c) => (b += c));
  req.on('end', () => {
    seen = { url: req.url, auth: req.headers.authorization, source: req.headers['x-cvefeed-source'], body: JSON.parse(b) };
    const reply = (status, body, headers = {}) => {
      res.writeHead(status, { 'content-type': 'application/json', ...headers });
      res.end(JSON.stringify(body));
    };
    if (!seen.auth) return reply(401, { error: 'An API key is required.', code: 'key_required' });
    if (seen.auth !== `Bearer ${GOOD}`) return reply(401, { error: 'That key is not valid.', code: 'key_invalid' });
    if (seen.body.manifest.includes('boom')) return reply(429, { error: 'Your dependency-check budget of 10 an hour is spent.', code: 'deps_budget_spent' }, { 'retry-after': '30' });
    reply(200, {
      checked: 3, vulnerablePackages: 1, withKnownExploit: 1, osv: { ok: true }, scanId: '11111111-2222-4333-8444-555555555555',
      patchFirst: [{ package: 'lodash@4.17.15', upgradeTo: '4.17.21', because: 'CVE-X is being exploited in the wild (CISA KEV).' }],
    });
  });
});
await new Promise((r) => server.listen(0, r));
const api = `http://127.0.0.1:${server.address().port}`;
const dir = mkdtempSync(join(tmpdir(), 'cvf-'));
const lock = join(dir, 'package-lock.json'); writeFileSync(lock, '{}');

/* the library */

const r = await checkManifest(lock, { api, apiKey: GOOD, source: 'cli' });
assert.equal(seen.url, '/api/dependencies/check');
assert.equal(seen.auth, `Bearer ${GOOD}`);
assert.equal(seen.source, 'cli');
assert.equal(seen.body.manifestType, 'package-lock.json');
assert.ok(!seen.body.label.startsWith('/'), 'the history label is never an absolute path');
assert.ok(shouldFail(r, 'exploit') && shouldFail(r, 'any') && !shouldFail(r, 'none'));
assert.match(format(lock, r, { api }), /PATCH FIRST {2}lodash@4\.17\.15 -> 4\.17\.21/);
assert.match(format(lock, r, { api }), /Saved to your scans: http:\/\/127\.0\.0\.1:\d+\/scans\/11111111-/);
assert.match(markdown(lock, r, { api }), /\[Open this scan in ExploitRank\]/);

await assert.rejects(checkManifest(lock, { api }), (e) => e.code === 'key_required' && e.message.includes('/account/keys'));
await assert.rejects(checkManifest(lock, { api, apiKey: 'cvf_live_revoked' }), (e) => e.status === 401 && /revoked/.test(e.message));

const bad = join(mkdtempSync(join(tmpdir(), 'cvf-')), 'Cargo.lock'); writeFileSync(bad, 'boom');
await assert.rejects(checkManifest(bad, { api, apiKey: GOOD }), /budget of 10 an hour is spent/);

assert.equal(runSource({ GITHUB_ACTIONS: 'true' }), 'action');
assert.equal(runSource({}), 'cli');
assert.equal(keyPage('https://exploitrank.com'), 'https://exploitrank.com/account/keys');
// Findings hidden by --only-exploitable still count as vulnerable.
assert.equal(vulnerableCount({ vulnerablePackages: 0, notExploitable: ['a@1'] }), 1);
assert.ok(shouldFail({ vulnerablePackages: 0, withKnownExploit: 0, notExploitable: ['a@1'] }, 'any'));

/* the CLI */

// Whatever the developer's own shell has set must not decide a test.
const UNSET = Object.fromEntries(['API_KEY', 'API', 'PROJECT'].flatMap((n) => [[`EXPLOITRANK_${n}`, ''], [`CVEFEED_${n}`, '']]));
const run = (args, { cwd = process.cwd(), env = {}, viaEnv = false } = {}) => new Promise((resolve) => {
  let err = '', out = '';
  const c = spawn('node', [join(process.cwd(), 'bin/cvefeed.js'), 'check', ...args, ...(viaEnv ? [] : ['--api', api])], {
    cwd,
    env: { ...process.env, ...UNSET, EXPLOITRANK_API_KEY: GOOD, GITHUB_ACTIONS: '', GITHUB_STEP_SUMMARY: '', ...env },
  });
  c.stderr.on('data', (d) => (err += d));
  c.stdout.on('data', (d) => (out += d));
  c.on('close', (code) => resolve({ code, err, out }));
});
assert.equal((await run([lock])).code, 1);
assert.equal((await run([lock, '--fail-on', 'none'])).code, 0);
assert.equal((await run([bad])).code, 2);
assert.equal((await run([], { cwd: dir })).code, 1); // finds package-lock.json in the working directory

{
  const { code, err } = await run([lock], { env: { EXPLOITRANK_API_KEY: '' } });
  assert.equal(code, 2, 'no key: could not check');
  assert.match(err, /EXPLOITRANK_API_KEY is not set/);
  assert.match(err, /\/account\/keys/);
}
{
  const { code, err } = await run([lock, lock], { env: { EXPLOITRANK_API_KEY: 'cvf_live_revoked' } });
  assert.equal(code, 2);
  assert.equal(err.match(/not accepted/g)?.length, 1, 'a bad key is reported once, not per file');
}
{
  const summary = join(dir, 'summary.md'); writeFileSync(summary, '');
  await run([lock], { env: { GITHUB_ACTIONS: 'true', GITHUB_STEP_SUMMARY: summary } });
  assert.equal(seen.source, 'action', 'a run inside GitHub Actions says so');
  assert.match(readFileSync(summary, 'utf8'), /Open this scan in ExploitRank/);
}

/* the project name and where the run came from */

{
  const none = () => '';
  assert.deepEqual(
    ciContext({ GITHUB_ACTIONS: 'true', GITHUB_REPOSITORY: 'acme/web', GITHUB_REF_NAME: '12/merge', GITHUB_HEAD_REF: 'feat/x', GITHUB_SHA: 'abc1234def', GITHUB_RUN_ID: '42', GITHUB_SERVER_URL: 'https://github.com' }, { git: none }),
    { provider: 'github', repo: 'acme/web', ref: 'feat/x', commit: 'abc1234def', runUrl: 'https://github.com/acme/web/actions/runs/42' },
    'a pull request reports the branch being merged, not refs/pull',
  );
  assert.equal(ciContext({ GITLAB_CI: 'true', CI_PROJECT_PATH: 'grp/sub/app', CI_COMMIT_REF_NAME: 'main', CI_PIPELINE_URL: 'https://gitlab.com/grp/sub/app/-/pipelines/9' }, { git: none }).repo, 'grp/sub/app');
  assert.equal(ciContext({ BITBUCKET_BUILD_NUMBER: '7', BITBUCKET_REPO_FULL_NAME: 'team/app' }, { git: none }).runUrl, 'https://bitbucket.org/team/app/pipelines/results/7');
  assert.equal(ciContext({ TF_BUILD: 'True', BUILD_REPOSITORY_NAME: 'app', SYSTEM_TEAMPROJECT: 'Platform' }, { git: none }).repo, 'Platform/app');
  assert.equal(ciContext({ CIRCLECI: 'true', CIRCLE_PROJECT_USERNAME: 'acme', CIRCLE_PROJECT_REPONAME: 'api' }, { git: none }).repo, 'acme/api');
  assert.equal(ciContext({ JENKINS_URL: 'https://ci', GIT_URL: 'git@github.com:acme/svc.git', GIT_BRANCH: 'origin/main' }, { git: none }).ref, 'main');
  assert.equal(ciContext({ BUILDKITE: 'true', BUILDKITE_REPO: 'https://github.com/acme/kite.git' }, { git: none }).repo, 'acme/kite');
  // Outside CI, the checkout; outside a checkout, nothing at all.
  const fakeGit = (args) => ({ 'config --get remote.origin.url': 'https://github.com/acme/local.git', 'rev-parse --abbrev-ref HEAD': 'dev', 'rev-parse HEAD': 'f00ba47' })[args.join(' ')] ?? '';
  assert.deepEqual(ciContext({}, { git: fakeGit }), { provider: 'git', repo: 'acme/local', ref: 'dev', commit: 'f00ba47' });
  assert.equal(ciContext({}, { git: none }), null);

  assert.equal(repoFromUrl('https://x-access-token:ghs_secret@github.com/acme/web.git'), 'acme/web', 'credentials in a remote are dropped');
  assert.equal(repoFromUrl('ssh://git@gitlab.com:2222/grp/app.git'), 'grp/app');
  assert.equal(repoFromUrl('not a url'), '');
  assert.equal(repoFromUrl('https://example.com/../../etc'), '', 'no path made of dots');

  assert.equal(projectFor('apps/web/package-lock.json', { ci: { repo: 'acme/mono' } }), 'acme/mono/apps/web/package-lock.json');
  assert.equal(projectFor('./package-lock.json', { ci: { repo: 'acme/web' } }), 'acme/web/package-lock.json');
  assert.equal(projectFor('package-lock.json', { project: '  Payments  API ', ci: { repo: 'acme/web' } }), 'Payments API', 'a name given wins');
  assert.equal(projectFor('package-lock.json', {}), 'package-lock.json');
}
{
  await run([lock], { env: { GITHUB_ACTIONS: 'true', GITHUB_REPOSITORY: 'acme/web', GITHUB_REF_NAME: 'main', GITHUB_SHA: 'abcdef1234567', GITHUB_RUN_ID: '5' } });
  assert.equal(seen.body.label, 'acme/web/package-lock.json', 'a CI run is named after its repository');
  assert.equal(seen.body.ci.repo, 'acme/web');
  assert.equal(seen.body.ci.runUrl, 'https://github.com/acme/web/actions/runs/5');
}
{
  await run([lock], { env: { GITHUB_ACTIONS: 'true', GITHUB_REPOSITORY: 'acme/web', EXPLOITRANK_PROJECT: 'Storefront' } });
  assert.equal(seen.body.label, 'Storefront');
  await run([lock, '--project', 'Checkout']);
  assert.equal(seen.body.label, 'Checkout');
}
assert.match(keyPage('https://exploitrank.com'), /\/account\/keys$/);

/* both names: ExploitRank's, and the CVEfeed ones people already have set */

assert.equal(DEFAULT_API, 'https://exploitrank.com');
assert.equal(setting('API_KEY', { EXPLOITRANK_API_KEY: ' new ', CVEFEED_API_KEY: 'old' }), 'new', 'the new name wins');
assert.equal(setting('API_KEY', { EXPLOITRANK_API_KEY: ' ', CVEFEED_API_KEY: 'old' }), 'old', 'a blank new name does not hide the old one');
assert.equal(setting('API_KEY', {}), '');
for (const prefix of ['EXPLOITRANK', 'CVEFEED']) {
  seen = null;
  const env = { EXPLOITRANK_API_KEY: '', [`${prefix}_API_KEY`]: GOOD, [`${prefix}_API`]: api, [`${prefix}_PROJECT`]: `From ${prefix}` };
  const { code } = await run([lock], { viaEnv: true, env });
  assert.equal(code, 1, `${prefix}_API and ${prefix}_API_KEY are read`);
  assert.equal(seen.auth, `Bearer ${GOOD}`);
  assert.equal(seen.source, 'cli', 'the x-cvefeed-source header is still sent');
  assert.equal(seen.body.label, `From ${prefix}`);
}
{
  // Every name at once: the new ones win.
  await run([lock], { viaEnv: true, env: { EXPLOITRANK_API: api, CVEFEED_API: 'http://127.0.0.1:1', CVEFEED_API_KEY: 'cvf_live_revoked', EXPLOITRANK_PROJECT: 'New', CVEFEED_PROJECT: 'Old' } });
  assert.equal(seen.auth, `Bearer ${GOOD}`);
  assert.equal(seen.body.label, 'New');
}
{
  const { code, out } = await run(['--help']);
  assert.equal(code, 0);
  assert.match(out, /Usage: exploitrank check/);
  assert.match(out, /CVEFEED_API_KEY/, 'help says the old names still work');
}

/* packaging: what old workflows and npx commands rely on */

{
  const pkg = JSON.parse(readFileSync('package.json', 'utf8'));
  assert.equal(pkg.version, VERSION);
  assert.equal(pkg.name, 'cvefeed-client', "imports of 'cvefeed-client' keep resolving");
  assert.deepEqual(Object.keys(pkg.bin).sort(), ['cvefeed', 'exploitrank']);
  // npx can only pick a command for a package with two when both are the same file.
  assert.equal(new Set(Object.values(pkg.bin)).size, 1);

  const action = readFileSync('action.yml', 'utf8');
  const inputs = action.slice(action.indexOf('inputs:'), action.indexOf('runs:'));
  assert.deepEqual([...inputs.matchAll(/^ {2}([\w-]+):/gm)].map((m) => m[1]), ['files', 'fail-on', 'api-key', 'project', 'api-url'], 'action inputs keep their names');
  assert.ok(inputs.includes(`default: ${DEFAULT_API}`), 'the Action and the CLI call the same address');
}

server.close();
console.log('client tests passed');
