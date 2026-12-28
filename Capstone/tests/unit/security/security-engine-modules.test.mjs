import test from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { mkdtemp, mkdir, writeFile, rm, symlink } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { SecurityEngine } from '../../../src/security/engine/SecurityEngine.ts';
import { createDefaultVerifierRegistry } from '../../../src/security/registry/index.ts';
import { SemanticAnalyzer } from '../../../src/language/semantic/index.ts';
import { Interpreter } from '../../../src/language/interpreter/Interpreter.ts';

const registry = createDefaultVerifierRegistry();
const safeText = (value) => JSON.stringify(value, (_key, item) => typeof item === 'bigint' ? String(item) : item);
const engine = (options = {}, adapters = {}) => new SecurityEngine(registry, adapters, options);
const request = (verifierId, overrides = {}) => ({
  name: 'controlled test', verifierId, options: {}, expectations: {}, ...overrides,
});

async function project(fn) {
  const root = await mkdtemp(join(tmpdir(), 'vq-verifier-'));
  try { return await fn(root); }
  finally { await rm(root, { recursive: true, force: true }); }
}

async function server(fn) {
  const state = { attempts: 0, signedOut: false, redeemed: false, requests: 0 };
  const app = createServer(async (req, res) => {
    state.requests++;
    const chunks = [];
    for await (const chunk of req) chunks.push(chunk);
    const body = Buffer.concat(chunks).toString();
    const write = (code, text = '', headers = {}) => { res.writeHead(code, headers); res.end(text); };
    if (req.url === '/login') {
      const data = JSON.parse(body);
      if (data.password === 'valid-fixture-password') return write(200);
      state.attempts++;
      return write(state.attempts >= 3 ? 429 : 401);
    }
    if (req.url === '/insecure-login') return write(200);
    if (req.url === '/cookie-secure') return write(200, 'ok', {
      'set-cookie': 'sid=fixture-session-secret; Secure; HttpOnly; SameSite=Lax; Path=/',
    });
    if (req.url === '/cookie-insecure') return write(200, 'ok', { 'set-cookie': 'sid=fixture-session-secret; Path=/' });
    if (req.url === '/session') return write(state.signedOut ? 401 : req.headers.cookie === 'sid=authorized' ? 200 : 401);
    if (req.url === '/logout') { state.signedOut = true; return write(200); }
    if (req.url === '/recover') return write(200, 'If the account exists, an email will be sent.');
    if (req.url === '/redeem') {
      if (!state.redeemed) { state.redeemed = true; return write(200); }
      return write(400);
    }
    if (req.url === '/mfa-protected') return write(req.headers.cookie === 'sid=complete' ? 200 : 403);
    write(404);
  });
  await new Promise((resolve) => app.listen(0, '127.0.0.1', resolve));
  const url = `http://127.0.0.1:${app.address().port}`;
  try { return await fn(url, state); }
  finally { await new Promise((resolve) => app.close(resolve)); }
}

const identity = {
  fixture: { username: 'fixture-user', password: 'valid-fixture-password',
    invalidPassword: 'wrong-fixture-password', sessionCookie: 'sid=authorized',
    protectedPath: '/session', mfaPendingCookie: 'sid=pending',
    mfaCompleteCookie: 'sid=complete', recoveryUnknownUser: 'missing-fixture-user',
    recoveryToken: 'fixture-one-time-token', recoveryRedeemPath: '/redeem',
    allowRecoveryRequests: true },
};
const authOptions = (url, other = {}) => ({
  authorized: true, allowHttp: true, allowedOrigins: [url], testIdentities: identity, ...other,
});

test('registry exposes all 40 contracts; missing project scope explains NOT_VERIFIED', async () => {
  assert.equal(registry.size, 40);
  const result = await engine().execute(request('code.static_analysis', {
    source: './src', options: { languages: ['typescript'] },
  }));
  assert.equal(result.status, 'NOT_VERIFIED');
  assert.equal(result.reason, 'PROJECT_ROOT_REQUIRED');
  assert.ok(result.evidence.every((item) => !item.includes('PASS')));
});

test('safe project fixture scans without Git history or placeholder secrets', async () => project(async (root) => {
  await mkdir(join(root, 'src'));
  await mkdir(join(root, '.git'));
  await writeFile(join(root, 'src', 'safe.ts'), 'const key = process.env.API_KEY;\nconst password = "changeme";');
  await writeFile(join(root, '.git', 'history.txt'), 'api_key="git-history-secret-never-scan"');
  const result = await engine({ projectRoot: root }).execute(request('secrets.hardcoded', { source: '.' }));
  assert.equal(result.status, 'PASS');
  assert.equal(result.findings_count, 0n);
  assert.ok(!safeText(result).includes('git-history-secret-never-scan'));
}));

test('hardcoded dummy credential is detected with fully redacted evidence', async () => project(async (root) => {
  const secret = 'fixture-dummy-secret-not-for-use';
  await writeFile(join(root, 'app.ts'), `const api_key = "${secret}";`);
  const result = await engine({ projectRoot: root }).execute(request('secrets.hardcoded', {
    source: '.', expectations: { exposed_secrets: 0n },
  }));
  assert.equal(result.status, 'FAIL');
  assert.equal(result.findings_count, 1n);
  assert.ok(result.evidence.some((entry) => entry.includes('app.ts:1')));
  assert.ok(!safeText(result).includes(secret));
}));

test('environment scanner flags exposed development configuration and missing ignore rule', async () => project(async (root) => {
  await writeFile(join(root, '.env.development'), 'API_KEY=development-fixture-key');
  await writeFile(join(root, '.gitignore'), 'node_modules/\n');
  const result = await engine({ projectRoot: root }).execute(request('secrets.environment', { source: '.' }));
  assert.equal(result.status, 'FAIL');
  assert.equal(result.observations, undefined); // Internal observations never escape engine.
  assert.ok(result.evidence.some((item) => item.includes('.gitignore')));
  assert.ok(!safeText(result).includes('development-fixture-key'));
}));

test('frontend artifact and private key are detected by separate verifiers', async () => project(async (root) => {
  await mkdir(join(root, 'public'));
  await writeFile(join(root, 'public', 'bundle.js'), 'const client_secret="public-fixture-secret";');
  await writeFile(join(root, 'server.pem'), '-----BEGIN PRIVATE KEY-----\nfixture-only\n-----END PRIVATE KEY-----');
  const verifier = engine({ projectRoot: root });
  const frontend = await verifier.execute(request('secrets.frontend_exposure', { source: '.' }));
  const keys = await verifier.execute(request('secrets.private_keys', { source: '.' }));
  assert.equal(frontend.status, 'FAIL');
  assert.equal(keys.status, 'FAIL');
  assert.ok(keys.evidence.some((value) => value.includes('private_key')));
}));

test('config_files and scan use the shared scanner without printing source secrets', async () => project(async (root) => {
  await writeFile(join(root, 'settings.json'), '{"password": "dummy-secret-for-fixture"}');
  const verifier = engine({ projectRoot: root });
  for (const id of ['secrets.config_files', 'secrets.hardcoded']) {
    const result = await verifier.execute(request(id, { source: '.' }));
    assert.equal(result.status, 'FAIL');
    assert.ok(!safeText(result).includes('dummy-secret-for-fixture'));
  }
}));

test('missing, unreadable, symlink and outside-root sources never return PASS', async () => project(async (root) => {
  await writeFile(join(root, 'safe.ts'), 'const ok = true;');
  const verifier = engine({ projectRoot: root });
  const missing = await verifier.execute(request('secrets.hardcoded', { source: 'missing-folder' }));
  const outside = await verifier.execute(request('secrets.hardcoded', { source: '../outside' }));
  const noRoot = await engine().execute(request('secrets.hardcoded', { source: '.' }));
  assert.equal(missing.reason, 'UNREADABLE_SOURCE');
  assert.equal(outside.reason, 'OUT_OF_SCOPE');
  assert.equal(noRoot.reason, 'PROJECT_ROOT_REQUIRED');
  await symlink('safe.ts', join(root, 'link.ts'));
  const symlinked = await verifier.execute(request('secrets.hardcoded', { source: 'link.ts' }));
  assert.equal(symlinked.reason, 'OUT_OF_SCOPE');
}));

test('file-size limit prevents a partial scan from reporting PASS', async () => project(async (root) => {
  await writeFile(join(root, 'large.ts'), 'A'.repeat(300));
  const result = await engine({ projectRoot: root, limits: { maxFileBytes: 100 } })
    .execute(request('secrets.hardcoded', { source: '.' }));
  assert.equal(result.reason, 'SCAN_LIMIT');
}));

test('interpreter runs a real secrets verifier without syntax or interpreter edits', async () => project(async (root) => {
  await writeFile(join(root, 'app.ts'), 'const ok = 1;');
  const interpreter = new Interpreter(new SemanticAnalyzer(registry), {
    securityExecutor: engine({ projectRoot: root }),
  });
  const program = `let checked = check "secrets" {
    use secrets.hardcoded; source ".";
    expect { exposed_secrets: 0; }
  };
  if (checked.status == "PASS") { print("verified"); }
  assert(checked.findings_count == 0);`;
  const result = await interpreter.runSource(program);
  assert.equal(result.variables.checked.status, 'PASS');
  assert.deepEqual(result.output, ['verified']);
}));

test('network is off unless allowed and the host has explicit local scope', async () => server(async (url, state) => {
  const req = request('authentication.session_cookies', {
    target: `${url}/cookie-secure`, options: { session_cookie: 'sid' },
  });
  const disabled = await engine({ authorized: true }).execute(req);
  const outOfScope = await engine({ authorized: true, allowHttp: true, allowedOrigins: [] }).execute(req);
  assert.equal(disabled.reason, 'NETWORK_DISABLED');
  assert.equal(outOfScope.reason, 'OUT_OF_SCOPE');
  assert.equal(state.requests, 0);
}));

test('secure and insecure cookie fixtures provide observable policy results', async () => server(async (url) => {
  const verifier = engine(authOptions(url));
  const requirements = { secure: true, http_only: true, same_site: 'Lax' };
  const options = { session_cookie: 'sid' };
  const good = await verifier.execute(request('authentication.session_cookies', {
    target: `${url}/cookie-secure`, options, expectations: requirements,
  }));
  const bad = await verifier.execute(request('authentication.session_cookies', {
    target: `${url}/cookie-insecure`, options, expectations: requirements,
  }));
  assert.equal(good.status, 'PASS');
  assert.equal(bad.status, 'FAIL');
  assert.ok(!safeText(good).includes('fixture-session-secret'));
}));

test('controlled rate limit and brute force detect observed HTTP blocking', async () => server(async (url, state) => {
  const verifier = engine(authOptions(url));
  for (const id of ['authentication.rate_limit', 'authentication.brute_force']) {
    state.attempts = 0;
    const result = await verifier.execute(request(id, { target: `${url}/login`, options: {
      method: 'POST', username_field: 'username', password_field: 'password',
      test_identity: 'fixture', max_attempts: 4n, window_seconds: 60n,
    }, expectations: { protection_enabled: true, blocked_after_limit: true } }));
    assert.equal(result.status, 'PASS');
  }
}));

test('invalid credentials being accepted is FAIL, not successful protection', async () => server(async (url) => {
  const result = await engine(authOptions(url)).execute(request('authentication.rate_limit', {
    target: `${url}/insecure-login`, options: {
      method: 'POST', username_field: 'username', password_field: 'password',
      test_identity: 'fixture', max_attempts: 4n, window_seconds: 60n,
    }, expectations: { protection_enabled: true, blocked_after_limit: true },
  }));
  assert.equal(result.status, 'FAIL');
}));

test('missing test identity and request safety ceiling yield NOT_VERIFIED', async () => server(async (url, state) => {
  const opts = { method: 'POST', username_field: 'username', password_field: 'password',
    test_identity: 'not-configured', max_attempts: 4n, window_seconds: 60n };
  const missing = await engine(authOptions(url)).execute(request('authentication.rate_limit', {
    target: `${url}/login`, options: opts,
    expectations: { protection_enabled: true, blocked_after_limit: true },
  }));
  assert.equal(missing.reason, 'MISSING_TEST_IDENTITY');
  const limited = await engine(authOptions(url, { limits: { maxRequests: 2 } })).execute(request('authentication.rate_limit', {
    target: `${url}/login`, options: { ...opts, test_identity: 'fixture' },
    expectations: { protection_enabled: true, blocked_after_limit: true },
  }));
  assert.equal(limited.reason, 'REQUEST_LIMIT');
  assert.equal(state.requests, 0);
}));

test('protected session is invalidated by supplied logout flow', async () => server(async (url) => {
  const result = await engine(authOptions(url)).execute(request('authentication.logout', {
    target: `${url}/logout`, options: { method: 'POST', test_identity: 'fixture' },
    expectations: { session_invalidated: true },
  }));
  assert.equal(result.status, 'PASS');
}));

test("Retired catalogue: password recovery compares responses and tests supplied single-use token", async () => {
  for (const id of ["authentication.password_recovery"]) {
    await assert.rejects(engine().execute({ name: 'retired check', verifierId: id, options: {}, expectations: {} }), error => error.code === 'UNREGISTERED_VERIFIER');
  }
});

test("Retired catalogue: MFA checks the supplied pre/post challenge sessions", async () => {
  for (const id of ["authentication.mfa"]) {
    await assert.rejects(engine().execute({ name: 'retired check', verifierId: id, options: {}, expectations: {} }), error => error.code === 'UNREGISTERED_VERIFIER');
  }
});

test('frontend token storage is analyzed only inside authorized source scope', async () => project(async (root) => {
  await writeFile(join(root, 'frontend.ts'), 'localStorage.setItem("authToken", token);');
  const result = await engine({ authorized: true, projectRoot: root })
    .execute(request('authentication.token_security', { source: '.' ,
      expectations: { tokens_exposed: false },
    }));
  assert.equal(result.status, 'FAIL');
  assert.ok(result.evidence.some((item) => item.includes('frontend.ts:1')));
}));

test('an adapter failure and timeout do not prevent another verifier execution', async () => project(async (root) => {
  await writeFile(join(root, 'safe.ts'), 'const number = 7;');
  const verifier = engine({ projectRoot: root, limits: { executionTimeoutMs: 40 } }, {
    'code.static_analysis': { execute() { throw Error('never disclose the internal secret'); } },
    'code.xss': { execute: () => new Promise(() => {}) },
  });
  const errored = await verifier.execute(request('code.static_analysis', {
    source: '.', options: { languages: ['typescript'] },
  }));
  assert.equal(errored.reason, 'ADAPTER_ERROR');
  const timedOut = await verifier.execute(request('code.xss', {
    source: '.', options: { languages: ['typescript'] },
  }));
  assert.equal(timedOut.reason, 'TIMEOUT');
  const safe = await verifier.execute(request('secrets.hardcoded', { source: '.' }));
  assert.equal(safe.status, 'PASS');
}));
