import { createServer } from 'node:http';
import { createServer as createHttpsServer } from 'node:https';
import { createTlsFixture } from './tlsFixture.mjs';

// All routes use local dummy identities and fixed responses.
export async function startFixtureService({ https = false, headers = true } = {}) {
  const state = { logins: 0, requests: 0, loggedOut: false, redeemed: false, recoveryRequests: 0 };
  const handler = (request, response) => {
    state.requests++;
    const path = new URL(request.url, 'http://localhost').pathname;
    const secure = headers ? {
      'content-security-policy': "default-src 'self'",
      'strict-transport-security': 'max-age=31536000',
      'x-content-type-options': 'nosniff',
    } : {};
    const send = (status, body = '', extra = {}) => {
      response.writeHead(status, { 'content-type': 'text/plain', ...secure, ...extra });
      response.end(body);
    };
    if (path === '/public') return send(200, 'public fixture');
    if (path === '/protected') return send(!state.loggedOut && request.headers.cookie === 'sid=owner' ? 200 : 401);
    if (path === '/session') return send(request.headers.cookie === 'sid=complete' ? 200 : 401);
    if (path === '/admin') return send(request.headers.cookie === 'sid=admin' ? 200 : 403);
    if (path === '/methods') {
      if (request.method === 'OPTIONS') return send(204, '', { allow: 'GET, OPTIONS' });
      if (request.method === 'HEAD') return send(405);
      return send(200);
    }
    if (path === '/objects/owner') return send(request.headers.cookie === 'sid=owner' ? 200 : 403);
    if (path === '/cookie-secure') return send(200, '', { 'set-cookie': 'sid=fixture; Secure; HttpOnly; SameSite=Lax' });
    if (path === '/cookie-insecure') return send(200, '', { 'set-cookie': 'sid=fixture' });
    if (path === '/login-valid') {
      return send(request.headers['x-fixture-user'] === 'fixture-owner' ? 200 : 401);
    }
    if (path === '/login') {
      state.logins++;
      return send(state.logins > 2 ? 429 : 401);
    }
    if (path === '/logout') { state.loggedOut = true; return send(204, '', { 'set-cookie': 'sid=; Max-Age=0; HttpOnly' }); }
    if (path === '/recover') { state.recoveryRequests++; return send(state.recoveryRequests > 3 ? 429 : 202, 'Request accepted'); }
    if (path === '/redeem') { const used = state.redeemed; state.redeemed = true; return send(used ? 410 : 200); }
    if (path === '/health') return send(200, 'healthy');
    if (path === '/unhealthy') return send(503, 'unhealthy');
    if (path === '/response') return send(200, JSON.stringify({ name: 'fixture', password: 'dummy-secret' }),
      { 'content-type': 'application/json' });
    if (path === '/app.js.map') return send(200, '{"sources":["fixture.js"]}');
    if (path === '/error') return send(500, 'Traceback (most recent call last): fixture only');
    if (path === '/form') return send(200, '<form><input name="_csrf" value="dummy"></form>');
    if (path === '/form-unsafe') return send(200, '<form><input name="username"></form>');
    return send(404);
  };
  const server = https ? createHttpsServer(createTlsFixture(), handler) : createServer(handler);
  await new Promise((done) => server.listen(0, '127.0.0.1', done));
  const origin = `${https ? 'https' : 'http'}://127.0.0.1:${server.address().port}`;
  return { origin, state, close: () => new Promise((done) => server.close(done)) };
}

export const testIdentities = {
  owner: { username: 'fixture-owner', password: 'dummy-only', invalidPassword: 'invalid-dummy',
    sessionCookie: 'sid=owner', protectedPath: '/protected', role: 'user',
    mfaPendingCookie: 'sid=pending', mfaCompleteCookie: 'sid=complete',
    recoveryUnknownUser: 'missing-fixture-user', recoveryToken: 'dummy-recovery-token',
    recoveryRedeemPath: '/redeem', allowRecoveryRequests: true },
  guest: { username: 'fixture-guest', sessionCookie: 'sid=guest', role: 'guest' },
  admin: { username: 'fixture-admin', sessionCookie: 'sid=admin', role: 'admin' },
};
