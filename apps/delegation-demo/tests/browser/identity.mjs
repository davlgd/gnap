// A fresh certificate for one private loopback origin. The key stays in memory.
import { execFileSync } from 'node:child_process';
import { createHash, X509Certificate } from 'node:crypto';
import { once } from 'node:events';
import { request } from 'node:http';
import { createServer } from 'node:https';
import { chromium } from 'playwright-core';

const loopback = '127.0.0.1';
const deadlineMs = 120_000;
const certificateMs = 15_000;
const rsaBits = 2048;
const sha256Chars = 43;

// Startup errors may carry OpenSSL output. Never print the exception.
function tlsFrontEnd() {
  stage = 'checking for OpenSSL 3 or later';
  const options = { stdio: ['ignore', 'pipe', 'ignore'], timeout: certificateMs, killSignal: 'SIGKILL' };
  const major = /^OpenSSL ([0-9]+)\./.exec(execFileSync('openssl', ['version'], options).toString('utf8'));
  check(major && Number(major[1]) >= 3, stage);
  stage = 'TLS setup';
  const pem = execFileSync('openssl', [
    'req', '-newkey', 'rsa:' + rsaBits, '-nodes', '-x509', '-days', '1', '-subj', '/CN=127.0.0.1',
    '-addext', 'subjectAltName=IP:127.0.0.1', '-addext', 'basicConstraints=critical,CA:FALSE',
    '-out', '-', '-keyout', '-',
  ], options);
  const cert = new X509Certificate(pem);
  const pin = createHash('sha256').update(cert.publicKey.export({ type: 'spki', format: 'der' })).digest('base64');
  const proxy = createServer({ cert: cert.toString(), key: pem }, (req, res) => {
    const upstream = request({
      host: loopback, port: Number(process.argv[2]), path: req.url, method: req.method, headers: req.headers,
    }, reply => {
      res.writeHead(reply.statusCode, reply.headers);
      reply.pipe(res);
    });
    upstream.on('error', () => res.destroy());
    req.pipe(upstream);
  });
  return { cert, pin, proxy };
}

// Even on an assertion failure, keep URLs, cookies and response values out of the log.
let stage = 'TLS setup';
const check = (ok, name) => { if (!ok) { stage = name; throw new Error(); } };
const has = (body, name) => body.fields.some(field => field.name === name);
const button = (page, action) => page.locator('[data-action="' + action + '"]');
const state = (page, name) => page.locator('#state[data-state="' + name + '"]').waitFor();

async function consent(browser, origin, choice) {
  stage = 'opening identity page';
  const context = await browser.newContext({ serviceWorkers: 'block' });
  await context.route('**/*', route =>
    new URL(route.request().url()).origin === origin ? route.continue() : route.abort());
  const page = await context.newPage();
  const observer = await context.newPage();
  await page.goto(origin);
  await state(page, 'new');
  stage = 'starting identity grant';
  const [navigation] = await Promise.all([
    page.waitForResponse(origin + '/interact/*'),
    button(page, 'start-identity').click(),
  ]);
  await page.waitForURL(origin + '/interact/*');
  await state(page, 'pending');
  check(await page.locator('#identity-consent').isVisible(), 'identity disclosure prompt');
  // Only the pending state can keep Continue disabled once the wait ends.
  await page.locator('[data-action="revoke-grant"]:enabled').waitFor({ state: 'attached' });
  check(await button(page, 'continue').isDisabled(), 'no early continuation');
  const cookie = (await context.cookies()).find(c => c.name === 'gnap_demo');
  check(cookie?.httpOnly && cookie.secure && cookie.sameSite === 'Lax', 'session cookie');

  const status = async () => {
    const response = await observer.goto(origin + '/api/status');
    check(response.status() === 200, 'session status');
    return response.json();
  };
  const { interaction_uri: offered } = await status();
  check(navigation.url() === offered && page.url() === offered
    && navigation.request().isNavigationRequest() && navigation.request().method() === 'GET'
    && navigation.status() === 200, 'GET on the offered interaction');
  const unknown = origin + '/interact/unknown-local-fixture';
  check(offered !== unknown, 'distinct interaction fixture');
  const missing = await observer.goto(unknown);
  check(missing.url() === unknown && missing.request().method() === 'GET'
    && missing.status() === 404 && await observer.locator('#identity-consent').count() === 0,
    'unknown interaction in the same browser session');
  await beforeContinuation({ status }, 'pending');

  // Hold each real navigation until both sessions await their own callback.
  stage = 'waiting for ' + choice + ' callback';
  const pending = Promise.withResolvers();
  await page.route(url => url.origin === origin && url.pathname === '/callback', pending.resolve);
  await button(page, choice).click({ noWaitAfter: true });
  const held = await pending.promise;
  const callback = new URL(held.request().url());
  const finish = async () => {
    stage = 'following ' + choice + ' callback';
    const response = page.waitForResponse(callback.href);
    await held.continue();
    check((await response).status() === 303, 'callback redirect');
    await page.waitForURL(origin + '/');
    await state(page, 'ready');
  };
  return { page, observer, callback, status, finish };
}

async function beforeContinuation(session, expected) {
  const view = await session.status();
  check(view.state === expected && view.identity_requested && view.identity.status === 'unavailable'
    && !view.token_present && view.continuation_open && view.continuation_wait_seconds === 0, 'no early release after wait');
  const [grant] = view.trace.attempts;
  check(view.trace.attempts.length === 1 && grant.request.route === 'grant'
    && has(grant.request.body, 'subject') && has(grant.outcome.body, 'interact')
    && !has(grant.outcome.body, 'subject') && !has(grant.outcome.body, 'access_token'), 'only the initial grant');
}

async function refused(session, url, reason, expected = 'awaiting_callback') {
  stage = reason;
  const response = await session.observer.goto(url.href);
  check(response.status() === 400 && await response.text() === 'Invalid, expired or replayed interaction callback', reason);
  await beforeContinuation(session, expected);
}

async function signedContinuation(session, allowed, origin) {
  const { page } = session;
  const expected = allowed ? 'approved' : 'denied';
  stage = 'signed continuation for ' + expected;
  const [delivery] = await Promise.all([
    page.waitForResponse(origin + '/api/continue'),
    button(page, 'continue').click(),
  ]);
  check(delivery.status() === 200, expected + ' continuation response');
  await state(page, expected);
  check(await page.locator('#identity-consent').isHidden()
    && await page.locator('#identity-approved').isVisible() === allowed, 'final identity notice');
  const view = await session.status();
  check(view.state === expected && view.identity_requested && !view.continuation_open
    && view.token_present === allowed, 'final grant state');
  const attempts = view.trace.attempts;
  check(attempts.length === 2 && attempts[1].request.route === 'continue'
    && has(attempts[1].request.body, 'interact_ref')
    && attempts.every(a => a.request.method === 'POST' && a.request.proof === 'httpsig')
    && view.proof.alg === 'PS256', 'signed grant and continuation');
  const { body, status } = attempts[1].outcome;
  check(has(body, 'subject') === allowed && has(body, 'access_token') === allowed, 'consent controls release');
  const label = await page.locator('#identity').innerText();
  return { view, label, status, body };
}

async function complete(session, allowed, origin) {
  const { view, label, status, body } = await signedContinuation(session, allowed, origin);
  if (allowed) {
    check(status === 200 && view.identity.status === 'verified'
      && view.identity.issuer === origin && view.identity.as_endpoint === origin + '/gnap'
      && view.identity.subject.length > 0 && label.startsWith('Fictional identity ' + view.identity.subject + ','),
      'verified subject display');
  } else {
    check(status === 400 && body.error === 'user_denied' && view.identity.status === 'unavailable'
      && label.startsWith('No currently verified identity.') && view.tokens.length === 0, 'explicit user_denied');
  }
}

async function run(browser, origin) {
  const allow = await consent(browser, origin, 'approve');
  const deny = await consent(browser, origin, 'deny');
  await beforeContinuation(allow, 'awaiting_callback');
  await beforeContinuation(deny, 'awaiting_callback');
  const altered = new URL(allow.callback);
  const hash = altered.searchParams.get('hash');
  check(hash?.length === sha256Chars && /^[A-Za-z0-9_-]+$/.test(hash), 'SHA-256 callback shape');
  altered.searchParams.set('hash', (hash[0] === 'A' ? 'B' : 'A') + hash.slice(1));
  await refused(allow, altered, 'altered hash');
  await refused(deny, allow.callback, 'approval callback in denying session');
  await refused(allow, deny.callback, 'denial callback in approving session');
  for (const session of [allow, deny]) {
    await session.finish();
    await refused(session, session.callback, 'replayed callback', 'ready');
  }
  await complete(allow, true, origin);
  await complete(deny, false, origin);
}

const deadline = setTimeout(() => { console.error('Timeout during ' + stage); process.exit(1); }, deadlineMs);
let browser;
let proxy;
try {
  const tls = tlsFrontEnd();
  proxy = tls.proxy;
  const { cert, pin } = tls;
  proxy.listen(0, loopback);
  await once(proxy, 'listening');
  const { port } = proxy.address();
  console.log(JSON.stringify([port, cert.toString()]));
  let ready = '';
  for await (const chunk of process.stdin) ready += chunk;
  check(ready === 'ready\n', 'lab startup');
  stage = 'starting browser';
  // The exception applies only to this run's generated public key.
  browser = await chromium.launch({ args: ['--ignore-certificate-errors-spki-list=' + pin] });
  const origin = 'https://' + loopback + ':' + port;
  if (process.argv[3] === 'secondary-device') {
    const { secondaryDevice } = await import('./secondary-device.mjs');
    await secondaryDevice(browser, origin, {
      check, button, state, beforeContinuation, signedContinuation,
      step: name => { stage = name; },
    });
    console.log('both code starts approved and denied');
  } else {
    await run(browser, origin);
    console.log('approved and denied');
  }
} catch {
  console.error('Browser check failed during ' + stage);
  process.exitCode = 1;
} finally {
  await browser?.close();
  proxy?.close();
  proxy?.closeAllConnections();
  deadline.unref();
}
