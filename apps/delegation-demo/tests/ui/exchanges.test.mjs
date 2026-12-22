// The exchange inspector, run on the real page script with a small DOM double:
// what it shows comes from the script's own tables, never from the trace.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { runInNewContext } from 'node:vm';

const html = readFileSync(new URL('../../static/index.html', import.meta.url), 'utf8');
const script = readFileSync(new URL('../../static/app.js', import.meta.url), 'utf8');
const CANARY = 'canary7XQ';

function element(tag) {
  return {
    tag, textContent: '', className: '', hidden: false, dataset: {}, children: [],
    append(...nodes) { this.children.push(...nodes); },
    replaceChildren(...nodes) { this.children = nodes; },
    addEventListener(type, handler) { this[type] = handler; },
  };
}

function render(trace) {
  const nodes = new Map([...html.matchAll(/\bid="([^"]+)"/g)].map(([, id]) => [`#${id}`, element('')]));
  const context = {
    location: { pathname: '/' },
    document: {
      querySelector(selector) {
        assert.ok(nodes.has(selector), `unknown selector: ${selector}`);
        return nodes.get(selector);
      },
      querySelectorAll: () => [],
      createElement: element,
    },
    fetch: () => new Promise(() => {}),
    setTimeout: () => {},
    trace,
  };
  runInNewContext(`${script}\nrenderTrace(trace);`, context, { timeout: 1000 });
  return nodes;
}

const text = node => [node.textContent, node.className, ...Object.values(node.dataset), ...node.children.map(text)].join(' | ');

const known = {
  seq: 0,
  request: {
    to: 'authorization_server', route: 'grant', method: 'POST', proof: 'httpsig',
    covered: ['@method', '@target-uri', 'content-digest'], other_components: 1, alg: 'ed25519',
    gnap_authorization: false, digests: ['sha-256'],
    body: { kind: 'object', fields: [{ name: 'access_token', kind: 'array' }], other_fields: 0,
      tokens: [{ label: 'documents', other_label: false, rights: ['synthetic-folder:read'], other_rights: 1 }], more_tokens: 0, error: null },
  },
  outcome: { kind: 'response', status: 400, media: 'json',
    body: { kind: 'object', fields: [{ name: 'error', kind: 'object' }], other_fields: 0, tokens: [], more_tokens: 0, error: 'invalid_request' } },
};

test('known values render with the page labels, arrow to their server', () => {
  const nodes = render({ attempts: [known], dropped: 0 });
  const row = nodes.get('#trace').children[0];
  assert.match(row.className, /\bto-as\b/);
  const shown = text(row);
  for (const expected of ['POST /gnap', '400 JSON', 'HTTP message signature, not verified here', '@method, @target-uri, content-digest, and 1 other(s)',
    'ed25519', 'sha-256', 'fields: access_token (array)', 'token documents: synthetic-folder:read and 1 other right(s)', 'error invalid_request']) {
    assert.ok(shown.includes(expected), `${expected} in ${shown}`);
  }
  assert.equal(nodes.get('#trace-dropped').hidden, true);
});

test('a value the tables do not know reads as Unknown, and never as itself', () => {
  const odd = JSON.parse(JSON.stringify(known).replaceAll('"authorization_server"', `"${CANARY}"`)
    .replaceAll('"grant"', `"${CANARY}"`).replaceAll('"POST"', `"${CANARY}"`).replaceAll('"httpsig"', `"${CANARY}"`)
    .replaceAll('"@method"', `"${CANARY}"`).replaceAll('"ed25519"', `"${CANARY}"`).replaceAll('"sha-256"', `"${CANARY}"`)
    .replaceAll('"json"', `"${CANARY}"`).replaceAll('"object"', `"${CANARY}"`).replaceAll('"access_token"', `"${CANARY}"`)
    .replaceAll('"documents"', `"${CANARY}"`).replaceAll('"synthetic-folder:read"', `"${CANARY}"`).replaceAll('"invalid_request"', `"${CANARY}"`));
  odd.outcome.status = CANARY;
  const nodes = render({ attempts: [odd], dropped: CANARY });
  assert.ok(!text(nodes.get('#trace-dropped')).includes(CANARY));
  assert.equal(nodes.get('#trace-dropped').hidden, true, 'a count that is not a count shows nothing');
  const shown = text(nodes.get('#trace').children[0]);
  assert.ok(!shown.includes(CANARY), shown);
  assert.ok(shown.includes('Unknown'));
  assert.match(render({ attempts: [odd], dropped: 0 }).get('#trace').children[0].className, /\bto-unknown\b/);
});

test('no response observed draws no reply and claims nothing about sending', () => {
  const nodes = render({ attempts: [{ ...known, outcome: { kind: 'no_response' } }], dropped: 3 });
  const row = nodes.get('#trace').children[0];
  const shown = text(row);
  assert.ok(shown.includes('no response observed'));
  assert.ok(shown.includes("whether the request even left isn't known here"));
  assert.ok(!/\b400\b/.test(shown));
  const summary = row.children[0].children[0];
  assert.equal(summary.dataset.outcome, 'none');
  assert.equal(nodes.get('#trace-dropped').hidden, false);
  assert.match(nodes.get('#trace-dropped').textContent, /^3 later exchange/);
});

test('an absent or malformed trace renders an empty list', () => {
  for (const trace of [null, undefined, {}, { attempts: 'x' }]) {
    const nodes = render(trace);
    assert.equal(nodes.get('#trace').children.length, 0);
    assert.equal(nodes.get('#trace-dropped').hidden, true);
  }
});

test('a refresh keeps the rows shown, appends new attempts, and a new trace replaces them', () => {
  const nodes = new Map([...html.matchAll(/\bid="([^"]+)"/g)].map(([, id]) => [`#${id}`, element('')]));
  const context = {
    location: { pathname: '/' },
    document: { querySelector: selector => nodes.get(selector), querySelectorAll: () => [], createElement: element },
    fetch: () => new Promise(() => {}), setTimeout: () => {},
  };
  runInNewContext(script, context, { timeout: 1000 });
  const trace = { attempts: [known], dropped: 0 };
  context.renderTrace(trace);
  const first = nodes.get('#trace').children[0];
  first.children[0].open = true;
  context.renderTrace(JSON.parse(JSON.stringify(trace)));
  assert.equal(nodes.get('#trace').children[0], first, 'an unchanged trace keeps its rows');
  context.renderTrace({ attempts: [known, { ...known, seq: 1 }], dropped: 0 });
  const rows = nodes.get('#trace').children;
  assert.equal(rows.length, 2);
  assert.equal(rows[0], first, 'a longer trace keeps the rows already shown');
  assert.equal(rows[0].children[0].open, true);
  context.renderTrace({ attempts: [{ ...known, request: { ...known.request, route: 'continue' } }], dropped: 0 });
  assert.equal(nodes.get('#trace').children.length, 1);
  assert.notEqual(nodes.get('#trace').children[0], first, 'another trace replaces the rows');
  const replaced = nodes.get('#trace').children[0];
  context.renderTrace({ attempts: [known, { ...known, seq: 1 }], dropped: 0 });
  assert.notEqual(nodes.get('#trace').children[0], replaced, 'a longer trace that differs from the shown one replaces it');
  assert.equal(nodes.get('#trace').children.length, 2);
});

/// The page with its buttons, a fetch whose answers the test gives, and the
/// timers it schedules.
function page(clock = Date, pathname = '/', navigation, marker) {
  const nodes = new Map([...html.matchAll(/\bid="([^"]+)"/g)].map(([, id]) => [`#${id}`, element('')]));
  const buttons = [...html.matchAll(/data-action="([^"]+)"/g)].map(([, action]) => {
    const button = element('button');
    const attributes = html.split('data-action="' + action + '"')[1].split('>')[0];
    button.disabled = attributes.includes('disabled');
    button.hidden = attributes.includes('hidden');
    button.dataset.action = action;
    button.addEventListener = (type, handler) => { button[type] = handler; };
    nodes.set(`[data-action="${action}"]`, button);
    return button;
  });
  const requests = [];
  const link = { ...element('a'), href: 'https://demo.example' + pathname + '#grant', hasAttribute: () => false };
  const visits = [];
  const timers = [];
  const cleared = new Set();
  const context = {
    navigation,
    document: {
      body: marker ? {dataset: {offerMarker: marker}} : undefined,
      querySelector: selector => nodes.get(selector),
      querySelectorAll: selector => selector === '[data-action]' ? buttons : [link],
      createElement: element,
    },
    fetch: (url, options) => new Promise((resolve, reject) => requests.push({ url, options, resolve, reject })),
    setTimeout: (callback, delay) => { timers.push(Object.assign(callback, { delay })); return timers.length; },
    clearTimeout: id => cleared.add(id),
    location: {
      origin: 'https://demo.example', pathname,
      assign: url => visits.push(['assign', url]), replace: url => visits.push(['replace', url]),
    }, URL, Date: clock,
    history: {
      replaceState(_state, _title, path) { context.location.pathname = path; },
      pushState(state, title, path) { visits.push(['push', state, title, path]); },
    },
  };
  runInNewContext(script, context, { timeout: 1000 });
  const answer = (index, data, status = 200) => requests[index].resolve({ status, json: async () => data });
  const routes = () => text(nodes.get('#trace'));
  return { nodes, requests, timers, cleared, answer, routes, document: context.document, location: context.location, link, visits };
}

const attempt = route => ({ ...known, request: { ...known.request, route } });
const settle = () => new Promise(resolve => setImmediate(resolve));

test('a new offer cancels the previous code expiry timer', async () => {
  const lab = page();
  const offer = code => ({
    state: 'pending', continuation_open: true, code_expires_in: 60,
    user_code_uri: { code, uri: 'https://demo.example/code' },
  });
  lab.answer(0, offer('ABCD2345'));
  await settle();
  assert.equal(lab.nodes.get('#user-code').textContent, 'ABCD2345');
  assert.equal(lab.timers.length, 1);
  assert.equal(lab.timers[0].delay, 60000);
  assert.equal(lab.cleared.has(1), false);
  const started = lab.nodes.get('[data-action="start-code"]').click();
  assert.equal(lab.requests[1].url, '/api/start-code');
  lab.answer(1, offer('WXYZ2345'));
  await started;
  assert.equal(lab.nodes.get('#user-code').textContent, 'WXYZ2345');
  assert.equal(lab.cleared.has(1), true);
  assert.equal(lab.timers.length, 2);
  assert.equal(lab.timers[1].delay, 60000);
  assert.equal(lab.cleared.has(2), false);
});

test('a late countdown response cannot restore an expired code', async () => {
  const lab = page();
  const pending = { state: 'pending', user_code: 'TEST2345', continuation_open: true };
  lab.answer(0, { ...pending, code_expires_in: 2, continuation_wait_seconds: 3 });
  await settle();
  assert.equal(lab.nodes.get('#user-code').textContent, pending.user_code);
  lab.timers.find(timer => timer.delay === 1000)();
  lab.timers.find(timer => timer.delay === 2000)();
  assert.deepEqual(lab.requests.slice(1).map(r => r.url), ['/api/status', '/api/status']);
  assert.equal(lab.nodes.get('#device-code').hidden, true);

  // The expiry refresh wins the race against the earlier countdown read.
  lab.answer(2, { state: 'code_expired', continuation_open: true, code_expires_in: 0, continuation_wait_seconds: 1 });
  await settle();
  assert.equal(lab.nodes.get('#state').textContent, 'code_expired');
  lab.answer(1, { ...pending, code_expires_in: 1, continuation_wait_seconds: 2 });
  await settle();
  assert.equal(lab.nodes.get('#user-code').textContent, '');
  assert.equal(lab.nodes.get('#device-code').hidden, true);
  assert.equal(lab.nodes.get('#state').textContent, 'code_expired');
  assert.equal(lab.nodes.get('[data-action="continue"]').textContent, 'Continue in 1s');
});

const awaitingPush = {
  state: 'awaiting_push', continuation_open: true,
  push_finish: { received: false, expired: false, delivery: 'waiting_for_consent' },
};

test('redirect push follows local status past the wait until consent expires', async () => {
  const lab = page();
  const pending = { ...awaitingPush, state: 'pending', continuation_wait_seconds: 0, requested_rights: ['folder:read'] };
  lab.answer(0, { ...pending, continuation_wait_seconds: 1 });
  await settle();
  lab.timers[0]();
  lab.answer(1, pending);
  await settle();
  const decision = action => lab.nodes.get(`[data-action="${action}"]`);
  assert.equal(decision('approve').disabled, false);
  assert.equal(decision('deny').disabled, false);
  assert.equal(decision('continue').disabled, true);
  assert.equal(lab.timers.length, 2, 'still watching for callback expiry');
  assert.equal(lab.timers[1].delay, 1000);
  lab.timers[1]();
  lab.answer(2, { ...pending, push_finish: { ...pending.push_finish, expired: true } });
  await settle();
  assert.match(lab.nodes.get('#push-status').textContent, /window expired/);
  for (const action of ['approve', 'deny', 'continue']) assert.equal(decision(action).disabled, true, action);
  assert.equal(lab.timers.length, 2, 'expiry ends refresh');
  assert.deepEqual(lab.requests.map(r => [r.options.method || 'GET', r.url]), [
    ['GET', '/api/status'], ['GET', '/api/status'], ['GET', '/api/status'],
  ]);
});

test('only an open push request keeps waiting for a callback', async () => {
  for (const [view, timers] of [
    [awaitingPush, 1],
    [{ ...awaitingPush, state: 'pending', continuation_open: false }, 0],
    [{ ...awaitingPush, continuation_open: false, push_finish: { received: false, expired: false, delivery: 'uncertain' } }, 0],
    [{ state: 'pending', continuation_open: true }, 0],
  ]) {
    const lab = page();
    lab.answer(0, view);
    await settle();
    assert.equal(lab.timers.length, timers, JSON.stringify(view));
    if (!view.continuation_open) {
      assert.equal(lab.nodes.get('#push-finish').hidden, true);
      assert.equal(lab.nodes.get('#push-status').textContent, '');
      assert.equal(lab.nodes.get('[data-action="continue"]').textContent, 'Continuation closed');
    }
  }
});

test('a closed approval keeps the callback receipt and follows queued delivery without offering a poll', async () => {
  const lab = page();
  const approval = { state: 'approved', continuation_open: false, identity_requested: true };
  lab.answer(0, { ...approval, push_finish: { received: true, delivery: 'queued' } });
  await settle();
  assert.equal(lab.timers.length, 1);
  lab.timers[0]();
  lab.answer(1, { ...approval, push_finish: { received: true, delivery: 'delivered' } });
  await settle();
  const button = lab.nodes.get('[data-action="continue"]');
  assert.equal(button.disabled, true);
  assert.equal(button.textContent, 'Continuation closed');
  assert.equal(lab.nodes.get('#push-finish').hidden, false);
  assert.match(lab.nodes.get('#push-status').textContent, /validated.*delivered/);
  assert.equal(lab.nodes.get('#identity-consent').hidden, true);
  assert.equal(lab.nodes.get('#identity-approved').hidden, false);
  assert.equal(lab.timers.length, 1);
  const ongoing = page();
  ongoing.answer(0, { state: 'approved', continuation_open: true });
  await settle();
  assert.equal(ongoing.nodes.get('#identity-approved').hidden, true);
  assert.equal(ongoing.nodes.get('[data-action="continue"]').disabled, false);
  assert.equal(ongoing.nodes.get('[data-action="continue"]').textContent, 'Poll without reissuing tokens');
});

for (const [failure, fail] of [
  ['body', (lab, i) => lab.requests[i].resolve({
    status: 200, json: async () => { throw new TypeError('network interrupted'); },
  })],
  ['network', (lab, i) => lab.requests[i].reject(new Error('offline'))],
  ['gateway 502', (lab, i) => lab.requests[i].resolve({
    status: 502, json: async () => { throw new SyntaxError('HTML gateway response'); },
  })],
  ['gateway 504', (lab, i) => lab.answer(i, { error: 'gateway timeout' }, 504)],
  ['queue', (lab, i) => lab.answer(i, { error: 'The demo queue is full.' }, 503)],
]) {
  test(`a ${failure} failure while waiting for push retries only the status read`, async () => {
    const lab = page();
    lab.answer(0, { state: 'new' });
    await settle();
    const start = lab.nodes.get('[data-action="start-push-code"]').click();
    lab.answer(1, awaitingPush);
    await start;
    assert.equal(lab.nodes.get('[data-action="continue"]').disabled, true);
    lab.timers[0]();
    fail(lab, 2);
    await settle();
    assert.equal(lab.timers.length, 2, 'the current failure schedules another read');
    assert.equal(lab.timers[1].delay, 1000);
    lab.timers[1]();
    assert.deepEqual(lab.requests.map(r => [r.options.method || 'GET', r.url]), [
      ['GET', '/api/status'], ['POST', '/api/start-push-code'], ['GET', '/api/status'], ['GET', '/api/status'],
    ]);
    lab.answer(3, { state: 'ready', continuation_open: true, push_finish: { received: true, delivery: 'delivered' } });
    await settle();
    assert.equal(lab.nodes.get('[data-action="continue"]').disabled, false);
    assert.equal(lab.nodes.get('#error').textContent, '');
    assert.equal(lab.timers.length, 2, 'receipt stops the refresh chain');
  });

  test(`a superseded ${failure} failure never schedules another refresh`, async () => {
    const lab = page();
    lab.answer(0, { ...awaitingPush, user_code: 'TEST2345', code_expires_in: 2 });
    await settle();
    lab.timers.find(timer => timer.delay === 1000)();
    lab.timers.find(timer => timer.delay === 2000)();
    fail(lab, 1);
    await settle();
    assert.equal(lab.timers.length, 2, 'the expiry read superseded the countdown');
    assert.equal(lab.nodes.get('#error').textContent, '');
    fail(lab, 2);
    await settle();
    assert.equal(lab.timers.length, 3, 'only the failed expiry read retries');
    assert.equal(lab.nodes.get('#device-code').hidden, true);
  });
}

const missing = { error: 'Session missing or expired; start again' };

for (const status of [410, 200]) test(`status ${status} retires the previous session and all its timers`, async () => {
  const lab = page();
  lab.answer(0, {
    ...awaitingPush, user_code: 'TEST2345', code_expires_in: 60, identity_requested: true,
    trace: { attempts: [attempt('grant')], dropped: 0 },
  });
  await settle();
  assert.equal(lab.nodes.get('#user-code').textContent, 'TEST2345');
  assert.equal(lab.nodes.get('#push-finish').hidden, false);
  assert.equal(lab.nodes.get('#identity-consent').hidden, false);
  assert.ok(lab.routes().includes('/gnap'));
  const read = lab.timers.find(timer => timer.delay === 1000);
  read();
  lab.answer(1, status === 410 ? missing : { state: 'new', events: [] }, status);
  await settle();
  assert.equal(lab.timers.length, 2, 'no retry after losing the session');
  assert.equal(lab.nodes.get('#error').textContent, status === 410 ? missing.error : '');
  assert.equal(lab.nodes.get('#state').textContent, 'new');
  assert.equal(lab.nodes.get('#user-code').textContent, '');
  assert.equal(lab.nodes.get('#device-code').hidden, true);
  assert.equal(lab.nodes.get('#push-finish').hidden, true);
  assert.equal(lab.nodes.get('#identity-consent').hidden, true);
  assert.equal(lab.nodes.get('[data-action="start"]').disabled, false);
  assert.equal(lab.nodes.get('[data-action="continue"]').disabled, true);
  assert.equal(lab.nodes.get('[data-action="continue"]').textContent, 'Continue after the callback');
  assert.ok(!lab.routes().includes('/gnap'));
  assert.ok(lab.cleared.has(1) && lab.cleared.has(2));
  for (const queued of lab.timers) queued();
  assert.equal(lab.requests.length, 2, 'queued timers cannot read a lost session');
});

test('status 410 during recovery clears the verified identity and its expiry timer', async () => {
  const lab = page();
  lab.answer(0, {
    state: 'approved', token_present: true, identity_requested: true,
    identity: { status: 'verified', subject: 'old-user', issuer: 'issuer', as_endpoint: 'endpoint',
      expires_at: Math.floor(Date.now() / 1000) + 60 },
  });
  await settle();
  const identity = lab.nodes.get('#identity');
  assert.match(identity.textContent, /old-user/);
  const read = lab.nodes.get('[data-action="read"]');
  assert.equal(read.disabled, false);
  const action = read.click();
  lab.answer(1, { error: 'action failed' }, 400);
  await action;
  assert.equal(lab.requests[2].url, '/api/status');
  lab.answer(2, missing, 410);
  await settle();
  assert.equal(lab.nodes.get('#error').textContent, 'action failed');
  assert.equal(read.disabled, true);
  assert.equal(identity.textContent, 'Identity was not requested.');
  assert.ok(lab.cleared.has(1));
  lab.timers[0]();
  assert.equal(identity.textContent, 'Identity was not requested.');
});

for (const status of [410, 503]) test(`recovery ${status} preserves a refused start until the next action`, async () => {
  const lab = page();
  lab.answer(0, { state: 'new' });
  await settle();
  const refused = lab.nodes.get('[data-action="start-identity"]').click();
  const reason = 'Identity assertions require HTTPS';
  lab.answer(1, { error: reason }, 400);
  await refused;
  assert.equal(lab.requests[2].url, '/api/status');
  lab.answer(2, status === 410 ? missing : { error: 'queue full' }, status);
  await settle();
  assert.equal(lab.nodes.get('#error').textContent, reason);
  assert.equal(lab.timers.length, 0);
  const started = lab.nodes.get('[data-action="start"]').click();
  lab.answer(3, { state: 'pending', continuation_open: true });
  await started;
  assert.equal(lab.nodes.get('#error').textContent, '');
});

test('a retry of the recovery read preserves an unconfirmed revocation', async () => {
  const lab = page();
  lab.answer(0, awaitingPush);
  await settle();
  const revoke = lab.nodes.get('[data-action="revoke-grant"]');
  assert.equal(revoke.disabled, false);
  const action = revoke.click();
  lab.answer(1, { error: 'Revocation not confirmed' }, 400);
  await action;
  lab.answer(2, { error: 'queue full' }, 503);
  await settle();
  assert.equal(lab.nodes.get('#error').textContent, 'Revocation not confirmed');
  assert.equal(lab.timers.length, 2);
  lab.timers[1]();
  assert.equal(lab.requests[3].url, '/api/status');
  lab.answer(3, missing, 410);
  await settle();
  assert.equal(lab.nodes.get('#error').textContent, 'Revocation not confirmed');
  assert.equal(lab.nodes.get('#state').textContent, 'new');
  assert.equal(lab.timers.length, 2);
});

test('a stale 410 cannot erase the new session', async () => {
  const lab = page();
  const started = lab.nodes.get('[data-action="start-push-code"]').click();
  lab.answer(1, { ...awaitingPush, user_code: 'TEST2345', code_expires_in: 60 });
  await started;
  lab.answer(0, missing, 410);
  await settle();
  assert.equal(lab.nodes.get('#user-code').textContent, 'TEST2345');
  assert.equal(lab.nodes.get('#error').textContent, '');
  assert.equal(lab.cleared.size, 0);
});

for (const status of [200, 400, 500]) test(`status error ${status} stops refreshes even at code expiry`, async () => {
  const lab = page();
  lab.answer(0, { ...awaitingPush, user_code: 'TEST2345', code_expires_in: 60 });
  await settle();
  lab.timers.find(timer => timer.delay === 1000)();
  // Only the HTTP status distinguishes a busy queue from a permanent error.
  lab.answer(1, { error: 'The demo queue is full.' }, status);
  await settle();
  assert.equal(lab.timers.length, 2, 'no automatic retry');
  assert.equal(lab.nodes.get('#error').textContent, 'The demo queue is full.');
  lab.timers.find(timer => timer.delay === 60000)();
  assert.equal(lab.nodes.get('#user-code').textContent, '');
  assert.equal(lab.requests.length, 2);
});

test('a lost session stops waiting even if the response body was interrupted', async () => {
  const lab = page();
  lab.answer(0, awaitingPush);
  await settle();
  lab.timers[0]();
  lab.requests[1].resolve({ status: 410, json: async () => { throw new TypeError('network interrupted'); } });
  await settle();
  assert.equal(lab.nodes.get('#state').textContent, 'new');
  assert.equal(lab.nodes.get('#push-finish').hidden, true);
  assert.equal(lab.timers.length, 1);
  assert.equal(lab.nodes.get('#error').textContent, missing.error);
});

test('unreadable status JSON does not count as a network failure', async () => {
  const lab = page();
  lab.answer(0, awaitingPush);
  await settle();
  lab.timers[0]();
  lab.requests[1].resolve({ status: 200, json: async () => { throw new SyntaxError('invalid JSON'); } });
  await settle();
  assert.equal(lab.timers.length, 1);
  assert.ok(lab.nodes.get('#error').textContent);
});

test('a failed refresh cannot retry over a later action', async () => {
  const lab = page();
  lab.answer(0, awaitingPush);
  await settle();
  lab.timers[0]();
  lab.requests[1].reject(new Error('offline'));
  await settle();
  assert.equal(lab.timers.length, 2);
  const started = lab.nodes.get('[data-action="start"]').click();
  lab.answer(2, { state: 'pending' });
  await started;
  assert.ok(lab.cleared.has(2), 'the new view cancels the retry');
  lab.timers[1](); // Even a callback already queued cannot read the old grant.
  assert.equal(lab.requests.length, 3);
  assert.equal(lab.nodes.get('#error').textContent, '');
});

test('a failed initial status read does not start a refresh loop', async () => {
  const lab = page();
  lab.requests[0].reject(new Error('offline'));
  await settle();
  assert.equal(lab.nodes.get('#error').textContent, 'offline');
  assert.equal(lab.timers.length, 0);
});

test('a late status read from before a new start never shows the old grant', async () => {
  const lab = page();
  assert.equal(lab.requests[0].url, '/api/status');
  const failed = lab.nodes.get('[data-action="read"]').click();
  assert.equal(lab.requests[1].url, '/api/read');
  lab.answer(1, { error: 'synthetic failure' });
  await failed;
  assert.equal(lab.requests[2].url, '/api/status', 'the refused action reads the record again');
  const started = lab.nodes.get('[data-action="start-code"]').click();
  lab.answer(3, { state: 'pending', trace: { attempts: [attempt('grant')], dropped: 0 } });
  await started;
  assert.ok(lab.routes().includes('/gnap'));
  lab.answer(2, { trace: { attempts: [attempt('folder')], dropped: 0 } });
  lab.answer(0, { state: 'approved', trace: { attempts: [attempt('folder')], dropped: 0 } });
  await settle();
  assert.ok(!lab.routes().includes('/resource/folder'), 'an older read is dropped');
  assert.ok(lab.routes().includes('/gnap'));
});

test('a status read a timer started before an action never renders over it', async () => {
  const lab = page();
  lab.answer(0, { state: 'starting', trace: { attempts: [attempt('folder')], dropped: 0 } });
  await settle();
  assert.equal(lab.timers.length, 1, 'a starting grant schedules a refresh');
  lab.timers[0]();
  const inFlight = lab.requests.length - 1;
  assert.equal(lab.requests[inFlight].url, '/api/status');
  const started = lab.nodes.get('[data-action="start"]').click();
  lab.answer(inFlight + 1, { state: 'pending', trace: { attempts: [attempt('grant')], dropped: 0 } });
  await started;
  lab.answer(inFlight, { state: 'approved', trace: { attempts: [attempt('folder')], dropped: 0 } });
  await settle();
  assert.ok(!lab.routes().includes('/resource/folder'), 'the read that left before the action is dropped');
  assert.ok(lab.routes().includes('/gnap'));
});

test('one action runs at a time: a click while one is in flight sends nothing', async () => {
  const lab = page();
  lab.answer(0, { state: 'approved', token_present: true, trace: { attempts: [attempt('grant')], dropped: 0 } });
  await settle();
  const read = lab.nodes.get('[data-action="read"]');
  const start = lab.nodes.get('[data-action="start-code"]');
  assert.equal(read.disabled, false);
  const reading = read.click();
  assert.ok([...lab.nodes.values()].filter(node => node.dataset.action).every(node => node.disabled), 'every command is locked');
  const sent = lab.requests.length;
  await start.click();
  assert.equal(lab.requests.length, sent, 'the second click sent nothing');
  lab.answer(sent - 1, { state: 'approved', token_present: true, trace: { attempts: [attempt('grant'), attempt('folder')], dropped: 0 } });
  await reading;
  assert.equal(read.disabled, false, 'the state after the action sets the commands again');
  assert.ok(lab.routes().includes('/resource/folder'));
});

test('a new start clears the record before the new grant answers', async () => {
  const lab = page();
  lab.answer(0, { state: 'approved', trace: { attempts: [attempt('folder')], dropped: 0 } });
  await settle();
  assert.ok(lab.routes().includes('/resource/folder'));
  const started = lab.nodes.get('[data-action="start"]').click();
  assert.equal(lab.nodes.get('#trace').children.length, 0, 'the old record is gone at once');
  lab.answer(1, { state: 'pending', trace: { attempts: [attempt('folder')], dropped: 0 } });
  await started;
  assert.equal(lab.nodes.get('#trace').children.length, 1, 'the new record is drawn, even when it looks the same');
});

test('a status read that overlaps an action never renders after it', async () => {
  const lab = page();
  lab.answer(0, { state: 'starting', trace: { attempts: [attempt('folder')], dropped: 0 } });
  await settle();
  const started = lab.nodes.get('[data-action="start-code"]').click();
  const action = lab.requests.length - 1;
  lab.timers[0]();
  const overlapping = lab.requests.length - 1;
  assert.equal(lab.requests[overlapping].url, '/api/status', 'the timer read leaves while the action is in flight');
  lab.answer(action, { state: 'pending', trace: { attempts: [attempt('grant')], dropped: 0 } });
  await started;
  lab.answer(overlapping, { state: 'approved', trace: { attempts: [attempt('folder')], dropped: 0 } });
  await settle();
  assert.ok(!lab.routes().includes('/resource/folder'));
  assert.ok(lab.routes().includes('/gnap'));
});

test('a failure that predates an action never shows as its error', async () => {
  const lab = page();
  const started = lab.nodes.get('[data-action="start"]').click();
  lab.answer(1, { state: 'pending', trace: { attempts: [attempt('grant')], dropped: 0 } });
  await started;
  lab.requests[0].resolve({ json: async () => { throw new Error('obsolete status failure'); } });
  await settle();
  assert.equal(lab.nodes.get('#error').textContent, '', 'the first load failed before the start');

  // An action whose answer can't be read shows why, and gives the commands back.
  const read = lab.nodes.get('[data-action="read"]');
  read.disabled = false;
  const failing = read.click();
  lab.requests[lab.requests.length - 1].resolve({ json: async () => { throw new Error('unreadable answer'); } });
  await failing;
  assert.match(lab.nodes.get('#error').textContent, /could not confirm/);
  assert.doesNotMatch(lab.nodes.get('#error').textContent, /unreadable answer|obsolete status failure/);
  assert.equal(read.disabled, false);
});

for (const [name, fail] of [
  ['a refused', (lab, index) => lab.answer(index, { error: 'synthetic refusal' })],
  ['an unreadable', (lab, index) => lab.requests[index].resolve({ json: async () => { throw new Error('synthetic refusal'); } })],
]) test(`${name} action during a countdown reads the whole state again, and keeps its error`, async () => {
  const lab = page();
  const waiting = { state: 'approved', token_present: true, continuation_open: true, continuation_wait_seconds: 3, trace: { attempts: [attempt('grant')], dropped: 0 } };
  lab.answer(0, waiting);
  await settle();
  const proceed = lab.nodes.get('[data-action="continue"]');
  assert.equal(proceed.disabled, true, 'the wait holds the continuation');
  const reading = lab.nodes.get('[data-action="read"]').click();
  const action = lab.requests.length - 1;
  // The countdown's read leaves during the action, and is dropped.
  lab.timers[lab.timers.length - 1]();
  fail(lab, action);
  await reading;
  const recovery = lab.requests.length - 1;
  assert.ok(recovery > action + 1, 'a read leaves after the action');
  assert.equal(lab.requests[recovery].url, '/api/status');
  lab.answer(action + 1, waiting);
  lab.answer(recovery, { ...waiting, continuation_wait_seconds: 0, trace: { attempts: [attempt('grant'), attempt('folder')], dropped: 0 } });
  await settle();
  assert.equal(proceed.disabled, false, 'the state read after the failure gives the continuation back');
  assert.equal(lab.nodes.get('#error').textContent, name === 'a refused' ? 'synthetic refusal' : 'The lab could not confirm the action. Review the grant and exchanges.');
  assert.ok(lab.routes().includes('/resource/folder'), 'the attempt the action made shows');
});

test('a status read answered while an action is in flight is dropped too', async () => {
  const lab = page();
  const started = lab.nodes.get('[data-action="start"]').click();
  lab.answer(0, { state: 'approved', trace: { attempts: [attempt('folder')], dropped: 0 } });
  await settle();
  assert.equal(lab.nodes.get('#trace').children.length, 0, 'the cleared record stays clear');
  lab.answer(1, { state: 'pending', trace: { attempts: [attempt('grant')], dropped: 0 } });
  await started;
  assert.ok(lab.routes().includes('/gnap'));
});

test('a status read that leaves and answers while an action runs is dropped', async () => {
  const lab = page();
  lab.answer(0, { state: 'starting', trace: { attempts: [attempt('folder')], dropped: 0 } });
  await settle();
  const started = lab.nodes.get('[data-action="start"]').click();
  const action = lab.requests.length - 1;
  lab.timers[0]();
  const read = lab.requests.length - 1;
  lab.answer(read, { state: 'approved', trace: { attempts: [attempt('folder')], dropped: 0 } });
  await settle();
  assert.equal(lab.nodes.get('#trace').children.length, 0, 'nothing renders while the start runs');
  lab.answer(action, { state: 'pending', trace: { attempts: [attempt('grant')], dropped: 0 } });
  await started;
  assert.ok(lab.routes().includes('/gnap'));
  assert.ok(!lab.routes().includes('/resource/folder'));
});

test('a start sends the proof chosen for its grant, and a JOSE choice keeps identity and push off', async () => {
  const lab = page();
  lab.answer(0, { state: 'new', trace: { attempts: [], dropped: 0 } });
  await settle();
  const httpsigOnly = ['start-identity', 'start-push', 'start-push-code', 'start-push-user-code'];
  for (const proof of ['jws', 'httpsig', 'jwsd']) {
    for (const name of ['jws', 'httpsig', 'jwsd']) lab.nodes.get('#proof-' + name).checked = name === proof;
    lab.nodes.get('#proof-' + proof).change();
    assert.equal(lab.nodes.get('[data-action="start"]').disabled, false);
    for (const action of httpsigOnly) {
      assert.equal(lab.nodes.get(`[data-action="${action}"]`).disabled, proof !== 'httpsig', `${proof} with ${action}`);
    }
  }
  const started = lab.nodes.get('[data-action="start"]').click();
  const request = lab.requests[lab.requests.length - 1];
  assert.equal(request.url, '/api/start');
  assert.deepEqual(JSON.parse(request.options.body), { proof: 'jwsd' });
  assert.equal(request.options.headers['content-type'], 'application/json');
  lab.answer(lab.requests.length - 1, { state: 'failed', proof: { method: 'jwsd', alg: 'EdDSA' }, trace: { attempts: [], dropped: 0 } });
  await started;
  assert.equal(lab.nodes.get('#proof').textContent, 'Detached JWS, EdDSA');
  assert.equal(lab.nodes.get('[data-action="start-identity"]').disabled, true, 'identity uses HTTP message signatures only');
  assert.equal(lab.nodes.get('[data-action="start-push"]').disabled, true);
});

test('the proof shown comes from the page tables, never from the answer', async () => {
  const lab = page();
  lab.answer(0, { state: 'approved', proof: { method: CANARY, alg: CANARY }, trace: { attempts: [], dropped: 0 } });
  await settle();
  assert.equal(lab.nodes.get('#proof').textContent, 'None yet');
  const other = page();
  other.answer(0, { state: 'approved', proof: { method: 'jws', alg: CANARY }, trace: { attempts: [], dropped: 0 } });
  await settle();
  assert.equal(other.nodes.get('#proof').textContent, 'JWS in the body, Unknown');
});

test('an algorithm the page does not know shows as unknown, even a prototype name', async () => {
  const lab = page();
  lab.answer(0, { state: 'approved', proof: { method: 'jwsd', alg: 'toString' }, trace: { attempts: [], dropped: 0 } });
  await settle();
  assert.equal(lab.nodes.get('#proof').textContent, 'Detached JWS, Unknown');
});

test('changing the proof while an action runs unlocks nothing, and its end keeps the choice', async () => {
  for (const ending of ['state', 'error']) {
    const lab = page();
    lab.answer(0, { state: 'new', trace: { attempts: [], dropped: 0 } });
    await settle();
    const identity = lab.nodes.get('[data-action="start-identity"]');
    const started = lab.nodes.get('[data-action="start"]').click();
    assert.equal(identity.disabled, true, 'locked while the start runs');
    lab.nodes.get('#proof-httpsig').checked = true;
    lab.nodes.get('#proof-httpsig').change();
    assert.equal(identity.disabled, true, `${ending}: a change of proof during the action`);
    lab.nodes.get('#proof-httpsig').checked = false;
    lab.nodes.get('#proof-jwsd').checked = true;
    lab.nodes.get('#proof-jwsd').change();
    assert.equal(identity.disabled, true, `${ending}: still locked`);
    const index = lab.requests.length - 1;
    lab.answer(index, ending === 'state' ? { state: 'new', trace: { attempts: [], dropped: 0 } } : { error: 'synthetic failure' });
    await started;
    assert.equal(identity.disabled, true, `${ending}: a JOSE choice keeps identity off after the action`);
  }
});


test('a countdown only reads status and leaves the keyboard where the user moved it', async () => {
  const lab = page();
  const heading = lab.nodes.get('#consent-title');
  lab.document.body = lab.document.activeElement = {};
  let moves = 0;
  heading.focus = () => { moves++; lab.document.activeElement = heading; };
  heading.scrollIntoView = () => {};
  const view = { state: 'ready', continuation_open: true, continuation_wait_seconds: 1 };
  lab.answer(0, view);
  await settle();
  assert.equal(moves, 1);
  assert.equal(lab.nodes.get('[data-action="continue"]').disabled, true);
  assert.equal(lab.timers.length, 1);
  lab.document.activeElement = lab.nodes.get('#trace');
  lab.timers[0]();
  lab.answer(1, { ...view, continuation_wait_seconds: 0 });
  await settle();
  assert.equal(lab.nodes.get('[data-action="continue"]').disabled, false);
  assert.deepEqual(lab.requests.map(r => [r.url, r.options.method || 'GET']),
    [['/api/status', 'GET'], ['/api/status', 'GET']]);
  assert.equal(lab.timers.length, 1, 'no repeat at zero');
  assert.equal(moves, 1);
  assert.equal(lab.document.activeElement, lab.nodes.get('#trace'));
});

test('return navigation respects a fragment or an early keyboard choice', async () => {
  for (const fragment of ['', '#grant']) {
    const lab = page();
    lab.location.hash = fragment;
    lab.document.body = {};
    lab.document.activeElement = fragment ? lab.document.body : lab.nodes.get('#proof-jws');
    let moved = false;
    lab.nodes.get('#consent-title').focus = () => { moved = true; };
    lab.nodes.get('#consent-title').scrollIntoView = () => { moved = true; };
    lab.answer(0, { state: 'pending', continuation_open: true });
    await settle();
    assert.equal(moved, false);
  }
});


test('consent and token actions stay disabled without a grant snapshot', async () => {
  const lab = page();
  const control = id => lab.nodes.get('[data-action="' + id + '"]');
  for (const id of ['approve', 'approve-reports', 'deny', 'continue', 'read', 'revoke-grant']) {
    assert.equal(control(id).disabled, true, id + ' unavailable until the first response');
  }
  lab.answer(0, {error: 'unavailable'}, 503);
  await settle();
  assert.match(lab.nodes.get('#startup').textContent, /Reload/);
  assert.equal(control('start').disabled, false);
  assert.equal(control('approve').disabled, true);
  assert.equal(control('continue').disabled, true);
  assert.equal(lab.requests.length, 1);
  const started = control('start').click();
  lab.answer(1, {state: 'pending', continuation_open: true, requested_rights: ['folder:read']});
  await started;
  assert.equal(lab.nodes.get('#startup').textContent, '');
  assert.equal(control('approve').disabled, false);
});


for (const [label, status, data] of [
  ['empty response', 200, {}],
  ['missing action result', 200, { state: 'approved' }],
  ['non-string state', 200, { state: 42 }],
  ['proxy error', 502, {}],
  ['unexpected HTTP status', 502, { state: 'grant_revoked' }],
  ['proxy redirect', 502, { redirect: 'https://demo.example/callback' }],
  ['unexpected redirect', 200, { redirect: 'https://demo.example/callback' }],
  ['invalid JSON', 200, null],
]) {
  test(`an unconfirmed grant revocation reads status without claiming success (${label})`, async () => {
    const lab = page();
    const view = {state: 'approved', continuation_open: true, token_present: true};
    lab.answer(0, view);
    await settle();
    let navigation;
    lab.location.assign = url => { navigation = url; };
    const revoke = lab.nodes.get('[data-action="revoke-grant"]');
    assert.equal(revoke.disabled, false);
    const started = revoke.click();
    assert.equal(lab.requests[1].url, '/api/revoke-grant');
    if (data) lab.answer(1, data, status);
    else lab.requests[1].resolve({ status, json: async () => { throw new SyntaxError('unexpected-value'); } });
    await started;
    assert.equal(navigation, undefined);
    assert.equal(lab.nodes.get('#change-feedback').textContent, '');
    assert.match(lab.nodes.get('#error').textContent, /could not confirm/);
    assert.doesNotMatch(lab.nodes.get('#error').textContent, /unexpected-value/);
    assert.equal(lab.requests.length, 3);
    assert.equal(lab.requests[2].url, '/api/status');
    lab.answer(2, view);
    await settle();
    assert.equal(lab.nodes.get('#state').textContent, 'approved');
    assert.match(lab.nodes.get('#error').textContent, /could not confirm/);
  });
}

test('the lab confirms a grant revocation from a successful action with the matching state', async () => {
  const lab = page();
  lab.answer(0, {state: 'approved', continuation_open: true, token_present: true});
  await settle();
  const started = lab.nodes.get('[data-action="revoke-grant"]').click();
  lab.answer(1, {state: 'grant_revoked', continuation_open: false, token_present: false});
  await started;
  assert.match(lab.nodes.get('#change-feedback').textContent, /Grant revoked/);
  assert.equal(lab.requests.length, 2);
});

for (const status of [200, 502]) test(`a callback without state requires a successful decision (HTTP ${status})`, async () => {
  const lab = page();
  lab.answer(0, {state: 'pending', continuation_open: true, requested_rights: ['folder:read']});
  await settle();
  let navigation;
  lab.location.assign = url => { navigation = url; };
  const action = lab.nodes.get('[data-action="deny"]').click();
  const redirect = 'https://demo.example/callback';
  lab.answer(1, {redirect}, status);
  await action;
  assert.equal(navigation, status === 200 ? redirect : undefined);
  assert.equal(lab.requests.length, status === 200 ? 2 : 3);
});

test('only the consent page is replaced by a callback or a fresh offer', async () => {
  const offer = '/interact/current';
  const current = { ...awaitingRedirect, interaction_uri: 'https://demo.example' + offer };
  for (const [action, response, destination] of [
    ['approve', {redirect: 'https://demo.example/callback'}, 'https://demo.example/callback'],
    ['start', expanding, expanding.interaction_uri],
  ]) {
    for (const [path, method] of [['/', 'assign'], [offer, 'replace']]) {
      for (const status of [200, 502]) {
        const lab = page(Date, path);
        lab.answer(0, current);
        await settle();
        const button = lab.nodes.get(`[data-action="${action}"]`);
        assert.equal(button.disabled, false);
        const run = button.click();
        lab.answer(1, response, status);
        await run;
        assert.deepEqual(lab.visits, status === 200 ? [[method, destination]] : [], action);
        assert.equal(lab.requests.length, status === 200 ? 2 : 3);
      }
    }
  }
});

test('only same-tab jumps and returns to the lab replace consent on navigation', async () => {
  const nav = element('navigation');
  const marked = [];
  nav.updateCurrentEntry = entry => marked.push(JSON.stringify(entry));
  const lab = page(Date, '/interact/current', nav);
  assert.deepEqual(marked, ['{"state":{"labOffer":true}}']);
  const home = lab.location.origin + '/';
  const section = lab.location.origin + lab.location.pathname + '#grant';
  assert.equal(lab.link.click, undefined, 'the browser handles keyboard modifiers');
  const navigate = options => {
    let prevented = false;
    nav.navigate?.({
      navigationType: 'push', cancelable: true, downloadRequest: null,
      destination: {url: home}, preventDefault() { prevented = true; }, ...options,
    });
    return prevented;
  };
  for (const other of [
    {navigationType: 'traverse'}, {navigationType: 'replace'}, {navigationType: 'reload'},
    {defaultPrevented: true}, {cancelable: false}, {downloadRequest: ''},
    {destination: {url: home + 'callback'}},
  ]) assert.equal(navigate(other), false);
  assert.deepEqual(lab.visits, []);
  assert.equal(navigate({hashChange: true, destination: {url: section}}), true);
  assert.equal(navigate({}), true);
  assert.deepEqual(lab.visits, [['replace', section], ['replace', home]]);
  lab.answer(0, {state: 'grant_revoked'});
  await settle();
  assert.equal(lab.location.pathname, '/');
  assert.equal(navigate({}), false);
  assert.equal(lab.visits.length, 2);
});

test('Forward loses a retired offer even past another lab section', async () => {
  const address = 'https://demo.example/#change';
  const offer = { ...awaitingRedirect, interaction_uri: 'https://demo.example/interact/current' };
  const closed = { state: 'grant_revoked' };
  for (const [view, marker, forward, drop] of [
    [closed, true, true, true],
    [closed, undefined, true, false],
    [closed, false, true, false],
    [closed, 'yes', true, false],
    [closed, true, false, false],
    [offer, true, true, false],
    [{ ...offer, actions_exhausted: true }, true, true, true],
    [{ ...awaitingRedirect, user_code: 'ABCD2345' }, true, true, true],
  ]) {
    const nav = {
      currentEntry: { index: 1, getState: () => ({labOffer: false}) }, canGoForward: forward,
      entries: () => [
        { index: 0, getState: () => ({ labOffer: true }) },
        { index: 1, getState: () => ({ labOffer: true }) },
        { index: 2, getState: () => undefined },
        { index: 3, getState: () => ({ labOffer: marker }) },
      ],
    };
    const lab = page(Date, '/', nav);
    lab.location.href = address;
    lab.answer(0, view);
    await settle();
    assert.deepEqual(lab.visits, drop ? [['push', null, '', address]] : []);
    assert.equal(lab.requests.length, 1, 'only a status read');
  }
});

test('consent marks the offer before the first status read can finish', () => {
  const nav = element('navigation');
  const marked = [];
  nav.updateCurrentEntry = entry => marked.push(JSON.stringify(entry));
  page(Date, '/interact/current', nav, 'first');
  assert.deepEqual(marked, ['{"state":{"labOffer":true,"marker":"first"}}']);
});

test('only opening consent marks the departure from the lab', async () => {
  for (const [action, response, opens] of [
    ['start', expanding, true],
    ['approve', {redirect: 'https://demo.example/callback'}, false],
    ['start', {error: 'Try again later'}, false],
  ]) {
    const marked = [];
    const nav = {
      currentEntry: {getState: () => undefined},
      updateCurrentEntry: entry => marked.push(JSON.stringify(entry.state)),
    };
    const lab = page(Date, '/', nav);
    lab.answer(0, awaitingRedirect);
    await settle();
    assert.deepEqual(marked, ['{"labOffer":false}']);
    const sent = lab.nodes.get(`[data-action="${action}"]`).click();
    lab.answer(1, response, response.error ? 429 : 200);
    await sent;
    assert.deepEqual(marked.slice(1), opens ? ['{"opensConsent":true}'] : []);
  }
});

test('Back before the script loads keeps other pages and retires only a changed offer', async () => {
  const address = 'https://demo.example/';
  const closed = {state: 'grant_revoked'};
  const changed = {...expanding, interaction_uri: address + 'interact/next'};
  for (const [opens, sameDocument, state, initial, next, drop] of [
    [true, false, undefined, expanding, closed, true],
    [true, false, undefined, expanding, changed, true],
    [true, false, undefined, expanding, expanding, false],
    [true, false, undefined, expanding, {...expanding, actions_exhausted: true}, true],
    [true, true, undefined, expanding, closed, false],
    [true, false, {labOffer: false}, expanding, closed, false],
    [false, false, undefined, expanding, closed, false],
    ['yes', false, undefined, expanding, closed, false],
    [true, false, undefined, {state: 'new'}, closed, false],
  ]) {
    const currentEntry = {index: 0, getState: () => ({opensConsent: opens})};
    const nav = {
      currentEntry, canGoForward: true,
      entries: () => [currentEntry, {index: 1, sameDocument, getState: () => state}],
    };
    const lab = page(Date, '/', nav);
    lab.location.href = address;
    lab.answer(0, initial);
    await settle();
    assert.deepEqual(lab.visits, []);
    const sent = lab.nodes.get('[data-action="start"]').click();
    lab.answer(1, {}, 502);
    await sent;
    lab.answer(2, next);
    await settle();
    assert.deepEqual(lab.visits, drop ? [['push', null, '', address]] : []);
  }
});

test('Forward keeps the same offer and drops a replacement after an unreadable start', async () => {
  const address = 'https://demo.example/#grant';
  const offer = (name, marker) => ({
    ...awaitingRedirect, interaction_uri: 'https://demo.example/interact/' + name, offer_marker: marker,
  });
  const first = offer('a', 'first');
  const second = offer('b', 'second');
  for (const [initial, marker, recovered, drop, refused] of [
    [first, 'first', first, false, true],
    [first, 'first', first, false],
    [first, 'first', second, true],
    [null, 'first', first, false],
    [null, 'first', second, true],
    [first, undefined, first, false],
    [first, undefined, second, true],
    [first, 'first', offer('a', null), false],
    [first, 'first', offer('b', null), true],
  ]) {
    const nav = {
      currentEntry: {index: 0, getState: () => ({labOffer: false})}, canGoForward: true,
      entries: () => [{index: 1, getState: () => ({labOffer: true, marker})}],
    };
    const lab = page(Date, '/', nav);
    lab.location.href = address;
    lab.answer(0, initial, initial ? 200 : 503);
    await settle();
    const start = lab.nodes.get('[data-action="start"]');
    assert.equal(start.disabled, false);
    const sent = start.click();
    if (refused) lab.answer(1, {error: 'Try again later'}, 429);
    else lab.requests[1].resolve({status: 200, json: async () => { throw new SyntaxError(); }});
    await sent;
    assert.deepEqual(lab.visits, [], 'an unreadable reply alone does not retire the offer');
    lab.answer(2, recovered);
    await settle();
    assert.deepEqual(lab.visits, drop ? [['push', null, '', address]] : []);
    assert.equal(lab.nodes.get('#state').textContent, 'pending');
    assert.match(lab.nodes.get('#error').textContent, refused ? /Try again later/ : /could not confirm/);
    assert.deepEqual(lab.requests.map(r => [r.options.method || 'GET', r.url]),
      [['GET', '/api/status'], ['POST', '/api/start'], ['GET', '/api/status']]);
  }
});

test('without the Navigation API only ordinary clicks replace the consent entry', async () => {
  const lab = page(Date, '/interact/current');
  const { link, visits } = lab;
  const native = options => link.click?.({ button: 0, preventDefault: () => assert.fail('keep native navigation'), ...options });
  for (const key of ['defaultPrevented', 'metaKey', 'ctrlKey', 'shiftKey', 'altKey']) native({[key]: true});
  native({button: 1});
  link.target = '_blank';
  native({});
  link.target = '';
  link.hasAttribute = name => name === 'download';
  native({});
  link.hasAttribute = () => false;
  assert.deepEqual(visits, []);
  let prevented = false;
  link.click?.({ button: 0, preventDefault() { prevented = true; } });
  assert.equal(prevented, true);
  assert.deepEqual(visits, [['replace', link.href]]);
  lab.answer(0, {state: 'grant_revoked'});
  await settle();
  assert.equal(lab.location.pathname, '/');
  native({});
  assert.equal(visits.length, 1);
});

test('checking a retired token leaves the previous read under its own heading', async () => {
  const lab = page();
  const view = {state: 'approved', token_present: true, retired_token_present: true};
  lab.answer(0, view);
  await settle();
  const read = lab.nodes.get('[data-action="read"]').click();
  const response = {...view, folder: {name: 'synthetic'}, last_resource_status: 200};
  lab.answer(1, response);
  await read;
  assert.match(lab.nodes.get('#use-feedback').textContent, /Read accepted \(HTTP 200\)/);
  const retired = lab.nodes.get('[data-action="check-retired"]').click();
  lab.answer(2, {...response, last_resource_status: 401});
  await retired;
  assert.match(lab.nodes.get('#use-feedback').textContent, /retired token \(HTTP 401\).*previous read/i);
  assert.match(html, /<h3 id="resource-title">Last resource read<\/h3>\s*<pre id="resource" aria-labelledby="resource-title"/);
  assert.equal(lab.nodes.get('#resource').textContent, JSON.stringify(response.folder, null, 2));
});

for (const status of [200, 401, 503]) test(`a retired token needs a confirmed HTTP 401 (observed ${status})`, async () => {
  const lab = page();
  const view = {state: 'approved', retired_token_present: true, token_present: true};
  lab.answer(0, view);
  await settle();
  const retired = lab.nodes.get('[data-action="check-retired"]');
  assert.equal(retired.disabled, false);
  const started = retired.click();
  lab.answer(1, {...view, last_resource_status: status});
  await started;
  assert.equal(lab.nodes.get('#use-feedback').textContent.includes('HTTP 401'), status === 401);
  assert.doesNotMatch(lab.nodes.get('#use-feedback').textContent, /previous read/i);
  assert.equal(lab.requests.length, status === 401 ? 2 : 3);
});

for (const state of [undefined, '', 42, 'approved']) test(`a read needs a session view (state ${String(state)})`, async () => {
  const lab = page();
  lab.answer(0, {state: 'approved', token_present: true});
  await settle();
  const started = lab.nodes.get('[data-action="read"]').click();
  lab.answer(1, {state, last_resource_status: 200});
  await started;
  assert.equal(lab.nodes.get('#use-feedback').textContent.includes('HTTP 200'), state === 'approved');
  assert.equal(lab.requests.length, state === 'approved' ? 2 : 3);
});


test('plain HTTP allows the direct callback without offering identity', async () => {
  const lab = page();
  lab.location.origin = 'http://127.0.0.1:8080';
  lab.answer(0, {state: 'new'});
  await settle();
  const control = action => lab.nodes.get(`[data-action="${action}"]`);
  for (const proof of ['httpsig', 'jws', 'httpsig']) {
    lab.nodes.get('#proof-jws').checked = proof === 'jws';
    lab.nodes.get('#proof-' + proof).change();
    for (const action of ['start-identity', 'start-push-code', 'start-push-user-code']) {
      assert.equal(control(action).disabled, true, action);
    }
    assert.equal(control('start-push').disabled, proof !== 'httpsig');
    assert.equal(control('start-code').disabled, false);
  }
});

const access = {
  state: 'approved', token_present: true, mode: 'single', continuation_open: true,
  retired_token_present: false, rights: ['synthetic-folder:read', 'synthetic-archive:read'],
  trace: {attempts: [attempt('grant')], dropped: 0},
};

function checkActionLimit(lab) {
  for (const {dataset: {action}, disabled} of lab.nodes.values()) {
    if (action) assert.equal(disabled, !action.startsWith('start'), action);
  }
  assert.match(lab.nodes.get('#startup').textContent, /action limit.*Start a new request/);
  assert.match(lab.nodes.get('#next-step').textContent, /action limit.*Start a new request/);
  assert.match(lab.nodes.get('#decision').textContent, /action limit.*review/);
  assert.match(lab.nodes.get('#change-guide').textContent, /No actions remain/);
  for (const id of ['consent-timing', 'change-wait', 'push-hint', 'identity-approved', 'identity-consent', 'device-code']) {
    assert.equal(lab.nodes.get('#' + id).hidden, true, id);
  }
  for (const action of ['continue', 'approve', 'approve-reports', 'deny']) {
    assert.equal(lab.nodes.get(`[data-action="${action}"]`).hidden, true, action);
  }
}

test('the last read keeps the response and report, including on reload, and a new start resets the limit', async () => {
  const lab = page();
  const both = {...access, mode: 'multiple', retired_token_present: true,
    tokens: [{label: 'documents', rights: access.rights}, {label: 'reports', rights: ['synthetic-reports:read']}]};
  lab.answer(0, {...both, actions_exhausted: false});
  await settle();
  const read = lab.nodes.get('[data-action="read"]');
  assert.equal(read.disabled, false);
  const last = {...both, actions_exhausted: true, last_resource_status: 200, folder: {name: 'Synthetic'},
    trace: {attempts: [attempt('grant'), attempt('folder')]}, events: ['Read accepted']};
  const reading = read.click();
  lab.answer(1, last);
  await reading;
  assert.match(lab.nodes.get('#use-feedback').textContent, /HTTP 200/);
  const reloaded = page();
  reloaded.answer(0, last);
  await settle();
  for (const current of [lab, reloaded]) {
    checkActionLimit(current);
    assert.equal(current.nodes.get('#state').textContent, 'approved');
    assert.match(current.nodes.get('#tokens').textContent, /reports/);
    assert.equal(current.nodes.get('#resource').textContent, JSON.stringify(last.folder, null, 2));
    assert.match(current.routes(), /\/resource\/folder/);
    assert.equal(current.nodes.get('#events').children[0].textContent, 'Read accepted');
    assert.equal(current.nodes.get('#error').textContent, '');
  }
  read.click();
  assert.equal(lab.requests.length, 2, 'even a synthetic click cannot spend a 41st action');
  const start = lab.nodes.get('[data-action="start-code"]').click();
  lab.answer(2, {state: 'pending', actions_exhausted: false, user_code: 'ABCD2345', continuation_open: true});
  await start;
  assert.equal(lab.nodes.get('#startup').textContent, '');
  assert.equal(lab.nodes.get('#device-code').hidden, false);
  assert.equal(lab.nodes.get('[data-action="continue"]').disabled, false);
  assert.equal(lab.nodes.get('#change-wait').hidden, false);
  assert.equal(lab.nodes.get('#push-hint').hidden, false);
  assert.equal(lab.nodes.get('#consent-timing').hidden, false);
  assert.equal(lab.nodes.get('#use-feedback').textContent, '');
});

for (const recovery of [200, 503]) {
  test(`a last refusal locks actions before recovery and keeps the refusal after HTTP ${recovery}`, async () => {
    const lab = page();
    lab.answer(0, access);
    await settle();
    const read = lab.nodes.get('[data-action="read"]').click();
    lab.answer(1, {error: 'Read failed', actions_exhausted: true}, 400);
    await read;
    checkActionLimit(lab);
    assert.equal(lab.requests[2].url, '/api/status');
    lab.answer(2, recovery === 200 ? {...access, actions_exhausted: true, continuation_wait_seconds: 2}
      : {error: 'Queue full'}, recovery);
    await settle();
    checkActionLimit(lab);
    assert.equal(lab.nodes.get('#error').textContent, 'Read failed');
    assert.equal(lab.timers.length, 0);
    assert.equal(lab.requests.length, 3);
  });
}

test('the last token change reports its result without proposing another operation', async () => {
  const lab = page();
  lab.answer(0, access);
  await settle();
  const rotate = lab.nodes.get('[data-action="rotate"]').click();
  lab.answer(1, {...access, retired_token_present: true, actions_exhausted: true});
  await rotate;
  checkActionLimit(lab);
  assert.equal(lab.nodes.get('#use-feedback').textContent, 'Token rotated.');
});

test('a status refresh retires earlier token advice when another tab spends the last action', async () => {
  const lab = page();
  lab.answer(0, access);
  await settle();
  const rotate = lab.nodes.get('[data-action="rotate"]').click();
  const view = {...access, retired_token_present: true, continuation_wait_seconds: 1};
  lab.answer(1, view);
  await rotate;
  assert.match(lab.nodes.get('#use-feedback').textContent, /Check/);
  lab.timers[0]();
  lab.answer(2, {...view, actions_exhausted: true});
  await settle();
  checkActionLimit(lab);
  assert.doesNotMatch(lab.nodes.get('#use-feedback').textContent, /Check/);
});

test('an unconfirmed last action cannot claim success or recommend another attempt', async () => {
  const lab = page();
  lab.answer(0, access);
  await settle();
  const revoke = lab.nodes.get('[data-action="revoke-grant"]').click();
  lab.answer(1, {...access, actions_exhausted: true});
  await revoke;
  checkActionLimit(lab);
  assert.equal(lab.nodes.get('#change-feedback').textContent, '');
  assert.match(lab.nodes.get('#error').textContent, /could not confirm/);
  assert.doesNotMatch(lab.nodes.get('#error').textContent, /trying again/);
  assert.equal(lab.requests[2].url, '/api/status');
});

test('a lost reply followed by an exhausted status never suggests a retry', async () => {
  const lab = page();
  lab.answer(0, access);
  await settle();
  const read = lab.nodes.get('[data-action="read"]').click();
  lab.requests[1].resolve({ json: async () => { throw new Error('lost response'); } });
  await read;
  assert.equal(lab.requests[2].url, '/api/status');
  lab.answer(2, {...access, actions_exhausted: true});
  await settle();
  checkActionLimit(lab);
  assert.equal(lab.nodes.get('#error').textContent, 'The lab could not confirm the action. Review the grant and exchanges.');
  assert.equal(lab.requests.length, 3);
});

for (const [source, reason] of [
  ['stale choice', 'The current request does not ask for a reports token.'],
  ['queue', 'The demo queue is full.'],
]) {
  for (const exhausted of [false, true]) test(`a ${source} refusal follows the recovered action limit (${exhausted})`, async () => {
    const lab = page();
    const documents = {label: 'documents', rights: ['synthetic-folder:read']};
    const reports = {label: 'reports', rights: ['synthetic-reports:read']};
    const first = {state: 'pending', mode: 'multiple', continuation_open: true, requested_tokens: [documents, reports]};
    lab.answer(0, first);
    await settle();
    const partial = lab.nodes.get('[data-action="approve-reports"]');
    assert.equal(partial.hidden, false);
    assert.equal(partial.disabled, false);
    const attempt = partial.click();
    assert.equal(lab.requests[1].url, '/api/approve-reports');
    // A full queue has no session view. A choice can itself spend action 40.
    lab.answer(1, source === 'stale choice' && exhausted
      ? {error: reason, actions_exhausted: true} : {error: reason}, 400);
    await attempt;
    assert.equal(lab.requests[2].url, '/api/status');
    lab.answer(2, {...first, requested_tokens: [documents], tokens: [reports], rights: reports.rights,
      token_present: true, actions_exhausted: exhausted});
    await settle();
    assert.equal(lab.nodes.get('#error').textContent, reason);
    assert.equal(partial.hidden, true);
    if (exhausted) checkActionLimit(lab);
    else for (const action of ['approve', 'deny']) {
      const button = lab.nodes.get(`[data-action="${action}"]`);
      assert.equal(button.hidden, false);
      assert.equal(button.disabled, false);
    }
    assert.equal(lab.requests.length, 3);
  });
}

test('a change spending the last action leaves approval pending without opening another interaction', async () => {
  const lab = page();
  let navigation;
  lab.location.assign = url => { navigation = url; };
  lab.answer(0, {...access, rights: ['synthetic-folder:read']});
  await settle();
  const expand = lab.nodes.get('[data-action="expand"]').click();
  lab.answer(1, {...expanding, actions_exhausted: true});
  await expand;
  assert.equal(navigation, undefined);
  checkActionLimit(lab);
  assert.equal(lab.nodes.get('#state').textContent, 'pending');
  assert.equal(lab.nodes.get('#change-feedback').textContent, '');
  assert.equal(lab.nodes.get('#error').textContent, '');
  assert.equal(lab.requests.length, 2);
  assert.equal(lab.timers.length, 0);
});

test('a final decision returns to status without trying to send the callback', async () => {
  const lab = page();
  lab.answer(0, awaitingRedirect);
  await settle();
  const approve = lab.nodes.get('[data-action="approve"]').click();
  lab.answer(1, {redirect: 'https://demo.example/callback', actions_exhausted: true});
  await approve;
  assert.deepEqual(lab.visits, [['replace', '/']]);
  assert.equal(lab.requests.length, 2);
});

test('reload keeps only the current consent address while actions remain', async () => {
  const offer = '/interact/offer';
  const current = { ...awaitingRedirect, interaction_uri: 'https://demo.example' + offer };
  for (const [view, expected] of [
    [current, offer],
    [{ ...current, actions_exhausted: true }, '/'],
    [{ ...current, interaction_uri: current.interaction_uri + '-new' }, '/'],
    [{ ...awaitingRedirect, user_code: 'ABCD2345' }, '/'],
    [{ state: 'grant_revoked' }, '/'],
    [{ state: 'ready', push_finish: { received: true, delivery: 'delivered' } }, '/'],
  ]) {
    const lab = page();
    lab.location.pathname = offer;
    lab.answer(0, view);
    await settle();
    assert.equal(lab.location.pathname, expected);
    assert.equal(lab.requests.length, 1, 'no extra interaction request');
  }
  const lab = page();
  lab.location.pathname = '/';
  lab.answer(0, current);
  await settle();
  assert.equal(lab.location.pathname, '/');
});

test('exhaustion retires consent guidance for redirects, device codes and closed identity grants', async () => {
  for (const view of [
    {...expanding, mode: 'multiple', requested_tokens: [{label: 'reports', rights: ['synthetic-reports:read']}]},
    {...access, rights: ['synthetic-folder:read']},
    {...awaitingRedirect, user_code: 'ABCD2345', code_expires_in: 300, continuation_wait_seconds: 5},
    {...awaitingRedirect, state: 'awaiting_push', push_finish: {delivery: 'waiting_for_consent'}},
    {...access, identity_requested: true, continuation_open: false, push_finish: {received: true, delivery: 'delivered'}},
  ]) {
    const lab = page({now: () => 1000});
    lab.location.pathname = '/interact/offer';
    lab.answer(0, {...view, actions_exhausted: true});
    await settle();
    checkActionLimit(lab);
    assert.equal(lab.location.pathname, '/', 'reload only reads status');
    assert.equal(lab.nodes.get('#state').textContent, view.state);
    assert.equal(lab.nodes.get('#user-code').textContent, '');
    assert.equal(lab.nodes.get('#push-finish').hidden, !view.push_finish?.received);
    assert.equal(lab.timers.length, 0);
  }
});

test('polling after revoking the last token leaves access subject to fresh consent', async () => {
  const lab = page();
  const control = action => lab.nodes.get('[data-action="' + action + '"]');
  lab.answer(0, access);
  await settle();
  const revoked = {...access, state: 'revoked', token_present: false, rights: [], retired_token_present: true};
  const revoke = control('revoke').click();
  lab.answer(1, revoked);
  await revoke;
  const check = () => {
    assert.equal(control('continue').hidden, false);
    assert.equal(control('continue').disabled, false);
    assert.equal(control('continue').textContent, 'Poll without reissuing tokens');
    assert.match(lab.nodes.get('#decision').textContent, /No live token remains\. Polling does not restore access\./);
    assert.match(lab.nodes.get('#next-step').textContent, /ask for access again in step 4/i);
    assert.match(lab.nodes.get('#change-guide').textContent, /owner must approve.*new token/);
    assert.equal(control('read').disabled, true);
    assert.equal(control('expand').disabled, false);
    assert.equal(control('revoke-grant').disabled, false);
  };
  check();
  const poll = control('continue').click();
  assert.equal(lab.requests[2].url, '/api/continue');
  const polled = {...revoked, state: 'approved'};
  lab.answer(2, {...polled, continuation_wait_seconds: 1});
  await poll;
  assert.equal(control('continue').disabled, true);
  assert.equal(control('expand').disabled, true);
  assert.match(lab.nodes.get('#next-step').textContent, /Wait for the timer/);
  lab.timers.at(-1)();
  assert.equal(lab.requests[3].url, '/api/status');
  lab.answer(3, polled);
  await settle();
  check();
});

for (const [label, status, next, kept] of [
  ['countdown', 200, {}, true],
  ['missing session', 410, missing, false],
  ['another session', 200, {state: 'new', folder: null, trace: null}, false],
  ['new grant', 200, {state: 'pending', folder: null, trace: access.trace}, false],
  ['changed response', 200, {folder: null}, false],
  ['another read', 200, {last_resource_status: 401}, false],
]) test(`a status refresh keeps feedback only with its resource answer (${label})`, async () => {
  const lab = page();
  const wait = {...access, continuation_wait_seconds: 3};
  lab.answer(0, wait);
  await settle();
  const read = lab.nodes.get('[data-action="read"]').click();
  const seen = {...wait, folder: {name: 'synthetic'}, last_resource_status: 200,
    trace: {attempts: [attempt('grant'), attempt('folder')], dropped: 0}};
  lab.answer(1, seen);
  await read;
  const feedback = lab.nodes.get('#use-feedback');
  const message = feedback.textContent;
  assert.match(message, /Read accepted/);
  lab.timers.at(-1)();
  assert.equal(lab.requests[2].url, '/api/status');
  lab.answer(2, {...seen, continuation_wait_seconds: 0, ...next}, status);
  await settle();
  assert.equal(feedback.textContent, kept ? message : '');
});

for (const [action, result] of [
  ['rotate', {retired_token_present: true}],
  ['revoke', {retired_token_present: true, token_present: false, state: 'revoked', rights: []}],
  ['downscope', {rights: ['synthetic-folder:read'], retired_token_present: true}],
]) test(`${action} needs a matching outcome before reporting success`, async () => {
  for (const valid of [false, true]) {
    const lab = page();
    lab.answer(0, access);
    await settle();
    const button = lab.nodes.get(`[data-action="${action}"]`);
    assert.equal(button.disabled, false);
    const started = button.click();
    lab.answer(1, valid ? {...access, ...result} : access);
    await started;
    const panel = lab.nodes.get(action === 'downscope' ? '#change-feedback' : '#use-feedback');
    assert.equal(Boolean(panel.textContent), valid);
    if (!valid) {
      assert.match(lab.nodes.get('#error').textContent, /could not confirm/);
      assert.equal(lab.requests[2].url, '/api/status');
    }
  }
});


test('report controls follow the scenario on reload and when switching grants', async () => {
  const lab = page();
  const control = action => lab.nodes.get('[data-action="' + action + '"]');
  const check = (hidden, disabled) => {
    for (const action of ['read-reports', 'rotate-reports', 'revoke-reports']) {
      assert.equal(control(action).hidden, hidden, action + ' visibility');
      assert.equal(control(action).disabled, disabled, action + ' availability');
    }
  };
  check(true, true);
  lab.answer(0, {state: 'approved', mode: 'multiple', tokens: [{label: 'reports'}]});
  await settle();
  check(false, false);
  const single = control('start-code').click();
  lab.answer(1, {state: 'pending', mode: 'single', user_code: 'ABCD2345', continuation_open: true});
  await single;
  check(true, true);
  const multiple = control('start-multiple').click();
  lab.answer(2, {state: 'pending', mode: 'multiple', continuation_open: true, tokens: []});
  await multiple;
  check(false, true);
});

for (const action of ['rotate-reports', 'revoke-reports']) {
  test(`${action} confirms the right sibling and preserves documents`, async () => {
    const documents = {label: 'documents'}, reports = {label: 'reports'};
    const lots = {...access, mode: 'multiple', tokens: [documents, reports]};
    for (const [label, tokens, valid] of [
      ['reports', action === 'rotate-reports' ? [documents, reports] : [documents], true],
      ['documents', action === 'rotate-reports' ? [documents, reports] : [documents], false],
      ['reports', action === 'rotate-reports' ? [documents] : [documents, reports], false],
    ]) {
      const lab = page();
      lab.answer(0, lots);
      await settle();
      const button = lab.nodes.get(`[data-action="${action}"]`);
      assert.equal(button.disabled, false);
      const started = button.click();
      lab.answer(1, {...lots, retired_token_present: true, retired_token_label: label, tokens});
      await started;
      assert.equal(Boolean(lab.nodes.get('#use-feedback').textContent), valid);
      if (valid) assert.equal(lab.nodes.get('[data-action="read"]').disabled, false);
    }
  });
}

test('only a reduction within existing folder rights can skip consent and claim narrower access', async () => {
  const documents = {label: 'documents', rights: access.rights};
  const reports = {label: 'reports', rights: ['synthetic-reports:read']};
  const folder = {label: 'documents', rights: ['synthetic-folder:read']};
  const uri = 'https://demo.example/interact/offer';
  for (const tokens of [[reports], [documents, reports], [documents]]) {
    const lab = page();
    const current = {...access, mode: 'multiple', tokens, rights: tokens.flatMap(token => token.rights)};
    lab.answer(0, current);
    await settle();
    let navigation;
    lab.location.assign = url => { navigation = url; };
    const button = lab.nodes.get('[data-action="downscope"]');
    const needsConsent = !tokens.includes(documents);
    assert.equal(button.disabled, false);
    assert.equal(button.textContent, needsConsent ? 'Ask for the folder only' : 'Keep the folder only');
    const started = button.click();
    assert.equal(lab.requests[1].url, '/api/downscope');
    lab.answer(1, needsConsent
      ? {...current, state: 'pending', interaction_uri: uri, requested_tokens: [folder]}
      : {...current, tokens: [folder], rights: folder.rights, retired_token_present: true});
    await started;
    assert.equal(navigation, needsConsent ? uri : undefined);
    const feedback = lab.nodes.get('#change-feedback').textContent;
    if (needsConsent) assert.equal(feedback, '');
    else assert.match(feedback, /Access narrowed/);
  }
});

test('an expansion must yield the additional right or lead to another approval', async () => {
  for (const result of ['approved', 'pending', 'unchanged']) {
    const lab = page();
    const old = {...access, rights: ['synthetic-folder:read']};
    lab.answer(0, old);
    await settle();
    let navigation;
    lab.location.assign = url => { navigation = url; };
    const uri = 'https://demo.example/interact/offer';
    const started = lab.nodes.get('[data-action="expand"]').click();
    lab.answer(1, result === 'approved' ? access : result === 'pending'
      ? {...old, state: 'pending', interaction_uri: uri} : old);
    await started;
    assert.equal(navigation, result === 'pending' ? uri : undefined);
    assert.equal(Boolean(lab.nodes.get('#change-feedback').textContent), result === 'approved');
    assert.equal(lab.requests.length, result === 'unchanged' ? 3 : 2);
  }
});


const awaitingRedirect = {
  state: 'pending', continuation_open: true, requested_rights: ['synthetic-folder:read'],
  identity_requested: true, redirect_finish_remaining_seconds: 1,
};

function checkExpiredDecision(lab) {
  for (const action of ['approve', 'approve-reports', 'deny']) {
    const button = lab.nodes.get(`[data-action="${action}"]`);
    assert.equal(button.hidden, true, action);
    assert.equal(button.disabled, true, action);
  }
  assert.equal(lab.nodes.get('#identity-consent').hidden, true);
  assert.match(lab.nodes.get('#next-step').textContent, /expired.*new request/);
  assert.equal(lab.nodes.get('[data-action="start"]').disabled, false);
}

test('the last second of an ordinary consent offer ends without sending a command', async () => {
  const lab = page({now: () => 1000});
  lab.answer(0, awaitingRedirect);
  await settle();
  const allow = lab.nodes.get('[data-action="approve"]');
  assert.equal(allow.disabled, false);
  assert.equal(lab.nodes.get('#identity-consent').hidden, false);
  assert.equal(lab.timers.length, 1);
  assert.equal(lab.timers[0].delay, 1000);
  lab.timers[0]();
  checkExpiredDecision(lab);
  await allow.click();
  assert.equal(lab.requests.length, 1);
});

test('returning to an expired consent offer never enables a decision', async () => {
  const lab = page();
  lab.answer(0, {...awaitingRedirect, redirect_finish_remaining_seconds: 0});
  await settle();
  checkExpiredDecision(lab);
  assert.equal(lab.timers.length, 0);
});

test('an old expiry cannot close a new decision in the same page', async () => {
  const lab = page({now: () => 1000});
  lab.answer(0, {...awaitingRedirect, interaction_uri: 'https://demo.example/interact/first'});
  await settle();
  const old = lab.timers[0];
  const replace = lab.nodes.get('[data-action="start"]').click();
  lab.answer(1, {...awaitingRedirect, redirect_finish_remaining_seconds: 299});
  await replace;
  assert.ok(lab.cleared.has(1));
  assert.equal(lab.timers.at(-1).delay, 299000);
  old();
  assert.equal(lab.nodes.get('[data-action="approve"]').disabled, false);
  assert.doesNotMatch(lab.nodes.get('#next-step').textContent, /expired/);
});

const expanding = {
  ...awaitingRedirect, interaction_uri: 'https://demo.example/interact/extra',
  requested_rights: ['synthetic-folder:read', 'synthetic-archive:read'],
  token_present: true, rights: ['synthetic-folder:read'],
};

for (const [label, time, fired] of [
  ['before the deadline', 1700, false],
  ['after the timer', 2100, true],
  ['before a delayed timer', 2000, false],
]) {
  test(`a read reply cannot extend a pending expansion ${label}`, async () => {
    let now = 1000;
    const lab = page({now: () => now});
    lab.answer(0, expanding);
    await settle();
    const read = lab.nodes.get('[data-action="read"]');
    assert.equal(read.disabled, false);
    now = 1500;
    const reading = read.click();
    assert.equal(lab.requests[1].url, '/api/read');
    now = time;
    if (fired) lab.timers[0]();
    lab.answer(1, {...expanding, last_resource_status: 200, folder: {content: 'Synthetic folder'}});
    await reading;
    assert.equal(lab.requests.length, 2);
    const allow = lab.nodes.get('[data-action="approve"]');
    if (time < 2000) {
      assert.equal(allow.disabled, false);
      assert.equal(lab.timers.at(-1).delay, 2000 - time);
      now = 2000;
      lab.timers.at(-1)();
    }
    checkExpiredDecision(lab);
    await allow.click();
    assert.equal(lab.requests.length, 2);
  });
}

test('a clock rollback during the status read cannot extend consent', async () => {
  let now = 1000;
  const lab = page({now: () => now});
  now -= 1;
  lab.answer(0, expanding);
  await settle();
  checkExpiredDecision(lab);
  assert.equal(lab.timers.length, 0);
});

test('a late first status spends the last second of consent in transit', async () => {
  let now = 1000;
  const lab = page({now: () => now});
  now += 1000;
  lab.answer(0, expanding);
  await settle();
  checkExpiredDecision(lab);
  assert.equal(lab.timers.length, 0);
});

test('a new interaction returned by a status refresh has its own deadline', async () => {
  let now = 1000;
  const lab = page({now: () => now});
  lab.answer(0, expanding);
  await settle();
  const read = lab.nodes.get('[data-action="read"]').click();
  now += 1000;
  lab.timers[0]();
  lab.answer(1, {error: 'No result'}, 400);
  await read;
  assert.equal(lab.requests[2].url, '/api/status');
  lab.answer(2, {...expanding, interaction_uri: 'https://demo.example/interact/next'});
  await settle();
  assert.equal(lab.nodes.get('[data-action="approve"]').disabled, false);
  assert.equal(lab.timers.at(-1).delay, 1000);
});


test('a late click cannot beat a delayed timer when the tab wakes', async () => {
  let now = 1000;
  const lab = page({now: () => now});
  lab.answer(0, awaitingRedirect);
  await settle();
  const allow = lab.nodes.get('[data-action="approve"]');
  assert.equal(allow.disabled, false);
  now = 2000;
  const click = allow.click();
  assert.equal(lab.requests.length, 1);
  await click;
  checkExpiredDecision(lab);
});

test('a late reply cannot re-enable a decision when the timer expires during an action', async () => {
  const lab = page();
  lab.answer(0, awaitingRedirect);
  await settle();
  const allow = lab.nodes.get('[data-action="approve"]');
  const submit = allow.click();
  assert.equal(lab.requests[1].url, '/api/approve');
  lab.timers[0]();
  lab.answer(1, {error: 'No decision'}, 400);
  await submit;
  checkExpiredDecision(lab);
  assert.equal(lab.requests[2].url, '/api/status');
});

