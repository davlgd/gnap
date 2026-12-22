// Behavioral tests of the real lifecycle script with a strict DOM double.
// These check state, request and rendering decisions, not browser layout.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

const html = readFileSync(new URL('../../static/lifecycle.html', import.meta.url), 'utf8');
// The page loads the suite's shared helpers first, as its script tags do.
const script = [
  readFileSync(new URL('../../../ui/gnap.js', import.meta.url), 'utf8'),
  readFileSync(new URL('../../static/lifecycle.js', import.meta.url), 'utf8'),
].join('\n');
const response = (status, body) => ({ status, ok: status >= 200 && status < 300, json: async () => body });
const flush = () => new Promise(resolve => setImmediate(resolve));
const deferred = () => { let resolve; const promise = new Promise(r => { resolve = r; }); return { promise, resolve }; };
const sampleReport = {
  certification: false,
  target_id: 2,
  checks: [{ id: 'synthetic-check', status: 'pass', detail: '<img src=x onerror=alert(1)>' }],
};
const state = (status, extra = {}) => ({ status, report: sampleReport, ...extra });

function node(tag, attributes = '') {
  const data = {
    value: '', checked: false, hidden: /\bhidden\b/.test(attributes),
    disabled: /\bdisabled\b/.test(attributes), textContent: '', href: '', download: '',
    children: [], clicks: 0, className: '', dataset: {}, title: '', rel: '', ariaHidden: null,
  };
  const listeners = new Map();
  const api = {
    append(...children) {
      data.children.push(...children);
      if (tag === 'select' && !data.value && data.children.length) data.value = data.children[0].value;
    },
    replaceChildren(...children) { data.children = []; if (tag === 'select') data.value = ''; api.append(...children); },
    addEventListener(type, handler) { assert.ok(!listeners.has(type)); listeners.set(type, handler); },
    removeAttribute(name) { assert.equal(name, 'href'); data.href = ''; },
    click() { data.clicks += 1; },
    emit(type) { assert.ok(listeners.has(type)); return listeners.get(type)(); },
  };
  return new Proxy(api, {
    get(target, property) {
      if (property === 'then' || typeof property === 'symbol') return undefined;
      if (Object.hasOwn(target, property)) return target[property];
      if (Object.hasOwn(data, property)) return data[property];
      throw new Error(`Unsupported <${tag}>.${String(property)} read`);
    },
    set(_target, property, value) {
      if (!Object.hasOwn(data, property)) throw new Error(`Unsupported <${tag}>.${String(property)} write`);
      data[property] = value; return true;
    },
  });
}

async function loadApp({ protocol = 'https:', targetStatus = 200, targets = [{ id: 2, name: '<b>Test AS</b>', grant: 'https://as.example/gnap', resource: 'https://rs.example/resource' }] } = {}) {
  const elements = new Map();
  for (const match of html.matchAll(/<(\w+)([^>]*?)\sid="([^"]+)"([^>]*)>/g)) {
    assert.ok(!elements.has(match[3]), `Duplicate page id: ${match[3]}`);
    elements.set(match[3], node(match[1], `${match[2]} ${match[4]}`));
  }
  const created = [], pending = [], timers = [], blobs = [], revoked = [];
  const document = {
    getElementById(id) { assert.ok(elements.has(id), `Missing page element: ${id}`); return elements.get(id); },
    createElement(tag) { const result = node(tag); created.push(result); return result; },
  };
  const fetch = (url, options) => {
    if (url === '/api/lifecycle/targets') {
      assert.equal(options.credentials, 'omit');
      return Promise.resolve(response(targetStatus, targets));
    }
    return new Promise((resolve, reject) => pending.push({ url, options, resolve, reject }));
  };
  class TestURL extends URL {
    static createObjectURL(blob) { blobs.push(blob); return 'blob:synthetic-report'; }
    static revokeObjectURL(url) { revoked.push(url); }
  }
  new Function('document', 'fetch', 'location', 'setTimeout', 'URL', script)(
    document, fetch, { protocol }, (callback, delay) => timers.push({ callback, delay }), TestURL,
  );
  assert.equal(document.getElementById('lifecycle-key').hidden, true);
  assert.equal(document.getElementById('lifecycle-consent').disabled, true);
  await flush();
  const take = expected => {
    const request = pending.shift();
    assert.ok(request, `Missing request: ${expected}`);
    assert.equal(request.url, expected);
    assert.equal(request.options.cache, 'no-store');
    assert.equal(request.options.credentials, 'same-origin');
    return request;
  };
  return { el: id => document.getElementById(`lifecycle-${id}`), take, pending, timers, blobs, revoked, created };
}

async function ready(options) {
  const app = await loadApp(options);
  app.take('/api/lifecycle/status').resolve(response(404));
  await flush();
  return app;
}

test('only an explicit consent starts the selected operator-approved target', async () => {
  const { el, take, pending } = await ready();
  assert.equal(el('key').hidden, false);
  assert.equal(el('consent').disabled, false);
  assert.equal(el('target').value, '2');
  assert.match(el('target').children[0].textContent, /^<b>Test AS<\/b>/);
  await el('start').emit('click');
  assert.equal(pending.length, 0);
  assert.equal(el('status').textContent, 'Explicit consent is required.');
  el('consent').checked = true;
  const start = el('start').emit('click');
  const request = take('/api/lifecycle/start');
  assert.equal(request.options.method, 'POST');
  assert.deepEqual(request.options.headers, { 'Content-Type': 'application/json' });
  assert.deepEqual(JSON.parse(request.options.body), { target_id: 2, consent: true });
  request.resolve(response(202));
  await flush();
  take('/api/lifecycle/status').resolve(response(200, state('running')));
  await start;
  assert.equal(el('start').disabled, true);
});

const targets = [
  { id: 0, name: 'Alpha', grant: 'https://a.example/gnap', resource: 'https://a.example/folder' },
  { id: 1, name: '<b>Beta</b>', grant: 'https://b.example/gnap', resource: 'https://b.example/folder' },
];

test('a callback names the reported target while the selector controls the next run', async () => {
  const { el, take, blobs } = await loadApp({ targets });
  const returned = { ...sampleReport, target_id: 1 };
  take('/api/lifecycle/status').resolve(response(200, state('complete', { report: returned })));
  await flush();
  assert.equal(el('target').value, '0');
  assert.match(el('status').textContent, /Target 1 .*Beta/);
  const label = el('report-target');
  const expected = 'Target 1 (<b>Beta</b>) — https://b.example/gnap → https://b.example/folder';
  assert.equal(label.textContent, expected);
  assert.equal(label.children.length, 0);
  el('target').value = '1';
  await el('start').emit('click');
  assert.equal(el('status').textContent, 'Explicit consent is required.');
  el('target').value = '0';
  assert.equal(label.textContent, expected);
  await el('download').emit('click');
  assert.deepEqual(JSON.parse(await blobs[0].text()), returned);

  el('consent').checked = true;
  const start = el('start').emit('click');
  assert.equal(label.textContent, '');
  const request = take('/api/lifecycle/start');
  assert.equal(JSON.parse(request.options.body).target_id, 0);
  request.resolve(response(202));
  await flush();
  el('target').value = '1';
  take('/api/lifecycle/status').resolve(response(200, state('running', { report: { checks: [], target_id: 0 } })));
  await start;
  assert.equal(label.textContent, 'Target 0 (Alpha) — https://a.example/gnap → https://a.example/folder');
  assert.equal(el('target').value, '1');
});

test('a whitespace name keeps both approved targets available and shows the ID', async () => {
  const { el, take } = await loadApp({ targets: [targets[0], { ...targets[1], name: '   ' }] });
  assert.equal(el('target').disabled, false);
  assert.equal(el('target').value, '0');
  assert.equal(el('target').children[1].textContent, 'Target 1 — https://b.example/gnap → https://b.example/folder');
  take('/api/lifecycle/status').resolve(response(200, state('complete', {
    report: { ...sampleReport, target_id: 1 },
  })));
  await flush();
  assert.equal(el('report-target').textContent, 'Target 1 — https://b.example/gnap → https://b.example/folder');
  assert.match(el('status').textContent, /Target 1\./);
  assert.equal(el('start').disabled, false);
});

test('an unknown report target cannot borrow the selected name or offer consent', async () => {
  const { el, take } = await loadApp({ targets });
  take('/api/lifecycle/status').resolve(response(200, state('pending', {
    report: { ...sampleReport, target_id: 7 }, redirect: 'https://a.example/interact/pending',
  })));
  await flush();
  assert.equal(el('report-target').textContent, 'Unknown target 7');
  assert.match(el('status').textContent, /Unknown target 7/);
  assert.doesNotMatch(el('status').textContent, /Alpha|Beta/);
  assert.equal(el('target').value, '0');
  assert.equal(el('redirect').hidden, true);
  assert.equal(el('redirect').href, '');
  assert.equal(el('start').disabled, true);
});

for (const [problem, list] of [
  ['not an array', {}],
  ['duplicate ID', [targets[0], { ...targets[1], id: 0 }]],
  ['string ID', [{ ...targets[0], id: '0' }]],
  ['missing name', [{ ...targets[0], name: null }]],
  ['empty name', [{ ...targets[0], name: '' }]],
  ['missing endpoint', [{ ...targets[0], grant: '' }]],
  ['missing resource', [{ ...targets[0], resource: ' ' }]],
]) {
  test(`an ambiguous target list leaves the selector and report unset (${problem})`, async () => {
    const { el, pending } = await loadApp({ targets: list });
    assert.match(el('availability').textContent, /list of approved targets is unavailable/);
    assert.equal(el('key').hidden, true);
    assert.equal(el('consent').disabled, true);
    assert.equal(el('target').children.length, 0);
    assert.equal(el('target').disabled, true);
    assert.equal(el('start').disabled, true);
    assert.equal(el('report-target').textContent, '');
    assert.equal(pending.length, 0);
  });
}

test('a failed target lookup keeps the key hidden even if the body contains targets', async () => {
  const { el, pending } = await loadApp({ targetStatus: 503, targets });
  assert.match(el('availability').textContent, /unavailable/);
  assert.equal(el('key').hidden, true);
  assert.equal(el('consent').disabled, true);
  assert.equal(el('start').disabled, true);
  assert.equal(pending.length, 0);
});

test('an unavailable target list leaves start disabled', async () => {
  const { el } = await ready({ targets: [] });
  assert.match(el('availability').textContent, /No approved targets/);
  assert.equal(el('key').hidden, true);
  assert.equal(el('consent').disabled, true);
  assert.equal(el('target').disabled, true);
  assert.equal(el('start').disabled, true);
});

for (const [label, redirect, protocol, visible] of [
  ['HTTPS AS', 'https://as.example/interact/synthetic', 'https:', true],
  ['local development AS', 'http://127.0.0.1:18083/interact/synthetic', 'http:', true],
  ['remote HTTP AS', 'http://as.example/interact/synthetic', 'http:', false],
  ['HTTP downgrade', 'http://127.0.0.1:18083/interact/synthetic', 'https:', false],
  ['script URL', 'javascript:alert(1)', 'https:', false],
]) {
  test(`pending consent offers a manual link only for ${label}: ${visible}`, async () => {
    const { el, take, timers, pending } = await loadApp({ protocol });
    take('/api/lifecycle/status').resolve(response(200, state('pending', { redirect })));
    await flush();
    assert.equal(el('redirect').hidden, !visible);
    if (visible) assert.equal(el('redirect').href, redirect);
    assert.equal(el('start').disabled, true);
    assert.equal(pending.length, 0, 'the UI never requests the owner page or submits consent');
    assert.equal(timers.length, 1);
    assert.equal(timers[0].delay, 1000);
  });
}

test('identical polls keep the same rows while new links, checks and decisions still arrive', async () => {
  const { el, take, timers, blobs } = await loadApp();
  const first = 'https://as.example/interact/one';
  const second = 'https://as.example/interact/two';
  const poll = async (status, redirect, report = sampleReport) => {
    const started = timers.shift()?.callback();
    take('/api/lifecycle/status').resolve(response(200, state(status, { redirect, report: structuredClone(report) })));
    await started;
    await flush();
    assert.equal(timers.length, status === 'complete' ? 0 : 1);
    assert.equal(el('download').disabled, false);
  };
  await poll('pending', first);
  const original = el('report').children[0];
  assert.ok(original);
  assert.equal(el('redirect').href, first);
  await poll('pending', first);
  assert.equal(el('report').children[0], original);
  await poll('pending', second);
  assert.equal(el('redirect').href, second);
  assert.equal(el('report').children[0], original);
  await poll('running', second);
  assert.equal(el('redirect').hidden, true);
  assert.equal(el('redirect').href, '');
  assert.match(el('status').textContent, /Scenario: running/);
  const updated = { ...sampleReport, checks: [{ ...sampleReport.checks[0], status: 'fail' }] };
  await poll('running', null, updated);
  const changed = el('report').children[0];
  assert.notEqual(changed, original);
  assert.equal(changed.dataset.status, 'fail');
  await poll('running', null, updated);
  assert.equal(el('report').children[0], changed);
  const completed = { ...updated, target_id: 7 };
  await poll('complete', null, completed);
  assert.equal(el('report-target').textContent, 'Unknown target 7');
  assert.match(el('status').textContent, /Scenario: complete/);
  assert.equal(el('start').disabled, false);
  await el('download').emit('click');
  assert.deepEqual(JSON.parse(await blobs[0].text()), completed);
});

test('checks render as text and download contains only the report, not the redirect', async () => {
  const { el, take, blobs, created, timers, revoked } = await loadApp();
  take('/api/lifecycle/status').resolve(response(200, state('pending', { redirect: 'https://as.example/interact/private-handle' })));
  await flush();
  // The detail, markup included, is the text of one node: never parsed.
  const row = el('report').children[0];
  assert.equal(row.dataset.status, 'pass');
  assert.ok(row.children.some(child => child.textContent === sampleReport.checks[0].detail));
  await el('download').emit('click');
  assert.equal(blobs.length, 1);
  assert.equal(blobs[0].type, 'application/json');
  assert.deepEqual(JSON.parse(await blobs[0].text()), sampleReport);
  const link = created.find(item => item.download === 'gnap-lifecycle-report.json');
  assert.equal(link.clicks, 1);
  assert.equal(link.href, 'blob:synthetic-report');
  timers.find(timer => timer.delay === 1000 && timer !== timers[0]).callback();
  assert.deepEqual(revoked, ['blob:synthetic-report']);
});

test('a terminal result retains failed checks and does not advertise certification', async () => {
  const { el, take, timers } = await loadApp();
  take('/api/lifecycle/status').resolve(response(200, state('complete', { report: { ...sampleReport, checks: [{ id: 'negative-control', status: 'fail', detail: 'Synthetic failure' }] } })));
  await flush();
  assert.match(el('status').textContent, /completed scenario can still contain failed checks/);
  const row = el('report').children[0];
  assert.equal(row.dataset.status, 'fail');
  assert.ok(row.children.some(child => child.textContent === 'Failed'));
  assert.equal(el('start').disabled, false);
  assert.equal(el('download').disabled, false);
  assert.equal(el('redirect').hidden, true);
  assert.equal(timers.length, 0);
});

for (const settlement of ['response', 'late JSON', 'HTTP error', 'timeout']) {
  test(`a stale status ${settlement} cannot replace a newly started scenario`, async () => {
    const { el, take, timers } = await loadApp();
    const oldRequest = take('/api/lifecycle/status');
    let body;
    if (settlement === 'late JSON') {
      body = deferred(); oldRequest.resolve({ ok: true, status: 200, json: () => body.promise });
      await flush();
    }
    el('consent').checked = true;
    const start = el('start').emit('click');
    take('/api/lifecycle/start').resolve(response(202));
    await start;
    const oldState = state('complete', { redirect: 'https://as.example/interact/old' });
    if (settlement === 'response') oldRequest.resolve(response(200, oldState));
    if (settlement === 'late JSON') body.resolve(oldState);
    if (settlement === 'HTTP error') oldRequest.resolve(response(503));
    if (settlement === 'timeout') oldRequest.reject(Object.assign(new Error('old timeout'), { name: 'TimeoutError' }));
    await flush();
    assert.equal(el('report').children.length, 0);
    assert.equal(el('download').disabled, true);
    assert.equal(el('redirect').hidden, true);
    assert.equal(el('start').disabled, true);
    assert.equal(el('status').textContent, 'Checking the new run…');
    assert.equal(el('report-target').textContent, '');
    const next = timers.find(timer => timer.delay === 0);
    assert.ok(next, 'the new scenario must be polled after the old request settles');
    const refreshed = next.callback();
    take('/api/lifecycle/status').resolve(response(200, state('denied')));
    await refreshed;
    assert.match(el('status').textContent, /^Scenario: denied\./);
    assert.match(el('report-target').textContent, /^Target 2 .*Test AS/);
    assert.equal(el('download').disabled, false);
  });
}

test('a refused start keeps any earlier report and redirect cleared', async () => {
  const { el, take } = await loadApp();
  take('/api/lifecycle/status').resolve(response(200, state('complete')));
  await flush();
  el('consent').checked = true;
  const start = el('start').emit('click');
  take('/api/lifecycle/start').resolve(response(429));
  await start;
  assert.match(el('status').textContent, /^Start refused \(HTTP 429\)/);
  assert.equal(el('report-target').textContent, '');
  assert.equal(el('start').disabled, false);
  assert.equal(el('report').children.length, 0);
  assert.equal(el('download').disabled, true);
  assert.equal(el('redirect').hidden, true);
});

test('an earlier completed report cannot enable a run with no targets', async () => {
  const { el, take } = await loadApp({ targets: [] });
  take('/api/lifecycle/status').resolve(response(200, state('complete')));
  await flush();
  assert.equal(el('report-target').textContent, 'Unknown target 2');
  assert.equal(el('download').disabled, false);
  assert.equal(el('start').disabled, true);
});

test('unreadable lifecycle status does not echo the parser or allow a download', async () => {
  const { el, take } = await loadApp();
  take('/api/lifecycle/status').resolve({
    status: 200, ok: true, json: async () => { throw new SyntaxError('unexpected synthetic-response'); },
  });
  await flush();
  assert.match(el('status').textContent, /no usable report/);
  assert.doesNotMatch(el('status').textContent, /synthetic-response/);
  assert.equal(el('download').disabled, true);
});

test('only an initial absence of a session silently enables a new run', async () => {
  const { el, take } = await loadApp();
  assert.equal(el('start').disabled, true);
  take('/api/lifecycle/status').resolve(response(404));
  await flush();
  assert.equal(el('status').textContent, '');
  assert.equal(el('start').disabled, false);
  el('consent').checked = true;
  const start = el('start').emit('click');
  take('/api/lifecycle/start').resolve(response(202));
  await flush();
  take('/api/lifecycle/status').resolve(response(404));
  await start;
  assert.match(el('status').textContent, /session.*Reload/);
  assert.equal(el('start').disabled, true);
});

for (const [label, settle, message] of [
  ['lost cookie', req => req.resolve(response(404)), /session/],
  ['unavailable service', req => req.resolve(response(503)), /HTTP 503/],
  ['no report', req => req.resolve(response(200, {})), /no usable report/],
  ['missing checks', req => req.resolve(response(200, state('complete', { report: { target_id: 2 } }))), /no usable report/],
  ...[undefined, null, '2', 'unexpected-value', -1, 0.5, Number.MAX_SAFE_INTEGER + 1].map(target_id => [
    `invalid target id ${target_id}`,
    req => req.resolve(response(200, state('complete', { report: { checks: [], target_id } }))), /no usable report/,
  ]),
  ['unknown status', req => req.resolve(response(200, state('unexpected-value'))), /no usable report/],
  ['broken JSON', req => req.resolve({ status: 200, ok: true, json: async () => { throw new SyntaxError('unexpected-value'); } }), /no usable report/],
  ['timeout', req => req.reject(Object.assign(new Error('unexpected-value'), { name: 'TimeoutError' })), /timed out/],
  ['connection error', req => req.reject(new Error('unexpected-value')), /unavailable/],
]) {
  test(`a lost status clears the previous link and report after a pending run (${label})`, async () => {
    const { el, take, timers, blobs } = await loadApp();
    const redirect = 'https://as.example/interact/pending';
    take('/api/lifecycle/status').resolve(response(200, state('pending', { redirect })));
    await flush();
    assert.equal(el('redirect').hidden, false);
    assert.equal(el('redirect').href, redirect);
    assert.match(el('report-target').textContent, /Test AS/);
    assert.equal(el('report').children.length, 1);
    assert.equal(el('download').disabled, false);
    const refresh = timers.shift().callback();
    settle(take('/api/lifecycle/status'));
    await refresh;
    assert.equal(el('redirect').hidden, true);
    assert.equal(el('redirect').href, '');
    assert.equal(el('download').disabled, true);
    assert.equal(el('report').children.length, 0);
    assert.equal(el('report-target').textContent, '');
    assert.equal(el('start').disabled, true);
    assert.match(el('status').textContent, message);
    assert.match(el('status').textContent, /Reload/);
    assert.doesNotMatch(el('status').textContent, /unexpected-value/);
    await el('download').emit('click');
    assert.equal(blobs.length, 0);
    assert.equal(timers.length, 0);
  });
}

test('a lost start response asks for a status check and prevents a blind retry', async () => {
  const { el, take } = await loadApp();
  take('/api/lifecycle/status').resolve(response(200, state('denied')));
  await flush();
  el('consent').checked = true;
  const start = el('start').emit('click');
  assert.equal(el('status').textContent, 'Starting the run…');
  take('/api/lifecycle/start').reject(new Error('unexpected-value'));
  await start;
  assert.match(el('status').textContent, /start.*Reload/);
  assert.doesNotMatch(el('status').textContent, /unexpected-value/);
  assert.equal(el('start').disabled, true);
  assert.equal(el('download').disabled, true);
  assert.equal(el('report').children.length, 0);
});

test('a late initial status cannot cancel a refused start or trigger another poll', async () => {
  const { el, take, timers } = await loadApp();
  const old = take('/api/lifecycle/status');
  el('consent').checked = true;
  const start = el('start').emit('click');
  take('/api/lifecycle/start').resolve(response(429));
  await start;
  old.resolve(response(404));
  await flush();
  assert.match(el('status').textContent, /^Start refused \(HTTP 429\)/);
  assert.equal(timers.length, 0);
});
