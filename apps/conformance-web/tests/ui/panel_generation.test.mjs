// Behavioral regression for the shared result panel of the workbench UI.
//
// This is NOT a browser rendering test. It loads the real static/index.html
// and static/app.js into a deliberately strict, minimal DOM double: any DOM
// property or method that app.js touches but this double does not implement
// throws, so drift between the stub and the real page fails loudly instead of
// passing vacuously. No npm dependency; run with `node --test`.
//
// Protected behavior: a response that arrives after the panel was cleared
// (Clear button, message-type change) must not be rendered, must not
// overwrite the summary and must not re-enable Download. Nothing here claims
// that the network request is cancelled; only that a stale response is not
// displayed. Synthetic data only.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

const html = readFileSync(new URL('../../static/index.html', import.meta.url), 'utf8');
// The page loads the suite's shared helpers first, as its script tags do.
const script = [
  readFileSync(new URL('../../../ui/gnap.js', import.meta.url), 'utf8'),
  readFileSync(new URL('../../static/app.js', import.meta.url), 'utf8'),
].join('\n');

const WRITABLE = new Set(['value', 'checked', 'hidden', 'disabled', 'textContent', 'href', 'rel', 'download', 'className', 'title', 'ariaHidden', 'ariaPressed']);

function element(tagName, id, attrs = '') {
  const state = {
    tagName, id,
    value: '', checked: false,
    hidden: /\bhidden\b/.test(attrs),
    disabled: /\bdisabled\b/.test(attrs),
    textContent: '', href: '', rel: '', download: '', className: '', title: '', ariaHidden: null,
    ariaPressed: (/aria-pressed="(true|false)"/.exec(attrs) || [])[1] ?? null,
    dataset: {}, children: [], listeners: new Map(), clicks: 0,
    selectedIndex: -1,
  };
  const label = () => (id ? `#${id}` : `<${tagName}>`);
  const isSelect = state.tagName === 'select';
  // A single, non-multiple select with no selected option selects its first
  // option when options are inserted (HTML "selectedness setting algorithm").
  const resetSelection = () => { if (isSelect && state.selectedIndex === -1 && state.children.length) state.selectedIndex = 0; };
  const api = {
    get id() { return state.id; },
    validity: tagName === 'input' ? { badInput: false } : undefined,
    get tagName() { return state.tagName.toUpperCase(); },
    get dataset() { return state.dataset; },
    get children() { return state.children; },
    get value() {
      if (!isSelect) return state.value;
      return state.selectedIndex === -1 ? '' : state.children[state.selectedIndex].value;
    },
    set value(v) {
      if (!isSelect) { state.value = String(v); return; }
      // Unknown value: no option selected, value reads back as ''.
      state.selectedIndex = state.children.findIndex(o => o.value === String(v));
    },
    get selectedOptions() {
      if (!isSelect) throw new Error(`stub: selectedOptions on ${label()}`);
      return state.selectedIndex === -1 ? [] : [state.children[state.selectedIndex]];
    },
    append(...nodes) { state.children.push(...nodes); resetSelection(); },
    replaceChildren(...nodes) { state.children = [...nodes]; state.selectedIndex = -1; resetSelection(); },
    addEventListener(type, fn) {
      if (!state.listeners.has(type)) state.listeners.set(type, []);
      state.listeners.get(type).push(fn);
    },
    click() { state.clicks += 1; },
    // Test-only helper (not a DOM API): run the registered handlers and return
    // their promise so a test can observe the in-flight request.
    async emit(type) {
      const handlers = state.listeners.get(type) || [];
      assert.ok(handlers.length, `no ${type} handler registered on ${label()}`);
      return Promise.all(handlers.map(fn => fn({ type })));
    },
  };
  return new Proxy(api, {
    get(target, prop) {
      if (typeof prop === 'symbol' || prop === 'then') return undefined;
      if (prop in target) return target[prop];
      if (WRITABLE.has(prop)) return state[prop];
      throw new Error(`stub: unsupported property "${String(prop)}" read on ${label()}`);
    },
    set(target, prop, v) {
      if (prop === 'value') { target.value = v; return true; }
      if (WRITABLE.has(prop)) { state[prop] = v; return true; }
      throw new Error(`stub: unsupported property "${String(prop)}" written on ${label()}`);
    },
  });
}

function buildDocument() {
  const byId = new Map();
  for (const m of html.matchAll(/<(\w+)([^>]*?)\sid="([^"]+)"([^>]*)>/g)) {
    const [, tag, before, id, after] = m;
    assert.ok(!byId.has(id), `duplicate id="${id}" in index.html`);
    byId.set(id, element(tag, id, `${before} ${after}`));
  }
  for (const m of html.matchAll(/<select id="([^"]+)"[^>]*>(.*?)<\/select>/gs)) {
    const select = byId.get(m[1]);
    for (const o of m[2].matchAll(/<option(?: value="([^"]*)")?>([^<]*)<\/option>/g)) {
      const option = element('option', '');
      option.value = o[1] ?? o[2];
      option.textContent = o[2];
      select.append(option);
    }
  }
  for (const m of html.matchAll(/<textarea id="([^"]+)"[^>]*>([^<]*)<\/textarea>/g)) byId.get(m[1]).value = m[2];
  const doc = {
    body: {}, activeElement: null,
    getElementById(id) {
      if (!byId.has(id)) throw new Error(`stub: index.html has no id="${id}" but app.js asked for it`);
      return byId.get(id);
    },
    createElement(tag) { return element(tag, ''); },
  };
  return new Proxy(doc, {
    get(target, prop) {
      if (typeof prop === 'symbol' || prop === 'then') return undefined;
      if (prop in target) return target[prop];
      throw new Error(`stub: unsupported document.${String(prop)} read`);
    },
    set(_target, prop) { throw new Error(`stub: unsupported document.${String(prop)} write`); },
  });
}

const report = {
  checks: [{ id: 'message-shape', status: 'pass', detail: 'synthetic', reference: 'https://www.rfc-editor.org/rfc/rfc9635.html#section-2', remediation: null }],
  observation: { source: 'import', harness_version: '0.0.0-test', revision: 'unknown', observed_at_unix_seconds_utc: 0 },
};
const probeReport = {
  ...report, observation: { ...report.observation, source: 'live' },
  target_id: 0, role: 'as', operation: 'rejection',
};
const liveSource = 'live · v0.0.0-test · unknown · 1970-01-01T00:00:00.000Z. No overall conformance verdict.';
const response = (status, body) => ({ ok: status >= 200 && status < 300, status, json: async () => body });
const flush = () => new Promise(resolve => setImmediate(resolve));
const deferred = () => { let resolve, reject; const promise = new Promise((res, rej) => { resolve = res; reject = rej; }); return { promise, resolve, reject }; };

async function loadApp(targets = null) {
  const document = buildDocument();
  const pending = [];
  const fetch = (url, options) => {
    if (url === '/api/targets') return targets || Promise.resolve(response(200, [{ id: 0, role: 'as', url: 'https://as.example/gnap' }]));
    return new Promise((resolve, reject) => pending.push({ url, options, resolve, reject }));
  };
  // app.js declares only top-level const/let/function; evaluating it inside a
  // Function body keeps every load isolated. globalThis is not mutated.
  new Function('document', 'fetch', script)(document, fetch);
  await flush(); // let loadTargets() settle
  const el = id => document.getElementById(id);
  if (!targets) {
    assert.equal(el('probe').disabled, false, 'targets loaded');
    assert.equal(el('target').value, '0', 'first loaded target is selected');
  }
  const take = expectedUrl => {
    const request = pending.shift();
    assert.ok(request, `no in-flight request to ${expectedUrl}`);
    assert.equal(request.url, expectedUrl);
    return request;
  };
  return { el, take, pending };
}

function assertPanelCleared(el, button) {
  assert.equal(el('report').children.length, 0, 'stale report must not be rendered');
  for (const id of ['summary', 'analysis-feedback', 'probe-feedback', 'source']) {
    assert.equal(el(id).textContent, '', id + ' must not contain a stale result');
  }
  assert.equal(el('download').disabled, true, 'Download must stay disabled');
  assert.equal(el(button).disabled, false, `${button} button must be re-enabled`);
}

// One button = one handler under test. The probe needs single-use consent.
const BUTTONS = {
  analyze: { url: '/api/analyze', start: el => el('analyze').emit('click') },
  probe: { url: '/api/probe', start: el => { el('consent').checked = true; return el('probe').emit('click'); } },
};

for (const [field, group, kind, property, firstValue, edited] of [
  ['body', null, 'continue_request', 'body', '{"client":"example"}', '{}'],
  ['headers', null, 'continue_request', 'headers', [['Content-Type', 'application/json']], []],
  ['digest', 'digest-context', 'continue_request', 'content_digest', 'first', 'second'],
  ['rs-context', 'context-section', 'introspection_response', 'rs_context',
    { token_binding: 'bound' }, { token_binding: 'bearer' }],
  ['queried-endpoint', 'discovery-context', 'as_discovery', 'queried_endpoint',
    'https://as.example/gnap', 'https://other.example/gnap'],
  ['http-status', 'discovery-context', 'as_discovery', 'http_status', 200, 400],
]) {
  test(`editing ${field} clears a completed inspection and discards a late one`, async () => {
    const { el, take, pending } = await loadApp();
    const input = value => typeof value === 'string' ? value : JSON.stringify(value);
    el('kind').value = kind;
    await el('kind').emit('change');
    if (group) assert.equal(el(group).hidden, false);
    assert.equal(el(field).disabled, false);
    el(field).value = input(firstValue);
    const first = BUTTONS.analyze.start(el);
    const sent = take('/api/analyze');
    assert.deepEqual(JSON.parse(sent.options.body)[property], firstValue);
    sent.resolve(response(200, report));
    await first;
    assert.equal(el('download').disabled, false);
    el(field).value = input(edited);
    await el(field).emit('input');
    assertPanelCleared(el, 'analyze');
    const next = BUTTONS.analyze.start(el);
    const request = take('/api/analyze');
    assert.deepEqual(JSON.parse(request.options.body)[property], edited);
    el(field).value = input(firstValue);
    await el(field).emit('input');
    assert.equal(el('analyze').disabled, true);
    request.resolve(response(200, report));
    await next;
    assertPanelCleared(el, 'analyze');
    assert.equal(pending.length, 0);
  });
}

test('a malformed discovery status is not a deliberately omitted status', async () => {
  const { el, take, pending } = await loadApp();
  await el('discovery-fixture').emit('click');
  assert.equal(el('kind').value, 'as_discovery');
  const status = el('http-status');
  for (const [value, badInput] of [['', true], ['99', false], ['600', false], ['200.5', false]]) {
    status.value = value;
    status.validity.badInput = badInput;
    await status.emit('input');
    const attempt = BUTTONS.analyze.start(el);
    assert.equal(pending.length, 0, 'an invalid status must stop before transport');
    await attempt;
    assert.match(el('analysis-feedback').textContent, /integer from 100 to 599/);
    assert.equal(el('download').disabled, true);
  }
  for (const value of ['', '100', '599']) {
    status.value = value;
    status.validity.badInput = false;
    await status.emit('input');
    const attempt = BUTTONS.analyze.start(el);
    const sent = take('/api/analyze');
    assert.equal(JSON.parse(sent.options.body).http_status, value === '' ? null : Number(value));
    sent.resolve(response(200, report));
    await attempt;
    assert.equal(el('download').disabled, false);
  }
});

test('editing a capture preserves a probe in flight and its result', async () => {
  const { el, take } = await loadApp();
  const run = BUTTONS.probe.start(el);
  const request = take('/api/probe');
  await el('body').emit('input');
  request.resolve(response(200, probeReport));
  await run;
  const source = el('source').textContent;
  assert.ok(source.includes(liveSource));
  await el('headers').emit('input');
  assert.equal(el('source').textContent, source);
  assert.equal(el('download').disabled, false);
});

// How the panel gets cleared while the request is in flight.
const INTERRUPTIONS = {
  'Clear button': async el => { await el('clear').emit('click'); },
  'message-type change': async el => { el('kind').value = 'grant_response'; await el('kind').emit('change'); },
};

// How the late request settles after the interruption. `late json` resolves
// fetch() first, then interrupts while response.json() is still pending: a
// guard placed only before the second await would miss it.
const SETTLEMENTS = {
  'HTTP 200 report': { settle: (request, result) => request.resolve(response(200, result)) },
  'HTTP 400': { settle: request => request.resolve(response(400, null)) },
  'TimeoutError': { settle: request => request.reject(Object.assign(new Error('timed out'), { name: 'TimeoutError' })) },
  'late json': {
    prepare: request => { const body = deferred(); request.resolve({ ok: true, status: 200, json: () => body.promise }); return body; },
    settle: (body, result) => body.resolve(result),
  },
};

for (const [button, { url, start }] of Object.entries(BUTTONS)) {
  for (const [interruption, interrupt] of Object.entries(INTERRUPTIONS)) {
    for (const [settlement, { prepare, settle }] of Object.entries(SETTLEMENTS)) {
      test(`${button}: ${interruption} during an in-flight request, then ${settlement}, is not displayed`, async () => {
        const { el, take } = await loadApp();
        const inFlight = start(el);
        let handle = take(url);
        if (prepare) { handle = prepare(handle); await flush(); }
        await interrupt(el);
        settle(handle, button === 'probe' ? probeReport : report);
        await inFlight;
        assertPanelCleared(el, button);
        if (button === 'probe') assert.equal(el('consent').checked, false, 'consent is single-use');
        if (interruption === 'message-type change') assert.equal(el('kind').value, 'grant_response');
      });
    }
  }
}

test('an uninterrupted analysis and probe still render normally', async () => {
  const { el, take } = await loadApp();
  let inFlight = el('analyze').emit('click');
  take('/api/analyze').resolve(response(200, report));
  await inFlight;
  assert.equal(el('report').children.length, 1);
  assert.match(el('summary').textContent, /^Message inspection · 1 check\. 1 passed, 0 failed, 0 not tested\./);
  assert.equal(el('analysis-feedback').textContent, el('summary').textContent);
  assert.match(el('source').textContent, /0\.0\.0-test/);
  assert.equal(el('download').disabled, false);

  el('consent').checked = true;
  inFlight = el('probe').emit('click');
  take('/api/probe').resolve(response(200, probeReport));
  await inFlight;
  assert.equal(el('report').children.length, 1, 'a new run replaces the previous report');
  assert.equal(el('download').disabled, false);
  assert.equal(el('consent').checked, false);
  assert.equal(el('analysis-feedback').textContent, '');
  assert.match(el('probe-feedback').textContent, /^Endpoint probe · 1 check\./);
});

const resources = [
  { id: 0, role: 'rs', url: 'https://alpha.example/resource/folder' },
  { id: 1, role: 'rs', url: 'https://beta.example/<b>folder</b>' },
];

for (const timing of ['before', 'after']) {
  test(`the probe names the original RS when the selection changes ${timing} delivery`, async () => {
    const { el, take } = await loadApp(Promise.resolve(response(200, resources)));
    const run = BUTTONS.probe.start(el);
    const first = take('/api/probe');
    assert.deepEqual(JSON.parse(first.options.body), { target_id: 0, consent: true, operation: 'rejection' });
    const move = () => { el('target').value = '1'; el('operation').value = 'as_discovery'; };
    if (timing === 'before') move();
    first.resolve(response(200, { ...probeReport, role: 'rs' }));
    await run;
    if (timing === 'after') move();
    assert.equal(el('target').value, '1');
    assert.equal(el('operation').value, 'as_discovery');
    assert.equal(el('source').textContent, `Target 0 · RS · Rejection · ${resources[0].url} · ${liveSource}`);
    assert.equal(el('download').disabled, false);
    assert.equal(el('consent').checked, false);

    el('operation').value = 'rejection';
    const next = BUTTONS.probe.start(el);
    assert.equal(el('source').textContent, '');
    const second = take('/api/probe');
    assert.deepEqual(JSON.parse(second.options.body), { target_id: 1, consent: true, operation: 'rejection' });
    second.resolve(response(200, { ...probeReport, role: 'rs', target_id: 1 }));
    await next;
    assert.equal(el('source').textContent, `Target 1 · RS · Rejection · ${resources[1].url} · ${liveSource}`);
    assert.equal(el('source').children.length, 0);
    await el('clear').emit('click');
    assertPanelCleared(el, 'probe');
  });
}

test('discovery identifies the AS and the sent operation without changing import provenance', async () => {
  const { el, take } = await loadApp();
  el('operation').value = 'as_discovery';
  const run = BUTTONS.probe.start(el);
  const request = take('/api/probe');
  assert.equal(JSON.parse(request.options.body).operation, 'as_discovery');
  el('operation').value = 'rejection';
  request.resolve(response(200, { ...probeReport, operation: 'as_discovery' }));
  await run;
  assert.equal(el('source').textContent, 'Target 0 · AS · AS discovery (OPTIONS) · https://as.example/gnap · ' + liveSource);
  const analysis = BUTTONS.analyze.start(el);
  take('/api/analyze').resolve(response(200, report));
  await analysis;
  assert.equal(el('source').textContent, liveSource.replace('live', 'import'));
});

for (const [description, changed] of [
  ['another listed target', { target_id: 1 }],
  ['an unknown target', { target_id: 9 }],
  ['a string ID', { target_id: '0' }],
  ['a missing ID', { target_id: undefined }],
  ['a different role', { role: 'as' }],
  ['a missing role', { role: undefined }],
  ['a different operation', { operation: 'as_discovery' }],
  ['a missing operation', { operation: undefined }],
  ['an import', { observation: report.observation }],
  ['a missing observation', { observation: undefined }],
  ['invalid checks', { checks: null }],
]) {
  test(`a probe report with ${description} leaves no target or downloadable result`, async () => {
    const { el, take } = await loadApp(Promise.resolve(response(200, resources)));
    const run = BUTTONS.probe.start(el);
    const request = take('/api/probe');
    el('target').value = '1';
    request.resolve(response(200, { ...probeReport, role: 'rs', ...changed }));
    await run;
    assert.match(el('probe-feedback').textContent, /no usable report/);
    assert.equal(el('source').textContent, '');
    assert.equal(el('report').children.length, 0);
    assert.equal(el('tally').children.length, 0);
    assert.equal(el('download').disabled, true);
    assert.equal(el('consent').checked, false);
    assert.equal(el('probe').disabled, false);
  });
}

for (const [description, targets] of [
  ['a non-list reply', {}],
  ['a duplicate ID', [resources[0], { ...resources[1], id: 0 }]],
  ['a string ID', [{ ...resources[0], id: '0' }]],
  ['a negative ID', [{ ...resources[0], id: -1 }]],
  ['an unsafe ID', [{ ...resources[0], id: Number.MAX_SAFE_INTEGER + 1 }]],
  ['an inherited role', [{ ...resources[0], role: 'constructor' }]],
  ['a non-string role', [{ ...resources[0], role: ['rs'] }]],
  ['an empty address', [{ ...resources[0], url: ' ' }]],
  ['a missing address', [{ ...resources[0], url: undefined }]],
]) {
  test(`the probe leaves targets unavailable with ${description}`, async () => {
    const { el, pending } = await loadApp(Promise.resolve(response(200, targets)));
    assert.match(el('target-info').textContent, /unavailable/);
    assert.equal(el('target').disabled, true);
    assert.equal(el('probe').disabled, true);
    await BUTTONS.probe.start(el);
    assert.equal(pending.length, 0);
    assert.equal(el('analyze').disabled, false);
  });
}

test('a missing selection cannot send a probe to target zero or start discovery at an RS', async () => {
  const { el, pending } = await loadApp(Promise.resolve(response(200, resources)));
  for (const [id, operation, reason] of [
    ['absent', 'rejection', /target/],
    ['0', 'absent', /operation/],
    ['0', 'as_discovery', /authorization server/],
  ]) {
    el('target').value = id;
    el('operation').value = operation;
    const run = BUTTONS.probe.start(el);
    assert.equal(pending.length, 0);
    await run;
    assert.match(el('probe-feedback').textContent, reason);
  }
});

test('a rejected request after a completed one keeps the panel consistent', async () => {
  const { el, take } = await loadApp();
  let inFlight = el('analyze').emit('click');
  take('/api/analyze').resolve(response(200, report));
  await inFlight;
  inFlight = el('analyze').emit('click');
  take('/api/analyze').resolve(response(400, null));
  await inFlight;
  assert.equal(el('report').children.length, 0);
  assert.match(el('summary').textContent, /^Import rejected \(HTTP 400\)/);
  assert.equal(el('analysis-feedback').textContent, el('summary').textContent);
  assert.equal(el('download').disabled, true);
});

test('an unavailable inspector does not blame a valid JSON message', async () => {
  const { el, take } = await loadApp();
  el('body').value = '{}';
  for (const [status, advice] of [
    [400, 'Check JSON, field and size limits.'],
    [408, 'Try again later.'],
    [413, 'Reduce the size of your message and headers.'],
    [429, 'Try again later.'],
    [500, 'Try again later.'],
    [503, 'Try again later.'],
    [403, 'Check access to this workbench.'],
  ]) {
    const run = BUTTONS.analyze.start(el);
    const sent = take('/api/analyze');
    assert.equal(JSON.parse(sent.options.body).body, '{}');
    sent.resolve(response(status, {error: 'private value'}));
    await run;
    const message = el('analysis-feedback').textContent;
    assert.ok(message.endsWith(`(HTTP ${status}). ${advice}`), message);
    assert.ok(!message.includes('private value'));
    assert.equal(el('summary').textContent, message);
    assert.equal(el('download').disabled, true);
    assert.equal(el('analyze').disabled, false);
  }
});

test('the stub select follows DOM value semantics', async () => {
  const { el } = await loadApp();
  assert.equal(el('kind').value, 'continue_request');
  el('kind').value = 'not-an-option';
  assert.equal(el('kind').value, '');
  assert.deepEqual(el('kind').selectedOptions, []);
  el('kind').value = 'as_discovery';
  assert.equal(el('kind').selectedOptions[0].value, 'as_discovery');
});

test('RS discovery shows the URL limit and restores its context help after a profile change', async () => {
  const { el } = await loadApp();
  const select = async kind => {
    el('kind').value = kind;
    assert.equal(el('kind').value, kind);
    await el('kind').emit('change');
    return el('context-help').textContent;
  };
  const help = await select('rs_discovery');
  assert.equal(el('context-section').hidden, false);
  assert.match(help, /1 to 4,096 UTF-8 bytes per URL/);
  assert.match(help, /discovery_url/);
  const example = help.match(/\{[^}]+\}/)?.[0];
  assert.ok(example, 'expected a context JSON example');
  assert.deepEqual(JSON.parse(example), { grant_request_endpoint: 'https://as.example/gnap' });
  el('rs-context').value = example;

  const errorHelp = await select('rs_error_response');
  assert.match(errorHelp, /integer from 100 through 599 for http_status/);
  assert.ok(errorHelp.includes('{"http_status":400}'), errorHelp);
  assert.doesNotMatch(errorHelp, /UTF-8|discovery_url/);
  assert.equal(el('rs-context').value, '');
  assert.equal(await select('as_discovery'), '');
  assert.equal(el('context-section').hidden, true);
  assert.equal(await select('rs_discovery'), help);
  assert.equal(el('context-section').hidden, false);
});

test('discovery and token-pair fixtures keep their controls and request contexts separate', async () => {
  const { el, take } = await loadApp();
  await el('discovery-fixture').emit('click');
  assert.equal(el('kind').value, 'as_discovery');
  assert.equal(el('discovery-context').hidden, false);
  assert.equal(el('digest-context').hidden, true);
  assert.equal(el('headers').disabled, false);
  let inFlight = el('analyze').emit('click');
  let request = take('/api/analyze');
  const discovery = JSON.parse(request.options.body);
  assert.equal(discovery.queried_endpoint, 'https://test-as.example/gnap');
  assert.equal(discovery.http_status, 200);
  assert.deepEqual(discovery.headers, [['Content-Type', 'application/json']]);
  assert.equal(discovery.content_digest, null);
  assert.equal(Object.hasOwn(discovery, 'rs_context'), false);
  request.resolve(response(200, report));
  await inFlight;

  await el('token-fixture').emit('click');
  assert.equal(el('kind').value, 'token_exchange');
  assert.match(el('kind-help').textContent, /workbench server compares/);
  assertPanelCleared(el, 'analyze');
  assert.equal(el('discovery-context').hidden, true);
  assert.equal(el('context-section').hidden, true);
  assert.equal(el('digest-context').hidden, true);
  for (const id of ['headers', 'digest']) {
    assert.equal(el(id).disabled, true);
    assert.equal(el(id).value, '');
  }
  // Disabled or hidden controls do not belong to the pair's envelope, even
  // when they retain unrelated values. These values must not be parsed.
  for (const id of ['headers', 'digest', 'rs-context', 'queried-endpoint', 'http-status']) el(id).value = 'stale';
  inFlight = el('analyze').emit('click');
  request = take('/api/analyze');
  const pair = JSON.parse(request.options.body);
  assert.deepEqual(Object.keys(pair).sort(), ['body', 'content_digest', 'headers', 'kind']);
  assert.equal(pair.kind, 'token_exchange');
  assert.equal(pair.headers, null);
  assert.equal(pair.content_digest, null);
  assert.deepEqual(JSON.parse(pair.body).response.access_token.map(token => token.label), ['reports']);
  request.resolve(response(200, report));
  await inFlight;

  await el('fixture').emit('click');
  assert.equal(el('kind').value, 'continue_request');
  assert.equal(el('digest-context').hidden, false);
  assert.equal(el('discovery-context').hidden, true);
  assert.equal(el('headers').disabled, false);
  assert.equal(el('digest').disabled, false);
  el('consent').checked = true;
  await el('clear').emit('click');
  for (const id of ['body', 'headers', 'digest', 'rs-context', 'queried-endpoint', 'http-status']) assert.equal(el(id).value, '');
  assert.equal(el('consent').checked, false);
  assertPanelCleared(el, 'analyze');
});

test('the status filter shows one status, says when none matches, and resets with the report', async () => {
  const { el, take } = await loadApp();
  const inFlight = el('analyze').emit('click');
  take('/api/analyze').resolve(response(200, report));
  await inFlight;
  assert.equal(el('filters').hidden, false);
  assert.equal(el('filter-all').ariaPressed, 'true');
  await el('filter-fail').emit('click');
  assert.equal(el('filter-fail').ariaPressed, 'true');
  assert.equal(el('filter-all').ariaPressed, 'false');
  assert.equal(el('report').children[0].hidden, true, 'the passing check is hidden');
  assert.equal(el('filter-empty').hidden, false, 'no failed check: the page says so');
  await el('filter-pass').emit('click');
  assert.equal(el('report').children[0].hidden, false);
  assert.equal(el('filter-empty').hidden, true);
  await el('clear').emit('click');
  assert.equal(el('filters').hidden, true);
  assert.equal(el('filter-all').ariaPressed, 'true');
  assert.equal(el('filter-empty').hidden, true);
});

test('the inspector counts zero or several checks and gives one next step', async () => {
  const { el, take } = await loadApp();
  const failed = { ...report.checks[0], status: 'fail', remediation: 'Remove client.' };
  const skipped = { ...report.checks[0], status: 'not_tested' };
  for (const [checks, expected] of [
    [[], 'No checks returned. Check the input and try again.'],
    [[failed], '1 check. 0 passed, 1 failed, 0 not tested. Remove client.'],
    [[skipped, failed, ...report.checks], '3 checks. 1 passed, 1 failed, 1 not tested. Remove client.'],
  ]) {
    const pending = el('analyze').emit('click');
    take('/api/analyze').resolve(response(200, { ...report, checks }));
    await pending;
    assert.equal(el('analysis-feedback').textContent, 'Message inspection · ' + expected);
    assert.equal(el('filters').hidden, !checks.length);
    assert.equal(el('report').children.length, checks.length);
    assert.equal(el('download').disabled, false);
  }
});

for (const [command, panel] of [['analyze', 'analysis'], ['probe', 'probe']]) {
  test(command + ' keeps parser diagnostics out of the report and nearby feedback', async () => {
    const { el, take } = await loadApp();
    const pending = BUTTONS[command].start(el);
    take(BUTTONS[command].url).resolve({
      ok: true, json: async () => { throw new SyntaxError('unexpected synthetic-response'); },
    });
    await pending;
    const message = el(panel + '-feedback').textContent;
    assert.doesNotMatch(message, /synthetic-response/);
    assert.match(message, /usable report/);
    assert.equal(el('summary').textContent, message);
    assert.equal(el('download').disabled, true);
    assert.equal(el('report').children.length, 0);
  });
}

for (const [first, second] of [['probe', 'analyze'], ['analyze', 'probe']]) {
  test(`${first} keeps the whole panel busy until its report arrives`, async () => {
    const { el, take, pending } = await loadApp();
    const inFlight = BUTTONS[first].start(el);
    const delivery = take(BUTTONS[first].url);
    assert.equal(el(first).disabled, true);
    assert.equal(el(second).disabled, true);
    // Deliver an already queued click even though the buttons are disabled.
    const queued = BUTTONS[second].start(el);
    assert.equal(pending.length, 0);
    await queued;
    delivery.resolve(response(200, first === 'probe' ? probeReport : report));
    await inFlight;
    assert.equal(el('report').children.length, 1);
    assert.match(el('summary').textContent, first === 'probe' ? /^Endpoint probe/ : /^Message inspection/);
    assert.equal(el(first).disabled, false);
    assert.equal(el(second).disabled, false);
    const next = BUTTONS[second].start(el);
    take(BUTTONS[second].url).resolve(response(400, null));
    await next;
    assert.equal(el(first).disabled, false);
    assert.equal(el(second).disabled, false);
  });
}

for (const present of [true, false]) {
  test(`late targets respect an ongoing analysis (configured: ${present})`, async () => {
    const loader = deferred();
    const { el, take } = await loadApp(loader.promise);
    const inFlight = BUTTONS.analyze.start(el);
    const delivery = take('/api/analyze');
    loader.resolve(response(200, present ? [{id: 0, role: 'as', url: 'https://as.example/gnap'}] : []));
    await flush();
    assert.equal(el('probe').disabled, true);
    await el('clear').emit('click');
    assert.equal(el('analyze').disabled, true);
    assert.equal(el('probe').disabled, true);
    delivery.resolve(response(200, report));
    await inFlight;
    assert.equal(el('probe').disabled, !present);
    assertPanelCleared(el, 'analyze');
  });
}
