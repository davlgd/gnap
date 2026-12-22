// Execute the real rendering code with a small DOM double, not a browser engine.
// No network requests, timers or npm dependencies are needed for these labels.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { runInNewContext } from 'node:vm';

const html = readFileSync(new URL('../../static/index.html', import.meta.url), 'utf8');
const script = readFileSync(new URL('../../static/app.js', import.meta.url), 'utf8');

function renderSnapshot(data, timers) {
  const element = () => ({
    textContent: '', dataset: {}, children: [],
    replaceChildren(...nodes) { this.children = nodes; }, append() {}, addEventListener() {},
  });
  const nodes = new Map([...html.matchAll(/\bid="([^"]+)"/g)].map(([, id]) => [`#${id}`, element()]));
  const buttons = [...html.matchAll(/data-action="([^"]+)"/g)].map(([, action]) => {
    const button = element();
    button.dataset.action = action;
    nodes.set(`[data-action="${action}"]`, button);
    return button;
  });
  const context = {
    location: { origin: 'https://lab.test' },
    document: {
      querySelector(selector) {
        assert.ok(nodes.has(selector), `unknown selector: ${selector}`);
        return nodes.get(selector);
      },
      querySelectorAll(selector) {
        assert.equal(selector, '[data-action]');
        return buttons;
      },
      createElement: element,
    },
    // Leave initial status loading pending; each case supplies its own snapshot.
    fetch: () => new Promise(() => {}),
    setTimeout: (callback, delay) => timers ? timers.push({callback, delay}) : assert.fail('unexpected polling in a pending consent snapshot'),
    data,
  };
  runInNewContext(`${script}\nrender(data);`, context, { timeout: 1000 });
  return nodes;
}

test('identity is opt-in and consent is explicit without opening grant modification', () => {
  const nodes = renderSnapshot({state: 'pending', identity_requested: true, continuation_open: true, requested_rights: ['folder:read']});
  assert.equal(nodes.get('#identity-consent').hidden, false);
  assert.equal(nodes.get('[data-action="approve"]').disabled, false);
  assert.equal(nodes.get('[data-action="start-identity"]').disabled, false);
  assert.match(nodes.get('#identity').textContent, /No currently verified identity/);
  assert.equal(renderSnapshot({state:'pending'}).get('#identity-consent').hidden, true);
});

for (const [state, received] of [
  ['awaiting_callback', false],
  ['ready', true],
  ['denied', true],
  ['revoked', true],
]) {
  const receipt = received ? 'keeps the validated receipt' : 'has no push panel';
  test(`closed ${state} identity request retires consent and ${receipt}`, () => {
    const nodes = renderSnapshot({
      state, continuation_open: false, identity_requested: true,
      push_finish: received ? { received, expired: false, delivery: 'delivered' } : null,
    });
    assert.equal(nodes.get('[data-action="continue"]').disabled, true);
    assert.equal(nodes.get('[data-action="continue"]').textContent, 'Continuation closed');
    assert.equal(nodes.get('#identity-consent').hidden, true);
    assert.equal(nodes.get('#identity-approved').hidden, true);
    assert.equal(nodes.get('#push-finish').hidden, !received);
    if (received) assert.match(nodes.get('#push-status').textContent, /validated.*delivered/);
  });
}

test('an approval notice requires both identity and a closed continuation', () => {
  for (const [identity, open] of [[false, false], [true, true]]) {
    const view = renderSnapshot({ state: 'approved', identity_requested: identity, continuation_open: open });
    assert.equal(view.get('#identity-approved').hidden, true);
  }
});

test('an expired code push no longer offers identity consent', () => {
  const view = renderSnapshot({
    state: 'awaiting_push', continuation_open: true, identity_requested: true,
    push_finish: { received: false, expired: true, delivery: 'waiting_for_consent' },
  });
  assert.equal(view.get('#identity-consent').hidden, true);
  assert.equal(view.get('#identity-approved').hidden, true);
  assert.match(view.get('#push-status').textContent, /window expired/);
});

test('push waits locally without enabling continuation before a verified callback', () => {
  const timers = [];
  const nodes = renderSnapshot({state:'awaiting_push', continuation_open:true,
    push_finish:{received:false, expired:false, delivery:'uncertain'}}, timers);
  assert.equal(nodes.get('#push-finish').hidden, false);
  assert.match(nodes.get('#push-status').textContent, /does not undo consent/);
  assert.equal(nodes.get('[data-action="continue"]').disabled, true);
  assert.equal(nodes.get('[data-action="start-push"]').disabled, false);
  assert.equal(timers.length, 1);
  assert.equal(timers[0].delay, 1000);
});

test('push expiration stops callback refresh and consent, while receipt permits continuation', () => {
  const expired = renderSnapshot({state:'pending', continuation_open:true,
    push_finish:{received:false, expired:true, delivery:'uncertain'}});
  assert.match(expired.get('#push-status').textContent, /Start a fresh request/);
  for (const action of ['approve', 'deny', 'continue']) assert.equal(expired.get(`[data-action="${action}"]`).disabled, true);
  const received = renderSnapshot({state:'ready', continuation_open:true,
    push_finish:{received:true, expired:false, delivery:'uncertain'}});
  assert.match(received.get('#push-status').textContent, /validated the HTTP callback/);
  assert.equal(received.get('[data-action="continue"]').disabled, false);
});

test('verified identity display expires locally and never exposes a raw assertion', () => {
  const timers = [];
  const nodes = renderSnapshot({state:'approved', identity_requested:true, continuation_open:false,
    identity:{status:'verified', subject:'fictional-subject', issuer:'https://issuer.example', as_endpoint:'https://issuer.example/gnap', expires_at:Math.floor(Date.now()/1000)+300, assertion:'DO-NOT-DISPLAY'}}, timers);
  assert.match(nodes.get('#identity').textContent, /fictional-subject/);
  assert.doesNotMatch(nodes.get('#identity').textContent, /DO-NOT-DISPLAY/);
  for (const action of ['downscope', 'expand', 'continue', 'revoke-grant']) assert.equal(nodes.get(`[data-action="${action}"]`).disabled, true);
  assert.equal(timers.length, 1);
  assert.ok(timers[0].delay > 0 && timers[0].delay <= 300000);
  timers[0].callback();
  assert.match(nodes.get('#identity').textContent, /expired/);
  const expired = renderSnapshot({state:'approved', identity_requested:true, identity:{status:'verified', subject:'stale', expires_at:1}});
  assert.doesNotMatch(expired.get('#identity').textContent, /stale/);
});

test('only an empty lab has no request yet', () => {
  const rights = state => renderSnapshot({state}).get('#requested-rights').textContent;
  assert.equal(rights('new'), 'No request yet.');
  assert.match(rights('ready'), /unavailable/);
});

test('live rights keep their own lines and token labels after partial approval', () => {
  const tokens = [
    { label: 'documents', rights: ['synthetic-folder:read', 'synthetic-archive:read'] },
    { label: 'reports', rights: ['synthetic-reports:read'] },
  ];
  const live = chosen => renderSnapshot({
    state: 'approved', token_present: true, mode: 'multiple', tokens: chosen,
    rights: chosen.flatMap(token => token.rights),
  });
  const all = live(tokens);
  assert.equal(all.get('#current-rights').textContent, 'synthetic-folder:read\nsynthetic-archive:read\nsynthetic-reports:read');
  assert.equal(all.get('#tokens').textContent, 'documents:\nsynthetic-folder:read\nsynthetic-archive:read\n\nreports:\nsynthetic-reports:read');
  const partial = live([tokens[1]]);
  assert.equal(partial.get('#current-rights').textContent, 'synthetic-reports:read');
  assert.equal(partial.get('#tokens').textContent, 'reports:\nsynthetic-reports:read');
  const single = renderSnapshot({
    state: 'approved', token_present: true, tokens: [{rights: ['synthetic-folder:read']}], rights: ['synthetic-folder:read'],
  });
  assert.equal(single.get('#tokens').textContent, 'One unlabelled token');
  assert.equal(single.get('#current-rights').textContent, 'synthetic-folder:read');
});

for (const [name, mode, tokens, expected] of [
  ['single unlabelled token', 'single', [{ rights: ['folder:read'] }], 'folder:read'],
  ['one row per requested right', 'single', [
    { rights: ['synthetic-folder:read', 'synthetic-archive:read'] },
  ], 'synthetic-folder:read\nsynthetic-archive:read'],
  ['two labelled tokens', 'multiple', [
    { label: 'documents', rights: ['folder:read', 'archive:read'] },
    { label: 'reports', rights: ['reports:read'] },
  ], 'documents:\nfolder:read\narchive:read\n\nreports:\nreports:read'],
  ['one remaining labelled token', 'multiple', [
    { label: 'documents', rights: ['folder:read'] },
  ], 'documents:\nfolder:read'],
]) {
  test(name, () => {
    assert.equal(renderSnapshot({
      state: 'pending', mode, requested_tokens: tokens,
      requested_rights: tokens.flatMap(token => token.rights),
    }).get('#requested-rights').textContent, expected);
  });
}

for (const [mode, offer, address] of [
  ['redirect', {}, ''],
  ['user_code_uri', { user_code_uri: { uri: 'https://example.test/entry', code: 'ABCD2345' } }, 'https://example.test/entry'],
  ['user_code', { user_code: 'ABCD2345' }, 'https://lab.test/code'],
]) {
  test(`client consent controls for ${mode}`, () => {
    const codes = mode !== 'redirect';
    // Include a reports slot to exercise every consent control, independently
    // of the current start-code action's single-token selection.
    const nodes = renderSnapshot({
      state: 'pending', mode: 'multiple', continuation_open: true,
      requested_tokens: [{ label: 'reports', rights: ['reports:read'] }],
      ...offer,
    });
    assert.equal(nodes.get('#device-code').hidden, !codes);
    assert.equal(nodes.get('#code-uri').textContent, address);
    assert.equal(nodes.get('#user-code').textContent, codes ? 'ABCD2345' : '');
    for (const action of ['approve', 'approve-reports', 'deny']) {
      assert.equal(nodes.get(`[data-action="${action}"]`).disabled, codes, action);
    }
    assert.equal(nodes.get('[data-action="continue"]').disabled, !codes);
    assert.equal(nodes.get('[data-action="revoke-grant"]').disabled, false);
  });
}

for (const state of ['grant_revoked', 'code_closed']) test(`${state} stops the push and identity consent prompts`, () => {
  const view = renderSnapshot({state, continuation_open:false,
    identity_requested:true, push_finish:{received:false, expired:false, delivery:'waiting_for_consent'}});
  assert.equal(view.get('#push-finish').hidden, true);
  assert.equal(view.get('#push-status').textContent, '');
  assert.equal(view.get('#identity-consent').hidden, true);
  assert.equal(view.get('[data-action="continue"]').disabled, true);
  assert.equal(view.get('[data-action="continue"]').textContent, 'Continuation closed');
  assert.equal(view.get('#identity-approved').hidden, true);
});

test('the client retires a displayed code at its deadline without waiting for a poll', () => {
  const timers = [];
  const nodes = renderSnapshot({
    state: 'pending', continuation_open: true, user_code: 'ABCD2345', code_expires_in: 7,
  }, timers);
  assert.equal(timers.length, 1);
  assert.equal(timers[0].delay, 7000);
  timers[0].callback();
  assert.equal(nodes.get('#device-code').hidden, true);
  assert.equal(nodes.get('#user-code').textContent, '');
  assert.equal(nodes.get('#code-uri').textContent, '');
});

for (const state of ['code_expired', 'code_closed']) {
  test(`${state} cannot enable redirect consent`, () => {
    const nodes = renderSnapshot({state, continuation_open: state === 'code_expired'});
    assert.equal(nodes.get('#device-code').hidden, true);
    for (const action of ['approve', 'approve-reports', 'deny']) {
      assert.equal(nodes.get(`[data-action="${action}"]`).disabled, true, action);
    }
    // A decision may have been recorded just before expiry.
    const button = nodes.get('[data-action="continue"]');
    assert.equal(button.disabled, state === 'code_closed');
    assert.equal(button.textContent, state === 'code_closed' ? 'Continuation closed' : 'Poll for the owner’s decision');
  });
}

test('a pending redirect without continuation cannot offer consent', () => {
  const view = renderSnapshot({
    state: 'pending', continuation_open: false, mode: 'multiple',
    requested_tokens: [{ label: 'reports', rights: ['reports:read'] }],
  });
  for (const action of ['approve', 'approve-reports', 'deny', 'continue']) {
    assert.equal(view.get(`[data-action="${action}"]`).disabled, true, action);
  }
  assert.equal(view.get('[data-action="continue"]').textContent, 'Continuation closed');
  const identity = renderSnapshot({ state: 'pending', continuation_open: false, identity_requested: true });
  assert.equal(identity.get('#identity-consent').hidden, true);
  const push = renderSnapshot({
    state: 'pending', continuation_open: false,
    push_finish: { expired: false, received: false, delivery: 'waiting_for_consent' },
  });
  assert.equal(push.get('#push-finish').hidden, true);
  assert.equal(push.get('#push-status').textContent, '');
});

test('a callback alone is no decision, and denial can leave earlier rights', () => {
  const ready = renderSnapshot({state: 'ready', continuation_open: true, continuation_wait_seconds: 3}, []);
  assert.match(ready.get('#next-step').textContent, /Wait for the timer/);
  assert.equal(ready.get('[data-action="continue"]').disabled, true);
  assert.doesNotMatch(ready.get('#decision').textContent, /approved|denied/);
  const denied = renderSnapshot({state: 'denied', continuation_open: false, token_present: true});
  assert.match(denied.get('#decision').textContent, /denied the change.*Earlier tokens/);
  assert.equal(denied.get('[data-action="read"]').disabled, false);
  const reports = renderSnapshot({state: 'approved', mode: 'multiple', tokens: [{label: 'reports'}]});
  assert.match(reports.get('#decision').textContent, /reading the reports/);
  assert.equal(reports.get('[data-action="read"]').disabled, true);
});

test('expansion states whether the client also asks for reports', () => {
  for (const mode of ['single', 'multiple']) {
    const view = renderSnapshot({state: 'approved', mode, continuation_open: true,
      token_present: true, tokens: [{label: 'documents'}], rights: ['synthetic-folder:read']});
    const expand = view.get('[data-action="expand"]');
    assert.equal(expand.disabled, false);
    assert.ok(expand.textContent.includes('folder') && expand.textContent.includes('archive'));
    assert.equal(expand.textContent.includes('reports'), mode === 'multiple');
  }
});

test('only a requested reports token offers a reports-only decision', () => {
  const documents = {label: 'documents', rights: ['synthetic-folder:read']};
  const reports = {label: 'reports', rights: ['synthetic-reports:read']};
  for (const include of [false, true]) {
    const view = renderSnapshot({
      state: 'pending', mode: 'multiple', continuation_open: true, tokens: [reports],
      requested_tokens: include ? [documents, reports] : [documents],
    });
    const choice = view.get('[data-action="approve-reports"]');
    assert.equal(choice.hidden, !include);
    assert.equal(choice.disabled, !include);
    for (const action of ['approve', 'deny']) {
      const button = view.get('[data-action="' + action + '"]');
      assert.equal(button.hidden, false);
      assert.equal(button.disabled, false);
    }
  }
});

test('revoking one token keeps the other available, revoking both requires fresh consent', () => {
  const documents = {label: 'documents', rights: ['synthetic-folder:read', 'synthetic-archive:read']};
  const reports = {label: 'reports', rights: ['synthetic-reports:read']};
  const lot = {
    mode: 'multiple', continuation_open: true, retired_token_present: true,
    requested_tokens: [documents, reports],
  };
  for (const token of [documents, reports]) {
    const view = renderSnapshot({...lot, state: 'approved', token_present: true, tokens: [token], rights: token.rights});
    assert.equal(view.get('[data-action="read"]').disabled, token !== documents);
    assert.equal(view.get('[data-action="read-reports"]').disabled, token !== reports);
    assert.match(view.get('#next-step').textContent, token === documents ? /Read the folder/ : /reading the reports/);
    assert.match(view.get('#change-guide').textContent, token === documents ? /still read while the owner decides/ : /still read reports/);
  }
  const empty = {...lot, token_present: false, tokens: [], rights: []};
  for (const state of ['revoked', 'approved', 'pending']) {
    const view = renderSnapshot({...empty, state});
    assert.equal(view.get('#change-guide').textContent, 'The owner must approve access before the client can get a new token.');
    assert.equal(view.get('[data-action="read"]').disabled, true);
    assert.equal(view.get('[data-action="read-reports"]').disabled, true);
    assert.equal(view.get('[data-action="expand"]').disabled, state === 'pending');
    assert.match(view.get('#next-step').textContent, state === 'pending' ? /allow or deny/ : /ask for access again in step 4/i);
  }
});

test('a closed grant with no live token directs the client to a new request', () => {
  for (const state of ['revoked', 'approved']) {
    const view = renderSnapshot({state, token_present: false, continuation_open: false});
    assert.equal(view.get('[data-action="continue"]').textContent, 'Continuation closed');
    assert.match(view.get('#next-step').textContent, /Start a new request/);
    assert.match(view.get('#change-guide').textContent, /Changes are closed/);
    assert.equal(view.get('[data-action="expand"]').disabled, true);
  }
});

test('a reports-only grant asks the owner for the folder even during the countdown', () => {
  for (const wait of [0, 3]) {
    const view = renderSnapshot({
      state: 'approved', mode: 'multiple', continuation_open: true, continuation_wait_seconds: wait,
      token_present: true, rights: ['synthetic-reports:read'],
      tokens: [{label: 'reports', rights: ['synthetic-reports:read']}],
    }, []);
    const button = view.get('[data-action="downscope"]');
    assert.equal(button.textContent, 'Ask for the folder only');
    assert.equal(button.disabled, wait > 0);
    assert.match(view.get('#change-guide').textContent, /owner.*approve.*folder.*replace.*reports/i);
    assert.match(view.get('#decision').textContent, /only.*reports/i);
    assert.equal(view.get('[data-action="read-reports"]').disabled, false);
    assert.equal(view.get('[data-action="read"]').disabled, true);
  }
});

test('a closed continuation offers no further change to a reports-only grant', () => {
  const view = renderSnapshot({
    state: 'denied', mode: 'multiple', continuation_open: false,
    tokens: [{label: 'reports', rights: ['synthetic-reports:read']}],
  });
  assert.match(view.get('#change-guide').textContent, /Changes are closed/);
  assert.equal(view.get('[data-action="downscope"]').disabled, true);
  assert.equal(view.get('[data-action="read-reports"]').disabled, false);
});

test('the folder right must belong to the documents token before the lab offers to keep it', () => {
  const folder = 'synthetic-folder:read';
  const archive = 'synthetic-archive:read';
  const single = renderSnapshot({state: 'approved', token_present: true, rights: [folder, archive]});
  assert.equal(single.get('[data-action="downscope"]').textContent, 'Keep the folder only');
  const mismatched = renderSnapshot({
    state: 'approved', mode: 'multiple', continuation_open: true, token_present: true, rights: [folder, archive],
    tokens: [{label: 'documents', rights: [archive]}, {label: 'reports', rights: [folder]}],
  });
  assert.equal(mismatched.get('[data-action="downscope"]').textContent, 'Ask for the folder only');
});

for (const [label, request] of [
  ['no rights', {}],
  ['empty rights', {requested_rights: []}],
  ['empty name', {requested_rights: [' ']}],
  ['invalid list', {requested_rights: 'folder:read'}],
  ['missing slot', {mode: 'multiple', requested_rights: ['folder:read']}],
  ['missing label', {mode: 'multiple', requested_tokens: [{rights: ['folder:read']}]}],
  ['incomplete slot', {mode: 'multiple', requested_tokens: [{label: 'reports', rights: ['reports:read']}, {label: 'documents', rights: []}]}],
]) test(`an incomplete request hides consent until the rights can be displayed (${label})`, () => {
  const view = renderSnapshot({state: 'pending', continuation_open: true, ...request});
  for (const action of ['approve', 'approve-reports', 'deny']) {
    assert.equal(view.get(`[data-action="${action}"]`).disabled, true, action);
    assert.equal(view.get(`[data-action="${action}"]`).hidden, true, action);
  }
  assert.match(view.get('#requested-rights').textContent, /unavailable/);
  assert.match(view.get('#next-step').textContent, /Reload/);
});

test('a string cannot open consent even with readable rights', () => {
  const view = renderSnapshot({
    state: 'pending', continuation_open: 'true', requested_rights: ['folder:read'],
  });
  assert.equal(view.get('#requested-rights').textContent, 'folder:read');
  for (const action of ['approve', 'approve-reports', 'deny']) {
    assert.equal(view.get(`[data-action="${action}"]`).disabled, true, action);
    assert.equal(view.get(`[data-action="${action}"]`).hidden, true, action);
  }
});
