// Exercise the real script with a DOM double and synthetic HTTP responses.
// This is not a browser-engine or hosted TLS test.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { runInNewContext } from 'node:vm';

const html = readFileSync(new URL('../../static/code.html', import.meta.url), 'utf8');
const script = readFileSync(new URL('../../static/code.js', import.meta.url), 'utf8');
const failure = 'The request could not be completed. Reload before trying again.';

function entry(responses, remaining = 5) {
  const element = () => ({
    textContent: '', hidden: false, dataset: {}, children: [],
    replaceChildren() { this.children = []; },
    append(child) { this.children.push(child); },
    addEventListener() {},
  });
  const nodes = new Map([...html.matchAll(/<[^>]*\bid="([^"]+)"[^>]*>/g)].map(([tag, id]) =>
    [`#${id}`, {...element(), hidden: tag.includes(' hidden')}]));
  const buttons = [...html.matchAll(/<button\b[^>]*>/g)].map(([tag]) => {
    const button = element();
    const choice = tag.match(/data-choice="([^"]+)"/)?.[1];
    if (choice) {
      button.dataset.choice = choice;
      button.hidden = tag.includes(' hidden');
      nodes.set(`[data-choice="${choice}"]`, button);
    }
    return button;
  });
  const requests = [];
  const context = {
    document: {
      body: { dataset: { ticket: 'first-ticket', remaining: String(remaining) } },
      querySelector(selector) {
        assert.ok(nodes.has(selector), `unknown selector: ${selector}`);
        return nodes.get(selector);
      },
      querySelectorAll(selector) {
        assert.ok(['button', '[data-choice]'].includes(selector));
        return selector === 'button' ? buttons : buttons.slice(1);
      },
      createElement: element,
    },
    async fetch(path, options) {
      requests.push({ path, options, body: JSON.parse(options.body) });
      assert.ok(buttons.every(button => button.disabled));
      assert.ok(responses.length, 'unexpected request');
      return responses.shift();
    },
  };
  runInNewContext(script, context, { timeout: 1000 });
  return { nodes, buttons, requests, submit: context.submit };
}

for (const [name, response] of [
  ['empty 503', { ok: false, json: async () => { throw new SyntaxError('private response body'); } }],
  ['HTML 503', { ok: false, json: async () => { throw new SyntaxError('<html>private gateway detail</html>'); } }],
  ['malformed success', { ok: true, json: async () => { throw new SyntaxError('private response body'); } }],
  ['empty lookup', { ok: true, json: async () => ({}) }],
  ['empty request', { ok: true, json: async () => ({ rights: [] }) }],
  ['empty slot', { ok: true, json: async () => ({ rights: [{rights: []}] }) }],
  ['missing right', { ok: true, json: async () => ({ rights: [{rights: [' ']}] }) }],
  ['malformed slot', { ok: true, json: async () => ({ rights: [null] }) }],
  ['wrong step', { ok: true, json: async () => ({ complete: true, rights: [{rights: ['folder:read']}] }) }],
  ['second slot empty', { ok: true, json: async () => ({ rights: [{rights: ['folder:read']}, {rights: []}] }) }],
  ['null JSON', { ok: false, json: async () => null }],
  ['array JSON', { ok: false, json: async () => [] }],
]) {
  test(`${name} hides stale consent and shows a fixed recovery message`, async () => {
    const ui = entry([response]);
    ui.nodes.get('#consent').hidden = false;
    await ui.submit('/code/lookup', { code: 'ABCD2345' });
    assert.equal(ui.nodes.get('#error').textContent, failure);
    assert.equal(ui.nodes.get('#consent').hidden, true);
    assert.ok(ui.buttons.every(button => !button.disabled));
    assert.equal(ui.requests.length, 1);
  });
}

test('the owner can read each right under the token it belongs to', async () => {
  const rights = [
    {label: 'documents', rights: ['synthetic-folder:read', 'synthetic-archive:read']},
    {label: 'reports', rights: ['synthetic-reports:read']},
  ];
  const ui = entry([{ok: true, json: async () => ({rights})}]);
  await ui.submit('/code/lookup', {code: 'ABCD2345'});
  assert.equal(ui.nodes.get('#consent').hidden, false);
  assert.deepEqual(ui.nodes.get('#rights').children.map(item => item.textContent), [
    'documents:\nsynthetic-folder:read\nsynthetic-archive:read', 'reports:\nsynthetic-reports:read',
  ]);
});

test('valid lookup, JSON refusal and consent preserve ticket rotation and completion', async () => {
  const ui = entry([
    { ok: true, json: async () => ({ ticket: 'second-ticket', remaining: 4, rights: [{ rights: ['folder:read'] }] }) },
    { ok: false, json: async () => ({ ticket: 'third-ticket', remaining: 3, error: 'Code is unavailable.' }) },
    { ok: true, json: async () => ({ ticket: 'fourth-ticket', remaining: 2, complete: true }) },
  ]);
  await ui.submit('/code/lookup', { code: 'ABCD2345' });
  assert.equal(ui.nodes.get('#consent').hidden, false);
  assert.equal(ui.nodes.get('#rights').children[0].textContent, 'Access token:\nfolder:read');
  await ui.submit('/code/lookup', { code: 'BAD' });
  assert.equal(ui.nodes.get('#consent').hidden, true);
  assert.equal(ui.nodes.get('#error').textContent, 'Code is unavailable.');
  await ui.submit('/code/consent', { choice: 'allow' });
  assert.deepEqual(ui.requests.map(request => request.body.ticket), ['first-ticket', 'second-ticket', 'third-ticket']);
  assert.equal(ui.nodes.get('#error').textContent, '');
  assert.equal(ui.nodes.get('#lookup').hidden, true);
  assert.match(ui.nodes.get('#result').textContent, /decision is recorded/);
  assert.match(ui.nodes.get('#remaining').textContent, /^2 attempts remain/);
  assert.ok(ui.buttons.every(button => !button.disabled));
  await ui.submit('/code/lookup', {code: 'bad'});
  assert.equal(ui.requests.length, 3, 'a completed form stays closed');
});

test('the consent choices follow the latest code offer', async () => {
  const ui = entry([
    ...[true, false, true].map(identity => ({
      ok: true, json: async () => ({ identity, rights: [{rights: ['folder:read']}] }),
    })),
    {ok: true, json: async () => ({complete: true, push: true})},
  ]);
  for (const identity of [true, false, true]) {
    await ui.submit('/code/lookup', {code: 'ABCD2345'});
    assert.equal(ui.nodes.get('#consent').hidden, false);
    assert.equal(ui.nodes.get('#identity').hidden, !identity);
    assert.equal(ui.nodes.get('[data-choice="allow"]').hidden, identity);
    for (const owner of ['river', 'sky']) {
      assert.equal(ui.nodes.get(`[data-choice="allow-${owner}"]`).hidden, !identity);
    }
    assert.equal(ui.nodes.get('[data-choice="deny"]').hidden, false);
  }
  await ui.submit('/code/consent', {choice: 'allow-sky'});
  assert.match(ui.nodes.get('#result').textContent, /callback/);
  assert.doesNotMatch(ui.nodes.get('#result').textContent, /poll/);
});

for (const [label, answer] of [
  ['a string as confirmation', {complete: 'yes'}],
  ['a confirmation with a new offer', {complete: true, rights: [{rights: ['folder:read']}]}],
]) test(`a consent response must confirm the decision without ambiguity (${label})`, async () => {
  const ui = entry([{ok: true, json: async () => answer}]);
  ui.nodes.get('#consent').hidden = false;
  await ui.submit('/code/consent', { choice: 'allow' });
  assert.equal(ui.nodes.get('#error').textContent, failure);
  assert.equal(ui.nodes.get('#consent').hidden, true);
  assert.doesNotMatch(ui.nodes.get('#result').textContent, /recorded/);
});

async function checkLocked(ui) {
  assert.equal(ui.nodes.get('#lookup').hidden, true);
  assert.equal(ui.nodes.get('#consent').hidden, true);
  assert.equal(ui.nodes.get('#code').disabled, true);
  assert.ok(ui.buttons.every(button => button.disabled));
  const sent = ui.requests.length;
  await ui.submit('/code/lookup', {code: 'ABCD2345'});
  await ui.submit('/code/consent', {choice: 'allow'});
  assert.equal(ui.requests.length, sent);
}

for (const path of ['/code/lookup', '/code/consent']) {
  test(`a refusal on the last ${path} attempt retires the form until the owner session expires`, async () => {
    const ui = entry([{ok: false, status: 400, json: async () => ({
      remaining: 0, error: 'The code or request is unavailable. Check the first screen and try again.',
    })}], 1);
    assert.equal(ui.nodes.get('#lookup').hidden, false);
    assert.equal(ui.buttons[0].disabled, false);
    await ui.submit(path, path.endsWith('lookup') ? {code: 'bad'} : {choice: 'deny'});
    assert.equal(ui.requests.length, 1);
    assert.match(ui.nodes.get('#remaining').textContent, /^0 attempts remain/);
    assert.match(ui.nodes.get('#error').textContent, /No attempts remain.*ten-minute.*expire.*reload/);
    assert.doesNotMatch(ui.nodes.get('#error').textContent, /try again/i);
    await checkLocked(ui);
  });
}

test('a reload respects the remaining owner attempts supplied by the page', async () => {
  const ui = entry([], 0);
  assert.match(ui.nodes.get('#error').textContent, /No attempts remain.*expire.*reload/);
  await checkLocked(ui);
  assert.equal(ui.requests.length, 0);
});

test('only the shared limit permits a retry after HTTP 429', async () => {
  const limit = shared => ({
    ok: false, status: 429, headers: new Headers(shared ? {'retry-after': '60'} : {}),
    json: async () => ({error: shared ? 'Wait one minute.' : 'Owner limit reached.'}),
  });
  const ui = entry([limit(true), limit(false)]);
  await ui.submit('/code/lookup', {code: 'bad'});
  assert.equal(ui.nodes.get('#error').textContent, 'Wait one minute.');
  assert.equal(ui.nodes.get('#lookup').hidden, false);
  assert.equal(ui.buttons[0].disabled, false);
  await ui.submit('/code/lookup', {code: 'bad'});
  assert.equal(ui.requests.length, 2);
  assert.equal(ui.requests[1].body.ticket, ui.requests[0].body.ticket);
  assert.match(ui.nodes.get('#remaining').textContent, /^0 attempts remain/);
  assert.match(ui.nodes.get('#error').textContent, /No attempts remain.*expire/);
  await checkLocked(ui);
});

test('a shared 429 during another lookup hides the previous request', async () => {
  const ui = entry([
    {ok: true, json: async () => ({remaining: 3, ticket: 'second', rights: [{rights: ['folder:read']}]})},
    {ok: false, status: 429, headers: new Headers({'retry-after': '60'}), json: async () => ({error: 'Wait one minute.'})},
  ]);
  await ui.submit('/code/lookup', {code: 'ABCD2345'});
  assert.equal(ui.nodes.get('#consent').hidden, false);
  await ui.submit('/code/lookup', {code: 'BCDE3456'});
  assert.equal(ui.requests.length, 2);
  assert.equal(ui.nodes.get('#error').textContent, 'Wait one minute.');
  assert.equal(ui.nodes.get('#consent').hidden, true);
  assert.equal(ui.nodes.get('#lookup').hidden, false);
  assert.match(ui.nodes.get('#remaining').textContent, /^3 attempts/);
});

test('a stale form closes until reload, even when its old count showed attempts left', async () => {
  const ui = entry([
    {ok: true, json: async () => ({remaining: 2, ticket: 'second', rights: [{rights: ['folder:read']}]})},
    {ok: false, status: 403, json: async () => ({error: 'Invalid form ticket or content type. Reload the page.'})},
  ]);
  await ui.submit('/code/lookup', {code: 'ABCD2345'});
  assert.match(ui.nodes.get('#remaining').textContent, /^2 attempts/);
  assert.equal(ui.nodes.get('#consent').hidden, false);
  await ui.submit('/code/consent', {choice: 'allow'});
  assert.equal(ui.requests.length, 2);
  assert.match(ui.nodes.get('#error').textContent, /Reload the page/);
  assert.equal(ui.nodes.get('#remaining').textContent, '');
  await checkLocked(ui);
});

test('a shared 429 leaves the last decision available without repeating the lookup', async () => {
  const ui = entry([
    {ok: true, json: async () => ({remaining: 1, ticket: 'current', rights: [{rights: ['folder:read']}]})},
    {ok: false, status: 429, headers: new Headers({'retry-after': '60'}), json: async () => ({error: 'Wait one minute.'})},
    {ok: true, json: async () => ({remaining: 0, complete: true})},
  ], 2);
  await ui.submit('/code/lookup', {code: 'ABCD2345'});
  await ui.submit('/code/consent', {choice: 'allow'});
  assert.equal(ui.requests.length, 2);
  assert.equal(ui.nodes.get('#error').textContent, 'Wait one minute.');
  assert.equal(ui.nodes.get('#consent').hidden, false);
  assert.equal(ui.nodes.get('[data-choice="deny"]').disabled, false);
  assert.match(ui.nodes.get('#remaining').textContent, /^1 attempt/);
  assert.equal(ui.nodes.get('#rights').children[0].textContent, 'Access token:\nfolder:read');
  assert.equal(ui.nodes.get('#result').textContent, '');
  await ui.submit('/code/consent', {choice: 'deny'});
  assert.deepEqual(ui.requests.map(r => [r.path, r.body.ticket, r.body.choice]), [
    ['/code/lookup', 'first-ticket', undefined],
    ['/code/consent', 'current', 'allow'],
    ['/code/consent', 'current', 'deny'],
  ]);
  assert.equal(ui.nodes.get('#result').textContent, 'Your decision is recorded. Check the first screen for the next step.');
  await checkLocked(ui);
});

test('finding the right code on the last attempt leaves no decision to submit', async () => {
  const ui = entry([
    {ok: true, json: async () => ({remaining: 1, rights: [{rights: ['folder:read']}]})},
    {ok: true, json: async () => ({remaining: 0, rights: [{rights: ['folder:read']}]})},
  ]);
  await ui.submit('/code/lookup', {code: 'ABCD2345'});
  assert.equal(ui.nodes.get('#consent').hidden, false);
  assert.match(ui.nodes.get('#remaining').textContent, /^1 attempt remains\./);
  assert.equal(ui.nodes.get('[data-choice="deny"]').disabled, false);
  await ui.submit('/code/lookup', {code: 'ABCD2345'});
  assert.equal(ui.nodes.get('#consent').hidden, true);
  assert.match(ui.nodes.get('#error').textContent, /No attempts remain.*record a decision.*expire/);
  await checkLocked(ui);
  assert.equal(ui.requests.length, 2);
});

test('recording a decision on the last attempt still confirms it', async () => {
  const ui = entry([
    {ok: true, json: async () => ({remaining: 1, rights: [{rights: ['folder:read']}]})},
    {ok: true, json: async () => ({remaining: 0, complete: true})},
  ]);
  await ui.submit('/code/lookup', {code: 'ABCD2345'});
  await ui.submit('/code/consent', {choice: 'deny'});
  assert.match(ui.nodes.get('#result').textContent, /decision is recorded/);
  assert.equal(ui.nodes.get('#error').textContent, '');
  assert.equal(ui.nodes.get('#consent').hidden, true);
  assert.equal(ui.nodes.get('#lookup').hidden, true);
  await checkLocked(ui);
});
