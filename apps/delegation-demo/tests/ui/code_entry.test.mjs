// Exercise the real script with a DOM double and synthetic HTTP responses.
// This is not a browser-engine or hosted TLS test.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { runInNewContext } from 'node:vm';

const html = readFileSync(new URL('../../static/code.html', import.meta.url), 'utf8');
const script = readFileSync(new URL('../../static/code.js', import.meta.url), 'utf8');
const failure = 'The lab could not confirm the submission. Check the first screen, then reload this page.';

function answer(fields, remaining = 4) {
  return {ok: true, status: 200, json: async () => ({remaining, ticket: 'ticket-' + remaining, ...fields})};
}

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
      const response = responses.shift();
      return typeof response === 'function' ? response() : response;
    },
  };
  runInNewContext(script, context, { timeout: 1000 });
  return { nodes, buttons, requests, submit: context.submit };
}

for (const [name, response] of [
  ['empty 503', { ok: false, json: async () => { throw new SyntaxError('private response body'); } }],
  ['HTML 503', { ok: false, json: async () => { throw new SyntaxError('<html>private gateway detail</html>'); } }],
  ['malformed success', { ok: true, json: async () => { throw new SyntaxError('private response body'); } }],
  ['empty lookup', answer({})],
  ['empty request', answer({ rights: [] })],
  ['empty slot', answer({ rights: [{rights: []}] })],
  ['missing right', answer({ rights: [{rights: [' ']}] })],
  ['malformed slot', answer({ rights: [null] })],
  ['wrong step', answer({ complete: true, rights: [{rights: ['folder:read']}] })],
  ['second slot empty', answer({ rights: [{rights: ['folder:read']}, {rights: []}] })],
  ['null JSON', { ok: false, json: async () => null }],
  ['array JSON', { ok: false, json: async () => [] }],
]) {
  test(`${name} hides stale consent and shows a fixed recovery message`, async () => {
    const ui = entry([response]);
    ui.nodes.get('#consent').hidden = false;
    await ui.submit('/code/lookup', { code: 'ABCD2345' });
    assert.equal(ui.nodes.get('#error').textContent, failure);
    assert.equal(ui.nodes.get('#consent').hidden, true);
    await checkLocked(ui);
    assert.equal(ui.requests.length, 1);
  });
}

for (const path of ['/code/lookup', '/code/consent']) {
  for (const [label, lost] of [
    ['lost connection', () => { throw new TypeError('network detail'); }],
    ['cut 200', {ok: true, status: 200, json: async () => { throw new TypeError('truncated'); }}],
    ['cut 400', {ok: false, status: 400, json: async () => { throw new TypeError('truncated'); }}],
    ['expired owner', {ok: false, status: 401, json: async () => ({error: 'Open the code-entry page.'})}],
  ]) test(`${label} during ${path} drops the old ticket and count until reload`, async () => {
    const ui = entry([answer({rights: [{rights: ['folder:read']}]}, 3), lost], 4);
    await ui.submit('/code/lookup', {code: 'ABCD2345'});
    assert.match(ui.nodes.get('#remaining').textContent, /^3 attempts/);
    assert.equal(ui.nodes.get('#consent').hidden, false);
    await ui.submit(path, path === '/code/lookup' ? {code: 'BCDE3456'} : {choice: 'allow'});
    assert.equal(ui.requests.length, 2);
    assert.equal(ui.nodes.get('#result').textContent, '');
    assert.equal(ui.nodes.get('#remaining').textContent, '');
    assert.equal(ui.nodes.get('#error').textContent, failure);
    await checkLocked(ui);
  });
}

for (const [label, fields] of [
  ['no ticket', {ticket: undefined}], ['unchanged ticket', {ticket: 'first-ticket'}],
  ['blank ticket', {ticket: ' '}], ['non-text ticket', {ticket: 3}],
  ['no count', {remaining: undefined}], ['negative count', {remaining: -1}],
  ['fractional count', {remaining: 1.5}], ['unchanged count', {remaining: 5}],
]) test(`an incomplete receipt with ${label} cannot confirm a decision`, async () => {
  const ui = entry([answer({complete: true, ...fields})]);
  ui.nodes.get('#consent').hidden = false;
  await ui.submit('/code/consent', {choice: 'allow'});
  assert.equal(ui.nodes.get('#result').textContent, '');
  assert.equal(ui.nodes.get('#remaining').textContent, '');
  assert.equal(ui.nodes.get('#error').textContent, failure);
  await checkLocked(ui);
});

for (const [label, fields, status = 400] of [
  ['a missing ticket', {ticket: undefined}], ['an empty reason', {error: ' '}],
  ['a non-text reason', {error: ['Retry.']}], ['an unexpected status', {}, 503],
  ['a repeated count', {remaining: 3}], ['an increased count', {remaining: 4}],
]) test(`a refusal with ${label} cannot reopen the form`, async () => {
  const ui = entry([
    answer({rights: [{rights: ['folder:read']}]}, 3),
    {ok: false, status, json: async () => ({remaining: 2, ticket: 'next', error: 'Try again.', ...fields})},
  ]);
  await ui.submit('/code/lookup', {code: 'ABCD2345'});
  assert.equal(ui.nodes.get('#consent').hidden, false);
  await ui.submit('/code/consent', {choice: 'allow'});
  assert.equal(ui.requests.length, 2);
  assert.equal(ui.nodes.get('#remaining').textContent, '');
  assert.equal(ui.nodes.get('#error').textContent, failure);
  await checkLocked(ui);
});

test('a complete refusal updates the ticket for a fourth lookup and a fifth decision', async () => {
  const ui = entry([
    {ok: false, status: 400, json: async () => ({ticket: 'after-refusal', remaining: 2, error: 'Code unavailable.'})},
    answer({rights: [{rights: ['folder:read']}]}, 1),
    answer({complete: true}, 0),
  ], 3);
  await ui.submit('/code/lookup', {code: 'ABCD2345'});
  assert.match(ui.nodes.get('#remaining').textContent, /^2 attempts/);
  assert.equal(ui.nodes.get('#lookup').hidden, false);
  assert.equal(ui.buttons[0].disabled, false);
  await ui.submit('/code/lookup', {code: 'BCDE3456'});
  assert.equal(ui.nodes.get('#consent').hidden, false);
  assert.equal(ui.nodes.get('[data-choice="deny"]').disabled, false);
  await ui.submit('/code/consent', {choice: 'deny'});
  assert.deepEqual(ui.requests.map(request => request.body.ticket), ['first-ticket', 'after-refusal', 'ticket-1']);
  assert.match(ui.nodes.get('#result').textContent, /decision is recorded/);
  await checkLocked(ui);
});

test('the owner can read each right under the token it belongs to', async () => {
  const rights = [
    {label: 'documents', rights: ['synthetic-folder:read', 'synthetic-archive:read']},
    {label: 'reports', rights: ['synthetic-reports:read']},
  ];
  const ui = entry([answer({rights})]);
  await ui.submit('/code/lookup', {code: 'ABCD2345'});
  assert.equal(ui.nodes.get('#consent').hidden, false);
  assert.deepEqual(ui.nodes.get('#rights').children.map(item => item.textContent), [
    'documents:\nsynthetic-folder:read\nsynthetic-archive:read', 'reports:\nsynthetic-reports:read',
  ]);
});

test('valid lookup, JSON refusal and consent preserve ticket rotation and completion', async () => {
  const ui = entry([
    { ok: true, json: async () => ({ ticket: 'second-ticket', remaining: 4, rights: [{ rights: ['folder:read'] }] }) },
    { ok: false, status: 400, json: async () => ({ ticket: 'third-ticket', remaining: 3, error: 'Code is unavailable.' }) },
    { ok: true, json: async () => ({ ticket: 'fourth-ticket', remaining: 2, rights: [{ rights: ['folder:read'] }] }) },
    { ok: true, json: async () => ({ ticket: 'fifth-ticket', remaining: 1, complete: true }) },
  ]);
  await ui.submit('/code/lookup', { code: 'ABCD2345' });
  assert.equal(ui.nodes.get('#consent').hidden, false);
  assert.equal(ui.nodes.get('#rights').children[0].textContent, 'Access token:\nfolder:read');
  assert.match(ui.nodes.get('#remaining').textContent, /^4 attempts remain/);
  await ui.submit('/code/lookup', { code: 'BAD' });
  assert.equal(ui.nodes.get('#consent').hidden, true);
  assert.equal(ui.nodes.get('#error').textContent, 'Code is unavailable.');
  assert.match(ui.nodes.get('#remaining').textContent, /^3 attempts remain/);
  await ui.submit('/code/lookup', { code: 'ABCD2345' });
  assert.equal(ui.nodes.get('#consent').hidden, false);
  assert.equal(ui.nodes.get('[data-choice="allow"]').disabled, false);
  assert.match(ui.nodes.get('#remaining').textContent, /^2 attempts remain/);
  await ui.submit('/code/consent', { choice: 'allow' });
  assert.deepEqual(ui.requests.map(request => [request.path, request.body.ticket]), [
    ['/code/lookup', 'first-ticket'], ['/code/lookup', 'second-ticket'],
    ['/code/lookup', 'third-ticket'], ['/code/consent', 'fourth-ticket'],
  ]);
  assert.equal(ui.nodes.get('#error').textContent, '');
  assert.equal(ui.nodes.get('#lookup').hidden, true);
  assert.match(ui.nodes.get('#result').textContent, /decision is recorded/);
  assert.match(ui.nodes.get('#remaining').textContent, /^1 attempt remains/);
  assert.ok(ui.buttons.every(button => !button.disabled));
  await ui.submit('/code/lookup', {code: 'bad'});
  assert.equal(ui.requests.length, 4, 'a completed form stays closed');
});

test('the consent choices follow the latest code offer', async () => {
  const ui = entry([
    ...[true, false, true].map((identity, index) => answer({identity, rights: [{rights: ['folder:read']}]}, 4 - index)),
    answer({complete: true, push: true}, 1),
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

for (const [label, confirmation] of [
  ['a string as confirmation', {complete: 'yes'}],
  ['a confirmation with a new offer', {complete: true, rights: [{rights: ['folder:read']}]}],
]) test(`a consent response must confirm the decision without ambiguity (${label})`, async () => {
  const ui = entry([answer(confirmation)]);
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
  assert.equal(ui.nodes.get('#error').textContent, 'Wait one minute before entering the code again.');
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
  assert.equal(ui.nodes.get('#error').textContent, 'Wait one minute before entering the code again.');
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

for (const path of ['/code/lookup', '/code/consent']) {
  for (const [label, status, headers] of [
    ['shared', 429, {'retry-after': '60'}],
    ['owner', 429, {}],
    ['stale', 403, {}],
  ]) test(`an interrupted ${label} refusal at ${path} still applies the status and headers`, async () => {
    let read = false;
    const ui = entry([
      {ok: true, json: async () => ({remaining: 1, ticket: 'current', rights: [{rights: ['folder:read']}]})},
      {ok: false, status, headers: new Headers(headers), json: async () => {
        read = true;
        throw new TypeError('incomplete body');
      }},
      answer({complete: true}, 0),
    ], 2);
    await ui.submit('/code/lookup', {code: 'ABCD2345'});
    assert.equal(ui.nodes.get('#consent').hidden, false);
    const decision = path === '/code/consent';
    await ui.submit(path, decision ? {choice: 'allow'} : {code: 'BCDE3456'});
    assert.equal(ui.requests.length, 2);
    assert.equal(ui.nodes.get('#result').textContent, '');
    const reason = ui.nodes.get('#error').textContent;
    const count = ui.nodes.get('#remaining').textContent;
    if (label === 'shared') {
      assert.equal(ui.nodes.get('#consent').hidden, !decision);
      assert.match(reason, /Wait one minute/);
      assert.match(count, /^1 attempt/);
      assert.equal(ui.nodes.get('#lookup').hidden, false);
      assert.equal(ui.nodes.get('[data-choice="deny"]').disabled, false);
      if (decision) {
        assert.equal(ui.nodes.get('#rights').children[0].textContent, 'Access token:\nfolder:read');
        await ui.submit(path, {choice: 'deny'});
        assert.equal(ui.requests[2].body.ticket, 'current');
        assert.equal(ui.requests[2].body.choice, 'deny');
        assert.match(ui.nodes.get('#result').textContent, /decision is recorded/);
        await checkLocked(ui);
      }
    } else {
      assert.match(reason, label === 'stale' ? /Reload the page/ : /No attempts remain/);
      assert.match(count, label === 'stale' ? /^$/ : /^0 attempts/);
      await checkLocked(ui);
    }
    assert.equal(read, false, 'a stalled body must not block recovery');
  });
}

test('a shared 429 leaves the last decision available without repeating the lookup', async () => {
  const ui = entry([
    {ok: true, json: async () => ({remaining: 1, ticket: 'current', rights: [{rights: ['folder:read']}]})},
    {ok: false, status: 429, headers: new Headers({'retry-after': '60'}), json: async () => ({error: 'Wait one minute.'})},
    answer({complete: true}, 0),
  ], 2);
  await ui.submit('/code/lookup', {code: 'ABCD2345'});
  await ui.submit('/code/consent', {choice: 'allow'});
  assert.equal(ui.requests.length, 2);
  assert.equal(ui.nodes.get('#error').textContent, 'Wait one minute before deciding.');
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
    answer({rights: [{rights: ['folder:read']}]}, 1),
    answer({rights: [{rights: ['folder:read']}]}, 0),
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
    answer({rights: [{rights: ['folder:read']}]}, 1),
    answer({complete: true}, 0),
  ]);
  await ui.submit('/code/lookup', {code: 'ABCD2345'});
  await ui.submit('/code/consent', {choice: 'deny'});
  assert.match(ui.nodes.get('#result').textContent, /decision is recorded/);
  assert.equal(ui.nodes.get('#error').textContent, '');
  assert.equal(ui.nodes.get('#consent').hidden, true);
  assert.equal(ui.nodes.get('#lookup').hidden, true);
  await checkLocked(ui);
});
