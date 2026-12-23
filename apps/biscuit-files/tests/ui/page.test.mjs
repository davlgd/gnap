// The Biscuit files page, run on its real script with a small DOM double:
// what it shows of a session comes from its own tables, it reads the state
// once, and a file server's refusal never reads as an access.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { runInNewContext } from 'node:vm';

const html = readFileSync(new URL('../../src/index.html', import.meta.url), 'utf8');
const script = readFileSync(new URL('../../src/app.js', import.meta.url), 'utf8');
const CANARY = 'canary7XQ';

function element(tag) {
  const node = {
    tag, textContent: '', className: '', value: '', disabled: false, dataset: {}, children: [], parent: null,
    replaceChildren(...nodes) { this.children = nodes; },
    append(...nodes) { for (const child of nodes) { child.parent = this; this.children.push(child); } },
    remove() { if (this.parent) this.parent.children.splice(this.parent.children.indexOf(this), 1); },
    addEventListener(type, handler) { this[type] = handler; },
  };
  return node;
}

function page(Clock = Date) {
  const nodes = new Map([...html.matchAll(/\bid="([^"]+)"/g)].map(([, id]) => [`#${id}`, element('')]));
  nodes.get('#seconds').value = '120';
  nodes.get('#file').value = 'notes';
  const buttons = [...html.matchAll(/data-action="([^"]+)"[^>]*>([^<]*)</g)].map(([, action, label]) => {
    const button = element('button');
    button.dataset.action = action;
    button.textContent = label;
    nodes.set(action, button);
    return button;
  });
  const requests = [];
  const context = {
    Date: Clock,
    document: {
      querySelector: selector => nodes.get(selector),
      querySelectorAll: () => buttons,
      createElement: element,
    },
    fetch: (url, options) => new Promise((resolve, reject) => requests.push({ url, options, resolve, reject })),
  };
  runInNewContext(script, context, { timeout: 1000 });
  const reply = (index, status, data) => requests[index].resolve({
    status, json: async () => { if (data === undefined) throw new SyntaxError('not JSON'); return data; },
  });
  const all = () => [...nodes.values()].map(text).join(' | ');
  return { nodes, requests, reply, all, button: action => nodes.get(action) };
}

const text = node => [node.textContent, ...Object.values(node.dataset), ...node.children.map(text)].join(' ');
const settle = () => new Promise(resolve => setImmediate(resolve));
const VIEW = {
  restrictions: [], next_request_uses: 'issued', key_rotations: 0, key_attempts_left: 3,
  previous_key_testable: false, retired_token_testable: false,
};
const held = (extra = {}) => ({ event: 'Biscuit issued.', session: { ...VIEW, ...extra } });
const events = lab => lab.nodes.get('#events').children.map(item => item.textContent);

test('the page reads the session state once, and sets no timer', async () => {
  const lab = page();
  assert.equal(lab.requests.length, 1);
  assert.equal(lab.requests[0].url, '/action/status');
  assert.equal(lab.button('rotate-key').disabled, true, 'waiting for the first view');
  lab.reply(0, 401, null);
  await settle();
  assert.equal(lab.nodes.get('#state').textContent, 'No session');
  assert.equal(lab.nodes.get('#initial-rights').hidden, false);
  assert.equal(lab.nodes.get('#error').textContent, '', 'opening without a session is no error');
  assert.equal(lab.button('read').disabled, true);
  assert.equal(lab.button('rotate-key').disabled, true);
  assert.equal(lab.button('start').disabled, false);
  assert.equal(lab.button('status').disabled, false);
  assert.equal(lab.requests.length, 1, 'no further read');
});

test('a late first read never overwrites what an action showed', async () => {
  const lab = page();
  const started = lab.button('start').click();
  lab.reply(1, 200, held());
  await started;
  assert.equal(lab.nodes.get('#state').textContent, 'Held by the client');
  lab.reply(0, 401, null);
  await settle();
  assert.equal(lab.nodes.get('#state').textContent, 'Held by the client');
  assert.equal(lab.button('read').disabled, false);
  assert.equal(lab.button('rotate-key').disabled, false);
});

test('one action at a time: a second click while one runs sends nothing', async () => {
  const lab = page();
  const first = lab.button('start').click();
  lab.button('start').click();
  lab.button('read').click();
  assert.equal(lab.requests.length, 2, 'the first read and one start');
  assert.equal(lab.button('status').disabled, true, 'every command is locked meanwhile');
  lab.reply(1, 200, held());
  await first;
  assert.equal(lab.button('status').disabled, false);
});

test("the file server's refusal reads as a refusal, though the client answered 200", async () => {
  const lab = page();
  lab.reply(0, 200, held());
  await settle();
  const read = lab.button('read-draft').click();
  lab.reply(1, 200, { ...held(), event: 'A freshly signed request reached the RS.', status: 403, result: { error: 'request refused' } });
  await read;
  assert.equal(lab.nodes.get('#outcome').textContent, 'Read the draft: refused, the file server answered 403');
  assert.equal(lab.nodes.get('#outcome').dataset.outcome, 'refused');
  assert.match(lab.nodes.get('#result').textContent, /request refused/);
  const accepted = lab.button('read').click();
  lab.reply(2, 200, { ...held(), status: 200, result: { content: 'Synthetic notes' } });
  await accepted;
  assert.equal(lab.nodes.get('#outcome').textContent, 'Read the notes: accepted, the file server answered 200');
  assert.equal(lab.nodes.get('#outcome').dataset.outcome, 'accepted');
  assert.deepEqual(events(lab).slice(-2), ['Read the draft — HTTP 403 (refused)', 'Read the notes — HTTP 200 (accepted)']);
});

test('the access guide follows the blocks on reload, independently of the selected file', async () => {
  for (const [files, expected, unknownFile] of [
    [['notes'], /restricted to the notes.*Rotate.*write the draft/],
    [['draft', 'draft'], /restricted to the draft.*Rotate.*read the notes/],
    [['notes', 'draft'], /Neither file.*[Rr]otate/],
    [Array(8).fill('notes'), /restricted to the notes/],
    [Array(9).fill('notes'), /Check the blocks/],
    [['notes', CANARY], /Check the blocks/, true],
    [['toString'], /Check the blocks/, true],
    [[['notes']], /Check the blocks/, true],
    [[], /Check the blocks/],
  ]) {
    const lab = page();
    const restrictions = files.map(file => ({file, until: 1}));
    lab.reply(0, 200, held({next_request_uses: 'restricted', restrictions}));
    await settle();
    const guide = lab.nodes.get('#access-guide');
    assert.equal(lab.nodes.get('#initial-rights').hidden, true);
    assert.match(guide.textContent, expected);
    assert.doesNotMatch(guide.textContent, /you can|will accept|canary7XQ/);
    if (unknownFile) assert.match(lab.nodes.get('#restrictions').textContent, /An unknown file/);
  }
});

test('a rotation suggests only a probe that the client can send', async () => {
  for (const [action, field, words] of [
    ['rotate', 'retired_token_testable', 'Test the retired token'],
    ['rotate-key', 'previous_key_testable', 'Try the previous key'],
  ]) {
    for (const ready of [true, false]) {
      const lab = page();
      lab.reply(0, 200, held());
      await settle();
      const rotated = lab.button(action).click();
      lab.reply(1, 200, held({[field]: ready}));
      await rotated;
      assert.equal(lab.nodes.get('#renew-feedback').textContent.includes(words), ready, action);
    }
  }
});

test('a failed action without a session decision leaves every fact unknown', async () => {
  const cases = [
    [400, { error: 'RS unavailable' }, 'The client could not complete this action (RS unavailable). Check the session state.'],
    [400, { code: 'other', error: 'request refused' }, 'The client could not complete this action (request refused). Check the session state.'],
    [503, { code: 'session_action_limit' }, 'The client gave no usable answer. Check the session state.'],
    [503, { error: 'request refused' }, 'The client gave no usable answer. Check the session state.'],
    [200, undefined, 'The client gave no usable answer. Check the session state.'],
    [200, [held()], 'The client gave no usable answer. Check the session state.'],
  ];
  for (const [status, data, message] of cases) {
    const lab = page();
    lab.reply(0, 200, held({ restrictions: [{ file: 'notes', until: 1 }], next_request_uses: 'restricted' }));
    await settle();
    assert.equal(lab.nodes.get('#next').textContent, 'The token with its restrictive blocks');
    const rotated = lab.button('rotate').click();
    lab.reply(1, status, data);
    await rotated;
    for (const id of ['#next', '#restrictions', '#rotations', '#retired', '#previous']) {
      assert.equal(lab.nodes.get(id).textContent, 'Unknown', `${status} ${id}`);
    }
    assert.equal(lab.nodes.get('#state').textContent, 'Unknown');
    assert.equal(lab.nodes.get('#initial-rights').hidden, true);
    assert.match(lab.nodes.get('#access-guide').textContent, /Check the session state/);
    assert.equal(lab.nodes.get('#error').textContent, message);
    assert.equal(lab.nodes.get('#renew-feedback').textContent, message);
    assert.equal(lab.nodes.get('#renew-feedback').dataset.outcome, undefined);
    assert.equal(lab.button('read').disabled, false, 'the server decides');
    assert.equal(lab.button('rotate-key').disabled, true, 'check the session before spending an attempt');
  }
  const lab = page();
  const started = lab.button('start').click();
  lab.requests[1].reject(new TypeError('network'));
  await started;
  assert.equal(lab.nodes.get('#state').textContent, 'Unknown');
  assert.match(lab.nodes.get('#error').textContent, /could not be reached/);
});

test('a missing session offers a fresh start after an uncertain rotation', async () => {
  const lab = page();
  lab.reply(0, 200, held({ next_request_uses: 'restricted', restrictions: [{file: 'notes', until: 1}] }));
  await settle();
  const rotate = lab.button('rotate').click();
  lab.reply(1, 503, null);
  await rotate;
  assert.equal(lab.nodes.get('#initial-rights').hidden, true);
  assert.match(lab.nodes.get('#access-guide').textContent, /Check the session state/);
  const check = lab.button('status').click();
  lab.reply(2, 401, null);
  await check;
  assert.equal(lab.nodes.get('#state').textContent, 'No session');
  assert.equal(lab.nodes.get('#initial-rights').hidden, false);
  assert.equal(lab.nodes.get('#access-guide').textContent, '');
  assert.equal(lab.button('start').disabled, false);
  assert.equal(lab.button('write').disabled, true);
});

for (const [action, panel, description] of [
  ['status', 'access', 'Action limit reached'],
  ['revoke', 'renew', 'Token revoked'],
  ['rotate', 'renew', 'Token rotated'],
  ['rotate-key', 'renew', 'Key and token rotated'],
  ['attenuate', 'restrict', 'Restriction added'],
  ['read', 'access', 'file server answered 200'],
  ['check-retired', 'retired', 'file server answered 403'],
]) {
  test(`the final ${action} keeps its result and offers only a fresh start`, async () => {
    const lab = page();
    lab.reply(0, 200, held({ retired_token_testable: true }));
    await settle();
    const last = lab.button(action).click();
    assert.equal(lab.requests[1].url, '/action/' + action);
    const status = action === 'read' ? 200 : action === 'check-retired' ? 403 : null;
    const final = held({
      next_request_uses: action === 'revoke' ? 'none' : action === 'attenuate' ? 'restricted' : 'issued',
      previous_key_testable: action === 'rotate-key', retired_token_testable: true,
    });
    if (status) Object.assign(final, {status, result: {name: 'notes'}});
    lab.reply(1, 200, {...final, actions_exhausted: true});
    await last;
    const message = lab.nodes.get('#' + panel + '-feedback').textContent;
    assert.ok(message.includes(description), message);
    assert.match(message, /Action limit reached.*Start a session/);
    assert.equal(lab.nodes.get('#error').textContent, '');
    assert.equal(lab.nodes.get('#state').textContent, 'Action limit reached');
    const advice = ['#access-guide', '#next', '#retired', '#previous', '#rotations', '#' + panel + '-feedback'];
    for (const id of advice) {
      assert.doesNotMatch(lab.nodes.get(id).textContent,
        /can be presented|Can sign|attempts? left|next request uses|Present the retired token(?!:)|Check the session state/);
    }
    if (status) {
      assert.match(lab.nodes.get('#outcome').textContent, new RegExp(description));
      assert.match(lab.nodes.get('#result').textContent, /notes/);
    }
    for (const name of ['read', 'status', 'rotate', 'revoke', 'check-retired', 'check-old-key']) {
      assert.equal(lab.button(name).disabled, true, name);
    }
    assert.equal(lab.requests.length, 2);
    assert.equal(lab.button('start').disabled, false);
    const fresh = lab.button('start').click();
    lab.reply(2, 200, held());
    await fresh;
    assert.equal(lab.button('read').disabled, false);
    assert.doesNotMatch(lab.all(), /Action limit reached/);
  });
}

test('the last action may be a page load or a failed attempt', async () => {
  const lab = page();
  lab.reply(0, 200, {...held(), actions_exhausted: true});
  await settle();
  assert.match(lab.nodes.get('#access-feedback').textContent, /Action limit reached.*Start a session/);
  assert.equal(lab.button('status').disabled, true);
  assert.equal(lab.nodes.get('#error').textContent, '');
  const other = page();
  other.reply(0, 200, held());
  await settle();
  const rotate = other.button('rotate-key').click();
  other.reply(1, 400, {error: 'key generation is busy', actions_exhausted: true});
  await rotate;
  assert.equal(other.nodes.get('#state').textContent, 'Action limit reached');
  assert.match(other.nodes.get('#renew-feedback').textContent, /key generation is busy.*Start a session/);
  assert.doesNotMatch(other.nodes.get('#error').textContent, /Check the session state/);
  assert.equal(other.button('status').disabled, true);
  assert.equal(other.button('start').disabled, false);
});

test('only a new session can recover from the action limit', async () => {
  for (const reload of [false, true]) {
    const lab = page();
    const refusal = {code: 'session_action_limit', error: 'session action limit reached; start again'};
    if (reload) {
      lab.reply(0, 400, refusal);
      await settle();
    } else {
      lab.reply(0, 200, held());
      await settle();
      const read = lab.button('read').click();
      lab.reply(1, 200, {...held(), status: 200, result: {name: 'notes'}});
      await read;
      const answer = lab.nodes.get('#outcome').textContent;
      assert.match(answer, /accepted/);
      const status = lab.button('status').click();
      lab.reply(2, 400, refusal);
      await status;
      assert.equal(lab.nodes.get('#outcome').textContent, answer);
    }
    assert.equal(lab.nodes.get('#state').textContent, 'Action limit reached');
    assert.match(lab.nodes.get('#access-feedback').textContent, /Start a session/);
    for (const id of ['#access-guide', '#access-feedback', '#error', '#next']) {
      assert.doesNotMatch(lab.nodes.get(id).textContent, /Check the session state|[Tt]oken revoked/);
    }
    const sent = lab.requests.length;
    for (const name of ['read', 'status', 'rotate', 'revoke', 'check-retired']) {
      assert.equal(lab.button(name).disabled, true, name);
      await lab.button(name).click();
    }
    assert.equal(lab.requests.length, sent);
    const start = lab.button('start').click();
    lab.reply(sent, 200, held());
    await start;
    assert.equal(lab.button('status').disabled, false);
    assert.equal(lab.button('read').disabled, false);
    assert.equal(lab.nodes.get('#state').textContent, 'Held by the client');
  }
});

test('a lost session offers a fresh start on a status check and on reload', async () => {
  const lost = { error: 'session missing or expired' };
  for (const reload of [false, true]) {
    const lab = page();
    if (reload) {
      lab.reply(0, 401, lost);
      await settle();
      assert.equal(lab.nodes.get('#error').textContent, '');
    } else {
      lab.reply(0, 200, held({ next_request_uses: 'restricted', restrictions: [{ file: 'notes', until: 1 }] }));
      await settle();
      const check = lab.button('status').click();
      lab.reply(1, 401, lost);
      await check;
      assert.match(lab.nodes.get('#error').textContent, /Start a session/);
    }
    assert.equal(lab.nodes.get('#state').textContent, 'No session');
    assert.equal(lab.nodes.get('#next').textContent, 'No token to present');
    assert.equal(lab.nodes.get('#initial-rights').hidden, false);
    assert.equal(lab.nodes.get('#access-guide').textContent, '');
    assert.match(lab.nodes.get('#access-feedback').textContent, /Start a session/);
    assert.equal(lab.button('status').disabled, false);
    assert.equal(lab.button('start').disabled, false);
    const sent = lab.requests.length;
    for (const name of ['read', 'write', 'read-draft', 'write-notes', 'rotate', 'rotate-key', 'revoke', 'attenuate', 'check-old-key', 'check-retired']) {
      assert.equal(lab.button(name).disabled, true, name);
      await lab.button(name).click();
    }
    assert.equal(lab.requests.length, sent);
    const start = lab.button('start').click();
    lab.reply(sent, 200, held());
    await start;
    assert.equal(lab.nodes.get('#state').textContent, 'Held by the client');
    assert.equal(lab.button('read').disabled, false);
  }
});

test('a value the page does not know shows as unknown, prototype names included', async () => {
  const lab = page();
  lab.reply(0, 200, held({
    next_request_uses: 'toString', key_rotations: '1', key_attempts_left: -1,
    retired_token_testable: 'yes', previous_key_testable: null,
    restrictions: [{ file: '__proto__', until: 1 }, { file: 'notes', until: 'soon' }, null],
  }));
  await settle();
  assert.equal(lab.nodes.get('#next').textContent, 'Unknown');
  assert.equal(lab.nodes.get('#rotations').textContent, 'Unknown');
  assert.equal(lab.nodes.get('#retired').textContent, 'Unknown');
  assert.equal(lab.nodes.get('#previous').textContent, 'Unknown');
  assert.equal(lab.button('check-retired').disabled, true);
  const lines = lab.nodes.get('#restrictions').textContent.split('\n');
  assert.equal(lines.length, 4);
  assert.equal(lines[0], '3 blocks (limit 8)');
  assert.match(lines[1], /^An unknown file until /);
  assert.equal(lines[2], 'The notes until an unknown time');
  assert.equal(lines[3], 'An unknown file until an unknown time');
});

test('the blocks show in order, eight at most, and the rest is counted', async () => {
  // Exercise the spacing independently of the test machine's clock format.
  const lab = page(class extends Date {
    toLocaleTimeString() { return `3:12:0${this.getUTCSeconds()} AM`; }
  });
  const restrictions = Array.from({ length: 10 }, (_, i) => ({ file: i % 2 ? 'draft' : 'notes', until: 1_800_000_000 + i }));
  lab.reply(0, 200, held({ restrictions }));
  await settle();
  const lines = lab.nodes.get('#restrictions').textContent.split('\n');
  assert.equal(lines.length, 10);
  assert.equal(lines[0], '10 blocks (limit 8)');
  for (let i = 0; i < 8; i++) {
    assert.equal(lines[i + 1], `The ${i % 2 ? 'draft' : 'notes'} until 3:12:0${i}\u00a0AM`);
  }
  assert.equal(lines[9], '2 more');
});

test('a restriction is sent only with a whole number of seconds from 1 to 600', async () => {
  for (const raw of ['', ' ', 'abc', '0', '601', '12.5', '1e2', '-5', '0x10', '1000']) {
    const lab = page();
    lab.reply(0, 200, held());
    await settle();
    lab.nodes.get('#seconds').value = raw;
    await lab.button('attenuate').click();
    assert.equal(lab.requests.length, 1, `${JSON.stringify(raw)} is not sent`);
    assert.equal(lab.nodes.get('#error').textContent, 'Enter a whole number of seconds from 1 to 600.');
  }
  const lab = page();
  lab.reply(0, 200, held());
  await settle();
  lab.nodes.get('#file').value = '__proto__';
  await lab.button('attenuate').click();
  assert.equal(lab.requests.length, 1);
  lab.nodes.get('#file').value = 'draft';
  lab.nodes.get('#seconds').value = ' 30 ';
  const sent = lab.button('attenuate').click();
  assert.deepEqual(JSON.parse(lab.requests[1].options.body), { file: 'draft', seconds: 30 });
  lab.reply(1, 200, held());
  await sent;
});

test("only the file server's body reaches the result block; the view's other members reach nothing", async () => {
  const lab = page();
  lab.reply(0, 200, { event: 'Private session present.', session: { ...VIEW, token: CANARY, restrictions: [{ file: 'notes', until: 1, key: CANARY }] } });
  await settle();
  assert.ok(!lab.all().includes(CANARY));
  const read = lab.button('read').click();
  lab.reply(1, 200, { ...held(), status: 200, result: { content: CANARY } });
  await read;
  assert.ok(lab.nodes.get('#result').textContent.includes(CANARY));
  lab.nodes.get('#result').textContent = '';
  assert.ok(!lab.all().includes(CANARY), 'nowhere else');
});

test('the events stay bounded', async () => {
  const lab = page();
  lab.reply(0, 200, held());
  await settle();
  for (let i = 1; i <= 25; i += 1) {
    const checked = lab.button('read').click();
    lab.reply(i, 200, { ...held(), status: 200 + i, event: CANARY });
    await checked;
  }
  assert.equal(events(lab).length, 20);
  assert.equal(events(lab)[0], 'Read the notes — HTTP 206 (accepted)');
  assert.equal(events(lab)[19], 'Read the notes — HTTP 225 (accepted)');
});

test('the timeline uses local labels and never treats a session check as a file request', async () => {
  const lab = page();
  lab.reply(0, 200, { ...held(), event: CANARY, result: CANARY, status: 403 });
  await settle();
  assert.deepEqual(events(lab), ['Session state — The token as issued']);
  const checked = lab.button('status').click();
  lab.reply(1, 200, { ...held(), event: CANARY, result: CANARY, status: 401 });
  await checked;
  assert.equal(events(lab).at(-1), 'Check the session state — The token as issued');
  assert.equal(lab.nodes.get('#access-feedback').dataset.outcome, undefined);
  assert.equal(lab.nodes.get('#outcome').textContent, '');
  assert.ok(!lab.all().includes(CANARY));
  const read = lab.button('read').click();
  lab.reply(2, 200, { ...held(), event: CANARY, result: CANARY });
  await read;
  assert.match(lab.nodes.get('#access-feedback').textContent, /No file server answer/);
  assert.equal(events(lab).length, 2);
  assert.ok(!lab.all().includes(CANARY));
});

test('the key line counts rotations and attempts in words', async () => {
  for (const [rotated, left, line] of [
    [0, 3, 'Never rotated. 3 attempts left.'],
    [1, 1, 'Rotated once. 1 attempt left.'],
    [2, 0, 'Rotated 2 times. 0 attempts left.'],
  ]) {
    const lab = page();
    lab.reply(0, 200, held({ key_rotations: rotated, key_attempts_left: left }));
    await settle();
    assert.equal(lab.nodes.get('#rotations').textContent, line);
  }
});

test('the panel says how many blocks a token may still take', async () => {
  const lab = page();
  lab.reply(0, 200, held());
  await settle();
  assert.equal(lab.nodes.get('#restrictions').textContent, 'None yet (limit 8)');
});

test('the last block stops further restrictions, leaving the server to decide file requests', async () => {
  const lab = page();
  const blocks = Array.from({ length: 8 }, () => ({ file: 'notes', until: 1 }));
  const restricted = restrictions => held({ next_request_uses: 'restricted', restrictions });
  lab.reply(0, 200, restricted(blocks.slice(1)));
  await settle();
  assert.equal(lab.button('attenuate').disabled, false);
  const last = lab.button('attenuate').click();
  assert.equal(lab.requests[1].url, '/action/attenuate');
  lab.reply(1, 200, restricted(blocks));
  await last;
  assert.equal(lab.button('attenuate').disabled, true);
  for (const action of ['read', 'write', 'read-draft', 'write-notes', 'rotate', 'rotate-key', 'revoke']) {
    assert.equal(lab.button(action).disabled, false, action);
  }
});

test('a key change needs a current token and a known remaining attempt', async () => {
  for (const state of [
    { key_attempts_left: '1' }, { key_attempts_left: 0.5 }, { key_attempts_left: -1 },
    { key_rotations: -1 }, { key_rotations: 1, key_attempts_left: 3 },
    { next_request_uses: 'unknown' }, { next_request_uses: ['issued'] },
  ]) {
    const lab = page();
    lab.reply(0, 200, held(state));
    await settle();
    assert.equal(lab.button('rotate-key').disabled, true, JSON.stringify(state));
    assert.equal(lab.nodes.get(state.next_request_uses ? '#next' : '#rotations').textContent, 'Unknown');
  }
  const lab = page();
  lab.reply(0, 200, held({ next_request_uses: 'restricted', key_attempts_left: 1, previous_key_testable: 'yes' }));
  await settle();
  assert.equal(lab.button('rotate-key').disabled, false, 'two attempts failed');
  assert.equal(lab.button('check-old-key').disabled, true);
  assert.equal(lab.button('check-retired').disabled, true);
  const last = lab.button('rotate-key').click();
  assert.equal(lab.requests[1].url, '/action/rotate-key');
  lab.reply(1, 200, held({ key_rotations: 1, key_attempts_left: 0, previous_key_testable: true, retired_token_testable: true }));
  await last;
  assert.equal(lab.button('rotate-key').disabled, true, 'no attempts left');
  for (const action of ['rotate', 'revoke', 'check-old-key', 'check-retired']) {
    assert.equal(lab.button(action).disabled, false, action);
  }
  const check = lab.button('check-old-key').click();
  lab.reply(2, 200, { ...held(), event: CANARY, status: 403 });
  await check;
  assert.equal(events(lab).at(-1), 'Sign with the previous key — HTTP 403 (refused)');
});

test('a session without a current token can still hold a retired token, including on page load', async () => {
  for (const retired of [true, false]) {
    const lab = page();
    lab.reply(0, 200, held({ next_request_uses: 'none', retired_token_testable: retired }));
    await settle();
    const guide = lab.nodes.get('#access-feedback').textContent;
    assert.equal(lab.nodes.get('#initial-rights').hidden, true);
    assert.match(lab.nodes.get('#access-guide').textContent, /no current token/);
    assert.match(guide, /start a new session/i);
    assert.equal(guide.includes('Present the retired token'), retired);
    assert.equal(lab.button('check-retired').disabled, !retired);
    assert.equal(lab.button('rotate-key').disabled, true);
    assert.equal(lab.button('status').disabled, false);
    assert.equal(lab.button('start').disabled, false);
  }
});

test('only 401 and 403 read as refusals; another status is the server failing to decide', async () => {
  for (const [status, line, kind] of [
    [403, 'Read the notes: refused, the file server answered 403', 'refused'],
    [401, 'Read the notes: refused, the file server answered 401', 'refused'],
    [503, 'Read the notes: not decided, the file server answered 503', 'failed'],
    [500, 'Read the notes: not decided, the file server answered 500', 'failed'],
    [204, 'Read the notes: accepted, the file server answered 204', 'accepted'],
    [100, 'Read the notes: not decided, the file server answered 100', 'failed'],
    [599, 'Read the notes: not decided, the file server answered 599', 'failed'],
    [99, 'Read the notes: the client relayed no valid status', undefined],
    [600, 'Read the notes: the client relayed no valid status', undefined],
    [200.5, 'Read the notes: the client relayed no valid status', undefined],
    [42, 'Read the notes: the client relayed no valid status', undefined],
    [700, 'Read the notes: the client relayed no valid status', undefined],
    ['403', 'Read the notes: the client relayed no valid status', undefined],
  ]) {
    const lab = page();
    lab.reply(0, 200, held());
    await settle();
    const read = lab.button('read').click();
    lab.reply(1, 200, { ...held(), status, event: CANARY, result: { error: CANARY } });
    await read;
    assert.equal(lab.nodes.get('#outcome').textContent, line, String(status));
    assert.equal(lab.nodes.get('#outcome').dataset.outcome, kind, String(status));
    const verdict = kind === 'failed' ? 'not decided' : kind;
    assert.equal(events(lab).at(-1), kind
      ? `Read the notes — HTTP ${status} (${verdict})`
      : 'Read the notes — invalid file server status');
  }
});


test('session management updates the next token without replaying a file result', async () => {
  const lab = page();
  const issue = async (action, data) => {
    const operation = lab.button(action).click();
    lab.reply(lab.requests.length - 1, 200, data);
    await operation;
  };
  await issue('start', held());
  assert.match(lab.nodes.get('#access-feedback').textContent, /Session started/);
  await issue('read', { ...held(), status: 200, result: { content: CANARY } });
  assert.match(lab.nodes.get('#access-feedback').textContent, /accepted.*200/);
  assert.ok(!lab.nodes.get('#access-feedback').textContent.includes(CANARY));
  const restricted = held({ next_request_uses: 'restricted', restrictions: [{file: 'notes', until: 1}] });
  await issue('attenuate', restricted);
  assert.equal(lab.nodes.get('#access-feedback').textContent, '');
  assert.match(lab.nodes.get('#restrict-feedback').textContent, /restricted token/);
  await issue('write', { ...restricted, status: 403 });
  assert.equal(lab.nodes.get('#initial-rights').hidden, true);
  assert.match(lab.nodes.get('#access-guide').textContent, /restricted to the notes/);
  assert.equal(events(lab).at(-1), 'Write the draft — HTTP 403 (refused)');
  assert.equal(lab.nodes.get('#restrict-feedback').textContent, '');
  const answer = lab.nodes.get('#outcome').textContent;
  assert.match(answer, /refused.*403/);
  assert.equal(lab.nodes.get('#access-feedback').textContent, answer);
  await issue('rotate', held());
  assert.equal(lab.nodes.get('#initial-rights').hidden, false);
  assert.equal(lab.nodes.get('#access-guide').textContent, '');
  assert.match(lab.nodes.get('#renew-feedback').textContent, /rotated.*original rights/);
  const revoked = held({ next_request_uses: 'none', retired_token_testable: true });
  await issue('revoke', revoked);
  assert.match(lab.nodes.get('#renew-feedback').textContent, /revoked.*no token/);
  assert.equal(lab.nodes.get('#state').textContent, 'Held by the client');
  assert.equal(lab.nodes.get('#next').textContent, 'No token to present');
  assert.equal(lab.nodes.get('#outcome').textContent, answer);
  const sent = lab.requests.length;
  for (const action of ['rotate-key', 'rotate', 'revoke', 'read', 'write', 'read-draft', 'write-notes', 'attenuate', 'check-old-key']) {
    assert.equal(lab.button(action).disabled, true, action);
    lab.button(action).click();
    assert.equal(lab.requests.length, sent, action);
  }
  assert.equal(lab.button('check-retired').disabled, false);
  await issue('check-retired', { ...revoked, status: 401 });
  assert.match(lab.nodes.get('#retired-feedback').textContent, /refused.*401/);
  await issue('check-retired', { ...revoked, status: 503 });
  assert.equal(events(lab).at(-1), 'Present the retired token — HTTP 503 (not decided)');
  assert.match(lab.nodes.get('#retired-feedback').textContent, /not decided.*503/);
  assert.doesNotMatch(lab.nodes.get('#retired-feedback').textContent, /refused/);
});


test('only a successful new session clears the previous file and event history', async () => {
  const lab = page();
  lab.reply(0, 200, held());
  await settle();
  const read = lab.button('read').click();
  lab.reply(1, 200, { ...held(), status: 200, result: { content: CANARY } });
  await read;
  const failed = lab.button('start').click();
  lab.reply(2, 503, null);
  await failed;
  assert.ok(lab.nodes.get('#result').textContent.includes(CANARY));
  const started = lab.button('start').click();
  lab.reply(3, 200, held());
  await started;
  assert.equal(lab.nodes.get('#result').textContent, '');
  assert.equal(lab.nodes.get('#outcome').textContent, 'No file request yet.');
  assert.equal(lab.nodes.get('#outcome').dataset.outcome, undefined);
  assert.equal(lab.nodes.get('#events').children.length, 1);
});

