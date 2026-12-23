'use strict';
// The Biscuit files page. It sends one action at a time and shows the client's
// closed description of the session it holds. Words for closed values come
// from the tables below; the server's own sentences go in as text only, and a
// file server's answer only goes in the result block.

const STATES = { held: 'Held by the client', none: 'No session', limited: 'Action limit reached', unknown: 'Unknown' };
const NEXT = {
  restricted: 'The token with its restrictive blocks',
  issued: 'The token as issued',
  none: 'No token to present',
};
const FILES = { notes: 'The notes', draft: 'The draft' };
// The client's limits per token and per session.
const MAX_RESTRICTIONS = 8;
const MAX_KEY_ATTEMPTS = 3;
const MAX_EVENTS = 20;
const FILE_REQUESTS = ['read', 'write', 'read-draft', 'write-notes'];
const FILE_ACTIONS = [...FILE_REQUESTS, 'check-retired', 'check-old-key'];

const buttons = [...document.querySelectorAll('button[data-action]')];
const node = selector => document.querySelector(selector);
let known = 'unknown';
let available = new Set();
let busy = false;
let generation = 0;

const count = value => Number.isInteger(value) && value >= 0;
const knownFile = file => typeof file === 'string' && Object.hasOwn(FILES, file);
const label = (table, value) => (typeof value === 'string' && Object.hasOwn(table, value) ? table[value] : 'Unknown');

// Failed attempts consume the allowance without increasing the rotations.
function keyCounts(facts) {
  return count(facts.key_rotations) && count(facts.key_attempts_left)
    && facts.key_rotations + facts.key_attempts_left <= MAX_KEY_ATTEMPTS;
}

function setState(state) {
  known = Object.hasOwn(STATES, state) ? state : 'unknown';
  node('#state').textContent = STATES[known];
  node('#state').dataset.state = known;
}

// Offer requests the client can send. Only the file server decides whether
// a token's rights or restrictions allow them. A retired token stands alone.
function actions(facts) {
  const ready = new Set();
  if (facts.retired_token_testable === true) ready.add('check-retired');
  if (!['issued', 'restricted'].includes(facts.next_request_uses)) return ready;
  for (const action of [...FILE_REQUESTS, 'rotate', 'revoke']) ready.add(action);
  if (facts.previous_key_testable === true) ready.add('check-old-key');
  if (Array.isArray(facts.restrictions) && facts.restrictions.length < MAX_RESTRICTIONS) ready.add('attenuate');
  if (keyCounts(facts) && facts.key_attempts_left > 0) ready.add('rotate-key');
  return ready;
}

// The selector sets up a future block. Only the client's current blocks
// describe the token, and none of them guarantees a successful request.
function restrictedGuide(list) {
  if (!Array.isArray(list) || !list.length || list.length > MAX_RESTRICTIONS
      || !list.every(block => knownFile(block?.file))) {
    return 'The token is restricted. Check the blocks in Session.';
  }
  if (list.every(block => block.file === 'notes')) {
    return 'The token is restricted to the notes. Rotate it to restore the right to write the draft.';
  }
  if (list.every(block => block.file === 'draft')) {
    return 'The token is restricted to the draft. Rotate it to restore the right to read the notes.';
  }
  return 'Neither file matches all the blocks. Rotate the token to restore the original rights.';
}

// The facts of a session the client holds, or Unknown for each.
function renderView(view, noSession = false) {
  const valid = view !== null && typeof view === 'object' && !Array.isArray(view);
  setState(noSession ? 'none' : valid ? 'held' : 'unknown');
  const facts = valid ? view : {};
  available = actions(facts);
  const uses = noSession ? 'none' : facts.next_request_uses;
  const initial = noSession || uses === 'issued';
  node('#initial-rights').hidden = !initial;
  node('#access-guide').textContent = initial ? ''
    : uses === 'restricted' ? restrictedGuide(facts.restrictions)
    : uses === 'none' ? 'The client has no current token.'
    : 'Check the session state to see which token the client holds.';
  node('#next').textContent = label(NEXT, uses);
  node('#restrictions').textContent = blocks(facts.restrictions);
  node('#rotations').textContent = keyCounts(facts)
    ? `${rotations(facts.key_rotations)}. ${facts.key_attempts_left} ${facts.key_attempts_left === 1 ? 'attempt' : 'attempts'} left.`
    : 'Unknown';
  node('#retired').textContent = facts.retired_token_testable === true ? 'Kept, and can be presented'
    : facts.retired_token_testable === false ? 'None yet' : 'Unknown';
  node('#previous').textContent = facts.previous_key_testable === true ? 'Can sign a request for the current token'
    : facts.previous_key_testable === false ? 'Nothing to test now' : 'Unknown';
}

const rotations = n => (n === 0 ? 'Never rotated' : n === 1 ? 'Rotated once' : `Rotated ${n} times`);

function blocks(list) {
  if (!Array.isArray(list)) return 'Unknown';
  const total = list.length === 0 ? 'None yet' : `${list.length} ${list.length === 1 ? 'block' : 'blocks'}`;
  const lines = [`${total} (limit ${MAX_RESTRICTIONS})`];
  for (const block of list.slice(0, MAX_RESTRICTIONS)) {
    const file = knownFile(block?.file) ? FILES[block.file] : 'An unknown file';
    // Keep the local time together, including a separate AM or PM.
    const until = block !== null && typeof block === 'object' && count(block.until)
      ? new Date(block.until * 1000).toLocaleTimeString().replaceAll(' ', '\u00a0') : 'an unknown time';
    lines.push(`${file} until ${until}`);
  }
  if (list.length > MAX_RESTRICTIONS) lines.push(`${list.length - MAX_RESTRICTIONS} more`);
  return lines.join('\n');
}

// Nothing is known any more: the client may have acted before it failed.
function unknown(message) {
  renderView(null);
  // A file request can still reach the server. Check the state before
  // changing credentials or spending another key-generation attempt.
  available = new Set(FILE_REQUESTS);
  node('#error').textContent = message;
}

function event(text) {
  const item = document.createElement('li');
  item.textContent = text;
  const list = node('#events');
  list.append(item);
  while (list.children.length > MAX_EVENTS) list.children[0].remove();
}

// Only 401 and 403 are refusals of access; another failure is the server's
// own, such as a 503 when it can't reach the authorization server.
const OUTCOMES = { accepted: 'accepted', refused: 'refused', failed: 'not decided' };
function outcomeOf(status) {
  if (!Number.isInteger(status) || status < 100 || status > 599) return 'unknown';
  if (status >= 200 && status < 300) return 'accepted';
  return status === 401 || status === 403 ? 'refused' : 'failed';
}

// The file server's answer, which the client relays inside its own, under
// the name of the button that asked for it.
function renderResource(data, asked) {
  if (!Object.hasOwn(data, 'status')) return;
  const outcome = node('#outcome');
  const kind = outcomeOf(data.status);
  outcome.textContent = kind === 'unknown'
    ? `${asked}: the client relayed no valid status`
    : `${asked}: ${OUTCOMES[kind]}, the file server answered ${data.status}`;
  if (kind === 'unknown') delete outcome.dataset.outcome; else outcome.dataset.outcome = kind;
  event(kind === 'unknown' ? `${asked} — invalid file server status`
    : `${asked} — HTTP ${data.status} (${OUTCOMES[kind]})`);
  node('#result').textContent = JSON.stringify(data.result ?? null, null, 2);
}

// Checking a session counts as an action too.
function unlock() {
  for (const button of buttons) {
    const action = button.dataset.action;
    button.disabled = action !== 'start' && (known === 'limited' || (action !== 'status' && !available.has(action)));
  }
}

const restart = 'Action limit reached. Start a session to continue.';
function limitReached(view) {
  setState('limited');
  node('#next').textContent = 'No more requests in this session';
  node('#initial-rights').hidden = true;
  node('#access-guide').textContent = 'Session checks and failed attempts count toward the limit.';
  if (view && keyCounts(view)) node('#rotations').textContent = rotations(view.key_rotations);
  node('#retired').textContent = 'No requests left';
  node('#previous').textContent = 'No requests left';
}

// The client's answer, read whole before anything is shown.
async function read(response) {
  let data = null;
  try { data = await response.json(); } catch { data = null; }
  return { status: response.status, data };
}

// What the client answered. Its HTTP status is the client's, never the file
// server's: a refused file request still arrives in a 200.
function show({ status, data }, action, asked) {
  const object = data !== null && typeof data === 'object' && !Array.isArray(data);
  if (status === 200 && object) {
    node('#error').textContent = '';
    renderView(data.session);
    if (data.actions_exhausted === true) limitReached(data.session);
    if (FILE_ACTIONS.includes(action)) renderResource(data, asked);
    else event(`${asked} — ${node('#next').textContent}`);
  } else if (status === 401) {
    renderView(null, true);
    node('#error').textContent = 'No session for this browser. Start a session.';
  } else if (status === 400 && object && data.code === 'session_action_limit') {
    renderView(null);
    limitReached();
    node('#error').textContent = restart;
  } else if (status === 400 && object && data.actions_exhausted === true && typeof data.error === 'string') {
    renderView(null);
    limitReached();
    node('#error').textContent = `The client could not complete this action (${data.error}). ${restart}`;
  } else if (status === 400 && object && typeof data.error === 'string') {
    unknown(`The client could not complete this action (${data.error}). Check the session state.`);
  } else {
    unknown('The client gave no usable answer. Check the session state.');
  }
}

const panels = {
  start: 'access', status: 'access', read: 'access', write: 'access',
  'read-draft': 'opposite', 'write-notes': 'opposite', attenuate: 'restrict',
  rotate: 'renew', 'rotate-key': 'renew', revoke: 'renew',
  'check-retired': 'retired', 'check-old-key': 'retired',
};
const feedback = action => node('#' + panels[action] + '-feedback');

function clearFeedback() {
  for (const id of new Set(Object.values(panels))) {
    const message = node('#' + id + '-feedback');
    message.textContent = '';
    delete message.dataset.outcome;
  }
}

// Never turn a client error or a session update into a file server verdict.
// File contents have one home, in the last-answer panel.
function describe(action, response) {
  const message = feedback(action);
  const error = node('#error').textContent;
  if (error) {
    message.textContent = error;
    return;
  }
  if (FILE_ACTIONS.includes(action)) {
    if (!Object.hasOwn(response.data, 'status')) {
      message.textContent = 'No file server answer for this request. Check the session state.';
      return;
    }
    const kind = outcomeOf(response.data.status);
    if (kind !== 'unknown') message.dataset.outcome = kind;
    message.textContent = node('#outcome').textContent + (known === 'limited' ? '. ' + restart : '');
    return;
  }
  if (known === 'limited') {
    const final = {
      attenuate: 'Restriction added. ',
      rotate: 'Token rotated. ',
      'rotate-key': 'Key and token rotated. ',
      revoke: 'Token revoked. ',
    };
    message.textContent = (Object.hasOwn(final, action) ? final[action] : '') + restart;
    return;
  }
  const uses = response.data.session?.next_request_uses;
  if (known !== 'held' || typeof uses !== 'string' || !Object.hasOwn(NEXT, uses)) {
    message.textContent = 'Session state unknown. Check the session before continuing.';
    return;
  }
  const steps = {
    start: 'Session started. Try reading the notes.',
    status: 'The client holds a session.',
    attenuate: 'Restriction added. Try a file request to test it.',
    rotate: available.has('check-retired') ? 'Token rotated. Test the retired token below.' : 'Token rotated.',
    'rotate-key': available.has('check-old-key') ? 'Key and token rotated. Try the previous key below.' : 'Key and token rotated.',
    revoke: 'Token revoked. The session remains open.',
  };
  const resume = available.has('check-retired')
    ? 'Present the retired token or start a new session.' : 'Start a new session.';
  const next = {
    issued: 'The next request uses the original rights.',
    restricted: 'The next request uses the restricted token.',
    none: 'There is no token for a new file request. ' + resume,
  };
  message.textContent = action === 'status' && uses === 'none' ? resume : label(steps, action) + ' ' + next[uses];
}

function body(action) {
  if (action !== 'attenuate') return {};
  const raw = node('#seconds').value.trim();
  const seconds = /^[0-9]{1,3}$/.test(raw) ? Number(raw) : NaN;
  if (!(seconds >= 1 && seconds <= 600)) throw new RangeError('Enter a whole number of seconds from 1 to 600.');
  const file = node('#file').value;
  if (!knownFile(file)) throw new RangeError('Choose the notes or the draft.');
  return { file, seconds };
}

for (const button of buttons) {
  button.addEventListener('click', async () => {
    if (busy || button.disabled) return;
    const action = button.dataset.action;
    clearFeedback();
    let payload;
    try { payload = body(action); } catch (error) {
      node('#error').textContent = error.message;
      feedback(action).textContent = error.message;
      return;
    }
    busy = true;
    generation += 1;
    for (const item of buttons) item.disabled = true;
    try {
      const response = await fetch(`/action/${action}`, {
        method: 'POST', credentials: 'same-origin',
        headers: { 'content-type': 'application/json' }, body: JSON.stringify(payload),
      });
      const answer = await read(response);
      if (action === 'start' && answer.status === 200 && answer.data?.session
          && typeof answer.data.session === 'object' && !Array.isArray(answer.data.session)) {
        node('#events').replaceChildren();
        node('#result').textContent = '';
        node('#outcome').textContent = 'No file request yet.';
        delete node('#outcome').dataset.outcome;
      }
      show(answer, action, button.textContent);
      describe(action, answer);
    } catch {
      unknown('The client could not be reached. Check that the three services are available, then check the session state.');
      feedback(action).textContent = node('#error').textContent;
    } finally {
      busy = false;
      unlock();
      if (document.body && document.activeElement === document.body) {
        if (button.disabled) {
          feedback(action).tabIndex = -1;
          feedback(action).focus({preventScroll: true});
        } else {
          button.focus({preventScroll: true});
        }
        feedback(action).scrollIntoView({block: 'nearest'});
      }
    }
  });
}

// One status read when the page opens, and none after: each read counts
// against the session's operations. An action started meanwhile wins.
unlock();
(async () => {
  const opened = generation;
  try {
    const response = await fetch('/action/status', {
      method: 'POST', credentials: 'same-origin', headers: { 'content-type': 'application/json' }, body: '{}',
    });
    const answered = await read(response);
    if (opened !== generation || busy) return;
    show(answered, 'status', 'Session state');
    // On load, show a way forward beside the start button.
    if (known === 'none' || known === 'limited') {
      node('#access-feedback').textContent = node('#error').textContent || restart;
      node('#error').textContent = '';
    }
    if (known === 'held' && answered.data.session.next_request_uses === 'none') describe('status', answered);
  } catch {
    if (opened === generation && !busy) unknown('The client could not be reached. Check the session state.');
  }
  if (opened === generation && !busy) unlock();
})();
