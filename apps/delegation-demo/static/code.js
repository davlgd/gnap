'use strict';
let ticket = document.body.dataset.ticket;
let busy = false;
let decided = false;
let attempts = Number(document.body.dataset.remaining);
let stale = false;
const consent = document.querySelector('#consent');
const lookup = document.querySelector('#lookup');
const failureMessage = 'The lab could not confirm the submission. Check the first screen, then reload this page.';
const noAttempts = 'No attempts remain. Wait for this ten-minute owner session to expire, then reload.';
function lockForm() {
  const blocked = attempts === 0 || stale;
  for (const button of document.querySelectorAll('button')) button.disabled = busy || blocked;
  document.querySelector('#code').disabled = blocked;
  lookup.hidden = blocked || decided;
}
if (attempts === 0) document.querySelector('#error').textContent = noAttempts;
lockForm();
function focusStep(selector) {
  if (document.activeElement === document.body || document.activeElement === document.querySelector('#code')) {
    document.querySelector(selector).focus();
  }
}
function showAttempts(remaining) {
  attempts = remaining;
  const count = remaining === 1 ? '1 attempt remains.' : `${remaining} attempts remain.`;
  document.querySelector('#remaining').textContent = count + ' Invalid submissions and decisions count too.';
}
function refuse(message) {
  consent.hidden = true;
  document.querySelector('#error').textContent = message;
  focusStep('#error');
}
function requireReload(message = failureMessage) {
  stale = true;
  document.querySelector('#remaining').textContent = '';
  refuse(message);
}
async function submit(path, payload) {
  if (busy || attempts === 0 || stale || decided) return;
  busy = true;
  document.querySelector('#error').textContent = '';
  lockForm();
  try {
    const response = await fetch(path, {method: 'POST', credentials: 'same-origin', headers: {'content-type': 'application/json'}, body: JSON.stringify({ticket, ...payload})});
    // These refusals carry no new ticket. The body can stall or be lost.
    if (response.status === 403) {
      return requireReload('Reload the page to check how many attempts remain.');
    }
    if (response.status === 429) {
      if (response.headers.get('retry-after') !== '60') {
        showAttempts(0);
        return refuse(noAttempts);
      }
      // The shared limit leaves the pending decision and its ticket intact.
      // A refused lookup must not present old rights for the new code.
      const deciding = path === '/code/consent';
      if (!deciding) consent.hidden = true;
      document.querySelector('#error').textContent = deciding
        ? 'Wait one minute before deciding.' : 'Wait one minute before entering the code again.';
      focusStep('#error');
      return;
    }
    // A submission can spend an attempt and rotate the ticket even when the
    // code is wrong. Never reuse the previous ticket after an uncertain reply.
    const data = await response.json();
    if (!Number.isInteger(data?.remaining) || data.remaining < 0 || data.remaining >= attempts) {
      return requireReload();
    }
    if (response.status === 400 && data.remaining === 0) {
      showAttempts(0);
      return refuse(noAttempts);
    }
    if (typeof data.ticket !== 'string' || !data.ticket.trim() || data.ticket === ticket) {
      return requireReload();
    }
    ticket = data.ticket;
    showAttempts(data.remaining);
    if (!response.ok) {
      if (response.status !== 400 || typeof data.error !== 'string' || !data.error.trim()) return requireReload();
      return refuse(data.error);
    }
    if (path === '/code/lookup') {
      // Lookup and decision each cost one attempt. A decision can succeed
      // on the last one, but finding the request then leaves no way to act.
      if (attempts === 0) return refuse('No attempts remain to record a decision. Wait for this owner session to expire, then reload.');
      const readable = slot => Array.isArray(slot?.rights) && slot.rights.length > 0 &&
        slot.rights.every(right => typeof right === 'string' && right.trim());
      if (data.complete || !Array.isArray(data.rights) || !data.rights.length || !data.rights.every(readable)) {
        return requireReload();
      }
      const list = document.querySelector('#rights'); list.replaceChildren();
      for (const slot of data.rights) {
        const item = document.createElement('li');
        item.className = 'right-lines';
        item.textContent = `${slot.label || 'Access token'}:\n${slot.rights.join('\n')}`;
        list.append(item);
      }
      const identity = data.identity === true;
      document.querySelector('#identity').hidden = !identity;
      for (const choice of ['allow-river', 'allow-sky']) document.querySelector(`[data-choice="${choice}"]`).hidden = !identity;
      document.querySelector('[data-choice="allow"]').hidden = identity;
      consent.hidden = false;
      focusStep('#request-title');
    } else {
      if (data.complete !== true || data.rights) return requireReload();
      decided = true;
      consent.hidden = true;
      document.querySelector('#result').textContent = data.push ? 'Your decision is recorded. Check the first screen for the callback status.' : 'Your decision is recorded. Check the first screen for the next step.';
      focusStep('#result');
    }
  } catch {
    requireReload();
  } finally {
    busy = false;
    lockForm();
  }
}
lookup.addEventListener('submit', event => {
  event.preventDefault();
  const code = document.querySelector('#code').value;
  document.querySelector('#code').value = '';
  submit('/code/lookup', {code});
});
for (const button of document.querySelectorAll('[data-choice]')) button.addEventListener('click', () => submit('/code/consent', {choice: button.dataset.choice}));
