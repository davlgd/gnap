'use strict';
let ticket = document.body.dataset.ticket;
let busy = false;
let decided = false;
let exhausted = document.body.dataset.remaining === '0';
let stale = false;
const consent = document.querySelector('#consent');
const lookup = document.querySelector('#lookup');
const failureMessage = 'The request could not be completed. Reload before trying again.';
const noAttempts = 'No attempts remain. Wait for this ten-minute owner session to expire, then reload.';
function lockForm() {
  const blocked = exhausted || stale;
  for (const button of document.querySelectorAll('button')) button.disabled = busy || blocked;
  document.querySelector('#code').disabled = blocked;
  lookup.hidden = blocked || decided;
}
if (exhausted) document.querySelector('#error').textContent = noAttempts;
lockForm();
function focusStep(selector) {
  if (document.activeElement === document.body || document.activeElement === document.querySelector('#code')) {
    document.querySelector(selector).focus();
  }
}
async function submit(path, payload) {
  if (busy || exhausted || stale || decided) return;
  busy = true;
  document.querySelector('#error').textContent = '';
  lockForm();
  try {
    const response = await fetch(path, {method: 'POST', credentials: 'same-origin', headers: {'content-type': 'application/json'}, body: JSON.stringify({ticket, ...payload})});
    const data = await response.json().catch(() => null);
    if (!data || typeof data !== 'object' || Array.isArray(data)) throw new Error(failureMessage);
    if (data.ticket) ticket = data.ticket;
    // Another tab can use the last attempt. Only the shared limit sends Retry-After.
    const shared = response.status === 429 && response.headers.get('retry-after') === '60';
    const remaining = response.status === 429 && !shared ? 0 : data.remaining;
    if (Number.isInteger(remaining)) {
      exhausted = remaining === 0;
      const count = remaining === 1 ? '1 attempt remains.' : `${remaining} attempts remain.`;
      document.querySelector('#remaining').textContent = count + ' Invalid submissions and decisions count too.';
    }
    if (!response.ok) {
      if (response.status === 403) {
        // A stale ticket can spend an attempt without returning a new count.
        stale = true;
        document.querySelector('#remaining').textContent = '';
      }
      if (shared && path === '/code/consent') {
        // The AS still holds the offer and the ticket. Let the owner choose
        // again without spending another attempt looking up the same code.
        document.querySelector('#error').textContent = data.error || 'Wait one minute before deciding.';
        focusStep('#error');
        return;
      }
      throw new Error(exhausted ? noAttempts : data.error || failureMessage);
    }
    if (path === '/code/lookup') {
      // Lookup and decision each cost one attempt. A decision can succeed
      // on the last one, but finding the request then leaves no way to act.
      if (exhausted) throw new Error('No attempts remain to record a decision. Wait for this owner session to expire, then reload.');
      const readable = slot => Array.isArray(slot?.rights) && slot.rights.length > 0 &&
        slot.rights.every(right => typeof right === 'string' && right.trim());
      if (data.complete || !Array.isArray(data.rights) || !data.rights.length || !data.rights.every(readable)) {
        throw new Error(failureMessage);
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
      if (data.complete !== true || data.rights) throw new Error(failureMessage);
      decided = true;
      consent.hidden = true;
      document.querySelector('#result').textContent = data.push ? 'Your decision is recorded. Check the first screen for the callback status.' : 'Your decision is recorded. Check the first screen for the next step.';
      focusStep('#result');
    }
  } catch (e) { consent.hidden = true; document.querySelector('#error').textContent = e.message; focusStep('#error'); }
  finally {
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
