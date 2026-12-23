'use strict';
const error = document.querySelector('#error');
let identityExpiryTimer;
let statusTimer;
let refreshState = 'idle';
let renderedView = 0;
let codeExpiryTimer;
let redirectTimer;
let redirectDeadline;
let redirectOffer;
const ownerDecisions = ['approve', 'approve-reports', 'deny'];

// Back should return to the lab. A consent address stops working once
// the owner decides or a new request replaces the offer.
function onConsentPage() {
  return location.pathname?.startsWith('/interact/');
}
function follow(url) {
  if (onConsentPage()) location.replace(url);
  else location.assign(url);
}
if (onConsentPage() && globalThis.navigation) {
  // The marker is independent of the consent address and session cookie.
  const marker = document.body?.dataset?.offerMarker;
  navigation.updateCurrentEntry({ state: { labOffer: true, marker } });
  // Let the browser decide which shortcuts open another tab. Only a
  // navigation in this tab can leave a second copy of the consent entry.
  navigation.addEventListener('navigate', event => {
    if (!onConsentPage() || event.navigationType !== 'push' || !event.cancelable ||
        event.downloadRequest !== null || event.defaultPrevented) return;
    if (!event.hashChange && event.destination.url !== location.origin + '/') return;
    event.preventDefault();
    location.replace(event.destination.url);
  });
} else if (onConsentPage()) {
  // Older browsers can still replace the entry for ordinary clicks.
  for (const link of document.querySelectorAll('a[href^="#"], a[href="/"]')) {
    link.addEventListener('click', event => {
      if (!onConsentPage() || event.defaultPrevented || event.button !== 0 ||
          event.metaKey || event.ctrlKey || event.shiftKey || event.altKey ||
          link.target || link.hasAttribute('download')) return;
      event.preventDefault();
      location.replace(link.href);
    });
  }
} else if (globalThis.navigation && navigation.currentEntry.getState() === undefined) {
  // The lab title replaces a consent page with a valid visit to the lab.
  navigation.updateCurrentEntry({ state: { labOffer: false } });
}

function closeRedirect() {
  redirectDeadline = 0;
  for (const action of ownerDecisions) {
    const button = document.querySelector(`[data-action="${action}"]`);
    button.disabled = true;
    button.hidden = true;
  }
  document.querySelector('#identity-consent').hidden = true;
  document.querySelector('#next-step').textContent = 'The callback window expired. Start a new request.';
}
// One action runs at a time: the commands are locked until it settles, so two
// starts can never race their session cookies. A status read, from a timer,
// the first load or a refused action, applies only while no action runs and
// if none settled since it left: otherwise it may carry the old session, and
// its answer and its failure are both dropped.
// A status read can retire a lost grant, but only the next user action
// supersedes a refusal or a warning that an operation was not confirmed.
let actionError = '';
let outcomeView = null;
let lastView;
let busy = false;
let generation = 0;
function scheduleStatus() {
  const mine = generation;
  statusTimer = setTimeout(() => {
    if (mine === generation) refreshStatus();
  }, 1000);
}
// Follow a deliberate transition once. A late response must not interrupt
// someone who has already moved to another control.
function showStep(id) {
  if (!document.body || document.activeElement !== document.body) return;
  const heading = document.querySelector(id);
  heading.focus({preventScroll: true});
  heading.scrollIntoView({block: 'start'});
}

async function refreshStatus(initial = false) {
  // A newer refresh supersedes a countdown read that could restore an expired code.
  const mine = ++generation;
  const current = () => !busy && mine === generation;
  const failed = (message, temporary) => {
    if (!current()) return;
    error.textContent = actionError || message;
    if (initial) {
      document.querySelector('#startup').textContent =
        'The current grant is unavailable. Reload to check it, or start a fresh request.';
      document.querySelector('[data-action="start"]').disabled = false;
    }
    if (!temporary) refreshState = 'stopped';
    if (refreshState === 'waiting') scheduleStatus();
  };
  const requestedAt = Date.now();
  let response;
  try {
    response = await fetch('/api/status', {credentials: 'same-origin'});
  } catch (e) {
    failed(e.message, true);
    return;
  }
  let view;
  try {
    view = await response.json();
  } catch (e) {
    // A transfer can fail after the headers arrived. A malformed document
    // is a different failure. A terminal HTTP status takes precedence.
    if (response.status === 200 && e?.name === 'TypeError') {
      failed(e.message, true);
      return;
    }
  }
  if (!current()) return;
  if (response.status === 410) {
    // Drop the lost grant even if this read was recovering a failed action.
    render({state: 'new', events: []});
    error.textContent = actionError || view?.error || 'Session missing or expired; start again';
  } else if (response.status !== 200 || view?.error || typeof view?.state !== 'string') {
    failed(view?.error || 'Could not read the session status.', [502, 503, 504].includes(response.status));
  } else {
    render(view, requestedAt);
    if (initial && document.body && !location.hash && ['pending', 'ready', 'awaiting_push', 'code_expired'].includes(view.state)) showStep('#consent-title');
  }
}
function displayCode(code, uri) {
  document.querySelector('#device-code').hidden = !code;
  document.querySelector('#code-uri').textContent = uri;
  document.querySelector('#user-code').textContent = code;
}
// Revoking the last token does not close an open continuation. A poll can
// return "approved" without issuing a token.
function isGrantPoll(state) {
  return state === 'approved' || state === 'revoked';
}

function decisionSummary(data, documents, reports) {
  const {state} = data;
  if (state === 'denied') {
    return documents || reports ? 'The owner denied the change. Earlier tokens still work.'
      : 'The owner denied access. Start again to ask for a new grant.';
  }
  if (isGrantPoll(state)) {
    if (documents) return 'Access approved. Read the folder to try it.';
    if (reports) return 'Only the reports token is active. Try reading the reports.';
    if (!data.continuation_open) return 'No live token remains. Start a new request to ask for access.';
    const next = data.continuation_wait_seconds > 0
      ? 'Wait for the timer, then ask for access again in step 4.'
      : 'Ask for access again in step 4.';
    return 'No live token remains. Polling does not restore access. ' + next;
  }
  return documents || reports ? 'The client still has access from an earlier request.'
    : 'You need a live token to read a resource.';
}

function changeGuide(continuationClosed, documents, reports) {
  if (continuationClosed) return 'Changes are closed. Start a new request to ask for different rights.';
  if (documents) return 'You can still read while the owner decides. Approval replaces your access. A refusal keeps it and closes changes.';
  if (reports) return 'The owner must approve folder access. A folder-only grant replaces the reports token. You can still read reports while you decide.';
  return 'The owner must approve access before the client can get a new token.';
}

function nextStep(data, {push, codes, wait, canDecide, continuable, decision}) {
  if (push?.expired) return 'The callback expired. Start a new request.';
  if (data.state === 'ready' && continuable) {
    return wait > 0 ? 'Callback verified. Wait for the timer, then continue to collect the decision.'
      : 'Callback verified. Continue to collect the owner’s decision.';
  }
  if (data.state === 'code_expired' && continuable) return 'The code expired. Poll to check for a decision already made.';
  if (codes && data.continuation_open) {
    return push ? 'Decide on the other screen. Wait here for the callback.'
      : 'Decide on the other screen. Then poll here for the result.';
  }
  if (data.state === 'pending' && data.continuation_open && !canDecide) return 'Reload to check the requested rights before deciding.';
  if (canDecide) return 'As the owner, allow or deny read access. Nothing can be written or deleted.';
  if (data.state === 'awaiting_push' && push) return 'The client is waiting for the server’s callback.';
  if (isGrantPoll(data.state) || data.state === 'denied') return decision;
  if (data.state === 'new') return 'Start a scenario to see the request.';
  if (data.state === 'starting') return 'Waiting for the server to open the request.';
  if (data.continuation_open === false) return 'This request is closed. Start a new one to ask again.';
  return 'Check the grant state for the latest step.';
}

function labelledRights(slots) {
  return slots.map(t => `${t.label}:\n${(t.rights || []).join('\n')}`).join('\n\n');
}

function requestedRights(data) {
  const name = value => typeof value === 'string' && value.trim().length > 0;
  const readable = rights => Array.isArray(rights) && rights.length > 0 && rights.every(name);
  const slots = data.requested_tokens;
  if (data.mode === 'multiple' || slots?.length > 1) {
    if (!Array.isArray(slots) || !slots.length || !slots.every(t => name(t?.label) && readable(t.rights))) return '';
    return labelledRights(slots);
  }
  return readable(data.requested_rights) ? data.requested_rights.join('\n') : '';
}

function updateConsentHistory(data, exhausted) {
  // Only an active consent page can be reloaded, and doing so costs an action.
  if (onConsentPage() &&
      (exhausted || data.interaction_uri !== location.origin + location.pathname)) {
    history.replaceState(null, '', '/');
  }
  // A start can replace an offer even if its reply never reaches the page.
  // Wait for a view that shows which offer is live before dropping Forward.
  if (!globalThis.navigation?.canGoForward) return;
  const retired = navigation.entries().some((entry, index, entries) => {
    if (entry.index <= navigation.currentEntry.index) return false;
    const state = entry.getState();
    // Back can interrupt the consent page before its script runs. Recognize
    // that visit only after seeing the pending offer back at the lab.
    const loading = state === undefined && entry.sameDocument === false &&
      entries[index - 1]?.getState()?.opensConsent === true && lastView?.interaction_uri;
    if (state?.labOffer !== true && !loading) return false;
    if (exhausted || !data.interaction_uri) return true;
    if (state?.marker && data.offer_marker) return state.marker !== data.offer_marker;
    // Without a marker, compare only addresses already in memory.
    return lastView?.interaction_uri && lastView.interaction_uri !== data.interaction_uri;
  });
  if (retired) history.pushState(null, '', location.href);
}

function render(data, requestedAt = Date.now()) {
  if (data.error) { error.textContent = data.error; return; }
  const exhausted = data.actions_exhausted === true;
  updateConsentHistory(data, exhausted);
  lastView = data;
  error.textContent = actionError;
  if (outcomeView !== null && outcomeView !== resultContext(data)) clearOutcome();
  document.querySelector('#startup').textContent = exhausted ? 'Session action limit reached. Start a new request.' : '';
  for (const id of ['#consent-timing', '#change-wait', '#push-hint']) document.querySelector(id).hidden = exhausted;
  // Expiry callbacks belong to the displayed view, even across slow reads.
  const mine = ++renderedView;
  if (identityExpiryTimer !== undefined) clearTimeout(identityExpiryTimer);
  if (statusTimer !== undefined) clearTimeout(statusTimer);
  const closed = data.state === 'grant_revoked' || data.state === 'code_closed';
  const continuationClosed = data.continuation_open === false;
  const awaitingCallback = ['pending', 'awaiting_push'].includes(data.state);
  const retired = continuationClosed && awaitingCallback;
  const push = closed || retired || (exhausted && !data.push_finish?.received) ? null : data.push_finish;
  document.querySelector('#push-finish').hidden = !push;
  document.querySelector('#push-status').textContent = !push ? '' : push.received
    ? `The client validated the HTTP callback. Sender delivery status: ${push.delivery}.`
    : push.expired ? 'The callback window expired. Start a fresh request; polling the AS cannot replace a missing callback.'
    : push.delivery === 'waiting_for_consent' ? 'Waiting for consent. The AS will send the callback directly to the client.'
    : `Waiting for a valid callback. Sender delivery status: ${push.delivery}. An uncertain delivery does not undo consent or prove that the callback was lost.`;
  document.querySelector('#state').textContent = data.state || 'unknown';
  document.querySelector('#state').dataset.state = data.state || 'unknown';
  document.querySelector('#identity-consent').hidden =
    exhausted || !data.identity_requested || !data.continuation_open || Boolean(push?.expired);
  document.querySelector('#identity-approved').hidden =
    exhausted || !(data.identity_requested && continuationClosed && data.state === 'approved');
  const identityLive = data.identity?.status === 'verified' && data.identity.expires_at * 1000 > Date.now();
  document.querySelector('#identity').textContent = identityLive
    ? `Fictional identity ${['River', 'Sky'].includes(data.identity.owner) ? data.identity.owner + ' · ' : ''}${data.identity.subject}, stated by ${data.identity.issuer} through ${data.identity.as_endpoint}. Assertion expires at ${new Date(data.identity.expires_at * 1000).toISOString()}. Not a login or a resource token.`
    : data.identity_requested ? 'No currently verified identity. Consent, a bound callback and signed continuation are required; expired assertions are not displayed.' : 'Identity was not requested.';
  const request = requestedRights(data);
  document.querySelector('#requested-rights').textContent = request ||
    (data.state === 'new' ? 'No request yet.' : 'The requested rights are unavailable.');
  document.querySelector('[data-action="check-retired"]').textContent = data.retired_token_label ? `Prove the retired ${data.retired_token_label} token is refused` : 'Prove the retired token is refused';
  document.querySelector('#current-rights').textContent = (data.rights || []).join('\n') || 'No live token.';
  const live = data.tokens || [];
  document.querySelector('#tokens').textContent = live.length === 1 && !live[0].label
    ? 'One unlabelled token' : labelledRights(live) || 'None';
  const events = document.querySelector('#events'); events.replaceChildren();
  for (const event of data.events || []) { const item = document.createElement('li'); item.textContent = event; events.append(item); }
  renderTrace(data.trace);
  document.querySelector('#resource').textContent = data.folder ? JSON.stringify(data.folder, null, 2) : 'No resource has been read with the current token.';
  const codes = !exhausted && Boolean(data.user_code_uri || data.user_code);
  if (!codes) displayCode('', '');
  else displayCode(data.user_code_uri?.code || data.user_code || '',
    data.user_code_uri?.uri || (data.user_code ? location.origin + '/code' : ''));
  if (codeExpiryTimer !== undefined) clearTimeout(codeExpiryTimer);
  if (codes && data.code_expires_in > 0) {
    codeExpiryTimer = setTimeout(() => {
      if (mine !== renderedView) return;
      displayCode('', '');
      if (refreshState !== 'stopped') refreshStatus();
    }, data.code_expires_in * 1000);
  }
  const wait = data.continuation_wait_seconds || 0;
  const pollCode = !push && ((codes && data.state === 'pending') || data.state === 'code_expired');
  const pollGrant = isGrantPoll(data.state);
  const continuable = data.continuation_open && (data.state === 'ready' || pollGrant || pollCode);
  document.querySelector('[data-action="continue"]').textContent =
    continuationClosed ? 'Continuation closed'
    : continuable && wait > 0 ? `Continue in ${wait}s`
    : pollGrant ? 'Poll without reissuing tokens'
    : pollCode ? 'Poll for the owner’s decision' : 'Continue after the callback';
  document.querySelector('[data-action="continue"]').hidden = exhausted || (!continuable && !continuationClosed);
  const changeable = pollGrant && data.continuation_open && wait === 0;
  // Cancellation also applies before approval; unlike changing rights, it only needs live continuation and an elapsed wait.
  const lot = data.mode === 'multiple';
  for (const action of ['read-reports', 'rotate-reports', 'revoke-reports']) {
    document.querySelector(`[data-action="${action}"]`).hidden = !lot;
  }
  document.querySelector('[data-action="expand"]').textContent = lot
    ? 'Ask for the folder, archive and reports'
    : 'Ask for the folder and the archive';
  const documentsToken = (data.tokens || []).find(t => t.label === 'documents');
  const documents = lot ? Boolean(documentsToken) : data.token_present;
  const reports = lot && (data.tokens || []).some(t => t.label === 'reports');
  const documentRights = lot ? documentsToken?.rights : data.rights;
  const folderHeld = documents && documentRights?.includes('synthetic-folder:read');
  document.querySelector('[data-action="downscope"]').textContent = folderHeld
    ? 'Keep the folder only' : 'Ask for the folder only';
  document.querySelector('#change-guide').textContent = exhausted
    ? 'No actions remain in this session. Starting a new request does not revoke this grant.'
    : changeGuide(continuationClosed, documents, reports);
  const decision = exhausted ? 'Session action limit reached. You can still review the grant and exchanges.'
    : decisionSummary(data, documents, reports);
  document.querySelector('#decision').textContent = decision;
  const complete = (!lot || (documents && reports)) && (data.rights || []).includes('synthetic-archive:read');
  const startable = !['starting', 'failed'].includes(data.state);
  const canDecide = !exhausted && Boolean(request) && data.continuation_open === true && data.state === 'pending' && !codes;
  const canApproveReports = canDecide && lot && data.requested_tokens.some(t => t.label === 'reports');
  const next = document.querySelector('#next-step');
  const message = exhausted ? 'Session action limit reached. Start a new request in step 1.'
    : nextStep(data, {push, codes, wait, canDecide, continuable, decision});
  if (next.textContent !== message) next.textContent = message;
  for (const action of ownerDecisions) {
    document.querySelector(`[data-action="${action}"]`).hidden =
      !canDecide || Boolean(push?.expired) || (action === 'approve-reports' && !canApproveReports);
  }
  const enabled = {start: startable, 'start-identity': startable, 'start-multiple': startable, 'start-code': startable, approve: canDecide, 'approve-reports': canApproveReports, deny: canDecide, continue: continuable && wait === 0, read: documents, 'read-archive': documents, 'read-metadata': documents, 'read-reports': reports, rotate: documents, revoke: documents, 'rotate-reports': reports, 'revoke-reports': reports, 'revoke-grant': data.continuation_open && wait === 0, downscope: changeable && (lot ? (reports || (data.rights || []).includes('synthetic-archive:read')) : (data.rights || []).length > 1), expand: changeable && !complete, 'check-retired':data.retired_token_present};
  for (const button of actionButtons) {
    const action = button.dataset.action;
    button.disabled = !enabled[action] || (exhausted && !action.startsWith('start'));
  }
  document.querySelector('[data-action="start-push"]').disabled = !startable;
  lastStartable = startable;
  lockHttpsigOnly();
  const proof = data.proof && Object.hasOwn(PROOF_NAMES, data.proof.method) ? data.proof : null;
  document.querySelector('#proof').textContent = proof ? `${PROOF_NAMES[proof.method]}, ${Object.hasOwn(PROOF_ALGS, proof.alg) ? PROOF_ALGS[proof.alg] : 'Unknown'}` : 'None yet';
  if (push?.expired) for (const action of ['approve', 'deny']) document.querySelector(`[data-action="${action}"]`).disabled = true;
  // Update the invitation without spending a status request. The client
  // checks its own deadline again when the callback actually arrives.
  if (redirectTimer !== undefined) clearTimeout(redirectTimer);
  const seconds = data.redirect_finish_remaining_seconds;
  if (canDecide && !push && Number.isSafeInteger(seconds)) {
    // Count transit time conservatively. Reading with an earlier token can
    // return the same offer after its timer fired or while the tab slept.
    const same = data.interaction_uri && data.interaction_uri === redirectOffer;
    redirectOffer = data.interaction_uri;
    const deadline = requestedAt + seconds * 1000;
    redirectDeadline = same ? Math.min(redirectDeadline, deadline) : deadline;
    const now = Date.now();
    const remaining = redirectDeadline - now;
    if (remaining <= 0 || now < requestedAt) closeRedirect();
    else {
      redirectTimer = setTimeout(() => {
        if (mine === renderedView) closeRedirect();
      }, remaining);
    }
  } else {
    redirectDeadline = undefined;
    redirectOffer = undefined;
  }
  if (identityLive) identityExpiryTimer = setTimeout(() => {
    if (mine !== renderedView) return;
    document.querySelector('#identity').textContent = 'The displayed assertion has expired. Refresh the status to verify again.';
  }, data.identity.expires_at * 1000 - Date.now());
  // This refreshes only this client's view. It never polls GNAP continuation.
  const waiting = !exhausted && (data.state === 'starting' || (data.continuation_open && wait > 0)
    || (push && !push.expired && (awaitingCallback || push.delivery === 'queued')));
  refreshState = waiting ? 'waiting' : 'idle';
  if (waiting) scheduleStatus();
}
// A managed token and the last read are different observations. Only a
// successful action can claim a new outcome, never a timer or a recovery.
const actionsTaken = {
  rotate: ['Token rotated.', ' Check that the retired token is refused.'],
  'rotate-reports': ['Reports token rotated.', ' Check the retired token.'],
  revoke: ['Token revoked.', ' Check that the server refuses it.'],
  'revoke-reports': ['Reports token revoked.', ' Check that the server refuses it.'],
  'check-retired': ['The resource server refused the retired token (HTTP 401).'],
  downscope: ['Access narrowed.', ' Try reading the folder and the archive.'],
  expand: ['Access updated. Check the live rights in Grant state.'],
  'revoke-grant': ['Grant revoked. All its tokens have been retired.'],
};
// Bind feedback to the displayed grant and answer, excluding countdowns.
function resultContext(data) {
  return JSON.stringify([data.state, data.mode, data.events, data.rights, data.tokens, data.trace,
    data.retired_token_present, data.retired_token_label, data.folder, data.last_resource_status, data.actions_exhausted]);
}
function clearOutcome() {
  outcomeView = null;
  for (const id of ['#use-feedback', '#change-feedback']) document.querySelector(id).textContent = '';
}

function confirmsChange(action, data) {
  if (action === 'revoke-grant') return data.state === 'grant_revoked';
  if (action === 'check-retired') return data.last_resource_status === 401;
  if (action === 'downscope') {
    return data.state === 'approved' && data.rights?.length === 1 && data.rights[0] === 'synthetic-folder:read';
  }
  if (action === 'expand') return data.state === 'approved' && data.rights?.includes('synthetic-archive:read');
  if (['revoke', 'revoke-reports', 'rotate', 'rotate-reports'].includes(action)) {
    if (data.retired_token_present !== true) return false;
    const label = action.endsWith('-reports') ? 'reports' : 'documents';
    const live = data.mode === 'multiple' ? data.tokens?.some(t => t.label === label) : data.token_present;
    if (data.mode === 'multiple' && data.retired_token_label !== label) return false;
    return live === action.startsWith('rotate');
  }
  return true;
}
function showOutcome(action, data) {
  const panel = ['downscope', 'expand', 'revoke-grant'].includes(action) ? '#change-feedback' : '#use-feedback';
  if (action.startsWith('read')) {
    document.querySelector(panel).textContent = data.last_resource_status === 200
      ? 'Read accepted (HTTP 200). See the response below.'
      : data.last_resource_status === 401 ? 'Read refused (HTTP 401). Check the live rights.'
      : 'Check the resource response in Exchanges.';
  } else if (Object.hasOwn(actionsTaken, action)) {
    const [result, advice = ''] = actionsTaken[action];
    document.querySelector(panel).textContent = result + (data.actions_exhausted ? '' : advice);
    if (action === 'check-retired' && data.folder) {
      document.querySelector(panel).textContent += ' The response below is from the previous read.';
    }
  } else {
    return;
  }
  outcomeView = resultContext(data);
  showStep(panel);
}
const actionButtons = [...document.querySelectorAll('[data-action]')];
for (const button of actionButtons) button.addEventListener('click', async () => {
  const start = button.dataset.action.startsWith('start');
  if (busy || (lastView?.actions_exhausted === true && !start)) return;
  if (ownerDecisions.includes(button.dataset.action) && redirectDeadline !== undefined && Date.now() >= redirectDeadline) {
    closeRedirect();
    return;
  }
  busy = true;
  actionError = '';
  clearOutcome();
  const before = actionButtons.map(item => item.disabled);
  for (const item of actionButtons) item.disabled = true;
  // The buttons as they were, for an action that renders no new state.
  const unlock = () => {
    actionButtons.forEach((item, i) => { item.disabled = before[i]; });
    lockHttpsigOnly();
    if (redirectDeadline === 0) closeRedirect();
  };
  // A new grant starts a new record.
  if (start) { shownAttempts = []; document.querySelector('#trace').replaceChildren(); }
  let exhausted = false;
  const failed = (message = 'The lab could not confirm the action. Review the grant and exchanges.') => {
    busy = false;
    generation += 1;
    if (exhausted) render({...lastView, actions_exhausted: true});
    else unlock();
    error.textContent = message;
    showStep('#error');
    recover(message);
  };
  try {
    // A start carries the proof method chosen for its grant.
    const requestedAt = Date.now();
    const response = await fetch(`/api/${button.dataset.action}`, start
      ? {method: 'POST', credentials: 'same-origin', headers: {'content-type': 'application/json'}, body: JSON.stringify({proof: chosenProof()})}
      : {method: 'POST', credentials: 'same-origin'});
    const data = await response.json();
    exhausted = data?.actions_exhausted === true;
    if (typeof data?.error === 'string' && data.error) return failed(data.error);
    if (response.status !== 200 || !data || Object.hasOwn(data, 'error')) return failed();
    const action = button.dataset.action;
    const decision = ownerDecisions.includes(action);
    // Only the owner's decision may return a callback instead of a view.
    if (data.redirect) {
      if (!decision) return failed();
      const target = new URL(data.redirect);
      if (target.origin !== location.origin) return failed();
      // Following the callback also costs one action. Status at / is free.
      if (exhausted) location.replace('/');
      else follow(target.href);
      return;
    }
    if (typeof data.state !== 'string' || !data.state) return failed();
    const interaction = ['start', 'start-identity', 'start-push', 'start-multiple', 'expand', 'downscope'].includes(action) &&
      data.state === 'pending' && data.interaction_uri;
    if (interaction && !exhausted) {
      const target = new URL(data.interaction_uri);
      if (target.origin !== location.origin) return failed();
      if (globalThis.navigation && !onConsentPage()) {
        navigation.updateCurrentEntry({ state: { opensConsent: true } });
      }
      follow(target.href);
      return;
    }
    if (!interaction && !confirmsChange(action, data)) return failed();
    busy = false;
    generation += 1;
    render(data, requestedAt);
    if (start || action === 'continue' || decision || interaction) {
      showStep(['approved', 'denied'].includes(data.state) ? '#use-title' : '#consent-title');
    } else {
      showOutcome(action, data);
    }
  } catch {
    failed();
  }
});
// A failed action omits the grant, and the status read it may have
// overlapped was dropped: read the whole state again, without sending
// the action twice, so the attempt it made shows and a countdown it stopped
// starts again. The action's error stays shown.
function recover(message) {
  actionError = message;
  refreshStatus();
}
refreshStatus(true);

// The exchange inspector. Every label comes from these tables: the trace holds
// only closed values, and anything unexpected reads as Unknown.
// The registered GNAP error codes, which a Rust test compares with the registry.
const ERROR_CODES = ['invalid_request', 'invalid_client', 'invalid_interaction', 'invalid_flag', 'invalid_rotation', 'key_rotation_not_supported', 'invalid_continuation', 'user_denied', 'request_denied', 'unknown_interaction', 'unknown_user', 'too_fast', 'too_many_attempts'];
const LABELS = {
  party: { authorization_server: 'Authorization server', documents_server: 'Documents server', reports_server: 'Reports server' },
  lane: { authorization_server: 'to-as', documents_server: 'to-documents', reports_server: 'to-reports' },
  route: { grant: '/gnap', continue: '/continue', token_management: '/token/…', folder: '/resource/folder', archive: '/resource/archive', folder_metadata: '/resource/folder-metadata', reports: '/resource/reports' },
  method: { GET: 'GET', POST: 'POST', PATCH: 'PATCH', DELETE: 'DELETE', OPTIONS: 'OPTIONS' },
  proof: { httpsig: 'HTTP message signature', jws: 'JWS in the body', jwsd: 'Detached-JWS field', ambiguous: 'Ambiguous: several proof fields', unparsable: 'Present but unparsable', none: 'None' },
  covered: { '@method': '@method', '@target-uri': '@target-uri', 'content-digest': 'content-digest', 'content-type': 'content-type', 'content-length': 'content-length', authorization: 'authorization' },
  alg: { 'rsa-pss-sha512': 'rsa-pss-sha512', 'ecdsa-p256-sha256': 'ecdsa-p256-sha256', ed25519: 'ed25519' },
  digest: { 'sha-256': 'sha-256', 'sha-512': 'sha-512' },
  media: { json: 'JSON', jose: 'JOSE', other: 'other type', ambiguous: 'several types' },
  kind: { empty: 'no body', object: 'JSON object', array: 'JSON array', scalar: 'JSON value', jose: 'JOSE, not decoded', not_json: 'not JSON', too_large: 'too large to read', too_deep: 'nested too deeply to read' },
  json: { object: 'object', array: 'array', string: 'string', number: 'number', bool: 'boolean', null: 'null' },
  field: { access_token: 'access_token', client: 'client', continue: 'continue', error: 'error', instance_id: 'instance_id', interact: 'interact', interact_ref: 'interact_ref', subject: 'subject', user: 'user' },
  label: { documents: 'documents', reports: 'reports' },
  right: { 'synthetic-folder:read': 'synthetic-folder:read', 'synthetic-archive:read': 'synthetic-archive:read', 'synthetic-reports:read': 'synthetic-reports:read', 'archive-metadata:read': 'archive-metadata:read' },
};
const label = (table, value) => (Object.hasOwn(LABELS[table], value) ? LABELS[table][value] : 'Unknown');
const count = value => (Number.isInteger(value) && value > 0 ? value : 0);

function textNode(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  node.textContent = text;
  return node;
}

function describeBody(body) {
  if (!body || typeof body !== 'object') return 'Unknown';
  const parts = [label('kind', body.kind)];
  const fields = (Array.isArray(body.fields) ? body.fields : []).map(field => `${label('field', field.name)} (${label('json', field.kind)})`);
  if (fields.length) parts.push(`fields: ${fields.join(', ')}`);
  if (count(body.other_fields)) parts.push(`${count(body.other_fields)} other field(s)`);
  for (const token of Array.isArray(body.tokens) ? body.tokens : []) {
    const name = token.label ? label('label', token.label) : token.other_label ? 'another label' : 'unlabelled';
    const rights = (Array.isArray(token.rights) ? token.rights : []).map(right => label('right', right));
    const others = count(token.other_rights) ? ` and ${count(token.other_rights)} other right(s)` : '';
    parts.push(`token ${name}: ${rights.join(', ') || 'no named right'}${others}`);
  }
  if (count(body.more_tokens)) parts.push(`${count(body.more_tokens)} more token(s)`);
  if (body.error !== null && body.error !== undefined) parts.push(`error ${ERROR_CODES.includes(body.error) ? body.error : 'Unknown'}`);
  return parts.join('; ');
}

function exchangeRow(attempt) {
  const request = attempt.request || {};
  const outcome = attempt.outcome || {};
  const known = Object.hasOwn(LABELS.party, request.to);
  const row = document.createElement('li');
  row.className = `exchange ${known ? LABELS.lane[request.to] : 'to-unknown'}`;
  const summary = document.createElement('details');
  const head = document.createElement('summary');
  head.append(
    textNode('span', 'call', `${label('method', request.method)} ${label('route', request.route)}`),
    textNode('span', 'reply', outcome.kind === 'response'
      ? `${Number.isInteger(outcome.status) ? outcome.status : '?'}${outcome.media ? ` ${label('media', outcome.media)}` : ''}`
      : 'no response observed'),
  );
  head.dataset.outcome = outcome.kind === 'response' ? 'response' : 'none';
  const facts = document.createElement('dl');
  facts.className = 'facts';
  const fact = (term, value) => facts.append(textNode('dt', '', term), textNode('dd', '', value));
  fact('To', known ? label('party', request.to) : 'Unknown destination');
  fact('Proof announced', `${label('proof', request.proof)}, not verified here`);
  const covered = (Array.isArray(request.covered) ? request.covered : []).map(item => label('covered', item));
  if (covered.length) fact('Signature covers', covered.join(', ') + (count(request.other_components) ? `, and ${count(request.other_components)} other(s)` : ''));
  if (request.alg) fact('Signature algorithm', label('alg', request.alg));
  fact('Authorization', request.gnap_authorization ? 'GNAP token presented' : 'none');
  const digests = (Array.isArray(request.digests) ? request.digests : []).map(item => label('digest', item));
  if (request.digest_unparsable === true) fact('Content digest', 'Present but unparsable');
  else if (digests.length) fact('Content digest', digests.join(', '));
  fact('Request body', describeBody(request.body));
  fact('Response', outcome.kind === 'response' ? describeBody(outcome.body) : 'None observed: whether the request even left isn\'t known here');
  summary.append(head, facts);
  row.append(summary);
  return row;
}

// The status refreshes while a grant waits. Attempts already shown keep their
// rows, so an open row stays open and keeps the focus, and new attempts are
// appended; a trace that doesn't extend the one shown, as after a new start,
// replaces it.
let shownAttempts = [];
function renderTrace(trace) {
  const list = document.querySelector('#trace');
  const attempts = trace && Array.isArray(trace.attempts) ? trace.attempts : [];
  const keys = attempts.map(attempt => JSON.stringify(attempt));
  const extending = shownAttempts.length <= keys.length && shownAttempts.every((key, i) => key === keys[i]);
  if (extending) list.append(...attempts.slice(shownAttempts.length).map(exchangeRow));
  else list.replaceChildren(...attempts.map(exchangeRow));
  shownAttempts = keys;
  const dropped = document.querySelector('#trace-dropped');
  dropped.hidden = !(trace && count(trace.dropped));
  dropped.textContent = dropped.hidden ? '' : `${count(trace.dropped)} later exchange(s) not kept: the record keeps the first 64.`;
}

// The proof the next start uses. HTTP message signatures unless a JOSE
// method is checked; the identity and push scenarios use them only.
const PROOF_NAMES = { httpsig: 'HTTP message signatures', jwsd: 'Detached JWS', jws: 'JWS in the body' };
const PROOF_ALGS = { PS256: 'PS256', EdDSA: 'EdDSA' };
let lastStartable = false;
function chosenProof() {
  if (document.querySelector('#proof-jwsd').checked === true) return 'jwsd';
  if (document.querySelector('#proof-jws').checked === true) return 'jws';
  return 'httpsig';
}
// While an action runs, every command stays locked, whatever the choice.
function lockHttpsigOnly() {
  if (busy) return;
  for (const action of ['start-identity', 'start-push', 'start-push-code', 'start-push-user-code']) {
    const needsIdentity = action !== 'start-push';
    document.querySelector(`[data-action="${action}"]`).disabled = !lastStartable || chosenProof() !== 'httpsig' ||
      (needsIdentity && !location.origin.startsWith('https://'));
  }
}
for (const id of ['#proof-httpsig', '#proof-jwsd', '#proof-jws']) document.querySelector(id).addEventListener('change', lockHttpsigOnly);
