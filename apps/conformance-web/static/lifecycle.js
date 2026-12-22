'use strict';
const element = id => document.getElementById(id);
const targetsById = new Map();
const validId = id => Number.isSafeInteger(id) && id >= 0;
let report = null;
let polling = false;
let generation = 0;
let queued = false;

function clearResult() {
  report = null;
  element('lifecycle-report-target').textContent = '';
  element('lifecycle-report').replaceChildren();
  element('lifecycle-download').disabled = true;
  const link = element('lifecycle-redirect');
  link.hidden = true;
  link.removeAttribute('href');
}

function lostStatus(message) {
  clearResult();
  element('lifecycle-start').disabled = true;
  element('lifecycle-status').textContent = message + ' Reload to check the run before starting another.';
}

// An unchanged poll must leave focused links and the live announcement alone.
function showResult({ status, report: next, redirect }) {
  // The selector belongs to the next start. A callback can restore a different run.
  const id = next.target_id;
  const target = targetsById.get(id);
  const label = !target ? `Unknown target ${id}`
    : target.name.trim() ? `Target ${id} (${target.name})` : `Target ${id}`;
  if (report?.target_id !== id) {
    element('lifecycle-report-target').textContent = target ? `${label} — ${target.grant} → ${target.resource}` : label;
  }
  const message = `Scenario: ${status}. ${label}. A completed scenario can still contain failed checks.`;
  const announcement = element('lifecycle-status');
  if (announcement.textContent !== message) announcement.textContent = message;
  const start = element('lifecycle-start');
  const blocked = element('lifecycle-target').disabled || ['pending', 'running'].includes(status);
  if (start.disabled !== blocked) start.disabled = blocked;

  const link = element('lifecycle-redirect');
  let href = '';
  if (target && status === 'pending' && typeof redirect === 'string') {
    const url = new URL(redirect);
    if (url.protocol === 'https:' || (location.protocol === 'http:' && ['localhost', '127.0.0.1', '[::1]'].includes(url.hostname) && url.protocol === 'http:')) {
      href = url.href;
    }
  }
  if (link.href !== href) {
    if (href) link.href = href;
    else link.removeAttribute('href');
    link.hidden = !href;
  }

  if (report?.target_id !== id || JSON.stringify(report.checks) !== JSON.stringify(next.checks)) {
    element('lifecycle-report').replaceChildren(...next.checks.map(GNAP.checkRow));
  }
  report = next;
  const download = element('lifecycle-download');
  if (download.disabled) download.disabled = false;
}

async function refresh() {
  if (polling) { queued = true; return; }
  polling = true;
  const requestedGeneration = generation;
  try {
    const response = await fetch('/api/lifecycle/status', { cache: 'no-store', credentials: 'same-origin', signal: AbortSignal.timeout(5000) });
    if (requestedGeneration !== generation) return;
    if (response.status === 404) {
      if (report || generation) return lostStatus('This session can no longer find the run.');
      element('lifecycle-start').disabled = element('lifecycle-target').disabled;
      return;
    }
    if (!response.ok) return lostStatus(`Status unavailable (HTTP ${response.status}).`);
    const state = await response.json().catch(() => null);
    if (requestedGeneration !== generation) return;
    if (!['pending', 'running', 'denied', 'complete', 'inconclusive'].includes(state?.status) ||
        !Array.isArray(state.report?.checks) || !validId(state.report.target_id)) {
      return lostStatus('The workbench returned no usable report.');
    }
    showResult(state);
    if (['pending', 'running'].includes(state.status)) setTimeout(refresh, 1000);
  } catch (error) {
    if (requestedGeneration === generation) {
      lostStatus(error.name === 'TimeoutError' ? 'Status request timed out.' : 'Status unavailable.');
    }
  } finally {
    polling = false;
    if (queued) { queued = false; setTimeout(refresh, 0); }
  }
}
element('lifecycle-start').addEventListener('click', async () => {
  if (!element('lifecycle-consent').checked) {
    element('lifecycle-status').textContent = 'Explicit consent is required.'; return;
  }
  element('lifecycle-start').disabled = true;
  generation += 1;
  clearResult();
  element('lifecycle-status').textContent = 'Starting the run…';
  try {
    const response = await fetch('/api/lifecycle/start', { method: 'POST', credentials: 'same-origin', cache: 'no-store', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ target_id: Number(element('lifecycle-target').value), consent: true }), signal: AbortSignal.timeout(5000) });
    if (!response.ok) {
      element('lifecycle-status').textContent = `Start refused (HTTP ${response.status}). Check operator key approval, shared cooldown and capacity.`;
      element('lifecycle-start').disabled = element('lifecycle-target').disabled;
      return;
    }
    element('lifecycle-status').textContent = 'Checking the new run…';
    await refresh();
  } catch {
    lostStatus('The workbench could not confirm the start.');
  }
});
element('lifecycle-download').addEventListener('click', () => {
  if (!report) return;
  const url = URL.createObjectURL(new Blob([JSON.stringify(report, null, 2)], { type: 'application/json' }));
  const link = document.createElement('a'); link.href = url; link.download = 'gnap-lifecycle-report.json'; link.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
});
(async () => {
  try {
    const response = await fetch('/api/lifecycle/targets', { cache: 'no-store', credentials: 'omit', signal: AbortSignal.timeout(5000) });
    if (!response.ok) throw new Error();
    const targets = await response.json();
    if (!Array.isArray(targets)) throw new Error();
    for (const target of targets) {
      if (!validId(target?.id) || targetsById.has(target.id) ||
          typeof target.name !== 'string' || !target.name ||
          ![target.grant, target.resource].every(value => typeof value === 'string' && value.trim())) {
        throw new Error();
      }
      targetsById.set(target.id, target);
    }
    if (targets.length) {
      element('lifecycle-target').replaceChildren();
      for (const target of targets) {
        const option = document.createElement('option');
        option.value = String(target.id);
        const name = target.name.trim() || `Target ${target.id}`;
        option.textContent = `${name} — ${target.grant} → ${target.resource}`;
        element('lifecycle-target').append(option);
      }
      element('lifecycle-key').hidden = false;
      element('lifecycle-consent').disabled = false;
      element('lifecycle-target').disabled = false;
    } else {
      element('lifecycle-availability').textContent = 'No approved targets are configured. You can inspect a message instead.';
    }
    await refresh();
  } catch { element('lifecycle-availability').textContent = 'The list of approved targets is unavailable. Reload to try again.'; }
})();
