'use strict';
const byId = id => document.getElementById(id);
let currentReport = null;
let inspecting = false;
let reportGeneration = 0;
const kindHelp = {
  continue_request: 'A continuation follows an existing grant. It cannot introduce the client again.',
  as_discovery: 'Captured RFC 9635 section 9 discovery document. Declared endpoint and HTTP status are compared, never fetched. Announced capabilities are not tested in operation.',
  rs_discovery: 'AS metadata for resource servers at /.well-known/gnap-as-rs, not metadata about an RS itself. Announced capabilities are not tested in operation.',
  introspection_request: 'Shape only. The RS signs with its own key; proof describes the client proof and is recommended, not required. Never paste a private key or production token.',
  introspection_response: 'An active response requires access (possibly empty) and iss. Inactive responses contain active: false only. Neither state nor cryptographic binding is verified.',
  rs_error_response: 'RS-facing errors use RFC 9767 section 3.5 and its separate error registry. The specified HTTP 400 can only be compared with a declared status.',
  resource_registration_request: 'Requires access and resource_server. Optional formats and introspection requirements are declarations: no AS compatibility or RS signature is verified, including for an empty format list. No comparison context is accepted.',
  resource_registration_response: 'Requires a resource_reference string, not an access token. Optional instance_id and introspection_endpoint are checked as strings only. No reference resolution, URL fetch or actual registration is verified. No comparison context is accepted.',
  derivation_request: 'Selected token request: existing_access_token, client and access_token are required. RS1 must sign with its own key; JSON cannot prove that or the parent token validity. Interaction and extensions are not forbidden. No comparison context is accepted.',
  derivation_response: 'Selected grant-response fields only. A missing token, continuation, interaction or error does not prove issuance. Token value checks are string-shape only, not token68 encoding. No effective rights, audience or revocation linkage is verified. No comparison context is accepted.',
  token_exchange: 'The workbench server compares token fields and labels in {"request":{...},"response":{...}}. Partial approval is allowed. It cannot verify the source, rights or tokens. Omit headers and digest.'
};
const contextHelp = {
  rs_discovery: 'Allowed: grant_request_endpoint (expected exact client endpoint), discovery_url (declared publication URL). Example: {"grant_request_endpoint":"https://as.example/gnap","discovery_url":"https://as.example/.well-known/gnap-as-rs"}',
  introspection_response: 'Allowed: token_binding, either "bound" or "bearer". Example: {"token_binding":"bound"}. An absent context leaves unobservable conditions not tested.',
  rs_error_response: 'Use an integer from 100 through 599 for http_status, as in {"http_status":400}. The workbench compares only the status you supply.'
};
function updateKind() {
  const kind = byId('kind').value;
  const discovery = kind === 'as_discovery';
  const pair = kind === 'token_exchange';
  byId('kind-help').textContent = kindHelp[kind] || 'Select the message actually captured. Request and response checks are distinct.';
  byId('discovery-context').hidden = !discovery;
  byId('digest-context').hidden = discovery || pair;
  byId('context-section').hidden = !contextHelp[kind];
  byId('context-help').textContent = contextHelp[kind] || '';
  byId('rs-context').value = '';
  for (const id of ['headers', 'digest']) {
    byId(id).disabled = pair;
    if (pair) byId(id).value = '';
  }
}
byId('kind').addEventListener('change', () => { clearReport(); updateKind(); });
updateKind();
// Clearing invalidates late results, not requests already sent to the server.
const FILTERS = ['all', 'pass', 'fail', 'not_tested'];
let rows = [];
function showOnly(status) {
  for (const name of FILTERS) byId(`filter-${name}`).ariaPressed = String(name === status);
  GNAP.filterRows(rows, status);
  byId('filter-empty').hidden = !rows.length || rows.some(row => !row.hidden);
}
for (const name of FILTERS) byId(`filter-${name}`).addEventListener('click', () => showOnly(name));
const clearReport = () => {
  reportGeneration += 1; currentReport = null; rows = []; inspecting = false;
  byId('report').replaceChildren(); byId('tally').replaceChildren(); byId('summary').textContent = '';
  for (const id of ['analysis-feedback', 'probe-feedback', 'source']) byId(id).textContent = '';
  byId('report-empty').hidden = false; byId('filters').hidden = true; byId('download').disabled = true; showOnly('all');
};
// Editing a capture invalidates its report, even as the response arrives.
// Live probes use their own inputs and finish independently of these edits.
for (const id of ['body', 'headers', 'digest', 'rs-context', 'queried-endpoint', 'http-status']) {
  byId(id).addEventListener('input', () => { if (inspecting) clearReport(); });
}
// Browser errors can quote part of a rejected response. Only present
// messages composed here, alongside the timeout and transport outcomes.
class FeedbackError extends Error {}
function failure(panel, error) {
  if (error instanceof FeedbackError) return error.message;
  if (error?.name === 'TimeoutError') {
    return panel === 'probe' ? 'Probe timed out. The result is inconclusive.' : 'Request timed out.';
  }
  return 'The workbench returned no usable report. Check the connection and response format.';
}

function feedback(panel, message) {
  byId(panel + '-feedback').textContent = message;
  byId('summary').textContent = message;
}
// Both actions share a single result panel. Clearing it discards a late
// result but does not stop a request or restore a consumed probe slot.
let busy = false;
function setBusy(value) {
  busy = value;
  byId('analyze').disabled = busy;
  byId('probe').disabled = busy || byId('target').disabled;
}
function unlock(id, panel, generation) {
  setBusy(false);
  const button = byId(id);
  if (generation !== reportGeneration || document.activeElement !== document.body) return;
  button.focus({preventScroll: true});
  byId(panel + '-feedback').scrollIntoView({block: 'nearest'});
}
function renderReport(report, panel, probeSource = '') {
  // Do not install a partial report if a malformed response cannot render.
  const provenance = report.observation;
  const when = new Date(provenance.observed_at_unix_seconds_utc * 1000).toISOString();
  const counts = { pass: 0, fail: 0, not_tested: 0 };
  for (const check of report.checks) counts[GNAP.statusOf(check.status)] += 1;
  rows = report.checks.map(GNAP.checkRow);
  currentReport = report;
  byId('report').replaceChildren(...rows);
  byId('tally').replaceChildren(...GNAP.tallyCells(currentReport.checks));
  byId('report-empty').hidden = true;
  byId('filters').hidden = !rows.length;
  showOnly('all');
  const total = rows.length;
  const title = panel === 'probe' ? 'Endpoint probe' : 'Message inspection';
  const tally = total
    ? `${total} ${total === 1 ? 'check' : 'checks'}. ${counts.pass} passed, ${counts.fail} failed, ${counts.not_tested} not tested.`
    : 'No checks returned.';
  const failure = currentReport.checks.find(c => c.status === 'fail' && c.remediation);
  const next = failure && failure.remediation.length <= 110 ? failure.remediation
    : counts.fail ? 'Open the failed checks in the report.'
    : counts.not_tested ? 'See the report for what could not be tested.'
    : total ? 'Review the checks before drawing conclusions.' : 'Check the input and try again.';
  feedback(panel, `${title} · ${tally} ${next}`);
  byId('source').textContent = `${probeSource}${provenance.source} · v${provenance.harness_version} · ${provenance.revision} · ${when}. No overall conformance verdict.`;
  byId('download').disabled = false;
}
byId('analyze').addEventListener('click', async () => {
  if (busy) return;
  clearReport();
  inspecting = true;
  const generation = reportGeneration;
  setBusy(true);
  try {
    const body = byId('body').value;
    if (new TextEncoder().encode(body).length > 32768) throw new FeedbackError('Body exceeds 32 KiB.');
    const kind = byId('kind').value;
    const discovery = kind === 'as_discovery';
    const pair = kind === 'token_exchange';
    let headers = null;
    if (!pair && byId('headers').value.trim()) {
      try { headers = JSON.parse(byId('headers').value); } catch { throw new FeedbackError('Headers must be valid JSON pairs.'); }
    }
    const envelope = { kind, body, headers, content_digest: discovery || pair ? null : byId('digest').value || null };
    if (contextHelp[kind] && byId('rs-context').value.trim()) {
      try { envelope.rs_context = JSON.parse(byId('rs-context').value); } catch { throw new FeedbackError('Context must be a JSON object with fields appropriate to this message type.'); }
    }
    if (discovery) {
      const field = byId('http-status');
      // A number input exposes an empty value for unfinished numbers like 200e.
      const httpStatus = field.value === '' ? null : Number(field.value);
      if (field.validity.badInput || (httpStatus !== null && (!Number.isInteger(httpStatus) || httpStatus < 100 || httpStatus > 599))) {
        throw new FeedbackError('HTTP status must be an integer from 100 to 599. Leave it empty to skip this check.');
      }
      envelope.queried_endpoint = byId('queried-endpoint').value || null;
      envelope.http_status = httpStatus;
    }
    const response = await fetch('/api/analyze', { method: 'POST', headers: { 'Content-Type': 'application/json' }, cache: 'no-store', credentials: 'omit', body: JSON.stringify(envelope), signal: AbortSignal.timeout(10000) });
    if (!response.ok) {
      const status = response.status;
      if (status === 408 || status === 429 || status >= 500) {
        throw new FeedbackError(`Inspection unavailable (HTTP ${status}). Try again later.`);
      }
      const advice = status === 413 ? 'Reduce the size of your message and headers.'
        : status === 400 ? 'Check JSON, field and size limits.'
        : 'Check access to this workbench.';
      throw new FeedbackError(`Import rejected (HTTP ${status}). ${advice}`);
    }
    const report = await response.json();
    if (generation === reportGeneration) renderReport(report, 'analysis');
  } catch (error) { if (generation === reportGeneration) feedback('analysis', failure('analysis', error)); }
  finally { unlock('analyze', 'analysis', generation); }
});
const probeTargets = new Map();
const probeRoles = { as: 'AS', rs: 'RS' };
const probeOperations = { rejection: 'Rejection', as_discovery: 'AS discovery (OPTIONS)' };
async function loadTargets() {
  try {
    const response = await fetch('/api/targets', { cache: 'no-store', credentials: 'omit', signal: AbortSignal.timeout(10000) });
    if (!response.ok) throw new Error();
    const targets = await response.json();
    if (!Array.isArray(targets)) throw new Error();
    if (!targets.length) {
      byId('target-info').textContent = 'No approved targets are configured. You can still inspect a message.';
      return;
    }
    for (const target of targets) {
      if (!Number.isSafeInteger(target?.id) || target.id < 0 || probeTargets.has(String(target.id)) ||
          typeof target.role !== 'string' || !Object.hasOwn(probeRoles, target.role) ||
          typeof target.url !== 'string' || !target.url.trim()) throw new Error();
      probeTargets.set(String(target.id), target);
    }
    byId('target').replaceChildren();
    for (const [id, target] of probeTargets) {
      const option = document.createElement('option');
      option.value = id;
      option.textContent = `${probeRoles[target.role]} — ${target.url}`;
      byId('target').append(option);
    }
    byId('target').disabled = false;
    byId('probe').disabled = busy;
  } catch { byId('target-info').textContent = 'The target list is unavailable. You can still inspect a message.'; }
}
byId('probe').addEventListener('click', async () => {
  if (busy || byId('target').disabled) return;
  clearReport();
  const generation = reportGeneration;
  if (!byId('consent').checked) { feedback('probe', 'Explicit consent is required.'); return; }
  // Both selectors can change while the request is in flight.
  const target = probeTargets.get(byId('target').value);
  const operation = byId('operation').value;
  if (!target) { feedback('probe', 'Choose an approved target.'); return; }
  if (!Object.hasOwn(probeOperations, operation)) { feedback('probe', 'Choose a probe operation.'); return; }
  if (operation === 'as_discovery' && target.role !== 'as') { feedback('probe', 'Choose an authorization server for discovery.'); return; }
  setBusy(true);
  try {
    const response = await fetch('/api/probe', { method: 'POST', headers: { 'Content-Type': 'application/json' }, cache: 'no-store', credentials: 'omit', body: JSON.stringify({ target_id: target.id, consent: true, operation }), signal: AbortSignal.timeout(10000) });
    if (!response.ok) throw new FeedbackError(response.status === 429 ? 'Global cooldown: wait 60 seconds before retrying.' : 'Probe inconclusive or unavailable. No protocol verdict; check target configuration, public DNS, TLS, deadline and size limits.');
    const report = await response.json();
    if (generation !== reportGeneration) return;
    if (report.target_id !== target.id || report.role !== target.role ||
        report.operation !== operation || report.observation?.source !== 'live') throw new Error();
    const source = `Target ${report.target_id} · ${probeRoles[report.role]} · ${probeOperations[report.operation]} · ${target.url} · `;
    renderReport(report, 'probe', source);
  } catch (error) { if (generation === reportGeneration) feedback('probe', failure('probe', error)); }
  finally { unlock('probe', 'probe', generation); byId('consent').checked = false; }
});
loadTargets();
byId('fixture').addEventListener('click', () => { clearReport(); byId('kind').value = 'continue_request'; updateKind(); byId('body').value = '{"client":"must-not-be-repeated"}'; byId('headers').value = ''; byId('digest').value = ''; });
byId('token-fixture').addEventListener('click', () => {
  clearReport();
  byId('kind').value = 'token_exchange';
  updateKind();
  byId('body').value = JSON.stringify({
    request: { client: 'synthetic-client', access_token: [
      { label: 'documents', access: ['documents:read'] },
      { label: 'reports', access: ['reports:read'] }
    ] },
    response: { access_token: [
      { label: 'reports', value: 'synthetic-token', access: ['reports:read'] }
    ] }
  }, null, 2);
});
byId('discovery-fixture').addEventListener('click', () => { clearReport(); byId('kind').value = 'as_discovery'; updateKind(); byId('body').value = '{"grant_request_endpoint":"https://test-as.example/gnap","key_proofs_supported":["httpsig"],"key_rotation_supported":false}'; byId('headers').value = '[["Content-Type","application/json"]]'; byId('queried-endpoint').value = 'https://test-as.example/gnap'; byId('http-status').value = '200'; byId('digest').value = ''; });
byId('clear').addEventListener('click', () => { clearReport(); for (const id of ['body', 'headers', 'digest', 'rs-context', 'queried-endpoint', 'http-status']) byId(id).value = ''; byId('consent').checked = false; });
byId('download').addEventListener('click', () => {
  if (!currentReport) return;
  const url = URL.createObjectURL(new Blob([JSON.stringify(currentReport, null, 2)], { type: 'application/json' }));
  const link = document.createElement('a'); link.href = url; link.download = 'gnap-diagnostics.json'; link.click(); setTimeout(() => URL.revokeObjectURL(url), 1000);
});
