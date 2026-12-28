// Drive the actual local applications used by CI. Keep callback URLs, codes,
// file data and Playwright's exception messages out of test output.
import { createHash } from 'node:crypto';
import { chromium } from 'playwright-core';

const consentOrigin = 'http://127.0.0.1:18083';
const signedOrigin = 'http://127.0.0.1:18084';
const sites = {
  allow: signedOrigin,
  deny: signedOrigin,
  lab: 'http://127.0.0.1:18081',
  workbench: 'http://127.0.0.1:18082',
  files: 'http://127.0.0.1:18087',
};
const site = process.argv[2];
if (!Object.hasOwn(sites, site) || process.argv.length !== 3) throw new Error('Choose lab, workbench, files, allow or deny.');
const origin = sites[site];
const timeout = 15_000;
let stage = 'starting Chromium';
let unexpected = false;
let browser;

function check(condition, reason) {
  if (!condition) {
    stage += ' (' + reason + ')';
    throw new Error();
  }
}

async function open(path = '/') {
  const page = await browser.newPage({ viewport: { width: 390, height: 844 }, serviceWorkers: 'block' });
  page.setDefaultTimeout(timeout);
  page.on('pageerror', () => { unexpected = true; });
  await page.route('**/*', route => {
    const host = new URL(route.request().url()).origin;
    if (host === origin || (origin === signedOrigin && host === consentOrigin)) return route.continue();
    unexpected = true;
    return route.abort();
  });
  const result = await page.goto(origin + path);
  check(result.status() === 200, 'opening a local page');
  return page;
}

async function visible(control) {
  await control.waitFor();
  check(await control.evaluate(e => {
    const box = e.getBoundingClientRect();
    return box.top >= 0 && box.bottom <= innerHeight && document.documentElement.scrollWidth <= innerWidth;
  }), 'the current step fits on screen');
}

const action = (page, name) => page.locator('[data-action="' + name + '"]');

async function enter(control) {
  await control.focus();
  await control.press('Enter');
}

async function post(page, path, control, label = path) {
  stage = label;
  const [delivery] = await Promise.all([page.waitForResponse(origin + path), enter(control)]);
  check(delivery.status() === 200 && delivery.request().method() === 'POST', 'local action');
  // A full navigation can discard the response body after its headers
  // arrive. For redirects the next page is the observation we need.
  if (['/api/start', '/api/start-multiple', '/api/approve', '/api/approve-reports', '/api/deny', '/api/downscope', '/api/expand'].includes(path)) return;
  return delivery.json();
}

// A newline in the source doesn't guarantee a line break on the page.
// Check each entry occupies a single, distinct line on the small screen.
async function checkLines(page, selector, expected) {
  await page.setViewportSize({width: 320, height: 844});
  const intact = await page.locator(selector).evaluate((element, names) => {
    const text = element.firstChild;
    if (text?.nodeType !== Node.TEXT_NODE || document.documentElement.scrollWidth > innerWidth) return false;
    const lines = element.innerText.split('\n');
    const rows = [];
    const range = document.createRange();
    for (const name of names) {
      if (!lines.includes(name)) return false;
      const start = text.data.indexOf(name);
      if (start < 0) return false;
      range.setStart(text, start);
      range.setEnd(text, start + name.length);
      // Localized times can mix text directions and have several rectangles
      // on one line. They must overlap vertically, away from the other rows.
      const boxes = [...range.getClientRects()].filter(box => box.width > 0);
      if (!boxes.length || boxes.some(box => box.left < 0 || box.right > innerWidth)) return false;
      const top = Math.max(...boxes.map(box => box.top));
      const bottom = Math.min(...boxes.map(box => box.bottom));
      if (top >= bottom || rows.some(row => row.top < bottom && top < row.bottom)) return false;
      rows.push({ top, bottom });
    }
    return rows.length === names.length;
  }, expected);
  check(intact, 'whole entries on separate lines in ' + selector + ' at 320 px');
  await page.setViewportSize({width: 390, height: 844});
}

async function returnFromConsent(page, consent, status, state) {
  stage = 'returning from an unavailable consent page';
  let posts = 0;
  page.on('request', request => { if (request.method() === 'POST') posts++; });
  const response = await page.goto(consent);
  check(response.status() === status, 'consent address still returns ' + status);
  const back = page.getByRole('link', {name: 'Return to the lab'});
  check(await back.isVisible(), 'the ' + status + ' page offers a way back');
  await enter(back);
  await page.waitForURL(origin + '/');
  await page.locator('#state[data-state="' + state + '"]').waitFor();
  check(posts === 0 && await action(page, 'approve').isDisabled(), 'return without sending a decision');
}

async function reloadAfterRevocation() {
  const page = await open();
  await page.locator('[data-action="start"]:enabled').waitFor();
  await post(page, '/api/start', action(page, 'start'));
  await page.locator('[data-action="approve"]:enabled').waitFor();
  const consent = page.url();
  check(new URL(consent).pathname.startsWith('/interact/'), 'consent address');
  // A separate browser context has no session for this active offer.
  const visitor = await open();
  await returnFromConsent(visitor, consent, 401, 'new');
  await visitor.locator('[data-action="start"]:enabled').waitFor();
  await visitor.close();
  const pending = await page.reload();
  await page.locator('[data-action="approve"]:enabled').waitFor();
  check(pending.status() === 200 && page.url() === consent, 'pending consent can reload');
  await page.locator('[data-action="revoke-grant"]:enabled').waitFor();
  await post(page, '/api/revoke-grant', action(page, 'revoke-grant'));
  await page.locator('#state', { hasText: 'grant_revoked' }).waitFor();
  check(page.url() === origin + '/', 'retire the consent address after revocation');
  const closed = await page.reload();
  check(closed.status() === 200, 'reload the revoked grant');
  await page.locator('#state', { hasText: 'grant_revoked' }).waitFor();
  check(await action(page, 'approve').isDisabled(), 'no new decision on the revoked grant');
  await returnFromConsent(page, consent, 404, 'grant_revoked');
  await page.close();
}

async function changeAfterBack(command) {
  // Keep a real earlier page so we can tell exactly where Back lands.
  const page = await open('/#scenario');
  await page.locator('[data-action="start"]:enabled').waitFor();
  await enter(page.locator('a.wordmark'));
  await page.waitForURL(origin + '/');
  await page.locator('[data-action="start"]:enabled').waitFor();
  await enter(page.locator('nav a[href="#grant"]'));
  await page.waitForURL(origin + '/#grant');
  await post(page, '/api/start', action(page, 'start'));
  await page.locator('[data-action="approve"]:enabled').waitFor();
  const offer = page.url();
  check(new URL(offer).pathname.startsWith('/interact/'), 'new consent address');
  await enter(page.locator('nav a[href="#consent"]'));
  await page.waitForURL(offer + '#consent');
  await page.goBack();
  await page.waitForURL(origin + '/#grant');
  await page.locator('[data-action="approve"]:enabled').waitFor();
  const active = await page.goForward();
  check(active?.status() === 200 && page.url() === offer + '#consent', 'Forward keeps the pending offer');
  await page.goBack();
  await page.waitForURL(origin + '/#grant');
  await page.goBack();
  await page.waitForURL(origin + '/');
  await page.locator('[data-action="' + command + '"]:enabled').waitFor();
  check(await page.evaluate(() => navigation.canGoForward), 'the lab section is still ahead');
  const home = await page.evaluate(() => navigation.currentEntry.index);
  await post(page, '/api/' + command, action(page, command));
  const next = command === 'start-code' ? '#device-code' : '#state[data-state="grant_revoked"]';
  await page.locator(next).waitFor();
  check(!await page.evaluate(() => navigation.canGoForward), command + ' leaves no retired consent ahead');
  await page.goForward();
  check(page.url() === origin + '/' && await page.locator(next).isVisible(), 'stay with the new grant state');
  let revisited = false;
  page.on('request', request => {
    if (request.method() === 'POST' || new URL(request.url()).pathname.startsWith('/interact/')) revisited = true;
  });
  check(await page.evaluate(() => navigation.currentEntry.index) === home + 1, 'one extra lab entry');
  await page.goBack();
  check(await page.evaluate(() => navigation.currentEntry.index) === home && page.url() === origin + '/',
    'one Back reaches the original lab entry');
  check(await page.locator(next).isVisible() && await action(page, 'approve').isDisabled(),
    'the first Back preserves the new grant state');
  await page.goBack();
  check(page.url() === origin + '/#scenario', 'two Back steps reach the earlier page');
  await page.locator(next).waitFor();
  check(!revisited && await action(page, 'approve').isDisabled(), 'go back without returning to consent or posting');
  await page.close();
}

async function lab(choice) {
  stage = 'opening the lab for ' + choice;
  const page = await open();
  const posts = [];
  page.on('request', request => {
    if (request.method() === 'POST') posts.push(new URL(request.url()).pathname);
  });
  await page.locator('[data-action="start"]:enabled').waitFor();
  await visible(action(page, 'start'));
  for (const id of ['start-identity', 'start-push-code', 'start-push-user-code']) {
    check(await action(page, id).isDisabled(), 'identity needs HTTPS');
  }
  check(await action(page, 'start-push').isEnabled(), 'direct callback on loopback');
  check(await page.locator('#requested-rights').innerText() === 'No request yet.', 'initial rights');
  const code = choice === 'code';
  const start = code ? 'start-code' : 'start';
  let consent;
  await post(page, '/api/' + start, action(page, start));
  stage = 'owner review';
  await page.locator('#consent-title:focus').waitFor();
  await visible(page.locator('#consent-title'));
  const rights = await page.locator('#requested-rights').innerText();
  const lines = rights.split('\n').sort();
  check(lines.length === 2 && lines[0] === 'synthetic-archive:read' && lines[1] === 'synthetic-folder:read',
    'one requested right per line');
  for (const id of ['read-reports', 'rotate-reports', 'revoke-reports']) {
    check(await action(page, id).isHidden(), 'no reports token in this scenario');
  }
  if (code) {
    await checkLines(page, '#requested-rights', lines);
    await visible(page.locator('#device-code'));
    const owner = await open('/code');
    await owner.locator('#code').fill(await page.locator('#user-code').innerText());
    await post(owner, '/code/lookup', owner.locator('#lookup button'));
    await owner.locator('#request-title:focus').waitFor();
    await checkLines(owner, '#rights li', lines);
    await post(owner, '/code/consent', owner.locator('[data-choice="allow"]'));
    await owner.locator('#result:focus').waitFor();
    await owner.close();
  } else {
    await visible(action(page, choice));
    consent = page.url();
    check(new URL(consent).pathname.startsWith('/interact/'), 'decision at the consent address');
    const navigations = [];
    page.on('response', response => {
      if (response.request().isNavigationRequest()) {
        const path = new URL(response.url()).pathname;
        const name = path === '/callback' ? 'callback' : path === '/' ? 'lab' : 'other';
        navigations.push(name + ' ' + response.status());
      }
    });
    if (choice === 'deny') {
      // Chromium can open another tab for Control+Enter outside macOS.
      const entries = await page.evaluate(() => history.length);
      await enter(page.locator('nav a[href="#grant"]'));
      await page.waitForURL(consent + '#grant');
      stage = 'jumping to the consent section by keyboard';
      const key = process.platform === 'darwin' ? 'Control+Enter' : 'Enter';
      await page.locator('nav a[href="#consent"]').press(key);
      await page.waitForURL(consent + '#consent');
      check(page.context().pages().length === 1 && await page.evaluate(() => history.length) === entries,
        'the keyboard stays on the same consent entry');
      // Exercise a push without a click on every platform.
      stage = 'changing the consent fragment from script';
      await page.evaluate(() => { location.hash = 'grant'; });
      await page.waitForURL(consent + '#grant');
      check(await page.evaluate(() => history.length) === entries, 'the hash change replaces the consent entry');
    }
    await post(page, '/api/' + choice, action(page, choice));
    stage = 'callback';
    await page.locator('#next-step', { hasText: 'Callback verified' }).waitFor();
    await visible(page.locator('#consent-title:focus'));
    for (const move of ['goBack', 'goForward']) {
      const result = await page[move]();
      check(result?.status() === 200 && page.url() === origin + '/', move + ' shows the lab after ' + choice);
      await page.locator('#state[data-state="ready"]').waitFor();
      check(await action(page, 'approve').isHidden() && await action(page, 'deny').isHidden(), 'decision stays closed');
    }
    check(navigations.join(', ') === 'callback 303, lab 200, lab 200, lab 200', 'one callback and no return to consent');
  }
  stage = 'waiting for explicit continuation';
  await page.locator('[data-action="continue"]:enabled').waitFor();
  await visible(action(page, 'continue'));
  const expected = code ? ['/api/start-code'] : ['/api/start', '/api/' + choice];
  check(posts.join() === expected.join(), 'no automatic continuation or decision');
  const view = await post(page, '/api/continue', action(page, 'continue'));
  await page.locator('#use-title:focus').waitFor();
  await visible(page.locator('#decision'));
  if (choice === 'deny') {
    check(view.state === 'denied' && !view.token_present && await action(page, 'read').isDisabled()
      && (await page.locator('#decision').innerText()).includes('denied'), 'explicit denial');
  } else {
    check(view.state === 'approved' && view.token_present, 'explicit approval');
    await visible(action(page, 'read'));
    const result = await post(page, '/api/read', action(page, 'read'));
    await visible(page.locator('#use-feedback:focus'));
    check(result.last_resource_status === 200 && (await page.locator('#use-feedback').innerText()).includes('200')
      && await page.locator('#trace > li').count() >= 3, 'read and trace');
    if (choice === 'approve') {
      await checkLines(page, '#current-rights', lines);
      await page.locator('[data-action="downscope"]:enabled').waitFor();
      check(await action(page, 'downscope').innerText() === 'Keep the folder only', 'keep the granted folder');
      check((await page.locator('#use-feedback').innerText()).includes('200'), 'read survives the countdown');
      for (const [command, panel, words] of [
        ['downscope', 'change', 'Access narrowed'],
        ['read', 'use', 'HTTP 200'],
        ['check-retired', 'use', 'HTTP 401'],
        ['rotate', 'use', 'Token rotated'],
        ['revoke', 'use', 'Token revoked'],
        ['check-retired', 'use', 'HTTP 401'],
      ]) {
        const previous = await page.locator('#resource').innerText();
        const answer = await post(page, '/api/' + command, action(page, command));
        await visible(page.locator('#' + panel + '-feedback:focus', {hasText: words}));
        if (command === 'read') {
          check(answer.last_resource_status === 200 && answer.folder &&
            await page.locator('#resource').innerText() === JSON.stringify(answer.folder, null, 2),
            'display the successful read before checking the retired token');
        }
        if (command === 'check-retired') {
          const retained = answer.token_present;
          check(answer.last_resource_status === 401 && retained === Boolean(answer.folder) &&
            (await page.locator('#use-feedback').innerText()).includes('previous read') === retained &&
            await page.locator('#resource-title').innerText() === 'Last resource read' &&
            await page.locator('#resource').innerText() === previous, 'retired check and read stay separate');
        }
      }
      await page.locator('[data-action="continue"]:enabled').waitFor();
      check(await action(page, 'continue').innerText() === 'Poll without reissuing tokens',
        'the grant can still be polled after revocation');
      const polled = await post(page, '/api/continue', action(page, 'continue'));
      await page.locator('#state', {hasText: 'approved'}).waitFor();
      check(!polled.token_present && await action(page, 'read').isDisabled() &&
        (await page.locator('#next-step').innerText()).includes('Polling does not restore access') &&
        (await page.locator('#change-guide').innerText()).includes('must approve access'),
        'polling cannot restore a revoked token');
    }
  }
  if (consent) {
    const expired = await page.goto(consent);
    check(expired.status() === 404, 'the retired consent address still refuses direct visits');
  }
  await page.close();
}

async function partialApproval() {
  const page = await open();
  stage = 'requesting two tokens';
  await page.locator('[data-action="start-multiple"]:enabled').waitFor();
  await post(page, '/api/start-multiple', action(page, 'start-multiple'));
  await page.locator('#consent-title:focus').waitFor();
  const requested = page.locator('#requested-rights');
  const initial = await requested.innerText();
  check(initial.includes('documents:') && initial.includes('reports:'), 'both labels requested');
  await enter(page.locator('a.wordmark'));
  await page.waitForURL(origin + '/');
  await page.locator('[data-action="approve-reports"]:enabled').waitFor();
  const back = await page.goBack();
  check(back?.status() === 200 && page.url() === origin + '/', 'the lab title leaves no earlier consent entry');
  await page.locator('[data-action="approve-reports"]:enabled').waitFor();
  await post(page, '/api/approve-reports', action(page, 'approve-reports'));
  await page.locator('[data-action="continue"]:enabled').waitFor();
  const partial = await post(page, '/api/continue', action(page, 'continue'));
  await page.locator('#use-title:focus').waitFor();
  check(partial.state === 'approved' && partial.tokens.length === 1 && partial.tokens[0].label === 'reports',
    'reports approved alone');
  await checkLines(page, '#tokens', ['synthetic-reports:read']);
  check(await action(page, 'read').isDisabled() && await action(page, 'read-reports').isEnabled(),
    'only reports may be read');
  await page.reload();
  await page.locator('[data-action="downscope"]:enabled').waitFor();
  check(await action(page, 'downscope').innerText() === 'Ask for the folder only', 'ask for a missing right');
  await post(page, '/api/downscope', action(page, 'downscope'));
  await page.locator('#consent-title:focus').waitFor();
  const next = await requested.innerText();
  check(next.includes('documents:') && next.includes('synthetic-folder:read') && !next.includes('reports:'),
    'the new request names only the folder');
  check(await action(page, 'approve-reports').isHidden() && await action(page, 'read-reports').isEnabled(),
    'no reports choice while the old reports token remains usable');
  const existing = await post(page, '/api/read-reports', action(page, 'read-reports'));
  check(existing.state === 'pending' && existing.last_resource_status === 200,
    'reports remain readable until the new decision');
  await post(page, '/api/approve', action(page, 'approve'));
  await page.locator('[data-action="continue"]:enabled').waitFor();
  const replacement = await post(page, '/api/continue', action(page, 'continue'));
  await page.locator('#use-title:focus').waitFor();
  check(replacement.state === 'approved' && replacement.tokens.length === 1 &&
    replacement.tokens[0].label === 'documents' && await action(page, 'read-reports').isDisabled(),
    'approval replaces reports with documents');
  const read = await post(page, '/api/read', action(page, 'read'));
  check(read.last_resource_status === 200, 'the new token reads the folder');
  await restartAfterBack(page);
  await page.close();
}

async function restartAfterBack(page) {
  stage = 'requesting both tokens again';
  await page.locator('[data-action="expand"]:enabled').waitFor();
  await post(page, '/api/expand', action(page, 'expand'));
  await page.locator('[data-action="approve-reports"]:enabled').waitFor();
  await page.locator('[data-action="revoke-grant"]:enabled').waitFor();
  // Return without a copy of the previous offer in memory.
  await page.route(origin + '/api/status', route =>
    route.fulfill({status: 503, json: {error: 'Status unavailable'}}), {times: 1});
  await page.goBack();
  await page.locator('#startup', {hasText: 'current grant is unavailable'}).waitFor();
  check(page.url() === origin + '/' && await action(page, 'start').isEnabled() &&
    await action(page, 'approve').isDisabled() && await page.evaluate(() => navigation.canGoForward),
    'Forward leads to the new consent page');
  // Let the new request succeed, then truncate the reply after its headers.
  await page.route(origin + '/api/start', async route => {
    const response = await route.fetch({maxRedirects: 0});
    await route.fulfill({response, body: '{'});
  }, {times: 1});
  await post(page, '/api/start', action(page, 'start'));
  stage = 'recovering the new request from status';
  await page.locator('[data-action="approve"]:enabled').waitFor();
  await page.locator('#state[data-state="pending"]').waitFor();
  await page.locator('#error', {hasText: 'could not confirm'}).waitFor();
  await page.locator('#tokens', {hasText: 'None'}).waitFor();
  check(await action(page, 'approve-reports').isHidden() && !await page.evaluate(() => navigation.canGoForward),
    'the recovered offer retires the earlier consent page');
  await page.reload();
  await page.locator('[data-action="approve"]:enabled').waitFor();
  check(!await page.evaluate(() => navigation.canGoForward), 'the replacement survives a reload');
}

async function compareLineEndings(page) {
  stage = 'checking the bytes behind Content-Digest';
  const original = '{\r\n  "client": "sample"\r\n}';
  const normalized = original.replaceAll('\r\n', '\n');
  const digest = page.locator('#digest');
  const body = page.locator('#body');
  const help = page.locator('#digest-help');
  check(await digest.getAttribute('aria-describedby') === 'digest-help' && await help.isVisible()
    && /LF.*CRLF.*\/api\/analyze/.test(await help.innerText()), 'line ending advice on the digest field');
  await body.fill(original);
  check(await body.inputValue() === normalized, 'the form uses LF');
  const verdict = report => report.checks.find(c => c.id === 'content-digest').status;
  for (const bytes of [original, normalized]) {
    const value = 'sha-256=:' + createHash('sha256').update(bytes).digest('base64') + ':';
    await digest.fill(value);
    const fromForm = await post(page, '/api/analyze', page.locator('#analyze'));
    const direct = await page.evaluate(async envelope => {
      const response = await fetch('/api/analyze', {
        method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify(envelope),
      });
      return response.json();
    }, {kind: 'grant_request', body: original, content_digest: value});
    check(verdict(fromForm) === (bytes === normalized ? 'pass' : 'fail') &&
      verdict(direct) === (bytes === original ? 'pass' : 'fail'), 'each digest matches only the intended bytes');
  }
}

async function workbench() {
  const page = await open();
  stage = 'inspection';
  const sample = '{"client":"must-not-be-repeated"}';
  const body = page.locator('#body');
  check(await page.locator('#kind').inputValue() === 'continue_request' &&
    await body.inputValue() === sample, 'the first example is ready');
  await visible(page.locator('#fixture'));
  await enter(page.locator('#fixture'));
  const report = await post(page, '/api/analyze', page.locator('#analyze'));
  const advice = 'Remove client from the continuation request.';
  await visible(page.locator('#analysis-feedback', { hasText: advice }));
  check(await page.locator('#analyze:focus').count() === 1, 'focus returns to Analyze');
  check(report.checks.some(c => c.id === 'message-shape' && c.status === 'fail' && c.remediation === advice),
    'continuation finding and next step');
  await enter(page.locator('#filter-fail'));
  const failed = page.locator('#report > :visible');
  check(await failed.count() === 1, 'one failed check');
  check((await failed.innerText()).includes('initial request already identifies the client') &&
    !(await failed.innerText()).includes('empty access_token'), 'explanation matches the example');
  const [download] = await Promise.all([page.waitForEvent('download'), enter(page.locator('#download'))]);
  check(!await download.failure() && download.suggestedFilename() === 'gnap-diagnostics.json', 'download');
  await body.fill('{}');
  check(await page.locator('#download').isDisabled() && !await page.locator('#report > *').count(),
    'editing clears the previous report');
  const corrected = await post(page, '/api/analyze', page.locator('#analyze'));
  await visible(page.locator('#analysis-feedback', { hasText: '0 failed' }));
  check(corrected.kind === 'continue_request' &&
    corrected.checks.some(c => c.id === 'message-shape' && c.status === 'pass') &&
    corrected.checks.some(c => c.id === 'request-proof' && c.status === 'not_tested') &&
    !corrected.checks.some(c => c.status === 'fail'), 'corrected continuation and remaining limits');
  check(await page.locator('#download').isEnabled(), 'only the new report is available');
  await enter(page.locator('#clear'));
  check(!(await page.locator('#analysis-feedback').innerText()) && await page.locator('#download').isDisabled(), 'clear');
  await page.locator('#target-info', { hasText: 'No approved targets' }).waitFor();
  check(await page.locator('#probe').isDisabled(), 'no approved probe');
  stage = 'finding the repair next to the inspection button';
  await page.locator('#kind').selectOption('grant_request');
  for (const [message, id, remedy] of [
    [{client: {key: {proof: 'httpsig', jwk: {kid: 'sample', alg: 'PS256', kty: 'RSA', d: null}}}},
      'key-presentation', 'Remove private fields'],
    [{client: 'sample', interact: {start: ['redirect'], finish: {
      method: 'redirect', uri: 'https://client.example/cb?hash=sample', nonce: 'sample',
    }}}, 'interaction-finish', 'hash or interact_ref'],
  ]) {
    await body.fill(JSON.stringify(message));
    const reply = await post(page, '/api/analyze', page.locator('#analyze'));
    const failures = reply.checks.filter(row => row.status === 'fail');
    check(failures.length === 1 && failures[0].id === id && failures[0].remediation.includes(remedy),
      'one targeted failure for ' + id);
    await visible(page.locator('#analysis-feedback', { hasText: failures[0].remediation }));
  }
  stage = 'distinguishing response objects from a reused management value';
  await page.locator('#kind').selectOption('grant_response');
  const uri = 'https://as.example/private-marker';
  const issued = {value: 'private-value', access: ['read']};
  const reused = {uri, access_token: {value: issued.value}};
  for (const [message, id, remedy] of [
    [{access_token: {...issued, manage: uri}}, 'message-shape', 'object with uri and access_token'],
    [{access_token: {...issued, manage: {uri, access_token: {value: 'private-other', flags: ['bearer']}}}},
      'message-shape', 'without bearer, key or manage'],
    [{access_token: {...issued, manage: {uri, access_token: {value: 'private-other', flags: 'durable'}}}},
      'message-shape', 'array of strings'],
    [{access_token: {...issued, manage: {uri, access_token: {value: 'private-other', flags: ['durable', 'durable']}}}},
      'message-shape', 'each flag only once'],
    [{access_token: {...issued, manage: reused}}, 'issued-token-constraints', 'distinct token'],
    [{interact: {user_code_uri: null}}, 'message-shape', 'object with code and uri'],
  ]) {
    stage = 'analyzing the response that needs ' + remedy;
    await body.fill(JSON.stringify(message));
    const reply = await post(page, '/api/analyze', page.locator('#analyze'), stage);
    const failures = reply.checks.filter(row => row.status === 'fail');
    check(failures.length === 1 && failures[0].id === id && failures[0].remediation.includes(remedy),
      'response finding for ' + id);
    check(!JSON.stringify(reply).includes('private-'), 'fixed response diagnostics');
    stage = 'showing the response repair beside Analyze for ' + remedy;
    await visible(page.locator('#analysis-feedback', { hasText: failures[0].remediation }));
  }
  stage = 'returning to grant request analysis';
  await page.locator('#kind').selectOption('grant_request');
  await compareLineEndings(page);
  await enter(page.locator('#clear'));
  await page.locator('#headers').fill('{');
  await enter(page.locator('#analyze'));
  await visible(page.locator('#analysis-feedback', { hasText: 'Headers must be valid' }));
  await enter(page.locator('#discovery-fixture'));
  const status = page.locator('#http-status');
  check(await status.inputValue() === '200', 'discovery fixture status');
  // End can keep scrolling the page after the browser displays the error.
  await status.fill('');
  await status.pressSequentially('200e');
  check(await status.evaluate(el => el.validity.badInput && !el.value), 'unfinished number');
  const sent = [];
  page.on('request', request => {
    if (request.url() === origin + '/api/analyze') sent.push(request.postDataJSON().http_status);
  });
  await enter(page.locator('#analyze'));
  await visible(page.locator('#analysis-feedback', { hasText: 'integer from 100 to 599' }));
  check(!sent.length && await page.locator('#download').isDisabled(), 'stop before sending an invalid status');
  await status.fill('');
  const skipped = await post(page, '/api/analyze', page.locator('#analyze'));
  check(sent.length === 1 && sent[0] === null &&
    skipped.checks.some(c => c.id === 'discovery-http-200' && c.status === 'not_tested'),
    'a missing status skips the status check');
  stage = 'checking the offline command for the corrected continuation';
  await enter(page.getByRole('link', { name: 'Command line', exact: true }));
  await page.waitForURL(origin + '/#cli');
  const explanation = await page.locator('#cli').innerText();
  check(explanation.includes('request-proof lacks evidence and shows not_tested. The command still exits with 0.') &&
    explanation.includes('JSON also uses not_tested for undecided checks.') &&
    explanation.includes('If no check fails, an undecided check gives exit code 2.') &&
    explanation.includes('Omit --json to see which checks say not_tested (undecided).'),
    'the offline example distinguishes missing evidence from an undecided check');
  const saved = JSON.parse(await page.locator('#cli-import').innerText());
  check(saved.kind === corrected.kind && saved.body === '{}' && Object.keys(saved).length === 2,
    'the terminal example uses the corrected continuation');
  check(await page.locator('#cli-analyze').innerText() === 'gnap-conformance analyze --json < import.json',
    'the command reads the envelope from standard input');
  const sourceCommand = page.locator('#cli-from-source');
  check(await sourceCommand.count() === 1 &&
    await sourceCommand.innerText() === 'cargo run --quiet --locked -p gnap-conformance -- analyze --json < import.json',
    'a checkout can read the same file when the installed CLI lacks analyze');
  check(await page.locator('#cli .command').evaluateAll(commands =>
    commands.length > 0 && commands.every(el => el.scrollWidth <= el.clientWidth)),
    'terminal commands fit without scrolling sideways');
  await page.goto(origin + '/lifecycle');
  await visible(page.locator('#lifecycle-availability', { hasText: 'No approved targets' }));
  check(await page.locator('#lifecycle-start').isDisabled() && await page.locator('#lifecycle-consent').isDisabled(),
    'no approved lifecycle');
  check(await page.locator('a[href="/api/lifecycle/key"]:visible').count() === 0, 'hide the unavailable public key');
  await page.close();
}

// These two loopback origins exercise a real form submission and the
// browser's referrer and form-action policies. The HTTP driver also checks
// the independent owner cookie and rejects an unbound or repeated callback.
async function signed(choice) {
  stage = 'requesting a signed run';
  const page = await open('/lifecycle');
  const start = page.locator('#lifecycle-start:enabled');
  await start.waitFor();
  if (choice === 'allow') {
    stage = 'opening the configured public key';
    const key = page.getByRole('link', { name: 'current public key' });
    const [reply] = await Promise.all([page.waitForResponse(origin + '/api/lifecycle/key'), key.click()]);
    check(reply.status() === 200 && (await reply.json()).jwk?.kty === 'RSA', 'read the test client key');
    await page.goto(origin + '/lifecycle');
    await start.waitFor();
  }
  await page.locator('#lifecycle-consent').press('Space');
  await enter(start);
  const link = page.locator('#lifecycle-redirect');
  await link.waitFor();
  stage = 'keeping keyboard focus while the signed run waits for consent';
  const focused = choice === 'allow' ? link : page.locator('#lifecycle-report a.cite').first();
  await focused.focus();
  // A second poll starts only after the previous reply has been rendered.
  for (let i = 0; i < 2; i++) {
    const poll = await page.waitForResponse(origin + '/api/lifecycle/status');
    check(poll.status() === 200, 'the pending report stays available');
  }
  check(await focused.evaluate(node => document.activeElement === node), 'polling preserves keyboard focus');
  stage = 'reading the external consent form';
  await enter(link);
  await page.waitForURL(url => url.origin === consentOrigin && url.pathname.startsWith('/interact/'));
  const button = page.locator('button[name=choice][value=' + choice + ']');
  await visible(button);
  stage = 'submitting the external decision and returning to the workbench';
  const pending = page.waitForResponse(response => {
    const url = new URL(response.url());
    return url.origin === consentOrigin && url.pathname.startsWith('/interact/') && response.request().method() === 'POST';
  });
  const returned = page.waitForResponse(response => {
    const url = new URL(response.url());
    return url.origin === signedOrigin && url.pathname === '/lifecycle/callback';
  });
  const [submitted, callback] = await Promise.all([pending, returned, enter(button)]);
  const headers = await submitted.request().allHeaders();
  check(submitted.ok() && headers.origin === consentOrigin && headers.referer === consentOrigin + '/',
    'the decision carries only the lab origin');
  check(callback.status() === 303 && !(await callback.request().headerValue('referer')), 'bound callback without a referrer');
  await page.waitForURL(signedOrigin + '/lifecycle');
  stage = 'checking the signed report';
  const allowed = choice === 'allow';
  await page.locator('#lifecycle-status', { hasText: allowed ? 'Scenario: complete.' : 'Scenario: denied.' }).waitFor();
  const rows = page.locator('#lifecycle-report .check');
  const ids = await rows.locator('h3').allTextContents();
  const required = allowed ? ['lifecycle-valid-token-read', 'lifecycle-rotated-token-read', 'lifecycle-revoked-value-refused']
    : ['lifecycle-owner-denial-no-token'];
  check(ids.length === (allowed ? 19 : 7) && new Set(ids).size === ids.length &&
    ['lifecycle-finish-binding-sdk', ...required].every(id => ids.includes(id)) &&
    await page.locator('#lifecycle-report [data-status=pass]').count() === ids.length,
    'complete observations for ' + choice);
  const source = await page.locator('#lifecycle-report-target').innerText();
  check(source.includes('Target 0') && source.includes(consentOrigin + '/gnap') &&
    source.includes(consentOrigin + '/resource/folder'), 'target of the signed report');
  check(await link.isHidden() && await page.locator('#lifecycle-download').isEnabled(), 'report replaces consent');
  await page.close();
}

async function files() {
  const page = await open();
  for (const [command, panel, words] of [
    ['start', 'access', 'Session started'],
    ['read', 'access', 'accepted'],
    ['attenuate', 'restrict', 'Restriction added'],
    ['write', 'access', 'refused'],
    ['rotate', 'renew', 'rotated'],
    ['revoke', 'renew', 'revoked'],
    ['check-retired', 'retired', 'refused'],
  ]) {
    const answer = await post(page, '/action/' + command, action(page, command));
    const feedback = page.locator('#' + panel + '-feedback', { hasText: words });
    await visible(feedback);
    const focus = command === 'revoke' ? feedback : action(page, command);
    check(await focus.evaluate(e => e === document.activeElement), 'focus after ' + command);
    if (command === 'read') check(answer.status === 200, 'allowed read');
    if (command === 'write') {
      check(await page.locator('#initial-rights').isHidden() &&
        (await page.locator('#access-guide').innerText()).includes('restricted to the notes'),
      'the current restriction replaces the starting rights');
      const expiry = answer.session.restrictions[0].until;
      const time = await page.evaluate(seconds => new Date(seconds * 1000).toLocaleTimeString(), expiry);
      await checkLines(page, '#restrictions', ['1 block (limit 8)', 'The notes until ' + time.replaceAll(' ', '\u00a0')]);
      const events = await page.locator('#events > li').allTextContents();
      check(events.includes('Read the notes — HTTP 200 (accepted)') &&
        events.includes('Write the draft — HTTP ' + answer.status + ' (refused)'), 'file decisions in history');
    }
    if (words === 'refused') check([401, 403].includes(answer.status), 'file refusal');
    if (command === 'revoke') {
      check((await page.locator('#next').innerText()) === 'No token to present'
        && (await page.locator('#outcome').innerText()).includes('Write the draft'), 'session after revocation');
      check(await action(page, 'revoke').isDisabled() && await action(page, 'rotate-key').isDisabled()
        && await action(page, 'check-retired').isEnabled(), 'only probe the retired token');
      await page.reload();
      await page.locator('#access-feedback', { hasText: 'Present the retired token' }).waitFor();
      check(await action(page, 'rotate-key').isDisabled() && await action(page, 'check-retired').isEnabled(),
        'no key rotation after reloading the session');
    }
  }
  // Use a well-formed synthetic cookie unknown to this local test client.
  await page.context().addCookies([{
    url: origin, name: 'biscuit_session', value: 'x'.repeat(22), httpOnly: true, sameSite: 'Strict',
  }]);
  const [lost] = await Promise.all([
    page.waitForResponse(origin + '/action/status'), enter(action(page, 'status')),
  ]);
  check(lost.status() === 401 && (await lost.json()).error === 'session missing or expired', 'lost client session');
  await page.locator('#access-feedback', {hasText: 'Start a session'}).waitFor();
  await page.reload();
  await page.locator('#access-feedback', {hasText: 'Start a session'}).waitFor();
  check(await page.locator('#state').innerText() === 'No session' &&
    await page.locator('button[data-action]:enabled').count() === 2 &&
    await action(page, 'start').isEnabled() && await action(page, 'status').isEnabled(), 'only restart and status');
  await post(page, '/action/start', action(page, 'start'));
  await page.locator('[data-action="read"]:enabled').waitFor();
  const fresh = await post(page, '/action/read', action(page, 'read'));
  check(fresh.status === 200, 'a new session restores the read');
  await page.close();
}

try {
  browser = await chromium.launch();
  if (site === 'lab') for (const choice of ['approve', 'deny', 'code']) await lab(choice);
  if (site === 'lab') {
    await partialApproval();
    await reloadAfterRevocation();
    await changeAfterBack('revoke-grant');
    await changeAfterBack('start-code');
  }
  if (site === 'workbench') await workbench();
  if (site === 'files') await files();
  if (origin === signedOrigin) await signed(site);
  check(!unexpected, 'no page errors or unrelated requests');
  console.log(site + ' first steps passed at 390 × 844');
} catch {
  console.error(site + ' first steps failed during ' + stage);
  process.exitCode = 1;
} finally {
  await browser?.close();
}
