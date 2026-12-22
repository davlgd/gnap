// Use the same Chromium installation as the identity journeys, on the local CI workbench.
import { createHash } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { isDeepStrictEqual } from 'node:util';
import { chromium } from 'playwright-core';

const marker = 'synthetic-import-8c43ef';
const origin = 'http://127.0.0.1:18082';
const endpoint = origin + '/api/analyze';
const timeoutMs = 15_000;
let stage = 'starting Chromium';
function check(ok, description) {
  if (!ok) {
    stage = description;
    throw new Error();
  }
}

function inspect(value, sink) {
  check(!JSON.stringify(value).includes(marker), 'unexpected marker in ' + sink);
}

async function browserState(page, cleared) {
  const state = await page.evaluate(() => ({
    url: location.href,
    text: document.body.innerText,
    fields: [...document.querySelectorAll('input, textarea, select')].filter(el => el.id !== 'body').map(el => el.value),
    local: Object.entries(localStorage),
    session: Object.entries(sessionStorage),
  }));
  inspect(state, 'page or storage');
  if (cleared) check(await page.locator('#body').inputValue() === '', 'cleared input');
  inspect(await page.context().cookies(), 'cookies');
}

async function checkCleared(page) {
  check(await page.locator('#download').isDisabled(), 'cleared report');
  for (const id of ['summary', 'analysis-feedback', 'probe-feedback', 'source']) {
    check(await page.locator('#' + id).textContent() === '', 'cleared ' + id);
  }
  check(await page.locator('#report > *, #tally > *').count() === 0, 'cleared rows and tally');
  check(await page.locator('#report-empty').isVisible(), 'empty report prompt');
  check(await page.locator('#filters').isHidden(), 'cleared filters');
  await browserState(page, true);
}

// Replay the validated report and a refusal only after the user clears the editor.
async function interruptImport(page, input, reply) {
  stage = 'clearing a pending import with status ' + reply.status;
  await page.locator('#body').fill(input);
  let interrupted = false;
  await page.route(endpoint, async route => {
    if (await page.locator('#analyze').isDisabled()) {
      await page.locator('#clear').click();
      interrupted = await page.locator('#body').inputValue() === '';
    }
    await route.fulfill(reply);
  }, { times: 1 });
  const [response] = await Promise.all([
    page.waitForResponse(endpoint), page.locator('#analyze').click(),
  ]);
  check(interrupted && response.status() === reply.status, 'interrupted import');
  if (reply.status === 200) check(isDeepStrictEqual(await response.json(), reply.json), 'late report');
  await page.locator('#analyze:enabled').waitFor();
  await checkCleared(page);
}

async function exercise(page) {
  const consoleMessages = [];
  const imports = [];
  const otherRequests = [];
  page.on('console', message => consoleMessages.push(message.text()));
  page.on('pageerror', error => consoleMessages.push(error.message));
  page.on('request', request => {
    if (request.url() === endpoint && request.method() === 'POST') imports.push(request.postData());
    else otherRequests.push(request.postData());
    otherRequests.push(request.url(), request.headers());
  });
  page.setDefaultTimeout(timeoutMs);
  stage = 'loading local workbench';
  const home = await page.goto(origin);
  check(home.status() === 200 && page.url() === origin + '/', 'workbench origin');
  const input = JSON.stringify({ client: marker });
  await page.locator('#kind').selectOption('grant_request');
  await page.locator('#body').fill(input);
  const digest = createHash('sha256').update(input).digest('base64');
  await page.locator('#digest').fill('sha-256=:' + digest + ':');
  stage = 'analyzing synthetic input';
  const [response] = await Promise.all([
    page.waitForResponse(endpoint), page.locator('#analyze').click(),
  ]);
  check(response.status() === 200 && response.headers()['cache-control'] === 'no-store', 'report status');
  check(imports.length === 1 && JSON.parse(imports[0]).body === input, 'intended recipient');
  const report = await response.json();
  check(report.observation.source === 'import' &&
    report.checks.some(c => c.id === 'message-shape' && c.status === 'pass'), 'import shape');
  check(report.checks.some(c => c.id === 'content-digest' && c.status === 'pass'), 'input digest');
  inspect(report, 'report');
  inspect(response.headers(), 'response headers');
  stage = 'downloading report';
  const [download] = await Promise.all([
    page.waitForEvent('download'), page.locator('#download').click(),
  ]);
  const exported = JSON.parse(await readFile(await download.path(), 'utf8'));
  inspect(exported, 'download');
  check(isDeepStrictEqual(report, exported), 'download contents');
  stage = 'checking the rendered report';
  const results = await page.locator('#results').innerText();
  const source = await page.locator('#source').innerText();
  const observation = report.observation;
  check(source.startsWith('import · v' + observation.harness_version + ' · ' + observation.revision + ' · ')
    && source.includes(new Date(observation.observed_at_unix_seconds_utc * 1000).toISOString()),
  'rendered source, version, revision and time');
  check(await page.locator('#report > *').count() === report.checks.length, 'rendered rows');
  check(await page.locator('#tally > *').count() > 0, 'rendered tally');
  inspect(results, 'rendered result');
  await browserState(page, false);
  stage = 'clearing the rendered report';
  await page.locator('#clear').click();
  await checkCleared(page);

  stage = 'submitting malformed headers from the editor';
  await page.locator('#body').fill(input);
  await page.locator('#headers').fill('{}');
  const [refusal] = await Promise.all([
    page.waitForResponse(endpoint), page.locator('#analyze').click(),
  ]);
  check(refusal.status() === 400, 'rejected header status');
  check(imports.length === 2 && JSON.parse(imports[1]).body === input &&
    isDeepStrictEqual(JSON.parse(imports[1]).headers, {}), 'rejected input reached route');
  inspect(refusal.headers(), 'refusal headers');
  stage = 'checking the displayed refusal';
  await page.locator('#analyze:enabled').waitFor();
  check((await page.locator('#summary').innerText()).includes('Import rejected (HTTP 400)'),
    'visible refusal');
  check(await page.locator('#download').isDisabled(), 'no download after refusal');
  check(await page.locator('#report > *, #tally > *').count() === 0, 'no results after refusal');
  check(await page.locator('#report-empty').isVisible() && await page.locator('#filters').isHidden(),
    'empty report after refusal');
  await browserState(page, false);
  await page.locator('#clear').click();
  await checkCleared(page);
  check(await page.locator('#headers').inputValue() === '', 'cleared headers');

  // The editor never reads the error body. Repeat that exact request to inspect it.
  stage = 'reading the rejected envelope response';
  const error = await page.evaluate(async body => {
    const response = await fetch('/api/analyze', {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body, signal: AbortSignal.timeout(10000),
    });
    return { status: response.status, text: await response.text(), headers: [...response.headers] };
  }, imports[1]);
  check(error.status === 400 && error.text.includes('Invalid import envelope'), 'invalid envelope');
  check(imports.length === 3 && imports[2] === imports[1], 'same rejected input');
  inspect(error, 'error');
  await browserState(page, true);
  await interruptImport(page, input, { status: 200, json: report });
  await interruptImport(page, input, { status: 400, body: error.text });
  check(imports.length === 5 && imports.slice(3).every(raw => JSON.parse(raw).body === input),
    'interrupted input');
  inspect(consoleMessages, 'browser console');
  inspect(otherRequests, 'other requests or headers');
}

let browser;
try {
  browser = await chromium.launch();
  await exercise(await browser.newPage());
  stage = 'checking workbench output';
  const log = await readFile(process.argv[2], 'utf8');
  check(log.includes('GNAP diagnostics listening on port 18082;'), 'missing workbench log');
  inspect(log, 'process log');
  console.log('Workbench import, download, clear and refusal passed');
} catch (error) {
  // Avoid printing library messages, filesystem paths or page content.
  const kinds = ['Error', 'TypeError', 'SyntaxError', 'TimeoutError', 'RangeError'];
  const kind = kinds.includes(error?.name) ? error.name : 'Error';
  console.error('Workbench check failed during ' + stage);
  console.error('Failure type: ' + (error?.code === 'ENOENT' ? 'ENOENT' : kind));
  process.exitCode = 1;
} finally {
  await browser?.close();
}
