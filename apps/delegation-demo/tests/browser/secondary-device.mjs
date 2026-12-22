// The callback travels between servers. Neither screen may navigate with its
// material, even briefly, or send a code as part of a URL.
export async function secondaryDevice(browser, origin, helpers) {
  const { check, button, state, beforeContinuation, signedContinuation, step } = helpers;
  const plain = 'start-push-user-code';
  const withUri = 'start-push-code';
  const known = origin + '/code';
  const offered = origin + '/code/entry';
  let unexpected = false;

  async function screen(address) {
    const context = await browser.newContext({ serviceWorkers: 'block' });
    const allowed = new Set([
      address, origin + '/assets/gnap.css', origin + '/favicon.ico',
      ...(address === known || address === offered ? ['/code.js', '/code/lookup', '/code/consent']
        : ['/app.js', '/api/status', '/api/' + plain, '/api/' + withUri, '/api/continue'])
        .map(path => origin + path),
    ]);
    await context.route('**/*', route => {
      if (allowed.has(route.request().url())) return route.continue();
      unexpected = true;
      return route.abort();
    });
    context.on('request', request => {
      if (!allowed.has(request.url()) || (request.isNavigationRequest() && request.url() !== address)) {
        unexpected = true;
      }
    });
    const page = await context.newPage();
    page.on('framenavigated', frame => { if (frame.url() !== address) unexpected = true; });
    check((await page.goto(address)).status() === 200, 'screen opened');
    return page;
  }

  async function send(page, path, control, status = 200) {
    const [response] = await Promise.all([
      page.waitForResponse(origin + path),
      control.click(),
    ]);
    check(response.request().method() === 'POST' && response.status() === status
      && !response.headers().location, 'POST ' + path + ' status');
    return { reply: await response.json(), sent: response.request().postDataJSON(), retry: response.headers()['retry-after'] };
  }

  async function start(action) {
    step('opening ' + action);
    const page = await screen(origin + '/');
    await state(page, 'new');
    const label = action === plain ? 'Known address' : 'Address from server';
    const control = page.getByRole('button', { name: 'Start sharing an identity from a second screen, ' + label, exact: true });
    check(await control.innerText() === label, 'accessible code start');
    const { reply } = await send(page, '/api/' + action, control);
    await state(page, 'awaiting_push');
    check(reply.state === 'awaiting_push' && reply.identity_requested && !reply.token_present
      && reply.identity.status === 'unavailable' && !reply.identity.owner
      && (await page.locator('#identity').innerText()).startsWith('No currently verified identity.'),
      'identity hidden before consent');
    const code = await page.locator('#user-code').innerText();
    const address = await page.locator('#code-uri').innerText();
    check(await page.locator('#device-code').isVisible() && /^[0-9A-HJKMNP-TV-Z]{8}$/.test(code)
      && !reply.interaction_uri, 'visible code without an interaction redirect');
    check(address === (action === plain ? known : offered), 'displayed address matches the code mode');
    check(action === plain
      ? reply.user_code === code && !reply.user_code_uri
      : reply.user_code_uri?.code === code && reply.user_code_uri.uri === address && !reply.user_code,
      'code belongs to the requested mode');
    const cookies = await page.context().cookies();
    check(cookies.some(c => c.name === 'gnap_demo' && c.secure && c.httpOnly)
      && !cookies.some(c => c.name === 'gnap_owner'), 'client cookie isolation');
    const status = () => page.evaluate(async () => (await fetch('/api/status')).json());
    return { page, code, entry: address, status };
  }

  async function waiting(client) {
    step('waiting without a push');
    const { page } = client;
    await page.locator('[data-action="revoke-grant"]:enabled').waitFor({ state: 'attached' });
    check(await button(page, 'continue').isDisabled() && await button(page, 'approve').isDisabled()
      && await button(page, 'deny').isDisabled(), 'no local consent or polling fallback');
    await beforeContinuation(client, 'awaiting_push');
    const view = await client.status();
    check(!view.push_finish.received && view.push_finish.delivery === 'waiting_for_consent'
      && !view.identity.owner, 'no early callback or identity');
  }

  async function lookup(owner, code, valid) {
    step(valid ? 'entering displayed code' : 'refusing unavailable code');
    await owner.locator('#code').fill(code);
    const { reply, sent } = await send(owner, '/code/lookup', owner.locator('#lookup button'), valid ? 200 : 400);
    check(sent.code === code, 'submitted displayed code');
    const cookies = await owner.context().cookies();
    check(cookies.some(c => c.name === 'gnap_owner' && c.secure && c.httpOnly && c.sameSite === 'Strict')
      && !cookies.some(c => c.name === 'gnap_demo'), 'owner cookie isolation');
    if (!valid) {
      const error = owner.locator('#error');
      await owner.locator('#remaining', {hasText: new RegExp('^' + reply.remaining + ' ')}).waitFor();
      check(await error.isVisible() && !await owner.locator('#consent').isVisible()
        && reply.error === 'The code or request is unavailable. Check the first screen and try again.'
        && (reply.remaining === 0 || await error.innerText() === reply.error)
        && Object.keys(reply).every(key => ['error', 'remaining', 'ticket'].includes(key)),
        'generic refusal without grant details');
      return reply;
    }
    await owner.locator('#consent').waitFor();
    check(reply.identity === true && await owner.locator('#identity').isVisible()
      && !await owner.locator('[data-choice="allow"]').isVisible(), 'explicit identity disclosure');
    check((await owner.locator('#rights').innerText()).includes('synthetic-folder:read'), 'visible requested rights');
    for (const name of ['River', 'Sky']) {
      const choice = owner.locator('[data-choice="allow-' + name.toLowerCase() + '"]');
      check(await choice.isVisible() && (await choice.innerText()).includes(name), 'visible owner choice');
    }
  }

  async function reloadOwner(owner) {
    const session = async () => (await owner.context().cookies()).find(c => c.name === 'gnap_owner')?.value;
    const before = await session();
    await owner.reload();
    check(before && await session() === before, 'owner session survives entry reload');
  }

  async function decide(owner, choice) {
    step('choosing ' + choice);
    const control = owner.locator('[data-choice="' + choice + '"]');
    const { reply, sent } = await send(owner, '/code/consent', control);
    check(sent.choice === choice && reply.complete === true && reply.push === true, 'explicit push decision');
    await owner.locator('#result').waitFor();
    check(!await owner.locator('#consent').isVisible(), 'completed owner form');
  }

  async function finish(client, allowed) {
    step('validating push');
    const { page } = client;
    await state(page, 'ready');
    await page.locator('#push-status').filter({ hasText: 'delivered' }).waitFor();
    await page.locator('[data-action="continue"]:enabled').waitFor({ state: 'attached' });
    await beforeContinuation(client, 'ready');
    const ready = await client.status();
    check(ready.push_finish.received && !ready.identity.owner && !ready.user_code && !ready.user_code_uri
      && !await page.locator('#device-code').isVisible(), 'validated callback retires code before release');
    const result = await signedContinuation(client, allowed, origin);
    const { view, label, status, body } = result;
    check(view.push_finish.received && view.push_finish.delivery === 'delivered', 'successful direct delivery');
    if (allowed) {
      check(status === 200 && view.identity.status === 'verified'
        && view.identity.issuer === origin && view.identity.as_endpoint === origin + '/gnap'
        && view.identity.subject.length > 0,
        'verified identity after signed continuation');
    } else {
      check(status === 400 && body.error === 'user_denied' && view.tokens.length === 0
        && view.identity.status === 'unavailable' && !view.identity.owner
        && label.startsWith('No currently verified identity.') && !/River|Sky/.test(label),
        'denial with no identity or token');
    }
    return result;
  }

  // Rust expires this interaction after the first successful lookup. Submit
  // the same code again through the same form with its next valid ticket.
  const expired = await start(plain);
  const oldForm = await screen(expired.entry);
  await lookup(oldForm, expired.code, true);
  await oldForm.reload();
  await lookup(oldForm, expired.code, false);
  await oldForm.context().close();
  await expired.page.context().close();

  const first = await start(plain);
  const second = await start(withUri);
  check(first.code !== second.code, 'distinct live codes');
  // Cross the codes between the two displayed addresses. The submitted
  // code must select the grant, independently of the page that received it.
  const left = await screen(first.entry);
  const right = await screen(second.entry);
  await lookup(left, second.code, true);
  await lookup(right, first.code, true);
  check(left.url() === known && right.url() === offered, 'crossed forms open on distinct addresses');
  await waiting(first);
  await waiting(second);
  await decide(left, 'allow-sky');
  step('checking that the left form completes the second request');
  await state(second.page, 'ready');
  await reloadOwner(left);
  await lookup(left, second.code, false);
  await waiting(first);
  await decide(right, 'allow-river');
  await reloadOwner(right);
  await lookup(right, first.code, false);
  const river = await finish(first, true);
  const sky = await finish(second, true);
  check(second.entry === offered && second.entry !== sky.view.identity.as_endpoint,
    'offered code entry differs from the verified grant endpoint');
  step('opening the grant endpoint next to the code form');
  const endpoint = sky.view.identity.as_endpoint;
  const visitor = await browser.newContext({ serviceWorkers: 'block' });
  await visitor.route('**/*', route => {
    if ([endpoint, origin + '/favicon.ico'].includes(route.request().url())) return route.continue();
    unexpected = true;
    return route.abort();
  });
  const grant = await visitor.newPage();
  const reply = await grant.goto(endpoint);
  check(reply.url() === endpoint && reply.request().method() === 'GET' && reply.status() === 405
    && await grant.locator('form, #code').count() === 0 && await right.locator('#lookup #code').isVisible(),
    'code entry only at the offered address');
  await visitor.close();
  // Check association after both approvals so two successes alone cannot pass.
  for (const [result, name] of [[river, 'River'], [sky, 'Sky']]) {
    const identity = result.view.identity;
    check(identity.owner === name && result.label.startsWith('Fictional identity ' + name + ' · ' + identity.subject + ','),
      'verified identity belongs to the chosen owner');
  }
  check(river.view.identity.subject !== sky.view.identity.subject, 'distinct verified subjects');

  // Both approvals retired their codes. A fresh owner on each displayed page
  // has five lookups left, with no attempt yet spent on a consent decision.
  async function exhausted(client) {
    step('checking owner lookup limits');
    const owner = await screen(client.entry);
    const remaining = owner.locator('#remaining');
    let ticket;
    for (let count = 4; count >= 0; count--) {
      const reply = await lookup(owner, client.code, false);
      check(reply.remaining === count && await remaining.isVisible()
        && (await remaining.innerText()).startsWith(count === 1 ? '1 attempt remains.' : count + ' attempts remain.'),
        'remaining owner attempts after each lookup');
      ticket = reply.ticket;
      if (count === 1) {
        await reloadOwner(owner);
        check((await remaining.innerText()).startsWith('You have 1 of 5 attempts left') &&
          await owner.locator('#lookup button').isEnabled(), 'one attempt left after reload');
      }
    }
    async function locked() {
      const error = owner.locator('#error');
      const message = await error.innerText();
      check(await error.isVisible() && /No attempts remain.*expire.*reload/.test(message) && !/try again/i.test(message)
        && await owner.locator('#lookup').isHidden() && await owner.locator('#lookup button').isDisabled()
        && await owner.locator('#consent').isHidden(), 'no more owner submissions or retry advice');
    }
    await locked();
    await reloadOwner(owner);
    await locked();
    check(await remaining.isVisible() && (await remaining.innerText()).startsWith('You have 0 of 5 attempts left'),
      'reloading preserves the exhausted owner budget');
    // The form is unavailable. Exercise server enforcement separately with
    // the same browser cookie and the ticket the reload actually supplied.
    step('checking the owner limit after reload');
    const [response, reply] = await Promise.all([
      owner.waitForResponse(origin + '/code/lookup'),
      owner.evaluate(async code => {
        const result = await fetch('/code/lookup', {
          method: 'POST', credentials: 'same-origin', headers: {'content-type': 'application/json'},
          body: JSON.stringify({ticket: document.body.dataset.ticket, code}),
        });
        return result.json();
      }, client.code),
    ]);
    const sent = response.request().postDataJSON();
    check(response.request().method() === 'POST' && response.status() === 429 && !response.headers().location
      && ticket && sent.ticket === ticket && sent.code === client.code && response.headers()['retry-after'] === undefined,
      'owner limit on the next lookup without shared retry advice');
    check(reply.error === "This owner's five attempts are exhausted. Wait for the session to expire."
      && Object.keys(reply).length === 1, 'owner exhaustion without grant details');
    await owner.context().close();
  }
  await exhausted(first);
  await exhausted(second);

  const issued = new Set([expired.code, first.code, second.code]);
  for (const action of [plain, withUri]) {
    const client = await start(action);
    const owner = await screen(client.entry);
    // Choose a canonical eight-digit spelling absent from every grant so
    // far. Use the same form and the next ticket for the positive control.
    issued.add(client.code);
    let number = 0;
    while (issued.has(String(number).padStart(8, '0'))) number++;
    const unknown = String(number).padStart(8, '0');
    const ticket = await owner.locator('body').getAttribute('data-ticket');
    const [attempt, refusal] = await Promise.all([
      owner.waitForRequest(origin + '/code/lookup'),
      lookup(owner, unknown, false),
    ]);
    check(ticket && attempt.postDataJSON().ticket === ticket && refusal.remaining === 4
      && refusal.ticket && refusal.ticket !== ticket && await owner.locator('#rights li').count() === 0,
      'unknown code on a fresh form for ' + action);
    const entered = action === plain ? client.code : client.code.slice(0, 4) + ' - . ' + client.code.slice(4);
    const [accepted] = await Promise.all([
      owner.waitForRequest(origin + '/code/lookup'),
      lookup(owner, entered, true),
    ]);
    check(accepted.postDataJSON().ticket === refusal.ticket, 'owner retry uses the current ticket');
    if (action === withUri) {
      const sent = accepted.postDataJSON().code;
      check(owner.url() === offered && sent !== client.code && sent.replace(/[ .-]/g, '') === client.code,
        'grouped punctuation resolved at the returned URI');
    }
    await decide(owner, 'deny');
    await finish(client, false);
  }
  check(!unexpected, 'only expected browser URLs, no callback navigation');
}
