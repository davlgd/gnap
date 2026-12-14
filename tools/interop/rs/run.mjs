// Run from the repository root. The peer prints stage names and inherits child diagnostics.
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { createInterface } from 'node:readline';
import { isDeepStrictEqual as same } from 'node:util';
import { decide, discover, downstream, filesPeer, presentation, read } from './files.mjs';

// Leave time for the enclosing CI step to record a failure.
const buildAndRunMs = 540_000;
const childLifetime = 60;
let stage = 'supervisor.start';
function check(ok) {
  if (!ok) throw new Error(stage);
}
function pass() {
  console.log('PASS ' + stage);
}
function json(reply, status = 200) {
  const types = reply.headers.filter(([name]) => name.toLowerCase() === 'content-type');
  check(reply.status === status && types.length === 1 && types[0][1] === 'application/json');
  return JSON.parse(reply.body);
}

async function compare(exchange) {
  const files = filesPeer();
  const endpoints = await exchange(files.jwk);
  const { authority, metadata } = endpoints;
  stage = 'files.discovery';
  const doc = json(await exchange({ method: 'GET', url: authority + '/.well-known/gnap-as-rs', headers: [] }));
  check(discover(doc, authority));
  check(!discover({ ...doc, introspection_endpoint: authority + '/other' }, authority));
  pass();

  stage = 'as.registration';
  const register = right => exchange(files.post(doc.resource_registration_endpoint, endpoints.now, {
    resource_server: 'files', access: [right], token_introspection_required: true,
  }));
  check(same(json(await register(downstream), 400), { error: 'invalid_access' }));
  const registered = json(await register(read));
  const reference = registered.resource_reference;
  check(/^rsr_[\w-]+$/.test(reference) && same(registered, {
    resource_reference: reference, introspection_endpoint: doc.introspection_endpoint,
  }));
  pass();

  stage = 'client.challenge';
  const grant = doc.grant_request_endpoint;
  const resource = endpoints.files + '/documents/1';
  const challenge = path => 'GNAP as_uri="' + grant + '", access="' + reference + '", referrer="' + path + '"';
  const request = await exchange([reference, challenge(endpoints.files + '/documents/2'), challenge(resource)]);
  const proof = presentation(request, resource);
  const { now } = request;
  // Alter only local copies of the synthetic read. None are forwarded.
  const replaceHeader = (field, value) => request.headers.map(([name, original]) =>
    [name, name.toLowerCase() === field ? value : original]);
  for (const [change, expected] of [
    [{ method: 'POST' }, 'resource'],
    [{ url: resource + '/other' }, 'resource'],
    [{ now: now + 1 }, 'presentation'],
    [{ headers: [...request.headers, request.headers[0]] }, 'presentation'],
    [{ headers: [...request.headers, ['Extra', 'unexpected']] }, 'presentation'],
    [{ headers: replaceHeader('signature-input', '') }, 'presentation'],
    [{ headers: replaceHeader('signature', '') }, 'presentation'],
    [{ headers: replaceHeader('authorization', '') }, 'presentation'],
  ]) {
    let reason;
    try {
      presentation({ ...request, ...change }, resource);
    } catch (error) {
      reason = error.message;
    }
    check(reason === expected);
  }
  const changed = presentation({ ...request,
    headers: replaceHeader('authorization', 'GNAP synthetic-other'),
  }, resource);
  check(changed.token !== proof.token);
  const config = { grant, now, audience: endpoints.files };
  pass();

  stage = 'files.introspection';
  const introspect = token => exchange(files.post(doc.introspection_endpoint, now, {
    resource_server: 'files', access_token: token, proof: 'httpsig', access: [read],
  }));
  const absent = json(await introspect('synthetic-absent'));
  check(decide(absent, config, proof) === 'inactive');
  const denied = json(await introspect(proof.token));
  const active = json(await introspect(proof.token));
  check(same(denied, { ...active, access: [] }) && decide(denied, config, proof) === 'denied');
  check(decide(active, config, proof) === 'allowed');
  check(decide(active, config, changed) === 'proof');
  // Apart from the first case, keep the same public key bytes.
  const { jwk } = active.key;
  for (const key of [
    { ...active.key, jwk: { ...jwk, x: files.jwk.x } },
    { ...active.key, proof: 'jwsd' },
    { ...active.key, jwk: { ...jwk, kid: 'files' } },
    { ...active.key, jwk: { ...jwk, alg: 'ES256' } },
    { ...active.key, jwk: { ...jwk, kty: 'EC' } },
    { ...active.key, jwk: { ...jwk, crv: 'X25519' } },
    { ...active.key, jwk: { ...jwk, d: null } },
  ]) {
    check(decide({ ...active, key }, config, proof) === 'proof');
  }
  pass();

  stage = 'files.audience';
  check(active.active === true && metadata !== config.audience);
  check(decide(active, { ...config, audience: metadata }, proof) === 'audience');
  pass();

  stage = 'files.validation';
  const outage = await introspect(proof.token);
  check(outage.status === 503 && outage.body === '');
  const recovered = json(await introspect(proof.token));
  check(same(recovered, active) && decide(recovered, config, proof) === 'allowed');
  // Only the local copy changes. The AS returned a usable answer.
  for (const change of [
    { active: 'yes' }, { iss: grant + '/other' }, { iat: now - 1 },
    { exp: active.exp + 1 }, { flags: ['bearer'] }, { access: read },
  ]) {
    check(decide({ ...active, ...change }, config, proof) === 'unavailable');
  }
  pass();

  stage = 'as.derivation';
  const derive = right => exchange(files.post(grant, now, {
    client: 'files', existing_access_token: proof.token, access_token: { access: [right] },
  }));
  // The supervisor first selects the base AS handler, then enables derivation.
  const unsupported = json(await derive(downstream), 400);
  check(unsupported.error?.code === 'invalid_request' && Object.keys(unsupported).length === 1);
  const refused = json(await derive('metadata:write'), 400);
  check(refused.error?.code === 'request_denied' && Object.keys(refused).length === 1);
  const result = json(await derive(downstream));
  const child = result.access_token;
  check(Object.keys(result).length === 1 && same(child.access, [downstream]) &&
    child.expires_in === childLifetime && child.flags === undefined &&
    same(child.key, { proof: 'httpsig', jwk: files.jwk }) &&
    typeof child.value === 'string' && child.value.length > 0 && child.value !== proof.token);
  pass();

  stage = 'metadata.read';
  const get = holder => exchange(holder.get(metadata + '/metadata/1', now, child.value));
  const otherHolder = filesPeer();
  check(otherHolder.jwk.x !== files.jwk.x && otherHolder.jwk.kid === files.jwk.kid);
  const wrong = await get(otherHolder);
  check(wrong.status === 401 && wrong.body === '' &&
    same(wrong.headers.filter(([name]) => name === 'www-authenticate'), [['www-authenticate', 'GNAP']]));
  const ok = await get(files);
  check(ok.status === 200 && ok.body === 'metadata');
}

async function run() {
  const worker = spawn('cargo', ['run', '--quiet', '--locked', '--manifest-path',
    'apps/delegation-demo/Cargo.toml', '--example', 'resource_servers', '--', 'peer'], {
    stdio: ['pipe', 'pipe', 'inherit'], timeout: buildAndRunMs,
  });
  worker.once('error', () => {
    if (worker.pid === undefined) console.error('Unable to start Cargo');
  });
  const closed = once(worker, 'close').then(([code]) => code, () => null);
  worker.stdin.on('error', () => worker.kill());
  try {
    const lines = createInterface({ input: worker.stdout })[Symbol.asyncIterator]();
    await compare(async frame => {
      worker.stdin.write(JSON.stringify(frame) + '\n');
      const line = await lines.next();
      check(!line.done);
      return JSON.parse(line.value);
    });
    worker.stdin.end();
    check((await lines.next()).done && await closed === 0);
    pass();
  } catch (error) {
    if (worker.killed) console.error('Supervisor stopped by the deadline or a closed pipe');
    throw error;
  } finally {
    worker.stdin.destroy();
    if (worker.exitCode === null) worker.kill();
  }
}

try {
  await run();
} catch {
  console.error('FAIL ' + stage);
  process.exitCode = 1;
}
