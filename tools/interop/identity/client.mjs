// Test client and finish receiver for the SDK AS. Only the two POST shapes
// and the synthetic assertion profile below are supported. No HTTP listener.
import { spawn } from 'node:child_process';
import { constants, createHash, createPublicKey, generateKeyPairSync, randomBytes, sign, verify } from 'node:crypto';
import { createInterface } from 'node:readline';
import { isDeepStrictEqual as equal } from 'node:util';

const grant = 'https://as.example/gnap';
const continuation = 'https://as.example/continue';
const issuer = 'https://as.example';
const keyBits = 2048;
const nonceBytes = 16;
const saltLength = 32;
const startAt = 1000;
const decideAt = 1005;
const continueAt = 1010;
const assertionLifetime = 60;
const callbackLifetime = 300;
const interactionLifetime = 600;
const digest = (data, encoding = 'base64url') => createHash('sha256').update(data).digest(encoding);
const nonce = () => randomBytes(nonceBytes).toString('base64url');
const pss = key => ({ key, padding: constants.RSA_PKCS1_PSS_PADDING, saltLength });
const fields = (object, ...names) => equal(Object.keys(object).sort(), names.sort());
const opaque = s => typeof s === 'string' && /^[\w-]+$/.test(s);

// This client prints fixed stage names. Cargo and the AS report their own errors.
class Failure extends Error {}
function check(ok, stage) {
  if (!ok) throw new Failure(stage);
}

function refuses(test, stage) {
  try {
    test();
  } catch (error) {
    if (error instanceof Failure && error.message === stage) return;
    throw error;
  }
  throw new Failure('expected refusal at ' + stage);
}

function proofKey() {
  const { privateKey, publicKey } = generateKeyPairSync('rsa', { modulusLength: keyBits });
  const { e, kty, n } = publicKey.export({ format: 'jwk' });
  const audience = digest(JSON.stringify({ e, kty, n }));
  const jwk = { e, kty, n, alg: 'PS256', kid: audience, key_ops: ['verify'] };
  return { privateKey, jwk, audience };
}

function signedPost(key, url, data, now, credential) {
  const body = JSON.stringify(data);
  const headers = [['content-digest', 'sha-256=:' + digest(body, 'base64') + ':']];
  if (credential) headers.push(['authorization', 'GNAP ' + credential]);
  const parts = [['@method', 'POST'], ['@target-uri', url], ...headers];
  const names = parts.map(([name]) => JSON.stringify(name)).join(' ');
  const params = '(' + names + ');created=' + now + ';nonce="' + nonce() +
    '";keyid="' + key.jwk.kid + '";tag="gnap"';
  parts.push(['@signature-params', params]);
  const base = parts.map(([name, value]) => JSON.stringify(name) + ': ' + value).join('\n');
  const bytes = sign('sha256', Buffer.from(base), pss(key.privateKey));
  headers.push(['content-type', 'application/json'], ['signature-input', 'sig=' + params],
    ['signature', 'sig=:' + bytes.toString('base64') + ':']);
  return { kind: 'post', url, headers, body };
}

async function begin(exchange, mode, key) {
  const method = mode === 'redirect' ? 'redirect' : 'push';
  const finish = { method, uri: 'https://client.example/finish/' + nonce(), nonce: nonce(), hash_method: 'sha-256' };
  const request = {
    client: { key: { proof: 'httpsig', jwk: key.jwk } },
    interact: { start: [mode], finish },
    subject: { sub_id_formats: ['opaque'], assertion_formats: ['id_token'] },
  };
  const reply = await exchange(signedPost(key, grant, request, startAt));
  check(reply.status === 200 && reply.state === 'pending', 'pending');
  const offer = JSON.parse(reply.body);
  check(fields(offer, 'interact', 'continue'), 'pending response');
  const { interact, continue: next } = offer;
  check(fields(next, 'uri', 'access_token', 'wait') && next.uri === continuation &&
    next.wait === decideAt - startAt && fields(next.access_token, 'value') &&
    opaque(next.access_token.value), 'continuation offer');
  check(fields(interact, mode, 'finish', 'expires_in') && opaque(interact.finish) &&
    interact.expires_in === interactionLifetime, 'interaction offer');
  let start;
  if (method === 'redirect') {
    check(/^https:\/\/as\.example\/consent\/[\w-]+$/.test(interact.redirect), 'interaction URI');
    start = { redirect: interact.redirect };
  } else {
    const code = mode === 'user_code' ? interact.user_code : interact.user_code_uri.code;
    check(typeof code === 'string' && /^[0-9A-HJKMNP-TV-Z]{8}$/.test(code), 'canonical code');
    if (mode === 'user_code_uri') {
      check(equal(interact.user_code_uri, { code, uri: 'https://as.example/code' }), 'code URI');
    }
    start = { code };
  }
  return { key, finish, start, serverNonce: interact.finish, credential: next.access_token.value };
}

function parseDelivery(session, delivery) {
  if (session.finish.method === 'push') {
    check(fields(delivery, 'uri', 'body') && delivery.uri === session.finish.uri, 'push URI');
    return JSON.parse(delivery.body);
  }
  check(fields(delivery, 'uri') && delivery.uri.split('?')[0] === session.finish.uri, 'redirect URI');
  const { searchParams, hash } = new URL(delivery.uri);
  check(!hash && searchParams.size === 2, 'redirect parameters');
  return Object.fromEntries(searchParams);
}

function callbackDigest(session, ref, endpoint) {
  return digest([session.finish.nonce, session.serverNonce, ref, endpoint].join('\n'));
}

function receive(session, callback, now) {
  check(!session.ref, 'already accepted');
  check(now < startAt + callbackLifetime, 'callback expiry');
  check(fields(callback, 'hash', 'interact_ref') && opaque(callback.interact_ref), 'callback shape');
  check(callback.hash === callbackDigest(session, callback.interact_ref, grant), 'callback hash');
  session.ref = callback.interact_ref;
}

function resume(session) {
  check(session.ref, 'missing callback');
  return signedPost(session.key, continuation, { interact_ref: session.ref }, continueAt, session.credential);
}

function checkDelivery(session, callback, other) {
  check(callback.interact_ref !== other.interact_ref, 'distinct references');
  const wrongEndpoint = callbackDigest(session, callback.interact_ref, grant + '/other');
  refuses(() => receive(session, { ...callback, hash: wrongEndpoint }, continueAt), 'callback hash');
  refuses(() => receive(session, { ...callback, interact_ref: other.interact_ref }, continueAt), 'callback hash');
  refuses(() => receive({ ...session }, callback, startAt + callbackLifetime), 'callback expiry');
  refuses(() => resume(session), 'missing callback');
  receive({ ...session }, callback, startAt + callbackLifetime - 1);
  receive(session, callback, continueAt);
  refuses(() => receive(session, callback, continueAt), 'already accepted');
}

function identity(compact, expected, now) {
  const parts = compact.split('.');
  check(parts.length === 3 && parts.every(opaque), 'compact assertion');
  const [header, payload, signature] = parts;
  const decode = value => JSON.parse(Buffer.from(value, 'base64url'));
  check(equal(decode(header), { alg: 'PS256', typ: 'JWT', kid: 'issuer' }), 'assertion header');
  check(verify('sha256', Buffer.from(header + '.' + payload), pss(expected.pin),
    Buffer.from(signature, 'base64url')), 'pinned signature');
  const claims = decode(payload);
  check(claims.iss === expected.issuer, 'issuer');
  check(claims.aud === expected.audience, 'audience');
  check(claims.nonce === expected.nonce, 'nonce');
  check(claims.auth_time === decideAt && claims.iat === continueAt &&
    claims.exp === continueAt + assertionLifetime && claims.iat <= now && now < claims.exp, 'assertion lifetime');
  return claims.sub;
}

function checkIdentity(subject, session, other, pin) {
  check(fields(subject, 'sub_ids', 'assertions') && equal(subject.sub_ids, [{ format: 'opaque', id: 'river' }]),
    'opaque owner');
  check(Array.isArray(subject.assertions) && subject.assertions.length === 1 &&
    subject.assertions[0].format === 'id_token', 'sole ID Token');
  const compact = subject.assertions[0].value;
  const expected = { pin, issuer, nonce: session.finish.nonce, audience: session.key.audience };
  check(identity(compact, expected, continueAt) === 'river', 'signed owner');
  const wrongPin = createPublicKey({ format: 'jwk', key: other.key.jwk });
  refuses(() => identity(compact, { ...expected, pin: wrongPin }, continueAt), 'pinned signature');
  refuses(() => identity(compact, { ...expected, issuer: 'https://other.example' }, continueAt), 'issuer');
  refuses(() => identity(compact, { ...expected, audience: other.key.audience }, continueAt), 'audience');
  refuses(() => identity(compact, { ...expected, nonce: other.finish.nonce }, continueAt), 'nonce');
  check(identity(compact, expected, continueAt + assertionLifetime - 1) === 'river', 'last second');
  refuses(() => identity(compact, expected, continueAt + assertionLifetime), 'assertion lifetime');
}

async function decide(exchange, { approved, denied }) {
  check(!equal(approved.start, denied.start) && approved.credential !== denied.credential, 'distinct offers');
  const allow = parseDelivery(approved, await exchange({ kind: 'consent', start: approved.start, allow: true }));
  const deny = parseDelivery(denied, await exchange({ kind: 'consent', start: denied.start, allow: false }));
  checkDelivery(approved, allow, deny);
  checkDelivery(denied, deny, allow);
}

// A callback discloses no decision. Even denial needs the signed continuation.
async function collect(exchange, { approved, denied }, pin) {
  const success = await exchange(resume(approved));
  const body = JSON.parse(success.body);
  check(success.status === 200 && success.state === 'approved' && fields(body, 'subject'), 'approval');
  checkIdentity(body.subject, approved, denied, pin);
  const refusal = await exchange(resume(denied));
  const error = JSON.parse(refusal.body);
  check(refusal.status === 400 && refusal.state === 'finalized' &&
    fields(error, 'error') && error.error.code === 'user_denied', 'denial');
}

async function run() {
  const server = spawn('cargo', ['run', '--quiet', '--locked', '--manifest-path',
    'apps/delegation-demo/Cargo.toml', '--example', 'identity_peer'],
    { stdio: ['pipe', 'pipe', 'inherit'] });
  let started = false;
  const done = new Promise(resolve => {
    server.once('spawn', () => { started = true; });
    server.once('error', () => resolve(false));
    server.once('close', code => resolve(code === 0));
  });
  const lines = createInterface({ input: server.stdout })[Symbol.asyncIterator]();
  const read = async () => {
    const line = await lines.next();
    check(!line.done, started ? 'AS reply' : 'unable to start cargo');
    return JSON.parse(line.value);
  };
  let posts = 0;
  const suffixes = new Set();
  async function exchange(message) {
    if (message.kind === 'post' && message.url === grant) {
      const { uri } = JSON.parse(message.body).interact.finish;
      const suffix = /^https:\/\/client\.example\/finish\/([\w-]+)$/.exec(uri)?.[1];
      check(suffix && !suffixes.has(suffix), 'distinct callback suffixes');
      suffixes.add(suffix);
    }
    server.stdin.write(JSON.stringify(message) + '\n');
    const reply = await read();
    if (message.kind === 'post') check(reply.proofs === ++posts, 'AS proof count');
    return reply;
  }
  const results = [];
  try {
    // Separate provisioning precedes the first grant. Never trust a key from
    // an assertion or a grant response.
    const pin = createPublicKey({ format: 'jwk', key: await read() });
    // Advance the AS clock only after all six grants reach the same phase.
    const pairs = [];
    for (const mode of ['redirect', 'user_code', 'user_code_uri']) {
      const approved = await begin(exchange, mode, proofKey());
      const denied = await begin(exchange, mode, proofKey());
      pairs.push({ mode, approved, denied });
    }
    check(suffixes.size === 6, 'six callback addresses');
    for (const pair of pairs) await decide(exchange, pair);
    for (const pair of pairs) {
      await collect(exchange, pair, pin);
      const mode = pair.mode;
      const profile = mode === 'redirect' ? 'c1' : 'c2-' + mode;
      results.push('PASS ' + profile + '-allow', 'PASS ' + profile + '-deny');
    }
    check(posts === 12, 'two signed requests per grant');
  } finally {
    server.stdin.end();
  }
  check((await lines.next()).done && await done, 'AS exit');
  for (const line of results) console.log(line);
}

run().catch(error => {
  console.error(error instanceof Failure ? error.message : 'identity peer failed');
  process.exitCode = 1;
});
