// Independent, deliberately narrow C.1 test peer. Only the SDK's two POST
// shapes are accepted. Standard I/O carries synthetic messages, never sockets.
import { constants, createHash, createPublicKey, generateKeyPairSync, randomBytes, sign, verify } from 'node:crypto';
import { throws } from 'node:assert/strict';
import { createInterface } from 'node:readline';

const grant = 'https://as.example/tx';
const continuation = 'https://as.example/continue';
const callback = 'https://client.example/finish';
const keyBits = 2048;
const saltLength = 32;
const nonceBytes = 16;
const nonce = () => randomBytes(nonceBytes).toString('base64url');
const digest = (data, encoding = 'base64url') => createHash('sha256').update(data).digest(encoding);
const pss = key => ({ key, padding: constants.RSA_PKCS1_PSS_PADDING, saltLength });
const issuers = ['https://one.example', 'https://two.example'];
const keys = issuers.map(() => generateKeyPairSync('rsa', { modulusLength: keyBits }));
const encode = value => Buffer.from(JSON.stringify(value)).toString('base64url');
function check(ok, label) {
  if (!ok) throw new Error(label);
}

// Read one fixed RFC 9421 serialization. Rebuild the signature base from
// the actual bytes and the expected components, including the presented token.
function authenticate({ method, url, headers, body }, jwk, token) {
  const fields = new Map(headers.map(([name, v]) => [name.toLowerCase(), v]));
  check(fields.size === headers.length && fields.get('content-type') === 'application/json', 'headers');
  check(method === 'POST' && url === (token ? continuation : grant), 'target');
  const components = new Map([['@method', method], ['@target-uri', url],
    ['content-digest', 'sha-256=:' + digest(body, 'base64') + ':']]);
  check(fields.get('content-digest') === components.get('content-digest'), 'digest');
  if (token) components.set('authorization', 'GNAP ' + token);
  check(fields.get('authorization') === components.get('authorization'), 'credential');
  const names = [...components.keys()].map(name => JSON.stringify(name)).join(' ');
  const input = /^([a-z0-9-]+)=(\([^()]*\);created=(\d+);nonce="([\w-]+)";keyid="([\w-]+)";tag="gnap")$/.exec(fields.get('signature-input'));
  check(input && input[2].split(';')[0] === '(' + names + ')' && input[5] === jwk.kid &&
    input[3] === (token ? '1010' : '1000'), 'signature parameters');
  const signature = /^([a-z0-9-]+)=:([A-Za-z0-9+/]+=*):$/.exec(fields.get('signature'));
  check(signature && input[1] === signature[1], 'signature label');
  components.set('@signature-params', input[2]);
  const base = [...components].map(([k, v]) => JSON.stringify(k) + ': ' + v).join('\n');
  const key = createPublicKey({ format: 'jwk', key: jwk });
  check(verify('sha256', Buffer.from(base), pss(key), Buffer.from(signature[2], 'base64')), 'PS256');
  return input[4];
}

// Both the grant and the continuation have a positive control before
// changing exactly one part of the signed request.
function checkProof(request, jwk, token) {
  const proofNonce = authenticate(request, jwk, token);
  throws(() => authenticate({ ...request, body: request.body + ' ' }, jwk, token), /^Error: digest$/);
  const headers = request.headers.map(([name, value]) => {
    if (name.toLowerCase() !== 'signature') return [name, value];
    return [name, value.replace(/:([A-Za-z0-9+/])/, (_, c) => c === 'A' ? ':B' : ':A')];
  });
  throws(() => authenticate({ ...request, headers }, jwk, token), /^Error: PS256$/);
  if (token) {
    const changed = request.headers.map(([name, value]) =>
      [name, name.toLowerCase() === 'authorization' ? value + 'x' : value]);
    throws(() => authenticate({ ...request, headers: changed }, jwk, token), /^Error: credential$/);
  }
  return proofNonce;
}

function begin(request) {
  const { client, interact, subject } = JSON.parse(request.body);
  const { proof, jwk } = client.key;
  check(proof === 'httpsig' && jwk.kty === 'RSA' && jwk.alg === 'PS256' && !('d' in jwk), 'public key');
  const proofNonce = checkProof(request, jwk);
  check(interact.start.length === 1 && interact.start[0] === 'redirect' &&
    interact.finish.method === 'redirect' && interact.finish.uri === callback &&
    (interact.finish.hash_method ?? 'sha-256') === 'sha-256' && /^[\w-]+$/.test(interact.finish.nonce), 'redirect');
  check(subject.sub_id_formats.includes('opaque') && subject.assertion_formats.includes('id_token'), 'subject');
  const { e, kty, n } = jwk;
  return { proofNonce, jwk, audience: digest(JSON.stringify({ e, kty, n })), clientNonce: interact.finish.nonce,
    serverNonce: nonce(), token: nonce(), redirect: 'https://as.example/authorize/' + nonce() };
}

function decide(state, { redirect, owner, issuer, decision }) {
  check(state && !state.ref && state.redirect === redirect, 'interaction');
  check(['alice', 'bob'].includes(owner) && issuers[issuer] &&
    ['allow', 'deny', 'wrong-nonce', 'wrong-audience'].includes(decision), 'synthetic decision');
  Object.assign(state, { ref: nonce(), owner, issuer, decision });
  const hash = digest([state.clientNonce, state.serverNonce, state.ref, grant].join('\n'));
  return callback + '?hash=' + hash + '&interact_ref=' + state.ref;
}

function finish(state, request, firstAudience) {
  check(state.ref && checkProof(request, state.jwk, state.token) !== state.proofNonce, 'second proof');
  check(JSON.parse(request.body).interact_ref === state.ref, 'interaction reference');
  if (state.decision === 'deny') return { status: 400, body: { error: 'user_denied' } };
  const { owner, issuer, decision, audience, clientNonce } = state;
  const claims = { iss: issuers[issuer], sub: owner, auth_time: 1005, iat: 1010, exp: 1070,
    aud: decision === 'wrong-audience' ? firstAudience : audience,
    nonce: decision === 'wrong-nonce' ? nonce() : clientNonce };
  const input = encode({ alg: 'PS256', typ: 'JWT' }) + '.' + encode(claims);
  const value = input + '.' + sign('sha256', Buffer.from(input), pss(keys[issuer].privateKey)).toString('base64url');
  return { status: 200, body: { subject: {
    sub_ids: [{ format: 'opaque', id: owner }], assertions: [{ format: 'id_token', value }]
  } } };
}

// Separate provisioning step before any request or token is processed.
function reply(message) { console.log(JSON.stringify(message)); }
reply(keys.map(({ publicKey }) => publicKey.export({ format: 'pem', type: 'spki' })));
let state;
let firstAudience;
for await (const line of createInterface({ input: process.stdin })) {
  const request = JSON.parse(line);
  if (request.decision) {
    reply(decide(state, request));
  } else if (!state) {
    state = begin(request);
    firstAudience ??= state.audience;
    reply({ status: 200, body: { interact: { redirect: state.redirect, finish: state.serverNonce },
      continue: { uri: continuation, access_token: { value: state.token }, wait: 0 } } });
  } else {
    reply(finish(state, request, firstAudience));
    state = undefined;
  }
}
check(!state, 'incomplete exchange');
