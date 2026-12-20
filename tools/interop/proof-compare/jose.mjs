import { generateKeyPairSync, sign } from 'node:crypto';
import { isDeepStrictEqual as same } from 'node:util';
import {
  authorization, check, content, Difference, digest, fields, grant, hash, imported, now, one,
  options, resource, signature,
} from './common.mjs';

const encode = data => Buffer.from(data).toString('base64url');
const payload = (method, bytes) => method === 'jwsd' ? digest(bytes) : bytes;
const rsaBits = 2048;

function decode(segment) {
  const bytes = Buffer.from(segment, 'base64url');
  check(encode(bytes) === segment, 'compact encoding');
  return bytes;
}

function read(request, method, alg, registered, resolver, expected) {
  const { url, token, body, created } = expected;
  check(request.method === 'POST' && request.url === url, 'JOSE request target');
  authorization(request, token);
  const attached = method === 'jws';
  check(one(request, 'content-type') === (attached ? 'application/jose' : 'application/json'), 'media type');
  const bytes = Buffer.from(request.body);
  if (attached) check(fields(request, 'detached-jws').length === 0, 'attached placement');
  else check(bytes.equals(body), 'detached content');
  const compact = attached ? bytes.toString() : one(request, 'detached-jws');
  const parts = compact.split('.');
  check(parts.length === 3, 'compact proof');
  const [first, data, proof] = parts;
  const signedBytes = decode(data);
  check(signedBytes.equals(payload(method, body)), 'authenticated content');
  let key = registered;
  if (token === null) {
    const initial = JSON.parse(attached ? signedBytes : bytes);
    check(initial.client.key.proof === method && same(initial.access_token.access, ['read']), 'initial grant');
    key = initial.client.key.jwk;
    check(same(key, registered), 'presented JWK');
  }
  const header = JSON.parse(decode(first));
  const mandatory = { alg, typ: 'gnap-binding-' + method, htm: 'POST', uri: url, created };
  for (const [member, value] of Object.entries(mandatory)) {
    check(header[member] === value, method + ' protected ' + member);
  }
  check(header.kid === key.kid && key.kid === resolver && resolver === 'registered', 'resolved kid');
  if (token === null) check(!Object.hasOwn(header, 'ath'), 'initial proof without ath');
  else check(header.ath === encode(digest(token)), 'token-bound ath');
  check(Object.keys(header).length === (token === null ? 6 : 7), 'protected member count');
  const verifier = imported(key, alg);
  signature(alg, verifier, first + '.' + data, decode(proof), 'JOSE signature');
  return key;
}

export function compareJOSE(sample, method, alg) {
  check(sample.method === method && sample.alg === alg, 'JOSE method and algorithm');
  const { jwk, resolver, token } = sample;
  const presented = read(sample.grant, method, alg, jwk, resolver, {
    url: grant, token: null, body: Buffer.from(sample.original), created: now,
  });
  if (method === 'jws' && alg === 'RS256') {
    // Keep the accepted key material and vary only the public declaration.
    const other = { ...presented, alg: 'PS256' };
    let refused = false;
    try {
      imported(other, other.alg);
    } catch (error) {
      if (!(error instanceof Difference) || error.message !== 'JWK algorithm') throw error;
      refused = true;
    }
    check(refused, 'attached RSA declaration');
  }
  read(sample.post, method, alg, jwk, resolver, {
    url: resource, token, body: Buffer.from(content), created: now + 1,
  });
}

// Generate matched control requests locally. Each comparison drops a single
// protected member and signs the result with the same fresh Node key.
export function controls(method, alg) {
  const { publicKey, privateKey } = alg === 'RS256'
    ? generateKeyPairSync('rsa', { modulusLength: rsaBits })
    : alg === 'ES256' ? generateKeyPairSync('ec', { namedCurve: 'P-256' })
      : generateKeyPairSync('ed25519');
  const jwk = { ...publicKey.export({ format: 'jwk' }), alg, kid: 'reader' };
  const public_pem = publicKey.export({ format: 'pem', type: 'spki' });

  function variants(uri, body, token) {
    const fields = { alg, typ: 'gnap-binding-' + method, htm: 'POST', uri, created: now, kid: jwk.kid };
    if (token) fields.ath = encode(digest(token));
    const data = encode(payload(method, Buffer.from(body)));
    function signed(header) {
      const input = encode(JSON.stringify(header)) + '.' + data;
      const bytes = sign(hash(alg), Buffer.from(input), options(privateKey));
      signature(alg, publicKey, input, bytes, 'control signature');
      return input + '.' + encode(bytes);
    }
    const intact = signed(fields);
    const missing = {};
    for (const member of Object.keys(fields)) {
      const reduced = { ...fields };
      delete reduced[member];
      missing[member] = signed(reduced);
    }
    return { body, intact, missing };
  }

  const body = JSON.stringify({ client: { key: { proof: method, jwk } }, access_token: { access: ['read'] } });
  return { method, jwk, public_pem,
    grant: variants(grant, body, null), post: variants(resource, content, 'synthetic-reader') };
}
