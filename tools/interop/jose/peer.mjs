// Fixed local fixtures only. The driver supplies public keys separately from the JWS.
// Each invocation uses a fresh pair of Node keys and one synthetic grant.
import { createHash, createPublicKey, generateKeyPairSync, sign, verify } from 'node:crypto';
import { createInterface } from 'node:readline';
import { isDeepStrictEqual } from 'node:util';

const RSA_BITS = 2048;
const SHA256_BYTES = 32;
const NOW = 1700000000;
const uri = 'https://as.example/manage?item=a%2Fb';
const token = 'synthetic-management-value';
const encode = data => Buffer.from(data).toString('base64url');
const digest = data => createHash('sha256').update(data).digest();
const hash = alg => alg === 'EdDSA' ? null : 'sha256';
const options = key => ({ key, dsaEncoding: 'ieee-p1363' });
const payload = (method, body) => method === 'jwsd' ? digest(body) : Buffer.from(body);
const binding = (method, jwk) => JSON.stringify({ key: { jwk, proof: method } }) + '\n';

class Mismatch extends Error {}

function check(value, stage) {
  if (!value) throw new Mismatch(stage);
}

function decode(segment) {
  const data = Buffer.from(segment, 'base64url');
  check(encode(data) === segment, 'encoding');
  return data;
}

function readProof(compact, jwk, fields, reservations) {
  const parts = compact.split('.');
  check(parts.length === 3, 'compact');
  const [header, data, signature] = parts;
  const protectedFields = JSON.parse(decode(header).toString());
  check(isDeepStrictEqual(Object.keys(protectedFields).sort(), Object.keys(fields).sort()), 'fields');
  for (const [field, value] of Object.entries(fields)) {
    check(protectedFields[field] === value, field);
  }
  const input = header + '.' + data;
  const key = createPublicKey({ format: 'jwk', key: jwk });
  check(verify(hash(jwk.alg), Buffer.from(input), options(key), decode(signature)), 'signature');
  // Key and signing input identify this proof even if a signature encoding differs.
  reservations.push(key.export({ type: 'spki', format: 'der' }).toString('base64url') + '.' + input);
  return decode(data);
}

function verifyRust({ alg, method, previous, replacement, ordinary, rotation, single }) {
  check(['RS256', 'ES256', 'EdDSA'].includes(alg) && ['jws', 'jwsd'].includes(method), 'pair');
  // Node's crypto API takes a hash and a key, not the JOSE algorithm name.
  for (const key of [previous, replacement]) {
    check(key.alg === alg, 'alg');
    const matches = alg === 'RS256' ? key.kty === 'RSA' && key.crv === undefined
      : alg === 'ES256' ? key.kty === 'EC' && key.crv === 'P-256'
        : key.kty === 'OKP' && key.crv === 'Ed25519';
    check(matches, 'algorithm and key type');
  }
  check(previous.kid === 'old' && replacement.kid === 'new', 'kid');
  const expected = binding(method, replacement);
  const fields = { alg, htm: 'POST', uri, created: NOW, ath: encode(digest(token)) };
  const seen = new Set();

  function accept(wire, rotate, { changes, innerChanges, content = expected, wrongKey } = {}) {
    const attached = method === 'jws';
    check(attached ? wire.detached === null : wire.body === expected, 'placement');
    const compact = attached ? wire.body : wire.detached;
    const ids = [];
    const key = rotate ? replacement : previous;
    const outer = { ...fields, ...changes, kid: key.kid, typ: 'gnap-binding-' + method };
    const other = rotate ? previous : replacement;
    let bytes = readProof(compact, wrongKey === 'outer' ? other : key, outer, ids);
    if (rotate) {
      // The negative control must first be a valid ordinary replacement proof.
      if (wire === single) check(bytes.equals(payload(method, expected)), 'replacement payload');
      const inner = { ...fields, ...innerChanges, kid: previous.kid, typ: 'gnap-binding-rotation-' + method };
      check(bytes.length > SHA256_BYTES && /^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/.test(bytes.toString()), 'inner compact');
      bytes = readProof(bytes.toString(), wrongKey === 'inner' ? replacement : previous, inner, ids);
    }
    check(bytes.equals(payload(method, content)), 'payload');
    check(ids.every(id => !seen.has(id)), 'replay');
    for (const id of ids) seen.add(id);
  }

  function refuse(stage, run) {
    try {
      run();
    } catch (error) {
      if (!(error instanceof Mismatch)) throw error;
      check(error.message === stage, 'expected ' + stage + ', refused at ' + error.message);
      return;
    }
    throw new Mismatch('expected refusal at ' + stage);
  }

  for (const [wire, rotate] of [[ordinary, false], [rotation, true]]) {
    for (const changes of [
      { uri: uri.replace('%2F', '%2f') }, { htm: 'PUT' }, { ath: encode(digest(token + 'x')) },
      { created: NOW + 1 },
    ]) {
      const field = Object.keys(changes)[0];
      refuse(field, () => accept(wire, rotate, { changes }));
      if (rotate) refuse(field, () => accept(wire, true, { innerChanges: changes }));
    }
    refuse('signature', () => accept(wire, rotate, { wrongKey: 'outer' }));
    if (rotate) refuse('signature', () => accept(wire, rotate, { wrongKey: 'inner' }));
    refuse('payload', () => accept(wire, rotate, { content: expected.trimEnd() }));
    accept(wire, rotate);
    refuse('replay', () => accept(wire, rotate));
  }
  // An ordinary proof by the replacement lacks the signed inner proof.
  refuse('inner compact', () => accept(single, true));
  check(seen.size === 3, 'reservation count');
}

function generate(alg, kid) {
  const { publicKey, privateKey } = alg === 'RS256'
    ? generateKeyPairSync('rsa', { modulusLength: RSA_BITS })
    : alg === 'ES256' ? generateKeyPairSync('ec', { namedCurve: 'P-256' })
      : generateKeyPairSync('ed25519');
  const jwk = { ...publicKey.export({ format: 'jwk' }), alg, kid };
  const sorted = Object.fromEntries(Object.keys(jwk).sort().map(key => [key, jwk[key]]));
  return { jwk: sorted, privateKey };
}

function compact(key, typ, target, bytes, access, changes = {}) {
  const { alg, kid } = key.jwk;
  const fields = { typ, alg, kid, htm: 'POST', uri: target, created: NOW };
  if (access) fields.ath = encode(digest(access));
  const input = encode(JSON.stringify({ ...fields, ...changes })) + '.' + encode(bytes);
  return input + '.' + encode(sign(hash(alg), Buffer.from(input), options(key.privateKey)));
}

async function run() {
  const lines = createInterface({ input: process.stdin, crlfDelay: Infinity });
  if (process.argv[2] === '--verify-fixtures') {
    const remaining = new Set(['jws', 'jwsd'].flatMap(method =>
      ['RS256', 'ES256', 'EdDSA'].map(alg => method + ' ' + alg)));
    for await (const line of lines) {
      const fixture = JSON.parse(line);
      const pair = fixture.method + ' ' + fixture.alg;
      check(remaining.delete(pair), 'unexpected or repeated pair');
      verifyRust(fixture);
      console.log('PASS ' + pair + ' ordinary');
      console.log('PASS ' + pair + ' linked rotation');
      console.log('PASS ' + pair + ' replacement alone refused');
    }
    check(remaining.size === 0, 'missing pair');
    return;
  }
  const reader = lines[Symbol.asyncIterator]();
  const read = async () => {
    const { value, done } = await reader.next();
    check(!done, 'driver closed the input early');
    return JSON.parse(value);
  };
  const fixtures = await read();
  verifyRust(fixtures);
  const { alg, method } = fixtures;
  const old = generate(alg, 'old');
  const next = generate(alg, 'new');
  const typ = 'gnap-binding-' + method;
  const place = (body, proof) => method === 'jws'
    ? { body: proof, detached: null } : { body, detached: proof };
  const request = JSON.stringify({
    client: { key: { proof: method, jwk: old.jwk } }, access_token: { access: ['read'] },
  });
  const proof = compact(old, typ, 'https://as.example/gnap', payload(method, request));
  console.log(JSON.stringify({ previous: old.jwk, replacement: next.jwk, grant: place(request, proof) }));

  const { target, access } = await read();
  const body = binding(method, next.jwk);
  const ordinary = (key, bytes) => compact(key, typ, target, bytes, access);
  const inner = (content, changes) => compact(old, 'gnap-binding-rotation-' + method,
    target, payload(method, content), access, changes);
  const wrap = proof => ordinary(next, proof);
  const linked = inner(body);
  const changed = body.trimEnd();
  // Keep the new signature valid while changing only the bytes covered by the old proof.
  const parts = linked.split('.');
  parts[1] = encode(payload(method, changed));
  const mismatch = binding(method === 'jws' ? 'jwsd' : 'jws', next.jwk);
  console.log(JSON.stringify({
    previousOnly: place(body, ordinary(old, payload(method, body))),
    replacementOnly: place(body, ordinary(next, payload(method, body))),
    switched: place(mismatch, wrap(inner(mismatch))),
    changed: method === 'jws' ? place(changed, wrap(parts.join('.'))) : place(changed, wrap(linked)),
    // Only the inner header differs. The replacement key signs each complete proof.
    innerHeaders: [
      { uri: target + '?extra=1' }, { htm: 'PUT' },
      { ath: encode(digest(access + 'x')) }, { created: NOW + 1 },
    ].map(fields => place(body, wrap(inner(body, fields)))),
    rotation: place(body, wrap(linked)),
  }));
  lines.close();
}

run().catch(error => {
  // Report only a fixed comparison stage. A parser error can quote its input.
  const stage = error instanceof Mismatch ? error.message : 'fixture comparison failed';
  console.error('JOSE peer: ' + stage);
  process.exitCode = 1;
  process.stdin.destroy();
});
