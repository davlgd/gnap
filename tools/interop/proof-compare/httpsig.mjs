// This reader recognizes the SDK's own fixed RFC 9421 serialization only.
import { isDeepStrictEqual as same } from 'node:util';
import { authorization, check, content, digest, fields, grant, imported, now, one, resource, signature } from './common.mjs';

function declaration(key, alg, kid) {
  const proof = key.proof;
  check(proof.method === 'httpsig' && proof.alg === alg && key.jwk.kid === kid, 'declared HTTP key');
  check(proof['content-digest-alg'] === 'sha-256', 'declared SHA-256');
  return imported(key.jwk, alg === 'ed25519' ? 'EdDSA' : 'ES256');
}

function member(request, field, label) {
  const matches = fields(request, field).filter(value => value.startsWith(label + '='));
  check(matches.length === 1, field + ' member');
  return matches[0].slice(label.length + 1);
}

function signed(request, { alg, kid, key, label, created, token, body, linked = false }) {
  const publicKey = declaration(key, alg, kid);
  authorization(request, token);
  const components = [['"@method"', request.method], ['"@target-uri"', request.url]];
  if (body === null) {
    check(request.body === null && fields(request, 'content-digest').length === 0, 'bodyless request');
  } else {
    const bytes = Buffer.from(request.body);
    check(bytes.equals(body), 'submitted bytes');
    const actual = one(request, 'content-digest');
    check(actual === 'sha-256=:' + digest(bytes).toString('base64') + ':', 'HTTP body digest');
    components.push(['"content-digest"', actual]);
  }
  if (token !== null) components.push(['"authorization"', one(request, 'authorization')]);
  if (linked) {
    components.push(['"signature";key="previous"', member(request, 'signature', 'previous')]);
    components.push(['"signature-input";key="previous"', member(request, 'signature-input', 'previous')]);
  }
  const params = member(request, 'signature-input', label);
  const names = components.map(([name]) => name).join(' ');
  const prefix = '(' + names + ');created=' + created + ';nonce="';
  const suffix = '";keyid="' + kid + '";tag="' + (linked ? 'gnap-rotate' : 'gnap') + '"';
  check(params.startsWith(prefix) && params.endsWith(suffix)
    && /^[A-Za-z0-9_-]+$/.test(params.slice(prefix.length, -suffix.length)), label + ' covered fields');
  components.push(['"@signature-params"', params]);
  const base = components.map(([name, value]) => name + ': ' + value).join('\n');
  const encoded = member(request, 'signature', label);
  const bytes = Buffer.from(encoded.slice(1, -1), 'base64');
  check(encoded === ':' + bytes.toString('base64') + ':', 'HTTP signature encoding');
  signature(key.jwk.alg, publicKey, base, bytes, label + ' HTTP signature');
}

export function compareHTTP(sample, alg) {
  const { key, token, read, write, rotate, previous, revoke, next, bound } = sample;
  check(sample.alg === alg && sample.grant.method === 'POST' && sample.grant.url === grant, 'HTTP grant');
  const original = Buffer.from(sample.grant.body);
  const initial = JSON.parse(original);
  check(same(initial.client.key, key), 'client declaration');
  const first = { alg, kid: 'first', key, label: 'sig1' };
  signed(sample.grant, { ...first, created: now, token: null, body: original });
  check(read.method === 'GET' && read.url === resource, 'bodyless read');
  signed(read, { ...first, created: now + 1, token, body: null });
  check(write.method === 'POST' && write.url === resource, 'signed POST');
  signed(write, { ...first, created: now + 1, token, body: Buffer.from(content) });

  check(rotate.method === 'POST' && rotate.url === previous.uri, 'rotation target');
  const body = Buffer.from(rotate.body);
  check(same(JSON.parse(body), { key: bound }), 'proposed key and returned key');
  const change = { created: now + 2, token: previous.access_token.value, body };
  signed(rotate, { ...first, ...change, label: 'previous' });
  const replacement = { alg, key: bound, kid: 'next' };
  signed(rotate, { ...replacement, ...change, label: 'replacement', linked: true });

  check(revoke.method === 'DELETE' && revoke.url === next.uri, 'revocation target');
  signed(revoke, { ...replacement, label: 'sig1', created: now + 3, token: next.access_token.value, body: null });
}
