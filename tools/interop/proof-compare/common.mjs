// Fixed fixtures for this process comparison. The keys, credentials and
// signed requests never appear in a diagnostic.
import { createHash, createPublicKey, verify } from 'node:crypto';

export const now = 1700000000;
export const grant = 'https://as.example/gnap';
export const resource = 'https://rs.example/documents?item=a%2Fb';
export const content = '{"title":"résumé"}\n';
export const digest = bytes => createHash('sha256').update(bytes).digest();
export const fields = (request, name) => request.headers
  .filter(([header]) => header.toLowerCase() === name).map(([, value]) => value);

export class Difference extends Error {}

export function check(ok, stage) {
  if (!ok) throw new Difference(stage);
}

export function one(request, name) {
  const found = fields(request, name);
  check(found.length === 1, 'one ' + name);
  return found[0];
}

export function authorization(request, token) {
  if (token === null) {
    check(fields(request, 'authorization').length === 0, 'grant without a token');
  } else {
    check(typeof token === 'string' && token.length && one(request, 'authorization') === 'GNAP ' + token,
      'presented credential');
  }
}

export function imported(jwk, alg) {
  check(jwk.alg === alg && ['RS256', 'ES256', 'EdDSA'].includes(alg), 'JWK algorithm');
  const key = createPublicKey({ format: 'jwk', key: jwk });
  const matches = alg === 'RS256'
    ? jwk.kty === 'RSA' && !Object.hasOwn(jwk, 'crv') && key.asymmetricKeyType === 'rsa'
    : alg === 'ES256'
      ? jwk.kty === 'EC' && jwk.crv === 'P-256' && key.asymmetricKeyType === 'ec'
        && key.asymmetricKeyDetails.namedCurve === 'prime256v1'
      : jwk.kty === 'OKP' && jwk.crv === 'Ed25519' && key.asymmetricKeyType === 'ed25519';
  check(matches, 'imported key type and curve');
  return key;
}

export const hash = alg => alg === 'EdDSA' ? null : 'sha256';
export const options = key => ({ key, dsaEncoding: 'ieee-p1363' });

export function signature(alg, key, text, bytes, stage) {
  check(verify(hash(alg), Buffer.from(text), options(key), bytes), stage);
}
