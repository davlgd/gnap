// Closed Files profile. The Rust supervisor transports these messages, but
// never signs them or decides whether an introspection answer admits a read.
import { createHash, createPublicKey, generateKeyPairSync, randomBytes, sign, verify } from 'node:crypto';
import { isDeepStrictEqual as same } from 'node:util';

const nonceBytes = 16;
const parentLifetime = 120;
export const read = 'documents:read';
export const downstream = 'metadata:read';

export function discover(doc, authority) {
  return same(doc, {
    grant_request_endpoint: authority + '/gnap',
    introspection_endpoint: authority + '/introspect',
    resource_registration_endpoint: authority + '/resources',
    key_proofs_supported: ['httpsig'],
  });
}

function base(fields, params) {
  return Buffer.from([...fields, ['@signature-params', params]]
    .map(([name, value]) => JSON.stringify(name) + ': ' + value).join('\n'));
}

export function filesPeer() {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  const jwk = { ...publicKey.export({ format: 'jwk' }), kid: 'files', alg: 'EdDSA' };

  function signed(method, url, now, body, token) {
    const headers = [];
    const fields = [['@method', method], ['@target-uri', url]];
    if (body !== undefined) {
      const digest = 'sha-256=:' + createHash('sha256').update(body).digest('base64') + ':';
      headers.push(['Content-Type', 'application/json'], ['Content-Digest', digest]);
      fields.push(['content-digest', digest]);
    }
    if (token !== undefined) {
      headers.push(['Authorization', 'GNAP ' + token]);
      fields.push(['authorization', 'GNAP ' + token]);
    }
    const names = fields.map(([name]) => JSON.stringify(name)).join(' ');
    const nonce = randomBytes(nonceBytes).toString('base64url');
    const params = '(' + names + ');created=' + now + ';nonce="' + nonce + '";keyid="files";tag="gnap"';
    const signature = sign(null, base(fields, params), privateKey).toString('base64');
    headers.push(['Signature-Input', 'sig1=' + params], ['Signature', 'sig1=:' + signature + ':']);
    return { method, url, headers, body };
  }
  return {
    jwk,
    post: (url, now, message) => signed('POST', url, now, JSON.stringify(message)),
    get: (url, now, token) => signed('GET', url, now, undefined, token),
  };
}

// A single synthetic client read. The fixture accepts the precise SDK
// serialization and checks the Ed25519 proof with the AS-returned key.
export function presentation(request, resource) {
  if (request.method !== 'GET' || request.url !== resource) throw new Error('resource');
  const headers = new Map(request.headers.map(([name, value]) => [name.toLowerCase(), value]));
  const auth = headers.get('authorization');
  const input = /^sig1=(\("@method" "@target-uri" "authorization"\);created=(\d+);nonce="[\w-]+";keyid="reader";tag="gnap")$/
    .exec(headers.get('signature-input'));
  const signature = /^sig1=:([A-Za-z0-9+/]+=*):$/.exec(headers.get('signature'));
  if (!input || input[2] !== String(request.now) || !signature ||
      headers.size !== 3 || request.headers.length !== 3 || !/^GNAP [\w-]+$/.test(auth)) {
    throw new Error('presentation');
  }
  const bytes = base([['@method', 'GET'], ['@target-uri', resource], ['authorization', auth]], input[1]);
  return {
    token: auth.slice('GNAP '.length),
    valid(key) {
      if (key?.proof !== 'httpsig' || key.jwk?.kid !== 'reader' || key.jwk.kty !== 'OKP' ||
          key.jwk.alg !== 'EdDSA' || key.jwk.crv !== 'Ed25519' || 'd' in key.jwk) return false;
      const publicKey = createPublicKey({ format: 'jwk', key: key.jwk });
      return verify(null, bytes, publicKey, Buffer.from(signature[1], 'base64'));
    },
  };
}

export function decide(info, config, proof) {
  if (same(info, { active: false })) return 'inactive';
  if (info.active !== true || info.iss !== config.grant ||
      info.iat !== config.now || info.exp !== config.now + parentLifetime ||
      info.flags !== undefined || !Array.isArray(info.access)) return 'unavailable';
  if (info.aud !== config.audience) return 'audience';
  if (!same(info.access, [read])) return 'denied';
  return proof.valid(info.key) ? 'allowed' : 'proof';
}
