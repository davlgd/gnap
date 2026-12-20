// One private pipe in each direction and no network requests.
import { check, Difference } from './common.mjs';
import { compareHTTP } from './httpsig.mjs';
import { compareJOSE, controls } from './jose.mjs';

try {
  process.stdin.setEncoding('utf8');
  let input = '';
  for await (const chunk of process.stdin) input += chunk;
  const { http, jose } = JSON.parse(input);
  check(http.length === 2 && jose.length === 6, 'SDK fixture count');
  compareHTTP(http[0], 'ed25519');
  compareHTTP(http[1], 'ecdsa-p256-sha256');
  const replies = [];
  for (const method of ['jws', 'jwsd']) {
    for (const alg of ['RS256', 'ES256', 'EdDSA']) {
      compareJOSE(jose[replies.length], method, alg);
      replies.push(controls(method, alg));
    }
  }
  process.stdout.write(JSON.stringify(replies));
} catch (error) {
  // Never echo unexpected input, proof material or parser exceptions.
  console.error(error instanceof Difference ? 'Mismatch in ' + error.message : 'Local proof reader failed');
  process.exitCode = 1;
}
