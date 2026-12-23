#!/usr/bin/env node
// Benchmark classical vs post-quantum signatures for the token-signature use case,
// plus the HMAC-SHA512 service signature, using Node's built-in crypto.
//
// Usage: node bench.js [--time 1000] [--json bench-results.json] [--only ml-dsa-65,rsa-2048]
//   --time  milliseconds spent measuring each operation (default 1000)

const crypto = require('crypto');
const fs = require('fs');
const os = require('os');
const { performance } = require('perf_hooks');
const { arg, signWith, verifyWith } = require('./pqc-common');

const TIME_MS = Number(arg('time') || 1000);
const JSON_OUT = arg('json') || 'bench-results.json';
const ONLY = arg('only')?.split(',');

// Each entry: label, quantum-safe?, keygen() -> { privateKey, publicKey }
const ASYM = [
  ['rsa-2048', false, () => crypto.generateKeyPairSync('rsa', { modulusLength: 2048 })],
  ['rsa-3072', false, () => crypto.generateKeyPairSync('rsa', { modulusLength: 3072 })],
  ['ecdsa-p256', false, () => crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' })],
  ['ed25519', false, () => crypto.generateKeyPairSync('ed25519')],
  ['ml-dsa-44', true, () => crypto.generateKeyPairSync('ml-dsa-44')],
  ['ml-dsa-65', true, () => crypto.generateKeyPairSync('ml-dsa-65')],
  ['ml-dsa-87', true, () => crypto.generateKeyPairSync('ml-dsa-87')],
  ['slh-dsa-sha2-128s', true, () => crypto.generateKeyPairSync('slh-dsa-sha2-128s')],
  ['slh-dsa-sha2-128f', true, () => crypto.generateKeyPairSync('slh-dsa-sha2-128f')],
  ['slh-dsa-sha2-192s', true, () => crypto.generateKeyPairSync('slh-dsa-sha2-192s')],
].filter(([name]) => !ONLY || ONLY.includes(name));

// Run fn repeatedly for ~TIME_MS (at least 3 times, after 1 warm-up). Returns ops/sec and mean ms.
function measure(fn) {
  fn(); // warm-up
  let n = 0;
  const start = performance.now();
  let elapsed = 0;
  while (elapsed < TIME_MS || n < 3) {
    fn();
    n++;
    elapsed = performance.now() - start;
  }
  return { opsPerSec: (n * 1000) / elapsed, meanMs: elapsed / n, iterations: n };
}

const message = `test-client|2026-12-23T15:05:00+07:00`;
const results = [];

console.log(`Node ${process.version}, OpenSSL ${process.versions.openssl}, ${os.cpus()[0].model}, ${os.arch()}`);
console.log(`Measuring each operation for ~${TIME_MS} ms, single thread\n`);

for (const [name, pq, keygen] of ASYM) {
  process.stdout.write(`  ${name.padEnd(18)} ...`);
  const kg = measure(keygen);
  const { privateKey, publicKey } = keygen();
  let sig;
  const sg = measure(() => (sig = signWith(privateKey, message)));
  const vf = measure(() => verifyWith(publicKey, message, sig));
  if (!verifyWith(publicKey, message, sig)) throw new Error(`${name}: self-check failed`);

  results.push({
    algorithm: name,
    quantumSafe: pq,
    keygenOps: kg.opsPerSec,
    signOps: sg.opsPerSec,
    verifyOps: vf.opsPerSec,
    keygenMs: kg.meanMs,
    signMs: sg.meanMs,
    verifyMs: vf.meanMs,
    publicKeyBytes: publicKey.export({ type: 'spki', format: 'der' }).length,
    privateKeyBytes: privateKey.export({ type: 'pkcs8', format: 'der' }).length,
    signatureBytes: sig.length,
    headerBytes: sig.toString('base64').length, // size of the X-SIGNATURE header value
  });
  process.stdout.write(' done\n');
}

// Service signature: HMAC-SHA512 (symmetric; already quantum-resistant)
if (!ONLY || ONLY.includes('hmac-sha512')) {
  process.stdout.write(`  ${'hmac-sha512'.padEnd(18)} ...`);
  const secret = crypto.randomBytes(64);
  const body = JSON.stringify({ amount: '10000', to: 'abc', note: 'benchmark' });
  const serviceSign = () => {
    const h = crypto.createHash('sha256').update(body).digest('hex');
    const data = `POST:/api/v1/transfer:tok123:${h}:2026-12-23T15:05:00+07:00`;
    return crypto.createHmac('sha512', secret).update(data).digest();
  };
  const ref = serviceSign();
  const kg = measure(() => crypto.randomBytes(64));
  const sg = measure(serviceSign);
  const vf = measure(() => crypto.timingSafeEqual(serviceSign(), ref));
  results.push({
    algorithm: 'hmac-sha512',
    quantumSafe: true,
    keygenOps: kg.opsPerSec,
    signOps: sg.opsPerSec,
    verifyOps: vf.opsPerSec,
    keygenMs: kg.meanMs,
    signMs: sg.meanMs,
    verifyMs: vf.meanMs,
    publicKeyBytes: 0,
    privateKeyBytes: 64,
    signatureBytes: ref.length,
    headerBytes: ref.toString('base64').length,
  });
  process.stdout.write(' done\n');
}

// ---- Report ----
const fmtOps = (x) => (x >= 1000 ? Math.round(x).toLocaleString('en-US') : x.toFixed(x < 10 ? 2 : 1));
const fmtMs = (x) => (x < 0.01 ? x.toFixed(4) : x < 1 ? x.toFixed(3) : x.toFixed(2));
const rows = results.map((r) => [
  r.algorithm,
  r.quantumSafe ? 'yes' : 'no',
  fmtOps(r.keygenOps),
  fmtOps(r.signOps),
  fmtOps(r.verifyOps),
  fmtMs(r.signMs),
  fmtMs(r.verifyMs),
  String(r.publicKeyBytes),
  String(r.signatureBytes),
  String(r.headerBytes),
]);
const head = ['Algorithm', 'PQ-safe', 'Keygen/s', 'Sign/s', 'Verify/s', 'Sign ms', 'Verify ms', 'PubKey B', 'Sig B', 'Header B'];
const widths = head.map((h, i) => Math.max(h.length, ...rows.map((r) => r[i].length)));
const line = (cells) => '| ' + cells.map((c, i) => (i === 0 ? c.padEnd(widths[i]) : c.padStart(widths[i]))).join(' | ') + ' |';

console.log('\n' + line(head));
console.log('|' + widths.map((w, i) => '-'.repeat(w + 1) + (i === 0 ? '-' : ':')).join('|') + '|');
for (const r of rows) console.log(line(r));

const base = results.find((r) => r.algorithm === 'rsa-2048');
if (base) {
  const ratio = (x) => (x < 0.1 ? x.toFixed(3) : x.toFixed(2)) + 'x';
  console.log('\nRelative to rsa-2048 (speed: higher = faster; size: higher = bigger):');
  for (const r of results.filter((x) => x.algorithm !== 'rsa-2048' && x.algorithm !== 'hmac-sha512')) {
    console.log(
      `  ${r.algorithm.padEnd(18)} sign ${ratio(r.signOps / base.signOps).padStart(7)}   verify ${ratio(r.verifyOps / base.verifyOps).padStart(6)}   signature size ${ratio(r.signatureBytes / base.signatureBytes).padStart(6)}`
    );
  }
}

fs.writeFileSync(
  JSON_OUT,
  JSON.stringify({ node: process.version, openssl: process.versions.openssl, cpu: os.cpus()[0].model, timeMs: TIME_MS, date: new Date().toISOString(), results }, null, 2)
);
console.log(`\nRaw results written to ${JSON_OUT}`);
