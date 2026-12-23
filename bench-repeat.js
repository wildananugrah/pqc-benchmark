#!/usr/bin/env node
// Repeated benchmark: runs N rounds and reports the distribution of results
// (mean, standard deviation, median, p5/p95, min/max) for every algorithm and operation.
//
// Each round measures every operation for a short window (--window ms). The algorithm
// order is shuffled every round so background noise and thermal drift spread evenly.
//
// Usage: node bench-repeat.js [--rounds 100] [--window 100] [--only ml-dsa-65,rsa-2048]
//                             [--json bench-repeat-results.json] [--md bench-repeat-results.md]

const crypto = require('crypto');
const fs = require('fs');
const os = require('os');
const { performance } = require('perf_hooks');
const { arg, signWith, verifyWith } = require('./pqc-common');

const ROUNDS = Number(arg('rounds') || 100);
const WINDOW_MS = Number(arg('window') || 100);
const JSON_OUT = arg('json') || 'bench-repeat-results.json';
const MD_OUT = arg('md') || 'bench-repeat-results.md';
const ONLY = arg('only')?.split(',');

const message = 'test-client|2026-12-23T15:05:00+07:00';

// ---- Algorithm setup: each returns { keygen, sign, verify } closures ----
function asym(name, pq, keygen) {
  const { privateKey, publicKey } = keygen();
  let sig = signWith(privateKey, message);
  return {
    name,
    pq,
    ops: {
      keygen: () => keygen(),
      sign: () => (sig = signWith(privateKey, message)),
      verify: () => verifyWith(publicKey, message, sig),
    },
    sizes: {
      publicKeyBytes: publicKey.export({ type: 'spki', format: 'der' }).length,
      signatureBytes: sig.length,
      headerBytes: sig.toString('base64').length,
    },
  };
}

function hmac() {
  const secret = crypto.randomBytes(64);
  const body = JSON.stringify({ amount: '10000', to: 'abc', note: 'benchmark' });
  const serviceSign = () => {
    const h = crypto.createHash('sha256').update(body).digest('hex');
    return crypto
      .createHmac('sha512', secret)
      .update(`POST:/api/v1/transfer:tok123:${h}:2026-12-23T15:05:00+07:00`)
      .digest();
  };
  const ref = serviceSign();
  return {
    name: 'hmac-sha512',
    pq: true,
    ops: {
      keygen: () => crypto.randomBytes(64),
      sign: serviceSign,
      verify: () => crypto.timingSafeEqual(serviceSign(), ref),
    },
    sizes: { publicKeyBytes: 0, signatureBytes: 64, headerBytes: 88 },
  };
}

const gk = (type, opts) => () => crypto.generateKeyPairSync(type, opts);
const ALGS = [
  ['rsa-2048', false, gk('rsa', { modulusLength: 2048 })],
  ['rsa-3072', false, gk('rsa', { modulusLength: 3072 })],
  ['ecdsa-p256', false, gk('ec', { namedCurve: 'P-256' })],
  ['ed25519', false, gk('ed25519')],
  ['ml-dsa-44', true, gk('ml-dsa-44')],
  ['ml-dsa-65', true, gk('ml-dsa-65')],
  ['ml-dsa-87', true, gk('ml-dsa-87')],
  ['slh-dsa-sha2-128s', true, gk('slh-dsa-sha2-128s')],
  ['slh-dsa-sha2-128f', true, gk('slh-dsa-sha2-128f')],
  ['slh-dsa-sha2-192s', true, gk('slh-dsa-sha2-192s')],
]
  .filter(([n]) => !ONLY || ONLY.includes(n))
  .map(([n, pq, kg]) => asym(n, pq, kg));
if (!ONLY || ONLY.includes('hmac-sha512')) ALGS.push(hmac());

const OPS = ['keygen', 'sign', 'verify'];

// Run fn for ~WINDOW_MS (at least once). Returns ops/sec.
function sample(fn) {
  let n = 0;
  const start = performance.now();
  let elapsed = 0;
  while (elapsed < WINDOW_MS || n < 1) {
    fn();
    n++;
    elapsed = performance.now() - start;
  }
  return (n * 1000) / elapsed;
}

function shuffle(a) {
  for (let i = a.length - 1; i > 0; i--) {
    const j = Math.floor(Math.random() * (i + 1));
    [a[i], a[j]] = [a[j], a[i]];
  }
  return a;
}

function stats(xs) {
  const s = [...xs].sort((a, b) => a - b);
  const n = s.length;
  const mean = s.reduce((a, b) => a + b, 0) / n;
  const sd = Math.sqrt(s.reduce((a, b) => a + (b - mean) ** 2, 0) / (n > 1 ? n - 1 : 1));
  const q = (p) => {
    const idx = (n - 1) * p;
    const lo = Math.floor(idx);
    return s[lo] + (s[Math.min(lo + 1, n - 1)] - s[lo]) * (idx - lo);
  };
  return { n, mean, sd, cv: sd / mean, min: s[0], p5: q(0.05), median: q(0.5), p95: q(0.95), max: s[n - 1] };
}

// ---- Run ----
console.log(`Node ${process.version}, OpenSSL ${process.versions.openssl}, ${os.cpus()[0].model}, ${os.arch()}`);
console.log(`${ROUNDS} rounds x ${ALGS.length} algorithms x ${OPS.length} ops, ${WINDOW_MS} ms window each\n`);

// Warm-up
for (const a of ALGS) for (const op of OPS) a.ops[op]();

const samples = Object.fromEntries(ALGS.map((a) => [a.name, { keygen: [], sign: [], verify: [] }]));
const t0 = performance.now();
for (let r = 1; r <= ROUNDS; r++) {
  for (const a of shuffle([...ALGS])) for (const op of OPS) samples[a.name][op].push(sample(a.ops[op]));
  const elapsed = (performance.now() - t0) / 1000;
  const eta = (elapsed / r) * (ROUNDS - r);
  process.stdout.write(`\r  round ${String(r).padStart(3)}/${ROUNDS}   elapsed ${elapsed.toFixed(0)}s   eta ${eta.toFixed(0)}s   `);
}
console.log('\n');

// ---- Report ----
const results = ALGS.map((a) => ({
  algorithm: a.name,
  quantumSafe: a.pq,
  ...a.sizes,
  opsPerSec: Object.fromEntries(OPS.map((op) => [op, stats(samples[a.name][op])])),
}));

const f = (x) => (x >= 100 ? Math.round(x).toLocaleString('en-US') : x >= 10 ? x.toFixed(1) : x.toFixed(2));
const ms = (opsPerSec) => {
  const x = 1000 / opsPerSec;
  return x < 0.01 ? x.toFixed(4) : x < 1 ? x.toFixed(3) : x.toFixed(2);
};

function table(head, rows) {
  const w = head.map((h, i) => Math.max(h.length, ...rows.map((r) => r[i].length)));
  const line = (c) => '| ' + c.map((x, i) => (i === 0 ? x.padEnd(w[i]) : x.padStart(w[i]))).join(' | ') + ' |';
  return [line(head), '|' + w.map((x, i) => '-'.repeat(x + 1) + (i === 0 ? '-' : ':')).join('|') + '|', ...rows.map(line)].join('\n');
}

let md = `# Repeated benchmark results\n\n`;
md += `- ${ROUNDS} rounds, ${WINDOW_MS} ms measurement window per operation per round, algorithm order shuffled each round\n`;
md += `- Node ${process.version}, OpenSSL ${process.versions.openssl}, ${os.cpus()[0].model} (${os.arch()}), single thread\n`;
md += `- Date: ${new Date().toISOString()}\n\n`;

md += `## Summary (median of ${ROUNDS} rounds)\n\n`;
md += table(
  ['Algorithm', 'PQ-safe', 'Keygen/s', 'Sign/s', 'Verify/s', 'Sign ms', 'Verify ms', 'Sign CV', 'Verify CV', 'Sig B', 'Header B'],
  results.map((r) => [
    r.algorithm,
    r.quantumSafe ? 'yes' : 'no',
    f(r.opsPerSec.keygen.median),
    f(r.opsPerSec.sign.median),
    f(r.opsPerSec.verify.median),
    ms(r.opsPerSec.sign.median),
    ms(r.opsPerSec.verify.median),
    (r.opsPerSec.sign.cv * 100).toFixed(1) + '%',
    (r.opsPerSec.verify.cv * 100).toFixed(1) + '%',
    String(r.signatureBytes),
    String(r.headerBytes),
  ])
);

for (const op of OPS) {
  md += `\n\n## ${op} (operations per second)\n\n`;
  md += table(
    ['Algorithm', 'Mean', 'Std dev', 'CV', 'Min', 'P5', 'Median', 'P95', 'Max'],
    results.map((r) => {
      const s = r.opsPerSec[op];
      return [r.algorithm, f(s.mean), f(s.sd), (s.cv * 100).toFixed(1) + '%', f(s.min), f(s.p5), f(s.median), f(s.p95), f(s.max)];
    })
  );
}

const base = results.find((r) => r.algorithm === 'rsa-2048');
if (base) {
  md += `\n\n## Relative to rsa-2048 (median; speed higher = faster, size higher = bigger)\n\n`;
  const x = (v) => (v < 0.1 ? v.toFixed(3) : v.toFixed(2)) + 'x';
  md += table(
    ['Algorithm', 'Sign speed', 'Verify speed', 'Signature size'],
    results
      .filter((r) => r !== base)
      .map((r) => [
        r.algorithm,
        x(r.opsPerSec.sign.median / base.opsPerSec.sign.median),
        x(r.opsPerSec.verify.median / base.opsPerSec.verify.median),
        x(r.signatureBytes / base.signatureBytes),
      ])
  );
}
md += '\n';

console.log(md);
fs.writeFileSync(MD_OUT, md);
fs.writeFileSync(
  JSON_OUT,
  JSON.stringify(
    { node: process.version, openssl: process.versions.openssl, cpu: os.cpus()[0].model, rounds: ROUNDS, windowMs: WINDOW_MS, date: new Date().toISOString(), results, samples },
    null,
    1
  )
);
console.log(`Written: ${MD_OUT}, ${JSON_OUT} (includes all raw samples)`);
