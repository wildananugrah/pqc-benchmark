#!/usr/bin/env node
// The core of ML-DSA (FIPS 204, "Dilithium") written from scratch, with the real ML-DSA-44 parameters.
// FOR LEARNING ONLY: not constant-time, uses slow schoolbook multiplication instead of the NTT,
// and leaves out public-key compression (t1/t0 + hints). It shows the real signing logic,
// "Fiat-Shamir with aborts", but it is NOT byte-compatible with real ML-DSA keys.
//
// Run: node learn/mldsa-core.js

const crypto = require('crypto');

// ---------- ML-DSA-44 parameters (FIPS 204, table 1) ----------
const Q = 8380417; // prime modulus: all arithmetic is mod q
const N = 256; // every polynomial has 256 coefficients
const K = 4; // rows of matrix A
const L = 4; // columns of matrix A
const ETA = 2; // secret coefficients are in [-2, 2]
const TAU = 39; // challenge polynomial has 39 coefficients that are +1 or -1
const GAMMA1 = 1 << 17; // range of the random mask y
const GAMMA2 = (Q - 1) / 88; // rounding granularity for HighBits/LowBits
const BETA = TAU * ETA; // max size of c*s1 and c*s2 coefficients (=78)

// ---------- polynomial arithmetic in R_q = Z_q[x] / (x^256 + 1) ----------
const mod = (a) => ((a % Q) + Q) % Q;
const centered = (a) => (a > (Q - 1) / 2 ? a - Q : a); // [0,q) -> (-q/2, q/2]

function polyAdd(a, b) { return a.map((x, i) => (x + b[i]) % Q); }
function polySub(a, b) { return a.map((x, i) => (x - b[i] + Q) % Q); }

// Multiply two polynomials, wrapping x^256 = -1. Real ML-DSA uses the NTT (fast Fourier-style) for this.
function polyMul(a, b) {
  const r = new Array(N).fill(0);
  for (let i = 0; i < N; i++) {
    if (a[i] === 0) continue;
    for (let j = 0; j < N; j++) {
      const p = (a[i] * b[j]) % Q;
      const k = i + j;
      if (k < N) r[k] = (r[k] + p) % Q;
      else r[k - N] = (r[k - N] - p + Q) % Q; // x^256 = -1
    }
  }
  return r;
}

// Matrix (K x L of polynomials) times vector (L polynomials) -> vector (K polynomials)
function matVec(A, v) {
  return A.map((row) => row.reduce((acc, a, j) => polyAdd(acc, polyMul(a, v[j])), new Array(N).fill(0)));
}

// Largest |coefficient| in a vector of polynomials (the "infinity norm")
const infNorm = (vec) => Math.max(...vec.flat().map((x) => Math.abs(centered(x))));

// ---------- rounding: split each coefficient into high and low parts ----------
// r = r1 * (2*gamma2) + r0, with r0 in (-gamma2, gamma2]
function decompose(r) {
  r = mod(r);
  let r0 = r % (2 * GAMMA2);
  if (r0 > GAMMA2) r0 -= 2 * GAMMA2;
  if (r - r0 === Q - 1) return [0, r0 - 1];
  return [(r - r0) / (2 * GAMMA2), r0];
}
const highBits = (vec) => vec.map((p) => p.map((x) => decompose(x)[0]));
const lowBits = (vec) => vec.map((p) => p.map((x) => decompose(x)[1]));

// ---------- hashing and sampling ----------
const shake = (alg, len, ...parts) => {
  const h = crypto.createHash(alg, { outputLength: len });
  for (const p of parts) h.update(p);
  return h.digest();
};

// Expand a 32-byte seed into the public matrix A (rejection sampling from SHAKE128, as in FIPS 204)
function expandA(rho) {
  return Array.from({ length: K }, (_, i) =>
    Array.from({ length: L }, (_, j) => {
      const stream = shake('shake128', 1024, rho, Buffer.from([j, i]));
      const p = [];
      for (let o = 0; p.length < N; o += 3) {
        const v = (stream[o] | (stream[o + 1] << 8) | (stream[o + 2] << 16)) & 0x7fffff;
        if (v < Q) p.push(v);
      }
      return p;
    })
  );
}

const randPoly = (lo, hi) => Array.from({ length: N }, () => mod(crypto.randomInt(lo, hi + 1)));
const randVec = (len, lo, hi) => Array.from({ length: len }, () => randPoly(lo, hi));

// Turn a hash into a sparse challenge polynomial c with exactly TAU entries of +1/-1 (SampleInBall)
function sampleInBall(seed) {
  const stream = shake('shake256', 8 + 4 * N, seed);
  const c = new Array(N).fill(0);
  let signs = stream.readBigUInt64LE(0);
  let pos = 8;
  for (let i = N - TAU; i < N; i++) {
    let j;
    do j = stream[pos++]; while (j > i);
    c[i] = c[j];
    c[j] = signs & 1n ? Q - 1 : 1;
    signs >>= 1n;
  }
  return c;
}

const encodeVec = (vec) => Buffer.from(Int32Array.from(vec.flat()).buffer);
const encodeW1 = (w1) => Buffer.from(w1.flat()); // each w1 coefficient is 0..43, fits a byte

// ---------- the algorithm ----------
function keygen() {
  const rho = crypto.randomBytes(32);
  const A = expandA(rho); // public random matrix
  const s1 = randVec(L, -ETA, ETA); // secret: small coefficients
  const s2 = randVec(K, -ETA, ETA); // secret: small "noise"
  const t = matVec(A, s1).map((p, i) => polyAdd(p, s2[i])); // t = A*s1 + s2 (looks random)
  const pk = { rho, t };
  const tr = shake('shake256', 64, rho, encodeVec(t)); // hash of the public key
  return { pk, sk: { rho, A, s1, s2, t, tr } };
}

function sign(message, sk) {
  const mu = shake('shake256', 64, sk.tr, message);
  for (let attempt = 1; ; attempt++) {
    const y = randVec(L, -(GAMMA1 - 1), GAMMA1); // 1. random mask
    const w = matVec(sk.A, y); // 2. commitment w = A*y
    const cTilde = shake('shake256', 32, mu, encodeW1(highBits(w))); // 3. challenge = H(mu, HighBits(w))
    const c = sampleInBall(cTilde);
    const z = y.map((p, i) => polyAdd(p, polyMul(c, sk.s1[i]))); // 4. response z = y + c*s1

    // 5. Rejection ("abort"): only release z if it reveals nothing about s1/s2. Otherwise try again.
    if (infNorm(z) >= GAMMA1 - BETA) continue;
    const r0 = lowBits(w.map((p, i) => polySub(p, polyMul(c, sk.s2[i]))));
    if (Math.max(...r0.flat().map(Math.abs)) >= GAMMA2 - BETA) continue;

    return { signature: { cTilde, z }, attempts: attempt };
  }
}

function verify(message, { cTilde, z }, pk) {
  if (infNorm(z) >= GAMMA1 - BETA) return false;
  const A = expandA(pk.rho);
  const tr = shake('shake256', 64, pk.rho, encodeVec(pk.t));
  const mu = shake('shake256', 64, tr, message);
  const c = sampleInBall(cTilde);
  // A*z - c*t = A*y + c*A*s1 - c*A*s1 - c*s2 = w - c*s2, whose HighBits equal HighBits(w)
  const w1 = highBits(matVec(A, z).map((p, i) => polySub(p, polyMul(c, pk.t[i]))));
  return shake('shake256', 32, mu, encodeW1(w1)).equals(cTilde);
}

module.exports = { keygen, sign, verify };

// ---------- demo ----------
if (require.main === module) {
  const message = Buffer.from('test-client|2026-12-23T15:05:00+07:00');

  let t0 = performance.now();
  const { pk, sk } = keygen();
  const kgMs = performance.now() - t0;

  t0 = performance.now();
  const { signature, attempts } = sign(message, sk);
  const signMs = performance.now() - t0;

  t0 = performance.now();
  const ok = verify(message, signature, pk);
  const verifyMs = performance.now() - t0;

  // Size if z is packed at 18 bits per coefficient (as real ML-DSA-44 does)
  const sigBytes = 32 + (L * N * 18) / 8;

  console.log('ML-DSA-44 core (Fiat-Shamir with aborts) from scratch');
  console.log(`  matrix A:                      ${K}x${L} polynomials of ${N} coefficients mod ${Q}`);
  console.log(`  signing attempts (rejections): ${attempts} (average is about 4.25 for ML-DSA-44)`);
  console.log(`  signature (packed):            ${sigBytes} bytes  (real ML-DSA-44: 2420 = this + 84 bytes of hints)`);
  console.log(`  verify():                      ${ok}`);
  console.log(`  tampered message rejected:     ${!verify(Buffer.from('other|x'), signature, pk)}`);
  const badZ = signature.z.map((p) => [...p]);
  badZ[0][0] = (badZ[0][0] + 1) % Q;
  console.log(`  tampered signature rejected:   ${!verify(message, { ...signature, z: badZ }, pk)}`);
  console.log(`  time (pure JS, no NTT):        keygen ${kgMs.toFixed(0)} ms, sign ${signMs.toFixed(0)} ms, verify ${verifyMs.toFixed(0)} ms`);
}
