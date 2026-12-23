# Source code comparison: RSA vs ML-DSA vs SLH-DSA

This document compares the three signature schemes at two levels:

1. **Application code**: what you write when you use the algorithm.
2. **Algorithm code**: what the library runs inside `crypto.sign()` and `crypto.verify()`.

Each algorithm has a readable, runnable version written from scratch in this folder:

| File | What it implements | Matches the real standard? |
|---|---|---|
| [`rsa-textbook.js`](rsa-textbook.js) | SHA256withRSA (RSASSA-PKCS1-v1_5) | **Yes.** Its output is byte-for-byte identical to OpenSSL's |
| [`mldsa-core.js`](mldsa-core.js) | ML-DSA-44 core: Fiat-Shamir with aborts | Same math and parameters, but leaves out public-key compression, so it can't exchange signatures with real ML-DSA |
| [`hash-sig-core.js`](hash-sig-core.js) | Hash-based signatures: Lamport + Merkle tree | The idea SLH-DSA is built on. Real SLH-DSA uses WOTS+, FORS and a hypertree |

```bash
node learn/rsa-textbook.js
node learn/mldsa-core.js
node learn/hash-sig-core.js
```

> These files are for learning only. They are not constant-time, and they skip protections that real libraries include. Use `crypto.sign()` and `crypto.verify()` in real code.

---

## 1. Application code: almost identical

In application code the two versions differ by only one argument, because Node and OpenSSL hide the algorithm behind the same API.

```js
// sign.js (RSA)                                // sign-pqc.js (ML-DSA)
const key = crypto.createPrivateKey(rsaPem);    const key = crypto.createPrivateKey(mlDsaPem);
crypto.sign('sha256', data, key);               crypto.sign(null, data, key);
//          ^^^^^^^^ you choose the hash                    ^^^^ the hash is part of the algorithm
```

- **The key file carries the algorithm.** A PEM key includes an identifier (`rsaEncryption`, `ML-DSA-65`, ...), and `crypto.sign()` uses it to pick the implementation.
- **The digest argument differs.** RSA signs a hash that you choose. ML-DSA and SLH-DSA hash the message internally, so you pass `null`, and passing `'sha256'` throws `invalid digest`.
- **Library support differs.** Postman's jsrsasign has `{alg: "SHA256withRSA"}` but has no ML-DSA code, so you can't switch to post-quantum just by changing a string. You need a library that implements the algorithm, such as OpenSSL 3.5+, liboqs or `@noble/post-quantum`.

---

## 2. Algorithm code: completely different

### Key generation

```js
// RSA: secret = two large primes
n = p * q                       // public modulus (2048 bits)
d = e^-1 mod (p-1)(q-1)         // private exponent
pk = (n, e)   sk = (n, d)
```

```js
// ML-DSA: secret = short vectors hidden under noise
A  = expandA(rho)               // public random 4x4 matrix of polynomials (from a 32-byte seed)
s1, s2 = random, coefficients in [-2, 2]
t  = A*s1 + s2                  // looks random; recovering s1 from it is "Module-LWE", believed quantum-hard
pk = (rho, t)   sk = (s1, s2)
```

```js
// Hash-based: secret = random values, public key = hash of hashes
sk[leaf][bit][0|1] = random 32-byte values      // derived from one seed
leaf_hash = H(H(sk[leaf][0][0]), H(sk[leaf][0][1]), ...)
pk = MerkleRoot(leaf_hash[0..15])                // a single 32-byte hash
```

### Sign

```js
// RSA                                       rsa-textbook.js: sign()
EM = 0x00 01 FF..FF 00 || DigestInfo || SHA256(msg)  // pad the hash to 256 bytes
s  = EM^d mod n                                    // one modular exponentiation
```

```js
// ML-DSA                                    mldsa-core.js: sign()
loop:
  y  = random mask, coefficients in (-2^17, 2^17]
  w  = A*y                                  // commitment
  c  = SampleInBall(H(mu, HighBits(w)))     // challenge: 39 coefficients of +1/-1
  z  = y + c*s1                             // response
  if z or LowBits(w - c*s2) are too big:    // would leak information about s1/s2
      start the loop again                  // "abort": about 4 tries on average
return (H(...), z)
```

```js
// Hash-based                                hash-sig-core.js: sign()
leaf = next unused leaf
for each of the 256 bits b of SHA256(msg):
    reveal sk[leaf][i][b]                   // give away half the secrets
authPath = sibling hashes from the leaf up to the root
return (leaf, revealed values, other half's hashes, authPath)
```

### Verify

```js
// RSA                                       rsa-textbook.js: verify()
EM' = s^e mod n                             // undo it with the public exponent
return EM' == pad(SHA256(msg))
```

```js
// ML-DSA                                    mldsa-core.js: verify()
check |z| is small
w' = A*z - c*t                              // = A*y + c*A*s1 - c*A*s1 - c*s2 = w - c*s2
return H(mu, HighBits(w')) == H(mu, HighBits(w))    // the small c*s2 is lost in the rounding
```

```js
// Hash-based                                hash-sig-core.js: verify()
leaf_hash = H(H(revealed values) merged with the other half's hashes)
node = leaf_hash, then hash it with each authPath sibling up the tree
return node == pk                           // did we arrive at the root?
```

---

## 3. Building blocks side by side

| | RSA | ML-DSA | SLH-DSA (hash-based) |
|---|---|---|---|
| Hard problem | Factoring `n = p*q` | Module-LWE / SIS on lattices | Hash preimages and collisions |
| Broken by Shor's algorithm (quantum)? | **Yes** | No known attack | No known attack |
| Core math | Modular exponentiation of 2048-bit integers | Polynomial multiplication mod `q = 8380417` | Thousands of SHA-256 / SHAKE calls |
| Main data type | One big integer | 4x4 matrix of 256-coefficient polynomials | Lists of 32-byte hashes |
| Randomness when signing | None (deterministic) | Yes, rejection sampling until the result is "safe" | Real SLH-DSA: pseudo-random choice of tree path |
| Why its signatures are the size they are | 1 number mod `n` = 256 B | Vector `z` of 1024 coefficients × 18 bits = 2.3 KB | Many revealed hash values plus tree paths = 8–17 KB |
| Why it's fast or slow | Signing uses a huge exponent `d`, verifying a tiny `e = 65537` | Polynomial math is cheap with the NTT; a few retries | Signing must compute large parts of hash trees |
| Main implementation risks | Padding mistakes, timing leaks (needs blinding and CRT) | Timing leaks, poor randomness, side channels in rejection sampling | Reusing a one-time key (removed by SLH-DSA's design) |

---

## 4. Our from-scratch code vs the real thing

Measured on an Apple M1 with Node v25.9.0:

| | Our pure JS version | Node / OpenSSL (C) | Why OpenSSL is faster |
|---|---|---|---|
| RSA-2048 sign | about 21 ms | 0.56 ms | Uses the Chinese Remainder Theorem (4× faster) and optimized assembly for big numbers |
| ML-DSA-44 sign | about 560 ms | 0.41 ms | Uses the NTT, which makes polynomial multiplication O(n log n) instead of O(n²), plus SIMD |
| ML-DSA-44 verify | about 61 ms | 0.08 ms | Same reason |
| Hash-based sign | about 1.4 ms (Lamport, 16 leaves) | 198 ms (SLH-DSA-128s) | Real SLH-DSA does far more hashing to be stateless and to keep signatures smaller |

### What real ML-DSA adds to `mldsa-core.js`

- **NTT** for fast polynomial multiplication. This is the biggest change for speed.
- **Public-key compression:** `t` is split into `t1` (published) and `t0` (kept secret), and the signature carries a few "hint" bits (84 B in ML-DSA-44). Only 10 bits per coefficient are published instead of 23, which shrinks the public key from about 2.9 KB to 1,312 B.
- **Deterministic or "hedged" randomness:** `y` is derived from the key, the message and fresh randomness, so a weak random number generator can't leak the key.
- **Exact byte encodings** (bit-packing), so that different libraries can exchange keys and signatures.

### What real SLH-DSA adds to `hash-sig-core.js`

- **WOTS+** replaces Lamport. It uses hash chains, which give much smaller one-time signatures.
- **FORS**, a "few-time" signature that signs the message itself, so occasional reuse of a leaf is safe.
- **A hypertree:** trees of trees. Billions of leaves are chosen pseudo-randomly from the message, so the signer **doesn't need to keep any state**.

### Where the real code lives

- OpenSSL: `crypto/rsa/`, `crypto/ml_dsa/` and `crypto/slh_dsa/` in the OpenSSL source tree (3.5+).
- Readable TypeScript implementation: [`@noble/post-quantum`](https://github.com/paulmillr/noble-post-quantum).
- Specifications: [FIPS 204 (ML-DSA)](https://csrc.nist.gov/pubs/fips/204/final), [FIPS 205 (SLH-DSA)](https://csrc.nist.gov/pubs/fips/205/final), [RFC 8017 (RSA PKCS#1)](https://www.rfc-editor.org/rfc/rfc8017).
