#!/usr/bin/env node
// The idea behind SLH-DSA (FIPS 205, "SPHINCS+"), written from scratch:
// signatures built ONLY from a hash function (SHA-256), no number theory at all.
//
//   1. Lamport one-time signature: reveal one of two secret values per message-hash bit.
//   2. Merkle tree: combine 2^H one-time keys under a single 32-byte public key (the tree root).
//
// FOR LEARNING ONLY. This toy is *stateful*: each leaf may sign only once, so the signer must
// remember which leaves are used. Real SLH-DSA replaces Lamport with WOTS+ (smaller) and adds
// FORS + a hypertree so it can choose leaves pseudo-randomly and needs no state.
//
// Run: node learn/hash-sig-core.js

const crypto = require('crypto');

const H = (...parts) => {
  const h = crypto.createHash('sha256');
  for (const p of parts) h.update(p);
  return h.digest();
};
const TREE_HEIGHT = 4; // 2^4 = 16 one-time keys under one public key
const BITS = 256; // we sign the 256-bit SHA-256 hash of the message

// Derive one-time secret values from a master seed instead of storing them all
const secretValue = (seed, leaf, bit, b) => H(seed, Buffer.from([leaf, bit >> 8, bit & 0xff, b]));
const bitOf = (digest, i) => (digest[i >> 3] >> (7 - (i & 7))) & 1;

// ---------- 1. Lamport one-time signature ----------
// Secret key: 256 pairs (sk[i][0], sk[i][1]). Public key: their hashes.
function otsPublicKey(seed, leaf) {
  const pk = [];
  for (let i = 0; i < BITS; i++) pk.push([H(secretValue(seed, leaf, i, 0)), H(secretValue(seed, leaf, i, 1))]);
  return pk;
}
const otsLeafHash = (pk) => H(...pk.flat()); // compress the 16 KB OTS public key into one tree leaf

// Sign: for every bit of the digest, reveal the matching secret, and give the hash of the other one
function otsSign(seed, leaf, digest) {
  const revealed = [];
  const otherHalf = [];
  for (let i = 0; i < BITS; i++) {
    const b = bitOf(digest, i);
    revealed.push(secretValue(seed, leaf, i, b));
    otherHalf.push(H(secretValue(seed, leaf, i, 1 - b)));
  }
  return { revealed, otherHalf };
}

// Verify: hash each revealed secret; together with otherHalf this rebuilds the OTS public key
function otsRebuildPublicKey(digest, { revealed, otherHalf }) {
  const pk = [];
  for (let i = 0; i < BITS; i++) {
    const b = bitOf(digest, i);
    const h = H(revealed[i]);
    pk.push(b ? [otherHalf[i], h] : [h, otherHalf[i]]);
  }
  return pk;
}

// ---------- 2. Merkle tree over 2^TREE_HEIGHT one-time keys ----------
function buildTree(seed) {
  let level = [];
  for (let leaf = 0; leaf < 1 << TREE_HEIGHT; leaf++) level.push(otsLeafHash(otsPublicKey(seed, leaf)));
  const levels = [level];
  while (level.length > 1) {
    const next = [];
    for (let i = 0; i < level.length; i += 2) next.push(H(level[i], level[i + 1]));
    levels.push((level = next));
  }
  return levels; // levels[TREE_HEIGHT][0] is the root
}

// ---------- the algorithm ----------
function keygen() {
  const seed = crypto.randomBytes(32);
  const tree = buildTree(seed);
  return { pk: tree[TREE_HEIGHT][0], sk: { seed, tree, nextLeaf: 0 } };
}

function sign(message, sk) {
  if (sk.nextLeaf >= 1 << TREE_HEIGHT) throw new Error('all one-time keys used');
  const leaf = sk.nextLeaf++; // STATE: never reuse a leaf (SLH-DSA removes this requirement)
  const digest = H(message);
  const ots = otsSign(sk.seed, leaf, digest);
  // Authentication path: the sibling hash at every level, from leaf to root
  const authPath = [];
  for (let lvl = 0, idx = leaf; lvl < TREE_HEIGHT; lvl++, idx >>= 1) authPath.push(sk.tree[lvl][idx ^ 1]);
  return { leaf, ots, authPath };
}

function verify(message, { leaf, ots, authPath }, root) {
  const digest = H(message);
  let node = otsLeafHash(otsRebuildPublicKey(digest, ots)); // 1. rebuild the leaf
  for (let lvl = 0, idx = leaf; lvl < TREE_HEIGHT; lvl++, idx >>= 1) {
    node = idx & 1 ? H(authPath[lvl], node) : H(node, authPath[lvl]); // 2. hash up to the root
  }
  return node.equals(root); // 3. must arrive at the public key
}

module.exports = { keygen, sign, verify };

// ---------- demo ----------
if (require.main === module) {
  const message = Buffer.from('test-client|2026-12-23T15:05:00+07:00');

  let t0 = performance.now();
  const { pk, sk } = keygen();
  const kgMs = performance.now() - t0;

  t0 = performance.now();
  const sig = sign(message, sk);
  const signMs = performance.now() - t0;

  t0 = performance.now();
  const ok = verify(message, sig, pk);
  const verifyMs = performance.now() - t0;

  const sigBytes = 4 + 32 * (sig.ots.revealed.length + sig.ots.otherHalf.length + sig.authPath.length);
  const tampered = { ...sig, ots: { ...sig.ots, revealed: [...sig.ots.revealed] } };
  tampered.ots.revealed[0] = crypto.randomBytes(32);

  console.log('Hash-based signature (Lamport + Merkle tree) from scratch');
  console.log(`  one-time keys in the tree:     ${1 << TREE_HEIGHT}`);
  console.log(`  public key:                    ${pk.length} bytes (just a hash: the Merkle root)`);
  console.log(`  signature:                     ${sigBytes} bytes`);
  console.log(`  verify():                      ${ok}`);
  console.log(`  tampered message rejected:     ${!verify(Buffer.from('other|x'), sig, pk)}`);
  console.log(`  tampered signature rejected:   ${!verify(message, tampered, pk)}`);
  console.log(`  time:                          keygen ${kgMs.toFixed(1)} ms, sign ${signMs.toFixed(1)} ms, verify ${verifyMs.toFixed(1)} ms`);
  const second = sign(Buffer.from('second message'), sk);
  console.log(`  second signature uses leaf:    ${second.leaf} (leaf ${sig.leaf} must never be reused)`);
}
