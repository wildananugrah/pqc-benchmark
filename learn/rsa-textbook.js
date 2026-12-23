#!/usr/bin/env node
// SHA256withRSA (RSASSA-PKCS1-v1_5, RFC 8017) written from scratch with BigInt.
// FOR LEARNING ONLY: not constant-time, no blinding, no CRT. Use crypto.sign() in real code.
//
// Run: node learn/rsa-textbook.js
// It loads keys/private_key.pem, signs with this file's code, and checks that the
// result is byte-for-byte identical to Node/OpenSSL's crypto.sign('sha256', ...).

const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

// ---------- helpers ----------
const sha256 = (buf) => crypto.createHash('sha256').update(buf).digest();
const bufToBig = (buf) => BigInt('0x' + (buf.toString('hex') || '0'));
const bigToBuf = (x, len) => Buffer.from(x.toString(16).padStart(len * 2, '0'), 'hex');
const b64uToBig = (s) => bufToBig(Buffer.from(s, 'base64url'));

// Square-and-multiply: computes (base ^ exp) mod m
function modPow(base, exp, m) {
  let result = 1n;
  base %= m;
  while (exp > 0n) {
    if (exp & 1n) result = (result * base) % m;
    base = (base * base) % m;
    exp >>= 1n;
  }
  return result;
}

// ---------- EMSA-PKCS1-v1_5 encoding (RFC 8017 section 9.2) ----------
// ASN.1 DigestInfo header that says "the following 32 bytes are a SHA-256 hash"
const DIGESTINFO_SHA256 = Buffer.from('3031300d060960864801650304020105000420', 'hex');

// EM = 0x00 || 0x01 || 0xFF...0xFF || 0x00 || DigestInfo || SHA256(message)
function encode(message, k) {
  const T = Buffer.concat([DIGESTINFO_SHA256, sha256(message)]);
  const PS = Buffer.alloc(k - T.length - 3, 0xff);
  return Buffer.concat([Buffer.from([0x00, 0x01]), PS, Buffer.from([0x00]), T]);
}

// ---------- the algorithm ----------
// Private key = (n, d). Public key = (n, e).
function sign(message, { n, d }) {
  const k = (n.toString(16).length + 1) >> 1; // modulus size in bytes (256 for RSA-2048)
  const m = bufToBig(encode(message, k));
  const s = modPow(m, d, n); // the whole "signing" step: s = m^d mod n
  return bigToBuf(s, k);
}

function verify(message, signature, { n, e }) {
  const k = (n.toString(16).length + 1) >> 1;
  const s = bufToBig(signature);
  if (s >= n) return false;
  const m = modPow(s, e, n); // undo it with the public exponent: m = s^e mod n
  return bigToBuf(m, k).equals(encode(message, k)); // must equal the expected encoding
}

module.exports = { sign, verify };

// ---------- demo ----------
if (require.main === module) {
  const pem = fs.readFileSync(path.join(__dirname, '..', 'keys', 'private_key.pem'), 'utf8');
  const keyObj = crypto.createPrivateKey(pem);
  const jwk = keyObj.export({ format: 'jwk' });
  const key = { n: b64uToBig(jwk.n), e: b64uToBig(jwk.e), d: b64uToBig(jwk.d) };

  const message = Buffer.from('test-client|2026-12-23T15:05:00+07:00');

  let t = process.hrtime.bigint();
  const ours = sign(message, key);
  const signMs = Number(process.hrtime.bigint() - t) / 1e6;

  t = process.hrtime.bigint();
  const ok = verify(message, ours, key);
  const verifyMs = Number(process.hrtime.bigint() - t) / 1e6;

  const openssl = crypto.sign('sha256', message, keyObj);

  console.log('RSA-2048 (SHA256withRSA) from scratch');
  console.log(`  modulus n:                     ${key.n.toString(2).length} bits, e = ${key.e}`);
  console.log(`  signature:                     ${ours.length} bytes`);
  console.log(`  our verify():                  ${ok}`);
  console.log(`  identical to crypto.sign():    ${ours.equals(openssl)}`);
  console.log(`  crypto.verify() accepts ours:  ${crypto.verify('sha256', message, keyObj, ours)}`);
  console.log(`  tampered message rejected:     ${!verify(Buffer.from('other|x'), ours, key)}`);
  console.log(`  time (pure JS BigInt):         sign ${signMs.toFixed(1)} ms, verify ${verifyMs.toFixed(2)} ms`);
}
