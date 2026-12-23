// Shared helpers for the post-quantum scripts.
const crypto = require('crypto');

// Algorithms supported by Node's built-in crypto (needs Node built with OpenSSL >= 3.5)
const ALGORITHMS = {
  // FIPS 204 ML-DSA (lattice-based, CRYSTALS-Dilithium). Recommended default.
  'ml-dsa-44': 'NIST level 2',
  'ml-dsa-65': 'NIST level 3 (recommended)',
  'ml-dsa-87': 'NIST level 5',
  // FIPS 205 SLH-DSA (hash-based, SPHINCS+). Conservative, but large and slow.
  'slh-dsa-sha2-128s': 'NIST level 1, small signature, slow signing',
  'slh-dsa-sha2-128f': 'NIST level 1, fast signing, large signature',
  'slh-dsa-sha2-192s': 'NIST level 3, small signature',
  'slh-dsa-sha2-256s': 'NIST level 5, small signature',
};

function arg(name) {
  const i = process.argv.indexOf(`--${name}`);
  return i !== -1 ? process.argv[i + 1] : undefined;
}

// Same format as moment().format('YYYY-MM-DDTHH:mm:ssZ'), e.g. 2026-12-23T15:05:00+07:00
function timestampNow(d = new Date()) {
  const p = (n) => String(n).padStart(2, '0');
  const off = -d.getTimezoneOffset();
  const sign = off >= 0 ? '+' : '-';
  const abs = Math.abs(off);
  return (
    `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())}` +
    `T${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}` +
    `${sign}${p(Math.floor(abs / 60))}:${p(abs % 60)}`
  );
}

// RSA/ECDSA need a digest name; ML-DSA, SLH-DSA and Ed25519 hash internally and need null.
function digestFor(key) {
  return ['rsa', 'rsa-pss', 'ec'].includes(key.asymmetricKeyType) ? 'sha256' : null;
}

function signWith(key, data) {
  return crypto.sign(digestFor(key), Buffer.from(data, 'utf8'), key);
}

function verifyWith(key, data, sig) {
  return crypto.verify(digestFor(key), Buffer.from(data, 'utf8'), key, sig);
}

module.exports = { ALGORITHMS, arg, timestampNow, signWith, verifyWith };
