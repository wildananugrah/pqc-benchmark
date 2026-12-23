#!/usr/bin/env node
// Server-side check for signatures made by sign.js / the Postman script.
// Verifies X-SIGNATURE over "<client_id>|<X-TIMESTAMP>" with SHA256withRSA,
// and rejects timestamps outside an allowed clock-skew window.
//
// Usage:
//   node verify.js --client-id <ID> --timestamp <X-TIMESTAMP> --signature <X-SIGNATURE> \
//                  --pubkey keys/public_key.pem [--hex] [--max-skew 300]

const crypto = require('crypto');
const fs = require('fs');

function arg(name) {
  const i = process.argv.indexOf(`--${name}`);
  return i !== -1 ? process.argv[i + 1] : undefined;
}

const clientId = arg('client-id') || process.env.CLIENT_ID;
const timestamp = arg('timestamp');
const signature = arg('signature');
const pubFile = arg('pubkey') || process.env.PUBLIC_KEY_FILE || 'keys/public_key.pem';
const useHex = process.argv.includes('--hex');
const maxSkew = Number(arg('max-skew') ?? 300); // seconds; 0 disables the check

if (!clientId || !timestamp || !signature) {
  console.error('Usage: node verify.js --client-id <ID> --timestamp <TS> --signature <SIG> [--pubkey file] [--hex] [--max-skew sec]');
  process.exit(2);
}

// 1. Timestamp freshness (stops replay of old signatures)
const tsMs = Date.parse(timestamp);
if (Number.isNaN(tsMs)) {
  console.error(`INVALID: timestamp "${timestamp}" is not a valid ISO-8601 date`);
  process.exit(1);
}
const skew = Math.abs(Date.now() - tsMs) / 1000;
if (maxSkew > 0 && skew > maxSkew) {
  console.error(`INVALID: timestamp is ${Math.round(skew)}s away from now (max ${maxSkew}s)`);
  process.exit(1);
}

// 2. Signature check
const text = `${clientId}|${timestamp}`;
const ok = crypto.verify(
  'sha256',
  Buffer.from(text, 'utf8'),
  crypto.createPublicKey(fs.readFileSync(pubFile, 'utf8')),
  Buffer.from(signature, useHex ? 'hex' : 'base64')
);

console.log(`String checked: ${text}`);
if (ok) {
  console.log('VALID: signature verified');
} else {
  console.error('INVALID: signature does not match');
  process.exit(1);
}
