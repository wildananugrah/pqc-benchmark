#!/usr/bin/env node
// Post-quantum version of sign.js (Generate Token Signature).
// Signs "<client_id>|<timestamp>" with ML-DSA / SLH-DSA. The algorithm is taken from the key.
// Also accepts RSA/Ed25519 keys, so it works as a drop-in replacement for sign.js.
//
// Usage:
//   node sign-pqc.js --client-id <ID> --key keys/ml-dsa-65_private.pem [--hex] [--timestamp <ts>]

const crypto = require('crypto');
const fs = require('fs');
const { arg, timestampNow, signWith } = require('./pqc-common');

const clientId = arg('client-id') || process.env.CLIENT_ID;
const keyFile = arg('key') || process.env.PRIVATE_KEY_FILE || 'keys/ml-dsa-65_private.pem';
const useHex = process.argv.includes('--hex');
const timestamp = arg('timestamp') || timestampNow();

if (!clientId) {
  console.error('Usage: node sign-pqc.js --client-id <ID> --key <private.pem> [--hex] [--timestamp <ts>]');
  process.exit(1);
}

const key = crypto.createPrivateKey(fs.readFileSync(keyFile, 'utf8'));
const text = `${clientId}|${timestamp}`;
const signature = signWith(key, text).toString(useHex ? 'hex' : 'base64');

console.log(`Algorithm:      ${key.asymmetricKeyType}`);
console.log(`String to sign: ${text}`);
console.log(`X-TIMESTAMP:    ${timestamp}`);
console.log(`X-SIGNATURE:    ${signature}`);
