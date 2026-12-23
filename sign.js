#!/usr/bin/env node
// Local equivalent of the Postman "Generate Token Signature" pre-request script.
// Signs "<client_id>|<timestamp>" with SHA256withRSA (RSASSA-PKCS1-v1_5).
//
// Usage:
//   node sign.js --client-id <CLIENT_ID> --key private_key.pem [--hex] [--timestamp <ts>]
// or via env: CLIENT_ID=... PRIVATE_KEY_FILE=... node sign.js

const crypto = require('crypto');
const fs = require('fs');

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

const clientId = arg('client-id') || process.env.CLIENT_ID;
const keyFile = arg('key') || process.env.PRIVATE_KEY_FILE;
const keyPem = keyFile ? fs.readFileSync(keyFile, 'utf8') : process.env.PRIVATE_KEY;
const useHex = process.argv.includes('--hex'); // encodingSignType = 2
const timestamp = arg('timestamp') || timestampNow();

if (!clientId || !keyPem) {
  console.error('Missing input. Usage: node sign.js --client-id <ID> --key <private_key.pem> [--hex]');
  process.exit(1);
}

const text = `${clientId}|${timestamp}`;
const signature = crypto
  .sign('sha256', Buffer.from(text, 'utf8'), crypto.createPrivateKey(keyPem))
  .toString(useHex ? 'hex' : 'base64');

console.log(`String to sign: ${text}`);
console.log(`X-TIMESTAMP:    ${timestamp}`);
console.log(`X-SIGNATURE:    ${signature}`);
