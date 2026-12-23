#!/usr/bin/env node
// Local equivalent of the Postman "Generate Service Signature" pre-request script.
//
//   hashedPayload = lowercase hex SHA-256 of JSON.stringify(JSON.parse(body))  (minified body)
//   data          = METHOD:PATH:ACCESS_TOKEN:hashedPayload:TIMESTAMP
//   X-SIGNATURE   = base64( HMAC-SHA512(data, api_secret) )
//
// Usage:
//   node sign-service.js --method POST --path /api/v1/transfer \
//     --token <ACCESS_TOKEN> --secret <API_SECRET> \
//     --body '{"amount":"10000"}'        (or --body @payload.json)
//     [--timestamp 2026-12-23T15:05:00+07:00]
// Env fallbacks: ACCESS_TOKEN, API_SECRET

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

const method = (arg('method') || 'POST').toUpperCase();
const pathURL = arg('path');
const accessToken = arg('token') || process.env.ACCESS_TOKEN;
const secretKey = arg('secret') || process.env.API_SECRET;
const timestamp = arg('timestamp') || timestampNow();

let rawBody = arg('body');
if (rawBody && rawBody.startsWith('@')) rawBody = fs.readFileSync(rawBody.slice(1), 'utf8');

if (!pathURL || !accessToken || !secretKey || rawBody === undefined) {
  console.error(
    'Usage: node sign-service.js --method POST --path /api/v1/x --token <TOKEN> --secret <SECRET> --body \'{"k":"v"}\' | --body @file.json'
  );
  process.exit(1);
}

// JSON.parse + JSON.stringify, same as Postman: strips whitespace, keeps key order
const minifiedBody = JSON.stringify(JSON.parse(rawBody));
const hashedPayload = crypto.createHash('sha256').update(minifiedBody, 'utf8').digest('hex');

const data = `${method}:${pathURL}:${accessToken}:${hashedPayload}:${timestamp}`;
const signature = crypto.createHmac('sha512', secretKey).update(data, 'utf8').digest('base64');

console.log(`Minified body:  ${minifiedBody}`);
console.log(`String to sign: ${data}`);
console.log(`X-TIMESTAMP:    ${timestamp}`);
console.log(`X-SIGNATURE:    ${signature}`);
