#!/usr/bin/env node
// Server-side check for signatures made by sign-service.js / the Postman
// "Generate Service Signature" script.
//
// Recomputes base64(HMAC-SHA512(METHOD:PATH:ACCESS_TOKEN:sha256hex(minifiedBody):TIMESTAMP, api_secret))
// and compares it with X-SIGNATURE in constant time. Also rejects stale timestamps.
//
// Usage:
//   node verify-service.js --method POST --path /api/v1/transfer \
//     --token <ACCESS_TOKEN> --secret <API_SECRET> \
//     --body '{"amount":"10000"}' (or --body @payload.json) \
//     --timestamp <X-TIMESTAMP> --signature <X-SIGNATURE> [--max-skew 300]
// Env fallbacks: ACCESS_TOKEN, API_SECRET

const crypto = require('crypto');
const fs = require('fs');

function arg(name) {
  const i = process.argv.indexOf(`--${name}`);
  return i !== -1 ? process.argv[i + 1] : undefined;
}

const method = (arg('method') || 'POST').toUpperCase();
const pathURL = arg('path');
const accessToken = arg('token') || process.env.ACCESS_TOKEN;
const secretKey = arg('secret') || process.env.API_SECRET;
const timestamp = arg('timestamp');
const signature = arg('signature');
const maxSkew = Number(arg('max-skew') ?? 300); // seconds; 0 disables the check

let rawBody = arg('body');
if (rawBody && rawBody.startsWith('@')) rawBody = fs.readFileSync(rawBody.slice(1), 'utf8');

if (!pathURL || !accessToken || !secretKey || rawBody === undefined || !timestamp || !signature) {
  console.error(
    'Usage: node verify-service.js --method POST --path /api/v1/x --token <TOKEN> --secret <SECRET> ' +
      "--body '{...}' --timestamp <TS> --signature <SIG> [--max-skew sec]"
  );
  process.exit(2);
}

// 1. Timestamp freshness (stops replay of old requests)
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

// 2. Recompute the expected signature
let minifiedBody;
try {
  minifiedBody = JSON.stringify(JSON.parse(rawBody));
} catch (e) {
  console.error(`INVALID: body is not valid JSON (${e.message})`);
  process.exit(1);
}
const hashedPayload = crypto.createHash('sha256').update(minifiedBody, 'utf8').digest('hex');
const data = `${method}:${pathURL}:${accessToken}:${hashedPayload}:${timestamp}`;
const expected = crypto.createHmac('sha512', secretKey).update(data, 'utf8').digest();

// 3. Constant-time comparison (avoids leaking how many bytes matched)
const given = Buffer.from(signature, 'base64');
const ok = given.length === expected.length && crypto.timingSafeEqual(given, expected);

console.log(`String checked: ${data}`);
if (ok) {
  console.log('VALID: signature verified');
} else {
  console.error('INVALID: signature does not match');
  process.exit(1);
}
