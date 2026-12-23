#!/usr/bin/env node
// Generate a post-quantum signing key pair.
//
// Usage: node keygen-pqc.js [--alg ml-dsa-65] [--out keys]
// Writes <out>/<alg>_private.pem (PKCS#8) and <out>/<alg>_public.pem (SPKI).

const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const { ALGORITHMS, arg } = require('./pqc-common');

const alg = arg('alg') || 'ml-dsa-65';
const outDir = arg('out') || 'keys';

if (!ALGORITHMS[alg]) {
  console.error(`Unknown --alg "${alg}". Choose one of:`);
  for (const [a, d] of Object.entries(ALGORITHMS)) console.error(`  ${a.padEnd(20)} ${d}`);
  process.exit(1);
}

const { privateKey, publicKey } = crypto.generateKeyPairSync(alg);
fs.mkdirSync(outDir, { recursive: true });

const prvFile = path.join(outDir, `${alg}_private.pem`);
const pubFile = path.join(outDir, `${alg}_public.pem`);
fs.writeFileSync(prvFile, privateKey.export({ type: 'pkcs8', format: 'pem' }), { mode: 0o600 });
fs.writeFileSync(pubFile, publicKey.export({ type: 'spki', format: 'pem' }));

console.log(`Algorithm:   ${alg} (${ALGORITHMS[alg]})`);
console.log(`Private key: ${prvFile}`);
console.log(`Public key:  ${pubFile}`);
