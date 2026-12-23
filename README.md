# API Signature Scripts

These scripts let you run the Postman pre-request signature scripts locally, and they include matching verifiers for testing. You only need Node.js 18 or later. There are no npm packages to install.

| Script | Purpose | Algorithm |
|---|---|---|
| `sign.js` | Generate a **token signature** (from Postman's *Generate Token Signature*) | RSA SHA256withRSA |
| `verify.js` | Check a token signature the way the server would | RSA SHA256withRSA |
| `sign-service.js` | Generate a **service signature** (from Postman's *Generate Service Signature*) | HMAC-SHA512 |
| `verify-service.js` | Check a service signature the way the server would | HMAC-SHA512 |
| `keygen-pqc.js` | Generate a **post-quantum** key pair | ML-DSA / SLH-DSA |
| `sign-pqc.js` | Post-quantum token signature (works in place of `sign.js`) | ML-DSA / SLH-DSA |
| `verify-pqc.js` | Check a post-quantum token signature | ML-DSA / SLH-DSA |
| `bench.js` | Speed and size benchmark, classical vs post-quantum | all of the above |
| `bench-repeat.js` | Repeated benchmark (for example 100 rounds) with mean, std dev and percentiles | all of the above |
| `learn/` | Versions of each algorithm written from scratch, plus [a source code comparison](learn/COMPARISON.md) | RSA, ML-DSA, hash-based |

```
.
├── keys/
│   ├── private_key.pem          # test RSA private key (git-ignored, keep secret)
│   ├── public_key.pem           # test RSA public key
│   ├── ml-dsa-65_private.pem    # test PQC keys, one pair per algorithm
│   └── ml-dsa-65_public.pem     #   (all *private*.pem files are git-ignored)
├── pqc-common.js                # shared helpers for the PQC scripts
├── sign.js / verify.js
├── sign-service.js / verify-service.js
├── keygen-pqc.js / sign-pqc.js / verify-pqc.js
├── bench.js                     # writes bench-results.json
├── bench-repeat.js              # writes bench-repeat-results.md / .json
└── learn/                       # from-scratch versions + COMPARISON.md
```

The post-quantum scripts need a Node.js build that uses **OpenSSL 3.5 or later**, which includes Node 24.7+ and Node 25. Check yours with `node -p process.versions.openssl`.

### Setup after cloning

Private keys aren't committed, so generate your own test keys first. This also replaces the public keys in `keys/` with ones that match your new private keys.

```bash
mkdir -p keys
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out keys/private_key.pem
openssl pkey -in keys/private_key.pem -pubout -out keys/public_key.pem
for a in ml-dsa-44 ml-dsa-65 ml-dsa-87 slh-dsa-sha2-128s slh-dsa-sha2-128f; do node keygen-pqc.js --alg $a; done
```

`bench.js` and `bench-repeat.js` generate their own keys in memory, so they work without this step.

---

## 1. Token signature (RSA)

The client signs `client_id|timestamp` with its RSA **private key**, and the server checks it with the **public key**.

### Create a key pair (optional)

If you followed *Setup after cloning*, you already have a test pair. To make a new one:

```bash
mkdir -p keys
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out keys/private_key.pem
openssl pkey -in keys/private_key.pem -pubout -out keys/public_key.pem
chmod 600 keys/private_key.pem
```

### Sign

```bash
node sign.js --client-id test-client --key keys/private_key.pem
```

Output:

```
String to sign: test-client|2026-12-23T15:09:07+07:00
X-TIMESTAMP:    2026-12-23T15:09:07+07:00
X-SIGNATURE:    fUfTKeKvo+UtAsFC...
```

| Option | Description |
|---|---|
| `--client-id <id>` | Client ID (env: `CLIENT_ID`) |
| `--key <file>` | Private key PEM file (env: `PRIVATE_KEY_FILE`, or the PEM text itself in `PRIVATE_KEY`) |
| `--hex` | Output the signature as hex instead of base64 |
| `--timestamp <ts>` | Sign a fixed timestamp instead of the current time |

### Verify

```bash
node verify.js --client-id test-client \
  --timestamp "<X-TIMESTAMP>" --signature "<X-SIGNATURE>" \
  --pubkey keys/public_key.pem
```

| Option | Description |
|---|---|
| `--pubkey <file>` | Public key PEM (default `keys/public_key.pem`) |
| `--hex` | The signature is hex-encoded |
| `--max-skew <sec>` | Largest allowed clock difference, default `300`. `0` turns the check off |

The script exits with `0` and prints `VALID` when the signature is good, and exits with `1` and prints `INVALID: ...` when it isn't.

### Round trip

```bash
OUT=$(node sign.js --client-id test-client --key keys/private_key.pem)
TS=$(echo "$OUT"  | sed -n 's/^X-TIMESTAMP: *//p')
SIG=$(echo "$OUT" | sed -n 's/^X-SIGNATURE: *//p')
node verify.js --client-id test-client --timestamp "$TS" --signature "$SIG"
```

---

## 2. Service signature (HMAC)

```
hashedPayload = hex( SHA-256( minified JSON body ) )
stringToSign  = METHOD:PATH:ACCESS_TOKEN:hashedPayload:TIMESTAMP
X-SIGNATURE   = base64( HMAC-SHA512( stringToSign, api_secret ) )
```

The client and the server use the same `api_secret`.

### Sign

```bash
node sign-service.js --method POST --path /api/v1/transfer \
  --token YOUR_ACCESS_TOKEN --secret YOUR_API_SECRET \
  --body '{"amount":"10000","to":"abc"}'
```

| Option | Description |
|---|---|
| `--method <verb>` | HTTP method, default `POST` |
| `--path <path>` | URL path only, such as `/api/v1/transfer`. Leave out the host and the query string |
| `--token <token>` | Access token (env: `ACCESS_TOKEN`) |
| `--secret <secret>` | API secret (env: `API_SECRET`) |
| `--body <json>` | JSON body, or `@file.json` to read it from a file |
| `--timestamp <ts>` | Sign a fixed timestamp instead of the current time |

### Verify

```bash
node verify-service.js --method POST --path /api/v1/transfer \
  --token YOUR_ACCESS_TOKEN --secret YOUR_API_SECRET \
  --body '{"amount":"10000","to":"abc"}' \
  --timestamp "<X-TIMESTAMP>" --signature "<X-SIGNATURE>"
```

It takes the same options as `sign-service.js`, plus `--timestamp`, `--signature` and `--max-skew <sec>` (default `300`).

### Round trip

```bash
B='{"amount":"10000","to":"abc"}'
OUT=$(node sign-service.js --method POST --path /api/v1/transfer --token tok123 --secret s3cret --body "$B")
TS=$(echo "$OUT"  | sed -n 's/^X-TIMESTAMP: *//p')
SIG=$(echo "$OUT" | sed -n 's/^X-SIGNATURE: *//p')
node verify-service.js --method POST --path /api/v1/transfer --token tok123 --secret s3cret \
  --body "$B" --timestamp "$TS" --signature "$SIG"
```

### Calling the API with curl

```bash
curl -X POST "https://api.example.com/api/v1/transfer" \
  -H "Content-Type: application/json" \
  -H "Authorization: Bearer YOUR_ACCESS_TOKEN" \
  -H "X-TIMESTAMP: $TS" -H "X-SIGNATURE: $SIG" \
  -d "$B"
```

---

## 3. Post-quantum token signature (ML-DSA / SLH-DSA)

A large enough quantum computer could break RSA and elliptic-curve signatures using Shor's algorithm. These scripts sign the same `client_id|timestamp` string as `sign.js`, but with the NIST post-quantum standards:

- **ML-DSA** (FIPS 204, formerly CRYSTALS-Dilithium). Based on lattices, fast, with medium-sized signatures. **`ml-dsa-65` is the default and is the recommended choice.**
- **SLH-DSA** (FIPS 205, formerly SPHINCS+). Based only on hash functions, so it is very conservative, but its signatures are large and signing is slow.

The scripts work out the algorithm from the key file. That means `sign-pqc.js` and `verify-pqc.js` also accept the RSA keys and can replace `sign.js` and `verify.js` directly.

### Generate keys

```bash
node keygen-pqc.js --alg ml-dsa-65
# writes keys/ml-dsa-65_private.pem and keys/ml-dsa-65_public.pem
```

`--alg` accepts one of: `ml-dsa-44`, `ml-dsa-65`, `ml-dsa-87`, `slh-dsa-sha2-128s`, `slh-dsa-sha2-128f`, `slh-dsa-sha2-192s`, `slh-dsa-sha2-256s`.

### Sign and verify

```bash
node sign-pqc.js --client-id test-client --key keys/ml-dsa-65_private.pem

node verify-pqc.js --client-id test-client \
  --timestamp "<X-TIMESTAMP>" --signature "<X-SIGNATURE>" \
  --pubkey keys/ml-dsa-65_public.pem
```

The options are the same as for `sign.js` and `verify.js`: `--hex`, `--timestamp`, `--max-skew`.

Round trip:

```bash
OUT=$(node sign-pqc.js --client-id test-client --key keys/ml-dsa-65_private.pem)
TS=$(echo "$OUT"  | sed -n 's/^X-TIMESTAMP: *//p')
SIG=$(echo "$OUT" | sed -n 's/^X-SIGNATURE: *//p')
node verify-pqc.js --client-id test-client --timestamp "$TS" --signature "$SIG" \
  --pubkey keys/ml-dsa-65_public.pem
```

### What about the service signature (HMAC)?

**It doesn't need to change.** HMAC-SHA512 uses a symmetric key, and Shor's algorithm doesn't apply to it. The best known quantum attack, Grover's algorithm, at most halves the security level. A 64-byte secret with SHA-512 still leaves about 256-bit security, which is well above what's needed. Use a random secret of at least 32 bytes.

---

## 4. Benchmark

There are two benchmark scripts:

```bash
# Single run: measures each operation once for a fixed time
node bench.js                       # every algorithm, about 1 s per operation
node bench.js --time 3000           # longer runs for steadier numbers
node bench.js --only rsa-2048,ml-dsa-65

# Repeated run: N rounds, reports median, mean, std dev and percentiles
node bench-repeat.js --rounds 100 --window 100            # about 8-10 minutes
node bench-repeat.js --rounds 20 --only rsa-2048,ml-dsa-65
```

`bench.js` writes `bench-results.json`. `bench-repeat.js` writes `bench-repeat-results.md`, which has the full statistics tables, and `bench-repeat-results.json`, which also holds every raw sample. In each round, `bench-repeat.js` measures every operation for `--window` ms and shuffles the algorithm order, so background noise and the chip heating up affect all algorithms evenly.

### Results (100 rounds)

These are the **medians of 100 rounds**, measured on an Apple M1 with Node v25.9.0 and OpenSSL 3.6.4, using one thread and a 100 ms window per operation in each round. CV (coefficient of variation) shows how much the speed varied between rounds, as a percentage of the average. Numbers will differ on other machines, so compare the ratios rather than the exact values.

| Algorithm | PQ-safe | Sign/s | Verify/s | Sign ms | Verify ms | Sign CV | Verify CV | Public key | Signature | `X-SIGNATURE` header |
|---|:-:|--:|--:|--:|--:|--:|--:|--:|--:|--:|
| rsa-2048 | no | 1,802 | 57,456 | 0.555 | 0.017 | 7.3% | 12.6% | 294 B | 256 B | 344 B |
| rsa-3072 | no | 619 | 29,603 | 1.62 | 0.034 | 8.9% | 11.3% | 422 B | 384 B | 512 B |
| ecdsa-p256 | no | 46,167 | 17,439 | 0.022 | 0.057 | 6.7% | 7.9% | 91 B | 71 B | 96 B |
| ed25519 | no | 30,295 | 11,555 | 0.033 | 0.087 | 16.3% | 13.2% | 44 B | 64 B | 88 B |
| **ml-dsa-44** | yes | 2,565 | 12,977 | 0.390 | 0.077 | 7.9% | 5.6% | 1,334 B | 2,420 B | 3,228 B |
| **ml-dsa-65** | yes | 1,552 | 8,454 | 0.644 | 0.118 | 16.2% | 13.6% | 1,974 B | 3,309 B | 4,412 B |
| **ml-dsa-87** | yes | 1,362 | 5,390 | 0.734 | 0.186 | 7.4% | 9.5% | 2,614 B | 4,627 B | 6,172 B |
| slh-dsa-sha2-128s | yes | 4.97 | 4,890 | 201 | 0.205 | 5.1% | 6.6% | 50 B | 7,856 B | 10,476 B |
| slh-dsa-sha2-128f | yes | 104 | 1,703 | 9.65 | 0.587 | 12.0% | 8.8% | 50 B | 17,088 B | 22,784 B |
| slh-dsa-sha2-192s | yes | 2.63 | 3,062 | 381 | 0.327 | 7.0% | 7.9% | 66 B | 16,224 B | 21,632 B |
| hmac-sha512 (service) | yes | 424,546 | 414,242 | 0.0024 | 0.0024 | 10.2% | 10.8% | n/a | 64 B | 88 B |

ECDSA signatures vary in length by a byte or two because of their DER encoding.

Relative to RSA-2048 (median):

| Algorithm | Sign speed | Verify speed | Signature size |
|---|--:|--:|--:|
| ml-dsa-44 | 1.42× | 0.23× | 9.5× |
| ml-dsa-65 | 0.86× | 0.15× | 12.9× |
| ml-dsa-87 | 0.76× | 0.09× | 18.1× |
| slh-dsa-sha2-128s | 0.003× | 0.09× | 30.7× |
| slh-dsa-sha2-128f | 0.06× | 0.03× | 66.8× |

How stable the numbers are:
- **Stable between rounds.** For most operations, the middle 90% of rounds (P5 to P95) fall within about ±10% of the median, and the medians are within about 5% of the earlier single run of `bench.js`.
- **A few slow outliers.** Some rounds were much slower, for example ml-dsa-65's slowest verify round at 153 per second. These came from other programs running on the machine at the same time, which is why the table uses the median and not the mean.
- **RSA key generation varies the most** (CV 36–48%). This is expected, because finding random primes takes a different amount of time every run. It doesn't matter here, since a key is generated only once.

### What the results show

1. **ML-DSA signing is about as fast as RSA-2048.** `ml-dsa-65` signs at 0.86× the speed of RSA-2048, and `ml-dsa-44` is actually faster (1.42×). For the client, switching costs almost nothing.
2. **Verification is slower, but still very fast.** `ml-dsa-65` verifies about 6.8× slower than RSA-2048 (0.118 ms compared with 0.017 ms). That is still more than 8,000 verifications per second on one core, which is tiny next to the time a network round trip takes.
3. **Size is the real cost.** An `ml-dsa-65` signature is about 13× bigger than an RSA-2048 one, so the `X-SIGNATURE` header grows from 344 B to about 4.4 KB. Common default limits on header size:
   - nginx: 8 KB per header line (`large_client_header_buffers`)
   - Apache: 8,190 B per header line (`LimitRequestFieldSize`)
   - Node.js: 16 KB for all headers together (`--max-http-header-size`)
   - AWS ALB: 16 KB per header line

   ML-DSA-44 and ML-DSA-65 fit within these limits. ML-DSA-87 is close to the limit. **All SLH-DSA variants exceed the usual limits.**
4. **SLH-DSA doesn't suit signing every request.** The `128s` variant takes about 200 ms per signature, and `128f` signs faster but produces signatures of about 17 KB. SLH-DSA is a better fit for things that are signed rarely, such as firmware, software releases or root certificates.
5. **HMAC is the fastest option and is already quantum-safe.** It is about 7–9× faster than the fastest public-key operations (ECDSA signing and RSA verification), and about 270× faster than ML-DSA-65 signing.

**Recommendation:** use **ML-DSA-65** for the token signature, or **ML-DSA-44** if header size is tight. Keep **HMAC-SHA512** as it is for the service signature.

---

## Notes

- **Timestamp format:** `YYYY-MM-DDTHH:mm:ssZ`, for example `2026-12-23T15:05:00+07:00`. This is the same format as `moment().format(...)` in Postman.
- **Body:** the hash is taken from the minified body (`JSON.stringify(JSON.parse(body))`). Send the body to the server exactly as minified. `sign-service.js` prints it for you.
- **No JSON body:** `sign-service.js` needs a JSON body, just like the Postman original, which fails on an empty body because of `JSON.parse`.
- **Matching Postman:** pass the same `--timestamp` that Postman used. You should get exactly the same signature.
- **Secrets:** every `keys/*private*.pem` file is listed in `.gitignore`. The keys in `keys/` are for testing only. Never use them in production.
- **Postman:** Postman's sandbox (jsrsasign / CryptoJS) has no ML-DSA support. To try the PQC version from Postman, run `sign-pqc.js` locally and paste in the headers, or put a small local signing service in front of it.
