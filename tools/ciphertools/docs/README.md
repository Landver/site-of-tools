# Cipher Tools (`cipher.corpberry.com`)

JWT, hashes, HMAC, password hashing, encryption, keys, certificates, TOTP,
random values, byte encodings, identify-this-string, PKCE and DPoP: one
subdomain, switched by sub-nav.

## Routes

`pages` in `handler.go` is the sub-nav and the GET page shells; each op's
`register(Op{...})` call sets its POST path. `Register` wires both, plus the
engine route; `SitemapPages` lists the indexable pages. Every POST answers JSON,
or the whole page when the browser has JavaScript off.

## Decisions

**The crypto runs in the visitor's browser** (owner's call). Every tool in this
category that people trust runs locally and says so; a JWT or HMAC secret is a
credential. The package is compiled to wasm (`make wasm`) and runs in a Web
Worker (`cipher-worker.js`), so pasted input never leaves the tab.

- **One source of truth.** `Ops` (`op.go`) is the whole feature: a form in, a
  result struct out. The server handler and `tools/ciphertools/wasm/main.go` are thin wrappers,
  and both render the same `templates/` fragments, so the browser can't render
  differently from a test.
- **A worker, not the main thread.** bcrypt, Argon2 and RSA-4096 take seconds
  and `syscall/js` calls are synchronous.
- **No silent fallback.** If the engine fails to load, the page says so and
  sends nothing. With JavaScript off, a `<noscript>` note says submitting will
  send the input to the server.
- **The JSON API stays.** `curl` callers chose the server. Secrets go in the
  POST body only; the request log keeps the URI, never the body.
- **Live as you type** on cheap pages; expensive ones (password hashing, key
  generation) wait for a click and are `Heavy` (stricter rate limit).
- **Only `handler.go` is `//go:build !js`**, so the wasm binary never links
  Echo, Mongo or `platform/`.
- **Engine serving.** `handler.go` gzips the engine once (keyed on size and
  mtime) and the shared gzip middleware skips that path: per-request
  compression cost ~0.25 s CPU. Hashed URLs are `immutable` for a year, with
  their own per-IP limit. Cloudflare doesn't cache `.wasm` by extension; a
  Cache Rule on `cipher.corpberry.com` `/static/` makes it eligible.
- `wasm_exec.js` is copied from the Go that built `cipher.wasm`, never
  committed: the two must match.

### Correctness traps (each has a test)

- **Text vs bytes.** Input encoding is explicit (UTF-8 default). Byte counts
  shown; a trailing `\n` or `\r\n` is called out. No silent Unicode
  normalisation or trimming of data; trimming a pasted token is fine.
- Bytes that aren't valid UTF-8 show as hex. base64/hex errors name the offset.
- Checksum compare normalises case and whitespace; MACs compare in constant
  time. Randomness is `crypto/rand` only, mapped by rejection sampling.
- **JWT.** base64url without padding both ways. Decode is not verify: "not
  checked" is as loud as "invalid", never green without a key. `alg: none` in
  any case never verifies and is never signed. The key type picks the allowed
  algorithms (an RSA PEM offered as an HS256 secret is refused). HMAC secret
  encoding is explicit or detected, and the verifier names the reading that
  matched. Verify runs over the original segments, never re-serialised JSON.
  ECDSA signatures are raw `r ‖ s`, not DER; ES512 is P-521; PS\* salt =
  hash length. `exp`/`nbf`/`iat` may be floats, strings or missing: display,
  don't crash, state the leeway. `aud` is a string or array. Five segments =
  JWE, detected. Unknown `crit` rejects the token.
- **Hash/HMAC.** Keccak-256 ≠ SHA3-256 (Ethereum uses Keccak). Long HMAC keys
  are pre-hashed per RFC 2104. An empty key is valid, with a warning.
- **Passwords.** bcrypt refuses more than 72 bytes, said plainly, not a 500.
  `$2a$`/`$2b$`/`$2y$` verify alike. Parameters live in the output string and
  verify reads them back. Every cost is capped, on verify too, because the
  pasted string sets them and they are the cheapest way to burn server CPU.
- **Encrypt.** Keys are exactly 16/24/32 bytes, never padded or truncated.
  GCM nonce random by default, a supplied one warns of reuse. CBC: random IV,
  PKCS#7, flagged unauthenticated; padding errors read "wrong key or corrupted
  data". Layout is `nonce ‖ ciphertext ‖ tag` (AEAD), `iv ‖ ciphertext` (CBC).
- **Keys/certs.** Every PEM flavour accepted and named; encrypted PEM refused
  clearly. Private → public JWK drops all private members. JWK integers strip
  leading zeros, EC coordinates stay fixed-length. Fingerprints hash DER, not
  PEM. SANs first (browsers ignore CN). Several blocks = a chain, order and
  each link checked.
- **TOTP.** Secrets normalised (case, spaces, dashes, padding). Google
  Authenticator ignores non-SHA-1 and non-6-digit settings; the page says so.
- **Identify.** Ranked candidates with hashcat modes, never one verdict.
- **DPoP.** `typ: dpop+jwt`, embedded `jwk` matches the signer, `htm`/`htu`
  match, `ath` = base64url SHA-256 of the access token, `iat` freshness.
- **PKCE.** Verifier charset `[A-Za-z0-9-._~]`, 43–128 chars, S256 unpadded,
  constant-time verify.

### Cut on purpose

Passphrase encryption (CryptoJS/`Salted__`: an MD5 KDF interop trap), JWE
encrypt/decrypt, JWKS by URL (needs egress; pasting covers it), PASETO,
`otpauth://` QR codes (new module for one image), BLAKE3/xxHash/RIPEMD-160,
Base58/85, password strength meters (honest needs zxcvbn), UUID v1/v3/v5 and
ULID, PKI management, classical ciphers. ECB, RC4 and DES/3DES are never
offered, even with a warning.

## Adding a page

1. A domain file registering its op(s) in `init()` via `register(Op{...})`:
   pure Go only, since it also compiles to wasm.
2. A template: the page shell (`cipher/<page>`, between `cipher/engine-open`
   and `cipher/engine-close`) and result fragments. Fragments read `.Result`
   only; the shell also reads `.Form`, `.Op`, `.Error`.
3. A `pages` entry in `handler.go`; its `Label` and `Tip` make the sub-nav link.
4. Tests in `tests/`; `render_test.go` checks the new op's fragment exists.

## Testing

`make test`. Also `GOOS=js GOARCH=wasm go vet ./tools/ciphertools
./tools/ciphertools/wasm`. `worker_test.go` runs `cipher-worker.js` under
macOS's `jsc` and skips elsewhere. Goldens: `UPDATE_GOLDEN=1`. `make dev`
rebuilds the engine on every Go change.

## Open items

- HKDF: cheap, but nobody asked. First in line for a v2.
- A new subdomain needs a Cloudflare DNS record and an nginx `server {}` block
  ([DEPLOYMENT](../../../docs/DEPLOYMENT.md)); both are manual.
