# Bot check (`botcheck.corpberry.com`)

Scores how human the visitor's browser looks. Fuses **client signals** (a
vendored JS collector) with **server-observed signals** (HTTP headers, IP
reputation) and cross-checks them: disagreement gives automation away. Output:
a 0–100 score, a verdict band (`human` / `suspicious` / `bot`, or `good-bot`
for a verified crawler or AI agent) and a per-signal breakdown.

**Thesis:** every client signal is spoofable, so detection power lives in the
server checking what the browser *claims* against what the connection
*shows*. The IP layer is reused from [iptools](../../iptools/docs/README.md).

Naming: the tool is **Bot check** / `botcheck`. "Bot-or-not" was only the
competitor-research folder, now deleted (git history keeps it).

Routes: see `Register` and `SitemapPages` in `handler.go`.

## Docs

| File | Covers |
|---|---|
| [architecture.md](architecture.md) | Layering, request flow, content negotiation, Client-Hints opt-in |
| [signals-server.md](signals-server.md) | Server-observed signals and what we can't see (TLS/TCP) |
| [signals-client.md](signals-client.md) | What the collector gathers, by technique |
| [scoring-model.md](scoring-model.md) | Tiers, soft cluster, good-bot override |
| [storage.md](storage.md) | Fingerprint corpus and the shared IP blocklist |
| [collector-provenance.md](collector-provenance.md) | OSS projects the collector borrows technique from |
| [testing/README.md](testing/README.md) | Go test suite and the real-automation harness |
| [testing/checks/README.md](testing/checks/README.md) | Per-rule test evidence |
| [backlog.md](backlog.md) | Open items |

## Non-goals and closed decisions

- **Not an inline WAF.** It blocks nothing, sets no verdict cookie, protects
  no endpoint; it scores the person looking at the page. So no enforcement
  mode, CAPTCHA/proof-of-work challenge, signed verdict token or collector
  obfuscation: the collector stays readable on purpose.
- **No ML, no behavioral scoring.** The scorer is deterministic so every
  deduction is explainable.
- **Network-layer fingerprints are a dead end** (TLS JA3/JA4, HTTP/2 frames,
  header order, TCP SYN, and any cross-layer OS rule built on them).
  Cloudflare's proxied mode opens a separate connection to origin at every
  layer, so origin only ever sees Cloudflare's own handshake. Cloudflare's
  edge JA3/JA4 headers need Enterprise Bot Management. Turning the proxy off
  breaks the `CF-Connecting-IP` trust model and exposes the shared origin IP.
- **Fingerprint rarity is not scored.** Almost every visitor is new, so a
  first-time human and a bespoke bot are equally "rare"; real per-attribute
  rarity would mean storing per-attribute fingerprint detail per visitor.
- **A disciplined custom automation client** (normal UA, consistent
  webdriver, no framework markers) evades nearly every client check. Accepted
  as the limit of a client-fingerprint, no-ML detector; don't add another
  single clever trap without reading [testing/README.md](testing/README.md).
- **Skipped:** DevTools-open detection (catches curious humans, not
  automation), DNS/IPv6-leak tests and server-side port scans (heavy infra,
  abuse-adjacent), VM detection (overlaps `software_renderer`), evercookie
  tests (privacy, not bots), mobile-SDK and cross-customer threat signals
  (not applicable to a web page).
