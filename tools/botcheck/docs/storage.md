# Bot check — storage

*(part of the [botcheck docs index](README.md))*

Botcheck reads two Mongo collections in the shared `site-of-tools` database:
its own **fingerprint corpus** and the **shared IP blocklist**, which it
consumes but doesn't own.

## Fingerprint corpus (`botcheck_fingerprints`)

On every `POST /check` the handler hashes the fingerprint's stable client
fields (`Signals.FingerprintHash()`: sha256 over UA, languages, platform,
cores, memory, screen, timezone, WebGL vendor/renderer, productSub, engine,
font count) and records `(hash, IP, ts)`. One collection feeds two rules:

- **Reuse** (`fingerprint_reuse`): distinct IPs that presented this hash. A
  scraping farm locks one fingerprint and rotates its proxy pool; one person
  roaming networks never reaches the floor in a month. Suppressed for
  verified good bots, whose fleets share one fingerprint by design.
- **Churn** (`ip_fingerprint_churn`, soft): distinct fingerprints one IP
  presented in a short window (`Corpus.DistinctHashesByIP`). Catches
  fingerprint randomisers. Soft because a corporate NAT legitimately shows
  many browsers. Raw request rate per IP is not counted: a human refreshing
  fast would trip it.

The corpus is minimal and self-pruning: a TTL index on `ts` expires every
sighting, and the hash is one-way (the raw fingerprint is never stored).
Disabled Mongo (empty `MONGODB_URI`) or a failed read leaves
`Signals.CorpusConsulted` false, so both rules show skipped and the score is
unchanged. MCP's `botcheck_score` never touches the corpus (a synthetic
payload mustn't train it). Both counts reach `Evaluate` as plain `Signals`
fields, so the scorer still needs no DB.

## Shared IP blocklist (`ip_blocklist`)

Backs `ip_blocklisted` and `ip_probed`. It is **shared**: any service, script
or workflow may write flagged IPs, any consumer may read. The repository is
`iptools.BlockList` in `tools/iptools/blocklist.go`, because botcheck already
reuses the iptools IP layer. The IP tool also reads it, keyed on the
looked-up IP.

**Schema** (the public contract for external writers, snake_case bson; see
`BlockEntry` in `tools/iptools/blocklist.go`):

| field | meaning |
|---|---|
| `ip` | the flagged address, canonical `netip` form |
| `source` | who flagged it: `ipsum`, `tor-exit`, `corpberry-honeypot`, `manual`, … |
| `reason` | optional free text |
| `count` | optional occurrence count (ipsum: how many feeds list it); 0 = the source has none |
| `meta` | source-specific extras |
| `created_at` | set once via `$setOnInsert`; external writers must do the same |
| `updated_at` | refreshed on every touch; drives the TTL |
| `expires_at` | optional own deletion date (probe list); feeds leave it unset |

**Indexes**: a TTL on `updated_at`, so an IP that falls off every feed decays
on its own; a TTL on `expires_at` (`expireAfterSeconds: 0`); a **unique
`(ip, source)`**, so each source keeps its own record and a feed sync never
clobbers a manual ban. `BlockList.Check(ip)` is an exact-IP match.

**Writers**:

- **ipsum** (`tools/iptools/ipsum.go`): daily download of the public-domain
  stamparm/ipsum aggregate, upserted with its occurrence count. The rule
  fires on ipsum only at the count floor (ipsum's own auto-ban
  recommendation).
- **Tor exits** (`tools/iptools/torexit.go`): daily Tor bulk exit list.
- **Probe list** (`corpberry-honeypot`): live, not a sync. The request log
  hands each secret-path probe to `BlockList.FlagProbe`; entries expire via
  `expires_at`. Scored separately as soft `ip_probed`, never as a ban.

Any source other than ipsum and the probe list counts as a deliberate ban and
fires `ip_blocklisted` regardless of count. Syncs share one staleness guard
(`BlockList.ShouldSync`) whose threshold is the interval minus an hour of
slack, since the completion write lands slightly after the tick. A failed
download aborts the sync, so an outage never parses as an empty feed.

Nil-safety matches the corpus: disabled Mongo → nil `BlockList` → empty
`Check` → silent rule.
