# Speed test (`speed.corpberry.com`)

Browser speed test: download, upload, idle and loaded latency, jitter, a bufferbloat
grade and Cloudflare's AIM verdicts (streaming, gaming, video calls).

## How it works

- **Client:** [`shared/static/js/cf-speedtest.js`](../../../shared/static/js/cf-speedtest.js)
  is `@cloudflare/speedtest` v1.17.0 (MIT), vendored as one file; its header holds
  the sha256 and licence. To bump: fetch `dist/speedtest.js` from jsdelivr, drop the
  `sourceMappingURL` line, update the header. [`speedtest.js`](../../../shared/static/js/speedtest.js)
  drives it from Alpine: the measurement sequence (capped at `MaxDown`/`MaxUp`), the
  result card, and `logAimApiUrl: null` so nothing is posted to Cloudflare.
- **Server:** `GET /__down?bytes=N` streams N bytes cycled from one random MiB
  (incompressible); `POST /__up` discards the body. No `Server-Timing`: the engine
  would subtract it from the transfer time.
- **Method:** each transfer is one request; bandwidth = 90th percentile of per-request
  throughput, latency = median of `bytes=0` requests, loaded latency = probes every
  400 ms during transfers. Packet loss is off (it needs a TURN server).

## What it measures, honestly

Browser → nearest Cloudflare edge → our one Hetzner origin over a single HTTP/2
connection. Under ~200 Mbps the numbers track speed.cloudflare.com and fast.com; above
~300 Mbps the Cloudflare-to-origin path is the limit, and the page says "at least".
Latency, bufferbloat and jitter are the dependable part.

## Limits (`limits.go`, all in memory)

| Limit | Value | Why |
|---|---|---|
| `Transfer` limiter | 10/s, burst 100 per client | a test is ~100 requests, mostly pings |
| `Busy` cap | 3 transfers in flight, 1 per client | the 1 Gbit uplink is shared with every site |
| `Budget` | `SPEEDTEST_DAILY_GB` (150) per UTC day, charged up front | Cloudflare CDN terms on large files; 0 = off |
| `sameOrigin` | `Sec-Fetch-Site` cross-site / same-site → 403 | no hotlinking our bandwidth; curl allowed |
| per request | 50 MB down, 30 MB up, 30 s deadline | under Cloudflare's 100 MB body cap and 100 s 524 |
