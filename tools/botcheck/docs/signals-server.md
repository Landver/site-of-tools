# Bot check — server-observed signals

*(part of the [botcheck docs index](README.md))* — client half in
[signals-client.md](signals-client.md).

Server signals can't be forged by the client; client signals can. The
scorer's job is to make the two disagree and weight the disagreement.

| Signal | Source | Used for |
|---|---|---|
| IP type (datacenter / VPN / proxy / Tor) | `iptools.Service.Lookup` (IP2Proxy PX12) | `datacenter_ip`, `proxy_ip`. `UsageType`/`Threat` are not read |
| IP timezone | `iptools.Service.Lookup` (IP2Location) | `tz_mismatch`. Country is not copied, so no IP-country check |
| IP abuse reputation | shared `ip_blocklist` collection | `ip_blocklisted`, `ip_probed` ([storage.md](storage.md)) |
| `User-Agent` header | request | vs JS `navigator.userAgent`; parsed for `HeadlessChrome`, `python-requests`, `curl`, empty UA |
| `Sec-CH-UA`, `Sec-CH-UA-Platform` | request | vs JS `userAgentData`; spoofers forget to keep them in sync. `Sec-CH-UA-Mobile` is not read |
| `Accept-Language` | request | vs `navigator.languages`; empty header is a separate soft tell |
| Header presence | request | missing `Accept-Encoding` / `Accept-Language`, wrong `Accept`, missing `Sec-Fetch-*` on a browser UA. A fully absent `Accept`, or a Chrome UA with no `Sec-CH-UA`, is not scored |
| Fingerprint corpus | Mongo `botcheck_fingerprints` | `fingerprint_reuse`, `ip_fingerprint_churn` ([storage.md](storage.md)) |
| Connection metadata | `platform.Conn(c)` | "your request" card, IP lookup |

We **cannot** read header order or casing, TLS JA3/JA4, HTTP/2 frames or the
TCP SYN: Cloudflare and nginx terminate the visitor's connection and open a
new one to origin. See the non-goals in [README.md](README.md).
