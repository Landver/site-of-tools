# IP tools (`ip.corpberry.com`)

- **IP lookup** (`/`): geolocation, ASN, proxy/VPN, threat feeds, RPKI,
  PeeringDB, bogon/DROP and Shodan open ports for any IP. A bare visit looks up
  the visitor's own connection.
- **Subnet calculator** (`/cidr`): pure CIDR math.
- **Lookup history** (`/history`): this browser's past lookups.
- **Probes** (`/probes`): addresses that probed this site for secret files.

[`botcheck`](../../botcheck/docs/README.md) reuses this tool's server-side IP
layer.

## Routes

`Register` in `handler.go` and `RegisterProbes` in `probes.go`;
`SitemapPages` lists the indexable ones. Every view is content-negotiated per
[ARCHITECTURE §4](../../../docs/ARCHITECTURE.md#4-request-layering-the-core-pattern--read-this):
browsers get HTML, htmx a result fragment, everyone else JSON.

## Decisions

- **Query params only** (`/?ip=…`, `/cidr?cidr=…`); no `/:ip` route. The
  lookup form swaps `#result` via htmx; the subnet calculator is a plain GET
  form, since it is stateless.
- **IP2Location BINs open once at startup and are shared.** `*DB` reads via
  positional `ReadAt`, so it is goroutine-safe and a 1.7 GB PX12 file costs
  almost no RAM. Use `OpenDB`, never the deprecated package-level `Open`. The
  v4 BIN answers v4 only, the v6 BIN answers both, so `Lookup` routes by
  family. LITE's `"-"` placeholder becomes `""`.
- **Missing data is non-fatal.** Without BINs, `OpenService` returns
  `ErrUnavailable` and the page says so. PX12 is optional
  (`IP2PROXY_PX12`); a failed proxy lookup omits the section. `ip2proxy-go`
  must be v4: v3 panics on PX12.
- **Handlers depend on the `Looker` interface**, so tests inject a fake and
  need no BINs.
- **Feeds live in Mongo `ip_blocklist`** (IPsum and Tor exits daily, honeypot
  probes); RPKI ROAs, PeeringDB and bogon/Spamhaus DROP are synced into memory.
  A nil `Checker` (Mongo off) drops the blocklist row.
- **Shodan InternetDB is not a scanner.** It is a ~weekly snapshot, shown as
  "last seen by Shodan". Keyless, called live per request on public addresses
  under the request's ctx, and never stored: Shodan's terms forbid caching or
  redistribution. Three states: `Result.Shodan == nil` is "not checked" (card
  omitted, never implies clean), `Found == false` is "no record" (404),
  `Found == true` shows ports, hostnames, CPEs, tags and version-inferred CVEs.
  Blank `SHODAN_INTERNETDB_URL` disables it. The root main.go gives the Shodan-wrapped
  service (`WithShodan`) to ip, botcheck and MCP, and the plain one to DNS and
  `/probes`, whose per-record lookups must not drain the shared budget.
- **Connection inspector** shows the resolved IP and how it was derived
  (Cloudflare, X-Forwarded-For, direct), scheme, host, User-Agent and language.
  TLS and HTTP version are omitted (terminated upstream); `Cookie` and
  `Authorization` are never read.
- **The IPv6 check is client-side** by nature: only the browser can prove a
  working IPv6 path. It has no JSON form.
- **History stays in the browser** (`localStorage` `ip_history`, newest 50,
  written by the result card). The server stores no lookups, so `/history` has
  no JSON, no rate limit, and is left out of the sitemap. The platform request
  log is separate and cross-cutting.
- **Probes.** A 404 on a dotfile or `.php` path (`platform.IsProbe`) reaches
  `BlockList.FlagProbe` via the request log writer, with `expires_at` 30 days
  after the latest probe (TTL index). Prod only, because dev shares prod's
  database. Listed addresses are never blocked, since a shared NAT carries real
  visitors; botcheck reads them as the soft `ip_probed` rule.
- **Limits** live in `Limits`, shared with the `ip_*` MCP tools so both spend
  one budget, on top of the site-wide `platform.ClientLimit`.
- **Attribution is required.** IP2Location LITE's license mandates visible
  credit; the footer shows it when the handler sets `.Attribution`, so the
  apex, which doesn't use the data, omits it. One credit covers IP2Proxy LITE.
  Shodan's text credit is gated on `.ShodanAttribution`, set only when a lookup
  consulted InternetDB, so botcheck never shows it.

## Testing

`make test`. BIN-backed tests skip unless `IP2LOCATION_*` point at real BINs
(`make assets` downloads them via `download-assets.sh`); live blocklist tests
skip unless `MONGODB_TEST_URI` is set. REST goldens: `UPDATE_GOLDEN=1`.

## Open items

- Friendly labels for proxy-type codes (VPN/TOR/DCH/PUB/WEB/SES/RES).
- Map view of lat/lon; bulk lookup; ASN → prefix listing; range → minimal
  CIDRs.
- A live port scanner is shelved: a browser can only probe its own loopback,
  and scanning from the server risks the host's AUP. The Shodan card covers
  "what is open on this IP".
- More threat feeds without API keys: AbuseIPDB blacklist, FireHOL level
  1 and 2, and datacenter/VPN egress CIDRs by hosting ASN.
