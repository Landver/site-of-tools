# DNS Tools (`dns.corpberry.com`)

A suite of DNS pages on one subdomain, switched by sub-nav. Lookup is one page
of it, as "IP lookup" is one page of [`iptools`](../../iptools/docs/README.md).
Email checks (SPF, DMARC, DKIM, MTA-STS, BIMI, DNSBL) live in
[`mailtools`](../../mailtools/docs/README.md).

- **Lookup** (`/`): every common record type for a name, queried in parallel
  against one resolver from a fixed allowlist. An IP becomes a PTR lookup, and
  the page says so. A/AAAA answers carry ASN and country from `iptools`'
  in-process handles. Adds EDE, NSID, `dig` snippets, a BIND zone export and a
  dangling-CNAME takeover scan.
- **Consistency** (`/consistency`): asks each of the zone's own nameservers
  directly with recursion off, compares them with the public resolvers, reads
  each SOA serial, and audits the delegation (redundancy, network diversity,
  open recursion, TCP/53, registry vs zone NS). The steering card asks the same
  question once per fixed public /24 sent as an EDNS client subnet (RFC 7871).
- **Trace** (`/trace`): walks from a root server one zone cut at a time, so a
  broken delegation is named at the hop that broke. Checks the DNSSEC chain of
  trust itself, anchored at the IANA root anchors.
- **Domain** (`/domain`): registration via RDAP and subdomains from
  Certificate Transparency (crt.sh). Sends no packet to the domain.

## Routes

`Register` and `SitemapPages` in `handler.go`. Every route serves HTML to a
browser, a fragment to htmx and JSON to anything else. A bare hit with no
`?name=` is the empty form to a browser and `400` to JSON. A route whose
upstream is switched off answers `503`: nothing failed, the feature is off.

`?name=` accepts what people paste (`NormalizeName`): a URL, an email address,
`host:port`, a trailing dot, a Unicode name (sent as punycode label by label).
An htmx request whose name was cleaned gets `HX-Push-Url` with the clean URL.
An IP on any route but `/` is `ErrNeedDomain`.

## Decisions

- **Every type at once, never `ANY`.** RFC 8482 lets a resolver answer ANY
  with a stub, so ANY lies. `?type=` is checked against this package's `Types`
  list, so `ANY` and `AXFR` are `400` everywhere.
- **Three different failures, three sentences.** NODATA, NXDOMAIN and SERVFAIL
  are different claims. A SERVFAIL or timeout goes to `failed`, never
  `missing`. NXDOMAIN speaks for the name only when most of the fan-out
  answered.
- **Records print under their real owner.** A CNAME'd name's answer holds the
  target's records; labelling them with the typed name invents a zone.
- **TTL as duration and raw seconds**, counting down on a cached answer: a TTL
  that never moves is wrong on a tool for watching changes land.
- **Query in the URL.** GET forms, so every result is shareable.
- **TCP retry on a truncated answer**, on lookups and direct probes. Without
  it, a large TXT set looks like "your nameservers disagree".
- **`/consistency` names a cause only when it can.** The SOA serial separates
  rotation (same serial, different records) from a stalled rollout. Serials
  are compared per DNS provider, since independent providers keep independent
  serials.
- **Steering is read off the ECS scope prefix, not the answers.** A zone
  rotating a pool per query looks like geo-steering. The resolver is pinned
  (`ecsResolverKey`) because Cloudflare never forwards ECS. The visitor's own
  address is never sent. Types that are never steered (`ecsSteerableTypes`)
  get no card, not a "not steered" line.
- **`/trace` validates instead of quoting the AD bit.** DS and DNSKEY are
  fetched and checked here with `miekg`'s primitives. Both live root KSKs are
  in `traceRootAnchors`, so a key rollover does not turn the internet bogus.
- **A transport failure is never a verdict.** "bogus" needs evidence against
  the zone: a whole NOERROR with no DNSKEY under a DS, a digest that does not
  match, a signature that fails. No answer, TC=1 after the TCP retry,
  SERVFAIL, REFUSED or NOTAUTH is `indeterminate`. The root's DNSKEY set
  exceeds 512 bytes, so a blocked TCP retry is routine. `query()` in
  `trace.go` holds this rule in one place.
- **Unchecked is not unsigned.** Below an `indeterminate` link every zone is
  `indeterminate` too, and the walk verdict ranks unchecked above unsigned. A
  wrong "unsigned" is worse than a wrong "broken" because nobody notices it.
- **`/domain` separates "no record" from "lookup failed".** An RDAP 404 is the
  registry saying no such object (RFC 7480 §5.3). A subdomain is looked up as
  its registrable domain (Public Suffix List). A name with nameservers is never
  called unregistered, since some TLDs (.de) run no RDAP.
- **Own subdomain, not a tab in `iptools`.** The suite is too big for another
  tool's nav.
- **No lookup history.** A row would be domain + requester IP: a "who looked up
  what" record nobody asked for.
- **No Turnstile or challenge gate.** It adds third-party JS and friction to
  every visit; the expensive paths are already bounded below.
- **`miekg/dns` v1, not v2.** v2 needs a newer Go than the pin and is pre-1.0.
  v1 is maintenance-only. Revisit when the Go pin moves.
- **No DoQ.** `miekg/dns` has no QUIC; the one Go library that does brings
  heavy dependencies.

## Abuse controls

One click is many upstream queries, and `/trace` sends packets to root and TLD
servers, so:

- **Resolver allowlist**, no free-form `@server`.
- **Type allowlist** (above): no `ANY` or `AXFR` amplification aimed at
  nameservers the caller picks.
- **`validDomain`** after `NormalizeName` on every route. It also bounds the
  zone walk and the number of cuts `/trace` can follow.
- **Public-only egress.** A hostile delegation can name any address, so no
  nameserver gets a packet until `nsRoutable` (`spread.go`) passes it through
  the `platform.EgressGuard` that `main.go` hands `WithEgressGuard`. RDAP and
  crt.sh clients dial through a guard and refuse redirects.
- **Rate limits and in-flight caps** in `Limits`, shared with the `dns_*` MCP
  tools. A full cap answers `503` at once. rdap.org and crt.sh each get a
  process-wide limit; past it, that half of `/domain` says busy. A bare page
  asks no upstream and is not counted.
- **Answer cache** (`cache.go`) plus single-flight (`Service.inflight` in
  `dns.go`). In-process on purpose: a cache that outlives a deploy would make
  "is my change live yet" stale, the question this tool exists to answer.
  `CTCache` holds crt.sh results so crt.sh does not rate-limit us.
- **Per-request query budgets** (constants in `dns.go`, `spread.go`, `ecs.go`,
  `trace.go`). `/trace` has a query budget rather than a sum of caps, plus a
  separate wall-clock timeout, because a walk of timeouts would otherwise hold
  a goroutine for minutes.

## Testing

`make test`. Black-box tests in `tests/`; white-box `*_test.go` beside the code
where the subject is unexported. `testserver_test.go` runs a local `miekg/dns`
server and a test-only resolver seam that lets `127.0.0.1` past the allowlist.
`trace_test.go` signs its own zones, so the validator is tested against keys
the test made.

Live tests call `requireEgress(t)` and skip when UDP/53 is blocked.
`TestTraceStillProvesASignedNameSecure` exists to fail when every other live
test would skip: a verifier that answers "could not tell" to everything passes
all the skips.

Goldens in `tests/testdata/`: `UPDATE_GOLDEN=1` rewrites them.

Production egress (UDP/53, TCP/53, direct to a root server) is open, so no DoH
fallback exists. Re-check only if the tool moves host:

```
dig +timeout=5 @1.1.1.1 example.com A
dig +tcp +timeout=5 @1.1.1.1 example.com A
dig +timeout=5 +norecurse @198.41.0.4 . NS
curl -sS -o /dev/null -w '%{http_code}\n' https://rdap.org/domain/example.com
curl -sS -o /dev/null -w '%{http_code}\n' 'https://crt.sh/?q=%25.example.com&output=json'
```

## Open items

- **Geographic propagation grid.** Needs real vantage points (Globalping or
  similar). One box calling a result "% propagated" is the false verdict
  `/consistency` exists to avoid. The steering card is not a substitute.
- **Denial-of-existence proofs.** `/trace` reads no NSEC or NSEC3, so every
  claim about an absence is the server's word: a parent with no DS is reported
  unsigned on that basis, and a walk ending in NXDOMAIN or NODATA is
  indeterminate. `/` still reports the resolver's DNSSEC view, and `/domain`
  only relays whether the registry says a DS exists.
- **Resolver-identity beacon.** Open owner question, verbatim:
  "Is the owner willing to open a beacon subzone outside the Cloudflare
  proxy for Tier 2's resolver-identity feature? This is the one item in
  the whole proposal that changes the deployment topology described in
  ARCHITECTURE §2 ("Cloudflare is the ONLY thing in front"). It's also a
  (small) new attack surface — an authoritative nameserver answering the
  open internet, even scoped to one zone with no recursion. Worth doing only
  if resolver-identity is a feature the owner actually wants; otherwise skip
  Tier 2's headline item entirely and the rest of Tier 2 stands on its own."
- **Server-side DNSSEC chain validation.** `ValidateDNSSEC` (DNSKEY/DS
  checks, algorithm names) was written but never wired to a route, and was
  deleted. Restore tools/dnstools/dnssec.go from commit `7a85e92` if needed.
