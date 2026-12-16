# Link Tools (`link.corpberry.com`)

URL tools on one subdomain, switched by sub-nav. Named "Link Tools", not "URL
Shortener": the flagship page takes a URL apart and shortens nothing.

- **Inspect**: a URL taken apart. Scheme, host (IDN both ways), port, path
  segments, and the query as an ordered key/value table: percent-decoded,
  repeated keys kept, delimited lists split with the delimiter named, nested
  encodings unwrapped. Values are editable and the URL rebuilds.
- **Clean**: strips tracking parameters against a curated rule table, unwraps
  SafeLinks/urldefense-style wrappers, and names every parameter removed and
  the rule that removed it. The rule table has its own page.
- **Headers**: caching (RFC 9111, browser vs CDN TTL), security headers and
  cookie audit, from a live probe or pasted headers.
- **Trace**: follows a redirect chain hop by hop without a browser.
- **Diff**, **cURL** (URL to curl and back), **Extract** (links out of pasted
  text), **UTM** builder, **Encode** playground, **Encoding** reference.
- **Short**: key-gated aliases served at `/s/<code>`.
- A browser extension that adds Copy Short Link and Copy Clean Link to the
  right-click menu: `tools/linktools/extension/README.md`.

## Routes

`Register` and `SitemapPages` in `handler.go`. Every page serves HTML to a
browser, a fragment to htmx and JSON to anything else, from one URL. A bare hit
is the empty form to a browser and `400` to JSON. A dependency switched off
(no tracer, no store, no key) answers `503`. `/s/:code` is the one route that
is never negotiated: it redirects every caller, JSON clients included.

## Decisions and reasons

**Parsing**

- The query is split by hand, never `url.ParseQuery`: that loses order and
  drops every pair with a bad escape. `+` gets both readings, since parsers
  disagree on it silently.
- Dot segments go through `removeDotSegments` in `url.go`, not `path.Clean`,
  which drops a trailing slash and turns `/a%2Fb/c` into three segments.
- The decode ladder in `decode.go` is depth- and size-capped and stops with a
  note, never a silent truncation: base64 of base64 is trivial to build.
- No inspection history. A pasted URL may carry a session token.

**Clean rules** (`rules.go`)

- Hand-written, not ClearURLs: its catalog is LGPL-3.0, misses the main click
  IDs, and its redirection rules change hosts and paths.
- A rule only deletes query parameters, never scheme, host, port or path, so a
  URL validated before cleaning stays valid after.
- Ambiguous names (`ref`, `s`, `t`) ship host-scoped or not at all. Affiliate
  rules are off unless asked. A never-strip list (OAuth `code`, `state`,
  `redirect_uri`, `q`, ...) is checked before any rule.
- `/clean/rules` is content-negotiated, not a `.json` route. The extension
  caches it keyed on `RulesVersion`.

**Outbound fetches (Trace, Headers probe)**: SSRF is the risk.

- All dials go through `EgressGuard` in `platform/netgate.go`. It runs in
  `Dialer.Control` on the address the kernel is about to connect to, so DNS
  rebinding has no window.
- Ports 80 and 443 only, no dev-port escape: a public but source-IP-allowlisted
  host (the Mongo server) would otherwise be reachable from the one IP it trusts,
  and abuse complaints land on this box's hosting account.
- Own vhosts, the Mongo host and configured addresses are denied. Otherwise
  `/trace?u=https://link.corpberry.com/trace?u=...` recurses past Cloudflare.
- `Proxy: nil`: a `HTTP_PROXY` in the env would make the gate judge the proxy,
  not the target. Keep-alives and HTTP/2 off: a reused connection makes no dial,
  so the gate would not run. The policy is also enforced per hop above the
  transport.
- Redirects are walked by hand, one gated dial per hop, capped in hops, time
  and header bytes. Headers are rebuilt per hop from an allowlist: no `Referer`
  (it would leak the pasted URL), no `Authorization` across hosts, no cookie
  jar. TLS is always verified; a failure is a finding.
- An https to http downgrade, a `Refresh` header, a meta refresh and a JS
  redirect are each named, never reported as the end of the chain.
- Trace results are not stored: a traced-URL corpus records what people are
  suspicious of.

**Short links** (`short.go`, `store.go`, `resolvecache.go`): an open shortener
becomes a phishing relay, and blocklists ban the whole domain, not the path.

- Creating, listing and revoking need `LINK_API_KEY`. Empty key means those are
  off (`503`), never open. No public creation, with or without a CAPTCHA. Keys
  are compared as SHA-256 digests so the length does not leak.
- The console list is key-gated and loads by htmx so the key rides a header,
  never a query string. A public list would hand over every alias and turn hit
  counts into a read-receipt oracle.
- Codes: 7 base58 characters from `crypto/rand`. Not sequential (enumerable),
  not a hash of the target (an oracle for "was this URL shortened"). Collisions
  retry on the unique index; never check-then-insert.
- Custom slugs: lowercase regex, checked before any Mongo filter (operator
  injection), not reserved, not shaped like a generated code. Taken is `409`,
  never a silent suffix.
- `/s/` prefix: page names and aliases can never collide.
- Targets must be http(s), checked at create and again at resolve. IP literals
  that are not publicly routable, `localhost` and ports other than 80/443 are
  refused at create: the victim's own browser would otherwise hit their router.
  Hostnames are not resolved.
- With `clean`, the cleaned target is re-validated, since unwrapping can change
  the host. The pre-clean URL is stored as `Original`.
- Expiry and revocation are checked in code at resolve. The TTL index is
  garbage collection on a ten-year horizon, never the enforcement point. Links
  are soft-revoked and codes never reissued: a freed slug re-registered
  elsewhere silently changes where old copies go.
- `302`, not `301` (browsers cache 301 for good), with `no-store`, `noindex`
  (crawlers would tie the domain to targets) and `no-referrer`, all set before
  `c.Redirect`, which writes the status in the same call.
- One `404` for expired, revoked and unknown: anything else is an existence
  oracle over guessable slugs.
- `/s/:code` is public, so it is bounded: a per-IP limit (random codes miss the
  cache), a negative-caching resolve cache, batched hit writes, and a global
  breaker that answers `503` before Mongo slows the other subdomains.
- `created_ip` is for abuse handling only; it is not in the JSON or the page.

**Rate limits**: `NewLimits` in `handler.go`. Pure routes are generous, routes
that dial out or touch the short-link store are strict, except a `/short`
request carrying the owner's key, which is never limited. Limits key IPv6 on the
/64 (`RateLimitKey`), since one client holds 2^64 addresses.

**Privacy of input**: URLs are parsed, not fetched, but they still pass through
logs. `platform/redact.go` strips the user-input query values from the request
log, stdout and Mongo alike. Input that may carry credentials (pasted curl,
Extract's text) is POSTed; URL-shaped input stays GET so results are shareable.

**Rendering hostile URLs**: input is rendered as text, never into an `href`
unless the scheme passed the allowlist; links get `noopener noreferrer
nofollow`. A password in userinfo is never echoed (`HasPass` is a bool).
Differing Unicode and punycode hosts, and mixed-script labels, are shown both
ways and flagged.

**Page conventions**

- The answer leads, with a Copy button; explainers go below the result. Every
  form offers sample chips.
- Parsing pages are live (`input delay:300ms`, `hx-replace-url`). Trace waits
  for its button: it dials out.
- Wrong-tool input (a curl command or text with links where one URL goes) gets
  a `400` and a POST button to the right page (`WrongTool` in `url.go`). It
  must never refuse a real URL.
- A non-result never looks like a result: no green card for nothing to do.
- JSON errors are the Go string; pages get it as a sentence.
- Results announce one line through a status region. Colour tokens in
  `shared/static/css/input.css` meet WCAG AA as text in both themes.

**Extension** (`tools/linktools/extension/`)

- Vanilla MV3, no build step (no Node in this repo). Load-unpacked, not
  published: shortening needs the operator's API key, so a store listing's
  main feature would not work for anyone who installed it.
- Cleaning runs locally against the cached rule table; only shortening calls
  the server, and only with the link the user right-clicked. It never reads
  pages and has no `tabs`, `scripting` or `<all_urls>`.
- The key sits in `chrome.storage.sync`, unencrypted and synced across the
  user's signed-in browsers. The privacy page
  (`tools/linktools/templates/privacy.html`) says so.

## How to test

`make test`. Pure features are table-driven black-box tests in `tests/`, with
goldens in `tests/testdata/` (`UPDATE_GOLDEN=1` rewrites them). `trace_test.go`
sits beside the code because it needs the unexported loopback seam; it also
asserts the transport settings above, which a tidy-up could silently drop.
Live short-link tests in `tools/linktools/tests/short_test.go` need `MONGODB_TEST_URI` and skip
without it.

## Open items

- **Metadata preview** (OG/Twitter card) and **QR code** — both specified,
  neither written.
- Publish the extension to the Chrome Web Store later *if* the key model ever
  changes.
- Revoking *everything* a leaked key created still needs a per-key identifier
  on `Link`, which is not there yet.
- **A per-key total-link cap**, so a leak is bounded before anyone notices.
- **A stated response body and `Content-Type` for the 302.**
- **`CF-Connecting-IP` handling confirmed for this vhost** before `created_ip`
  is treated as evidence.
- Two extension menu items collapse into a submenu. If the submenu proves
  annoying, switch to one item visible at a time via
  `contextMenus.update({visible})`.
- A separate short domain: **revisit only if** the extension's output goes
  anywhere character-counted (SMS, print). Then buy the domain up front. The
  base URL is config-driven, so it is a one-line move.
