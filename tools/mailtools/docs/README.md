# Mail Tools (`mail.corpberry.com`)

Email deliverability, security and forensics on one subdomain, switched by
sub-nav. Pages and routes: `SitemapPages` and `Register` in `handler.go`.

- **Health audit** (`/`, `/health`): one 0–100 score over SPF, DMARC, DKIM,
  MTA-STS, DANE TLSA, BIMI, secure email gateway detection and DNSBL
  reputation, with advice.
- **Disposable checker** and **domain classifier**: in-memory indexes;
  disposable lists match parent domains too, and the classifier tells
  corporate domains from free webmail.
- **Blacklist**: concurrent DNSBL lookups. With a Spamhaus DQS key, only the
  Spamhaus zones move to the key's hosts; public resolvers get Spamhaus's
  "query blocked" answer otherwise.
- **DMARC**, **BIMI/VMC**, **ARC**: parse aggregate reports (gzipped too),
  audit and auto-fix BIMI SVG logos and validate VMCs, inspect ARC chains.

## Decisions

- **Outbound HTTPS goes through `platform.EgressGuard`**: MTA-STS policies at
  `mta-sts.<domain>` and VMC certificates from `a=` tags are caller-chosen
  hosts. One client in `Service`: port 443, no proxy, no keep-alive, no
  redirects (RFC 8461 §3.3).
- **DMARC, BIMI and ARC also run in the browser**
  (`tools/mailtools/wasm/main.go` via `engine.go`), so reports, headers and
  logos need not leave the tab.
- **Two rate budgets** (`Limits` in `handler.go`, shared with MCP): cheap
  pure routes share `Pure`; the audit, blacklist and DMARC parse share
  `Heavy` plus `HeavyCap`, since an audit fans out to dozens of lookups and a
  report parse can take hundreds of MB.
- **DNSBL results are cached in Mongo** (`store.go`), self-pruned by a TTL
  index.
- **Disposable lists sync in the background** (`worker.go`): shortly after
  boot, then daily, swapping the classifier atomically.

## MCP

Tools: the [mail adapter](../../mcptools/mail.go). Where they differ from REST:
the [catalog](../../mcptools/docs/01-tool-catalog.md#mail). ARC has no tool;
the reason is its exclusion in `Coverage` (`tools/mcptools/registry.go`).

## Open items

- **Unwired code deleted.** Written but never reachable from a route, so
  removed: the RFC 7208 SPF evaluator (tools/mailtools/spf_eval.go),
  `DetectGateway` (a by-domain wrapper over the gateway audit), the MTA-STS
  wildcard matcher `MatchMXWithMTASTS`, and `StartSyncWorker`. Restore from
  commit `7a85e92` if a page needs one.
