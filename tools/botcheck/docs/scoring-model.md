# Bot check — scoring model

*(part of the [botcheck docs index](README.md))*

Start at **100**, subtract each triggered rule's weight, clamp at 0, map to a
band: `≥80 human`, `≥50 suspicious`, else `bot`. `Evaluate` is a pure
function of `Signals`: no DB, no ML, no globals. Rule IDs, weights and tiers
live in `scoring.go`; this page explains the shape, not the list.

## Tiers

- **Hard tells**: direct automation evidence (`navigator.webdriver`,
  framework globals, bot/HTTP-client UA, patched natives, a proxied
  `Function.prototype.toString`, software WebGL). Any single one drops a clean
  100 below 80, so a real automation flag never reads "human".
- **Consistency**: cross-checks between things that shouldn't disagree: JS UA
  vs HTTP UA, Client-Hints header vs `userAgentData`, UA OS vs platform vs GPU,
  main thread vs Worker/iframe/Service Worker, browser timezone vs IP
  timezone, WebRTC public IP vs egress IP, datacenter/proxy/blocklisted IP,
  fingerprint reuse across IPs. These are the load-bearing rules: datacenter
  IP **and** timezone mismatch pair rather than double-count.
- **Soft**: weak environment quirks (no plugins, default geometry, missing
  `Sec-Fetch-*`, blank canvas, no fonts, …). They **only bite as a cluster of
  ≥3** (one 25-point deduction), so a single quirk never false-positives a
  real human.

Two families sit in soft on purpose, kept for corroboration but not trusted
alone:

- **CDP traps** (`cdp_both`, `cdp_main_only`, `cdp_sw_only`): never fired
  against real CDP-driven automation on current Chromium.
- **Deep-tamper probes** (`native_descriptor_tamper`,
  `native_callnew_tamper`, `navigator_proto_tamper`, `chrome_runtime_tamper`,
  `chrome_late_injection`): current stealth evades them while privacy
  extensions trip them; at consistency weight two firing pushed a real human
  to "suspicious". `tostring_proxy` stays hard: it was fixed, not evaded.

What actually caught `puppeteer-extra-plugin-stealth` was the cross-context
family, not the stealth-specific probes. See
[testing/checks/README.md](testing/checks/README.md).

## Good-bot override

A recognised crawler or AI agent (`goodbots.go`) is named on the report. If
the egress ASN **number** is the operator's single-tenant crawler AS, or the
IP is in the operator's published crawler ranges (`crawler_ips.go`), the
verdict becomes `good-bot` and the expected deductions (`bot_user_agent`,
`datacenter_ip`, `proxy_ip`, `fingerprint_reuse`) are shown as expected, not
counted. ASNs match by number because an owner name also covers that
operator's rentable cloud. Recognition alone never lowers the score: a
merely *declared* Googlebot stays a fully penalised `bot`. Every other tell
(webdriver, CDP, tamper) still counts.

## Reporting

Every rule appears in the response `checks` list as flagged, clean or
`not collected` (a client rule on a server-only request is skipped, never
counted as a pass). The HTML view groups checks by tier, number and verdict
on top.
