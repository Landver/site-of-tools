# Bot check — backlog

Open items only, copied from the retired roadmap, findings and research docs.
`G##` = the competitor-gap ID the item had there. Closed decisions (dead ends,
non-goals) live in [README.md](README.md).

## Detection sharpening

- **Stealth-specific G04/G17/G22 probes: downgraded to soft (2026-07-21);
  only the *sharpening* stays open.** *Detection* half still open, no concrete
  idea yet. `tostring_proxy` (the one fixed) leaked stealth's unstripped
  proxy-trap frame because current V8 renders it as `[as apply]` bracket alias
  matching neither stealth's anchor-stripper nor our old regex; three
  `native_*`/`navigator_proto` siblings don't route through JS Proxy
  `apply`/`construct` trap, so that alias-frame fix doesn't reach them.
  `chrome_runtime_tamper` has separate untested angle (alias-frame fix on its
  call/new traps, needs HTTPS target). If any sharpening lands and proves out
  vs real stealth, re-promote that check from soft.
- **One concrete, untested idea for sharper probe:** `stripProxyFromErrors`
  does single anchor-based splice per stack trace — finds one anchor line,
  removes everything above it. Probe triggering *two* nested proxy-trap
  throws in one call (trap that, while throwing, itself touches second
  patched property) could plausibly produce stack w/ proxy artifacts on
  both sides of single anchor, which current single-pass stripping wouldn't
  fully clean. Not yet built or verified vs live stealth session.
- **More promising open angle, untested:** `chromeRuntimeOK()`'s call/construct
  traps share `tostring_proxy`'s old shape (check `e instanceof TypeError`,
  never `e.stack`) — plausibly same alias-frame stack-leak fix would catch
  stealth's fake regardless of real-Chrome-baseline question, but stealth's
  `chrome.runtime` evasion only activates on secure (HTTPS) origin, & this
  harness's target is plain HTTP `localhost` — needs HTTPS target to verify,
  deliberately not tried vs production.

## Client signals

- **Fuller media-codec / font-diversity matrices** — beyond current H.264/AAC
  pair & zero-fonts floor, score against expected per-browser codec sets &
  typical font-count ranges (needs careful thresholds to avoid mobile false
  positives).
- **JS engine tells, rest of G23** — `Math`/number-formatting differences (V8
  vs SpiderMonkey vs JSC) vs claimed browser. Error-stack half already shipped
  as `jsengine_ua_mismatch`; remaining half needs per-engine reference tables.
- **G12, rest of the entropy surfaces:** Audio + rest deferred (value only w/
  crowd/rarity DB).
- **G19 Incognito / private-mode detection** (low · low · Not built) → **Low
  value as bot tell (humans use incognito constantly), detection tricks
  brittle/version-specific. Skip, or add only as informational (non-scoring)
  line for report parity.**
- **G20 Privacy/anti-detect tool resistance detection** (low · low · Not
  built) → **Niche (serves anti-detect audience, not bot detection). Skip, or
  add small informational readout later. Not a scoring signal.**

## IP reputation and corpus

- **G37:** CINS Army list = later nice-to-have (best-in-class freshness,
  genuinely different scanner/RDP/C2 signal) pending written-permission email
  to maintainer, since it rests on informal use-it-freely statement not actual
  licence. blocklist.de on bubble — good complementary signal, well
  maintained, but carries active "written consent required" reproduction
  clause verify pass couldn't rule out covering IP lists; worth parallel
  permission email but ranked behind CINS Army.
- **G40 Crowd-blending / fingerprint rarity / uniqueness entropy** (low ·
  ml-or-db · Deferred) → A rarity/'one in X' *informational* readout (à la
  AmIUnique/EFF, explicitly not a verdict) remains possible future
  transparency feature, gated on same per-attribute storage decision. See G58
  below.
- **G42:** Fuzzy/LSH near-duplicate half stays deferred: only pays off
  alongside rarity scoring (G40).
- **G47 Stable persistent visitor ID / device matching** (low · ml-or-db ·
  Deferred) → **Deferred, off-mission for stateless self-test. Actual
  persistent-visitor-ID feature would extend existing corpus, not add new
  storage. Keep deferred.**
- **G31 Proxy detection via latency triangulation** (low · high-infra · Not
  built) → **Skip for now. Interesting but needs active server-initiated
  probing to client IP + careful timing; low incremental value over our
  existing IP2Proxy datacenter/VPN/Tor flags.**

## Reporting and UX

- **G46:** Selectable time window / server-corpus variant deferred.
- **G49 Per-signal confidence indicators** (low · low · Not built) → **Our
  tiered weights already encode rough confidence (hard/consistency/soft).
  Light per-row confidence label layerable cheaply for richer reporting, but
  cosmetic. Low priority.**
- **G57 Purpose-scoped report pages (verdict / behavior / network
  separated)** (low · medium · Not built) → **Largely deliberate choice (one
  page simpler); revisit only if signal table outgrows one screen.**
- **G58 Bits-of-entropy / 'one in X' per-attribute reporting** (low ·
  ml-or-db · Deferred) → **Meaningful only against population corpus we don't
  have (ties to crowd-rarity gap, G40). Defer w/ that work. Entropy framing
  good reference for weighting signals if we ever build corpus.**

## Behavioral (parked: conflicts with the no-ML scorer)

- **G33 Optional interactive challenge to elicit organic telemetry** (low ·
  medium · Not built) → **Only worth it if behavioral scoring ever built
  (itself deferred). Skip till then.**
- **G34 Behavioral biometrics** (low · ml-or-db · Deferred) → **Deferred. High
  cost (needs ML ensemble + training corpus), conflicts w/ our
  pure/deterministic/no-ML scorer, low value for page that auto-runs on load
  w/ no required interaction. Keep deferred.**
- **G51 Time-staggered re-scoring as telemetry accumulates** (low · low · Not
  built) → **Only meaningful w/ behavioral telemetry (deferred). Our
  single-shot fuse appropriate for stateless self-test. Skip unless behavioral
  scoring lands.**

## Test harness

- **`datacenter_ip`, `proxy_ip`** — Still can't be positively confirmed
  against a real classified IP locally; revisit if a paid PX12 snapshot ever
  lands here.
- **playwright/check.mjs and nightmare/test-nightmare.cjs both broken in
  this environment**, unrelated to any botcheck rule. Playwright's browser
  cache missing `chrome-headless-shell-1228` (needs `npx playwright install`,
  a real download); Nightmare's bundled Electron failed to install (`Error:
  Electron failed to install correctly`) & framework itself unmaintained since
  ~2018. Fix before relying on either script again.
- **Root `automation-harness`'s plain `puppeteer.launch()` reports empty
  `navigator.userAgentData.platform`/`.brands`/`.fullVersionList` against this
  origin**, even completely unmodified (confirmed `isSecureContext: true`, so
  not that). `raw-cdp` & `selenium` — real "Chrome for Testing" launched
  without Puppeteer's own launcher — report full, real Client Hints on same
  origin, so specific to how root `puppeteer` package's default launch talks
  to this browser build, not origin or Chrome-for-Testing generally. Never
  chased — worked around w/ direct `curl POST /check` payloads instead.
  Matters for anyone extending ua-mismatch-probe.mjs's
  `userAgentData`-dependent scenarios (`ch_platform_mismatch`,
  `ch_brands_mismatch`, `ua_chrome_version_mismatch`, `ua_os_mismatch`).
- **Non-npm evasion tools:** considered a dedicated Python-based pass against
  Python's `nodriver`/`undetected-chromedriver`, Go-based CDP libraries,
  browser extensions; decided not worth infra spend right now — revisit only
  if this class of tool becomes a real, active concern.
- Unifying the `liveXDB` test helper across `iptools/tests`, `botcheck/tests`
  — real duplication, but touches stable pre-existing test infra for a
  test-only, zero-production-risk win; left a known documented deferral.
