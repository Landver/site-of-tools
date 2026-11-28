# Bot check — testing

*(part of the [botcheck docs index](../README.md))*

Two layers: the Go suite tests the **scorer**; a local automation harness
tests the **collector** against real automation. Per-rule evidence from the
harness is in [checks/README.md](checks/README.md).

## Go suite

Black-box in `tools/botcheck/tests/`; `make test` runs it.

- **Domain** (`botcheck_test.go`): canned `Signals` (no HTTP, no BINs),
  table-driven verdicts: clean Chrome on a residential IP → `human`; headless
  Chrome → `bot`; stealth spoof (UA + TZ mismatch + datacenter IP) → `bot`;
  Electron (UA OS ≠ `userAgentData.platform`) → `suspicious`; a privacy-minded
  human with a couple of soft quirks → still `human`. `go-cmp` on `Checks`
  locks in *which* rules fired, not just how many.
- **Handler** (`handler_test.go`): `httptest` `POST /check`, JSON for
  `Accept: */*`, the `botcheck/result` fragment for `text/html`. A fake
  `iptools.Looker` returns a nil result, so only the client half scores.
- **Corpus** (`corpus_test.go`): `FingerprintHash` determinism (server fields
  never leak in), reuse/churn floors, good-bot suppression, nil-safe disabled
  store. Live Mongo round-trips and end-to-end wiring run only when
  `MONGODB_TEST_URI` is set.
- **Report** (`report_test.go`): explanations, the detected-environment line
  and their rendering in `result.html`. JSON shapes are locked by goldens
  (`rest_golden_test.go`).

Guards against dead or undocumented rules:

- `TestEveryRuleCanFire` (black-box): every rule `Evaluate` emits needs a
  fixture that trips it and stays silent on the clean fixture, so a dead
  predicate fails a test.
- `report_internal_test.go` (white-box, needs unexported `rules`): every
  consistency rule has a subgroup and every rule ID, including the reserved
  `system_color_headless`, has an explanation.

**Limit:** the suite builds `Signals` directly and never runs
`shared/static/js/botcheck.js`. A collector bug (wrong value, an exception
swallowed by `safe()`) is invisible to `go test`. One such bug zeroed WebGL
vendor/renderer for every visitor and silently disabled three rules until the
harness found it. That is why the harness exists.

## Automation harness

A gitignored, npm-based harness at `automation-harness/` (repo root), not
shipped or committed. It is a scoped exception to CLAUDE.md rule #3: that
rule protects the shipped binary and frontend, not disposable local test
tooling. If the repo ever wants to track these tests, un-gitignore and
promote it deliberately.

Layout: a shared Chromium cache, a full-sweep script that dumps the check
breakdown against a live instance, two probe scripts, ua-mismatch-probe and
fire-branch-probe (patch one native through the real collector to
build each rule's fire condition), and one subfolder per framework under
`frameworks/` (Playwright, Selenium, puppeteer-extra-stealth, raw CDP,
Nightmare).

**Target the local dev instance** (`APP_ENV=dev go run .`, then
`http://botcheck.localhost:8080/`; Chromium resolves `*.localhost` without a
hosts edit), not production. It tests the uncommitted fix and keeps synthetic
noise out of the real request log and fingerprint corpus. Hit
`https://botcheck.corpberry.com/` only to validate deployed behavior.

**Adding a framework:** new `frameworks/<name>/` subfolder, `npm init -y`,
install only what it needs, keep the browser binary inside the subfolder
(e.g. `PLAYWRIGHT_BROWSERS_PATH`), and read score, verdict, checks and raw
fingerprint from the rendered `#result` fragment. Report at least
`navigator.webdriver`, `frameworkGlobals`, `cdpMainThread`/`cdpWorker` and
whether the live score matched expectations.

**Known gap:** results hold for current Chromium driven by npm-distributed
tools. They say nothing about older Chromium, Firefox, Safari, or non-npm
tools (`nodriver`, `undetected-chromedriver`, Go CDP libraries, extensions).
Read "confirmed dead" as "dead on modern Chromium via npm tooling".

**Before adding another detection trap**, check how the existing ones fared
in [checks/README.md](checks/README.md): the CDP trap read clean against
real CDP automation until the harness tested it for real.
