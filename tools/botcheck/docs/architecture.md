# Bot check — architecture

*(part of the [botcheck docs index](README.md))*

## Layering

The scorer (`Evaluate` in `botcheck.go`, rules in `scoring.go`) is a pure
function of a plain `Signals` struct: no `echo`, no `iptools`, no database.
Tests build `Signals` directly, with no BIN files or Mongo.

The handler does all impure work: bind the client JSON, read headers off
`*echo.Context`, call `iptools.Service.Lookup` for IP facts, map the
`*iptools.Result` into `Signals` fields, fold the fingerprint into the Mongo
corpus, call `Evaluate`, then `platform.Respond`. Taking `iptools.Looker` as
an interface lets handler tests inject a fake IP service (no PX12 BIN in CI);
a nil service degrades exactly as it does for the IP tool. This is the
standard layering in
[ARCHITECTURE.md §4](../../../docs/ARCHITECTURE.md#4-request-layering-the-core-pattern--read-this).

## Request flow

```
Browser                          Go (botcheck.corpberry.com app)
  │  GET /  ───────────────────▶ handler.index
  │                               renders page shell + server "your request" card
  │  ◀── HTML page + <script src="/static/js/botcheck.js">
  │
  │  (collector runs: navigator/canvas/webgl/worker/iframe/CDP/… )
  │  POST /check  {fingerprint JSON}  ─▶ handler.check
  │      Accept: text/html                 1. c.Bind(&payload)   (parse client JSON)
  │                                        2. gather server signals from *echo.Context
  │                                        3. iptools.Service.Lookup(c.RealIP())  (IP rep/geo/tz)
  │                                        4. build botcheck.Signals{client + server}
  │                                        5. fold into the Mongo corpus, read back reuse/churn counts
  │                                           (a nil corpus leaves both rules skipped)
  │                                        6. report := botcheck.Evaluate(signals)   ← pure domain
  │                                        7. respond: HTML fragment | JSON
  │  ◀── results-table fragment (browser)  or  JSON (curl/API)
  └── collector injects fragment into #result
```

**The verdict is server-only.** The POSTed fingerprint is trivially forgeable,
so the client only collects. An API caller can skip the browser: `POST /check`
with a JSON body (no `text/html` in `Accept`) returns the `Report` as JSON.
Client fields it can't supply are absent, and absent client signals never
trigger, so a server-only call still gets an IP/header partial score.

`GET /` from curl returns a server-only score; `GET /botcheck-sw.js` serves
the Service Worker the collector uses for cross-context reads.

```sh
curl https://botcheck.corpberry.com
curl -X POST https://botcheck.corpberry.com/check \
  -H 'Content-Type: application/json' -d '{"webdriver":true}'
```

## Client-Hints opt-in

Chromium sends `Sec-CH-UA`, `Sec-CH-UA-Mobile` and `Sec-CH-UA-Platform` by
default on secure origins. `GET /` still sends
`Accept-CH: Sec-CH-UA-Platform` so the header reliably arrives on the
following `POST /check` for `ch_platform_mismatch`. There is no opt-in for
high-entropy hints: `fullVersionList` comes only from the collector's
`getHighEntropyValues` call. The point is that a spoofing client must keep
header and JS in sync.
