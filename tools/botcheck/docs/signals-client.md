# Bot check — client-collected signals

*(part of the [botcheck docs index](README.md))* — server half in
[signals-server.md](signals-server.md); technique sources in
[collector-provenance.md](collector-provenance.md).

Plain HTML can't read `navigator`, canvas or WebGL, so a JS collector is
justified under CLAUDE.md golden rule #4. It builds one JSON object and POSTs
it. The payload carries a collector version (`v`). Rules whose fields are
damning-when-false (OK-bools that default to false) skip older payloads, so a
returning visitor with a stale cached collector never reads as tampered.

- **Hard automation tells**: `navigator.webdriver`; framework globals
  (`$cdc_*`/`$wdc_*`, `__selenium*`/`__webdriver*`, `__playwright`/`__pw_*`
  and Playwright binding hooks, `_phantom`/`callPhantom`, `__nightmare`,
  Selenium/Watir canon, Sequentum in `window.external`, plus a suspect-name
  sweep of `document` and `window` own properties); the CDP probe
  (`Error.stack` getter + `console.debug` serialization) in main thread,
  Worker and Service Worker. The CDP probe no longer fires on current
  Chromium and is scored soft.
- **Lie / tamper detection**: shallow `toString()` `[native code]` check;
  property-descriptor sanity (WebIDL operations are `enumerable: true`,
  ECMA-262 built-ins are not); call/new `TypeError` traps; a
  `Function.prototype.toString` Proxy probe (shape differential plus
  error-stack trap-frame inspection); a `Navigator.prototype` accessor walk
  (`webdriver`/`plugins`/`languages` must be native getter-only accessors on
  the prototype); `chrome.runtime` integrity (`sendMessage`/`connect` must be
  native non-constructors); a late-injection index (`chrome` among the last
  window keys). Current stealth evades all but the toString Proxy probe.
- **Cross-context consistency**: recompute `userAgent`, `languages`,
  `hardwareConcurrency` and `userAgentData.platform` in a Web Worker, a
  Service Worker (`/botcheck-sw.js`) and an iframe, plus WebGL renderer in
  the Worker; re-read `webdriver` in iframe and Service Worker; report
  whether the iframe `contentWindow` is a Proxy. Top-frame-only spoofs
  collapse here. This is the family that catches stealth.
- **Classic headless tells**: impossible permission state; `window.chrome`
  presence; empty `plugins`/`languages`; plugins without `mimeTypes`;
  software WebGL renderer; default 800×600 screen; available screen larger
  than physical (not `screen == avail`, which is common); `outerWidth <
  innerWidth`; zero `outerHeight`; implausible `hardwareConcurrency` or
  `deviceMemory`; a guaranteed-loadable 1×1 image failing; mobile UA with
  zero touch points.
- **Fingerprint surfaces, used for consistency, not entropy**: canvas
  stability/blank checks (no hash sent), WebGL vendor + renderer, probe-font
  count (no font list, no AudioContext hash).
- **UA vs `fullVersionList`**: the UA's `Chrome/NNN` major must match the
  **`Chromium`** entry of `fullVersionList`. Comparing against a fork's
  branded version (Opera) would false-positive. Catches UA-string spoofs that
  leave `userAgentData` untouched. The `Sec-CH-UA` header's brands are
  checked separately against `userAgentData.brands`.
- **Real-engine detection**: engine-unique features (`-moz-appearance` ⇒
  Gecko, `GestureEvent` ⇒ WebKit, `-webkit-app-region` /
  `webkitRequestFileSystem` ⇒ Blink) compared with the engine the UA claims.
- **Engine constants**: `navigator.productSub` (`20030107` WebKit/Blink,
  `20100101` Gecko) against the UA's engine (iOS browsers count as WebKit),
  and the JS engine from `Error` stack format (V8 ` at ` frames,
  SpiderMonkey's `fileName`, else JSC).
- **Timezone**: IANA zone and `getTimezoneOffset()`, compared to the IP
  timezone and to each other.
- **WebRTC candidate IPs**: ICE candidates via a public STUN server (mDNS
  `.local` skipped). Go compares only **public** candidates in the egress
  IP's address family, so NAT and dual-stack stay silent. A public candidate
  that isn't the egress pierces a VPN or proxy.
- **`env` section**: cheap probes that fail to absent (missing key = not
  supplied, never evidence): `matchMedia` presence, devicePixelRatio, media
  queries, `navigator.connection`, storage quota, Global Privacy Control,
  Permissions sample, EME ClearKey. Only `matchmedia_missing` and
  `netinfo_incoherent` score; the rest is raw-dump entropy, because user
  preferences and hardware aren't bot tells. Quota is not an incognito
  detector.
