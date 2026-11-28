# Bot check — per-check test evidence

How each rule in `scoring.go` was tested against real automation or a live
instance, and what happened. What a rule checks lives in `report.go`
(`ruleExplanations`); tier and weight live in `scoring.go`.

Methods: **audit** = live run of Playwright, Selenium/chromedriver,
`puppeteer-extra-plugin-stealth`, raw CDP and unpatched Puppeteer against
local dev; **probe** = the harness's ua-mismatch-probe or
fire-branch-probe script patching one native through the real collector;
**curl** = hand-built request to `GET /` or `POST /check`; **corpus** = Go
fixtures plus live-Mongo round-trips.

| Rule | How tested | Result |
|---|---|---|
| `accept_encoding_missing` | curl, header present/absent, browser vs non-browser UA | Fires correctly |
| `accept_language_missing` | curl, header present/absent, browser vs non-browser UA | Fires correctly |
| `accept_nav_mismatch` | curl, `Accept: application/json` vs collector's `text/html` | Fires correctly (JSON callers trip it by design) |
| `app_version_mismatch` | probe: override `navigator.appVersion` | Fires correctly |
| `bot_user_agent` | audit | Fires on default `HeadlessChrome` UA (Playwright, Selenium, raw CDP). A client normalizing its UA evades it |
| `canvas_blank` | probe: all-zero `getImageData` | Fires correctly; real canvas stays ok |
| `canvas_unstable` | probe: `toDataURL` varies per call | Fires correctly; real canvas stays ok |
| `cdp_both` | audit, plus in-app CDP browser | Never fired in six CDP-driven sessions: technique dead on current Chromium, kept at soft |
| `cdp_main_only` | audit, plus in-app CDP browser | Never fired in six CDP-driven sessions: technique dead on current Chromium, kept at soft |
| `cdp_sw_only` | audit, plus in-app CDP browser | Never fired in six CDP-driven sessions: technique dead on current Chromium, kept at soft |
| `ch_brands_mismatch` | curl: `Sec-CH-UA` header vs different JSON brand | Fires correctly |
| `ch_platform_mismatch` | curl: `Sec-CH-UA-Platform: Windows` vs JSON `macOS` | Fires correctly |
| `chrome_late_injection` | audit (stealth) | Evaded by stealth: it fakes `chrome.runtime` in place, never late-injects |
| `chrome_runtime_tamper` | audit (stealth); Chrome for Testing; consumer Chrome via extension | Evaded by stealth; a stricter version also flagged real Chrome for Testing, so reverted |
| `context_cores_mismatch` | audit (stealth) | Caught stealth: Worker and SW leaked real core count |
| `context_language_mismatch` | probe: main-thread-only language override | Fires correctly |
| `context_platform_mismatch` | probe: main-thread-only platform override | Fires correctly |
| `context_ua_mismatch` | audit (stealth) | Caught stealth: SW kept leaking `HeadlessChrome` UA |
| `context_webgl_mismatch` | audit (stealth) | Caught stealth: Worker OffscreenCanvas leaked real GPU |
| `datacenter_ip` | curl: ~30 datacenter/VPN/Tor IPs via spoofed `CF-Connecting-IP` | Unconfirmed: local IP2Proxy LITE flags none; rule is a passthrough covered by Go fixtures |
| `default_geometry` | audit, stock Selenium/Puppeteer/raw CDP | Fires on stock headless 800×600 |
| `embedded_runtime` | probe: Electron UA; in-app Electron browser | Fires correctly (75/100 on in-app browser, only deduction) |
| `empty_languages` | probe: `navigator.languages = []` | Fires correctly |
| `empty_plugins` | probe: `navigator.plugins = []` | Fires correctly |
| `engine_ua_mismatch` | probe: Firefox UA on Blink | Fires correctly |
| `fingerprint_reuse` | curl: same fingerprint from 6 spoofed IPs, live Mongo | Fires at exactly 5 distinct IPs, silent at 4; same-IP repeats don't count |
| `framework_globals` | audit (Selenium) | Caught all 7 chromedriver `$cdc_` markers; no dedicated Go test |
| `gpu_os_mismatch` | audit after `webglGPU()` collector fix | Fixed; not yet seen firing on real automation |
| `iframe_proxy` | probe: `contentWindow` throws | Fires correctly; stealth leaves it alone |
| `iframe_webdriver` | audit | Fires on Playwright/Selenium; evaded by stealth |
| `image_broken` | probe: `naturalWidth` reads 0 | Fires correctly |
| `implausible_hardware` | probe: `hardwareConcurrency = 999` | Fires correctly |
| `impossible_window` | audit, stock headless Puppeteer | Fires on `outerHeight: 0` |
| `ip_blocklisted` | corpus: floor, deliberate-source bypass, good-bot suppression, live-Mongo round-trips | No browser trigger; Go and live-Mongo tests pass |
| `ip_fingerprint_churn` | corpus: floor, IP isolation, rolling window, handler wiring | No browser trigger; Go and live-Mongo tests pass |
| `ip_probed` | corpus | No browser trigger; Go tests pass |
| `jsengine_ua_mismatch` | probe: Firefox UA on V8 | Fires correctly |
| `lang_mismatch` | probe: override `navigator.languages`, real `Accept-Language` | Fires correctly |
| `language_primary_mismatch` | probe: override `navigator.language` only | Fires correctly |
| `low_color_depth` | probe: `screen.colorDepth = 8` | Fires correctly |
| `matchmedia_missing` | probe: delete `window.matchMedia` | Fires correctly |
| `missing_proprietary_codecs` | probe: `canPlayType` rejects H.264/AAC | Fires correctly |
| `mobile_no_touch` | probe: Android UA, desktop `maxTouchPoints: 0` | Fires correctly |
| `native_callnew_tamper` | audit (stealth) | Evaded: stealth's `stripProxyFromErrors` rewrites trap stacks |
| `native_descriptor_tamper` | audit (stealth) | Evaded: stealth's `replaceProperty` keeps original descriptors |
| `native_tamper` | probe: crude non-Proxy `toString` replacement | Fires correctly |
| `navigator_proto_tamper` | audit (stealth) | Evaded: stealth hides webdriver with a launch flag, no JS patch |
| `netinfo_incoherent` | probe: 4g claim with slow-2g rtt/downlink | Fires correctly |
| `no_chrome_object` | probe: `window.chrome = undefined` | Fires correctly |
| `no_fonts` | probe: `measureText` matches baseline for every font | Fires correctly |
| `permission_impossible` | audit (Playwright) | Fired on Playwright's default profile; not investigated further, no dedicated Go test |
| `plugins_mimetypes_incoherent` | probe: empty `mimeTypes`, real `plugins` | Fires correctly |
| `productsub_mismatch` | probe: `productSub` override and Firefox-UA scenario | Fires correctly |
| `proxy_ip` | curl: ~30 VPN/hosting/Tor IPs via spoofed `CF-Connecting-IP` | Unconfirmed: local IP2Proxy LITE flags none; rule is a passthrough covered by Go fixtures |
| `screen_avail_impossible` | probe: `screen.availWidth = 99999` | Fires correctly |
| `sec_fetch_missing` | curl, `Sec-Fetch-Mode` present/absent, browser vs non-browser UA | Fires correctly |
| `software_renderer` | audit after `webglGPU()` collector fix | Fires on Playwright's SwiftShader |
| `tostring_proxy` | audit (stealth), `toString.call(null)` stack read | Fixed: matches V8's `[as apply]` alias frame; stealth 25 → 0, other frameworks unchanged |
| `tz_mismatch` | human Chrome on production, with and without extension sandbox | No false positive on plain Chrome; sandbox egress caused the one hit |
| `tz_self_inconsistent` | probe: override `getTimezoneOffset()` | Fires correctly |
| `ua_chrome_version_mismatch` | curl: `Chrome/999` vs `uaData` Chromium 125 | Fires correctly |
| `ua_header_mismatch` | probe: override `navigator.userAgent`, real header | Fires correctly |
| `ua_os_mismatch` | curl: Windows UA vs `uaData.platform: macOS` | Fires correctly |
| `vendor_mismatch` | probe: override `navigator.vendor` on Chrome UA | Fires correctly |
| `webdriver` | audit | Fires on Playwright/Selenium; evaded by stealth, which cross-context checks catch |
| `webdriver_sw` | audit (Playwright, Selenium, Puppeteer) | Blind spot: SW reads `false` under automation in Chromium; a clean read proves nothing |
| `webgl_vendor_mismatch` | audit after `webglGPU()` collector fix | Fixed; not yet seen firing on real automation |
| `webrtc_ip_mismatch` | human Chrome on production, with and without extension sandbox | No false positive on plain Chrome; sandbox egress caused the one hit |
| `zero_outer_height` | probe; stock headless Puppeteer; real Chrome under extension | Fires correctly; one real false positive absorbed by the soft cluster |
