# Bot check — collector provenance

*(part of the [botcheck docs index](README.md))*

Per golden rule #3 there is no npm in the shipped product: the collector is
hand-vendored into `shared/static/js/botcheck.js`, like htmx and Alpine. We
read these projects for technique and port specific probes; never add them as
dependencies or a build step.

| Project | License | What we take |
|---|---|---|
| **BotD** | MIT | Self-contained OSS bot detector — the collector base |
| **CreepJS** | MIT (client only) | Lie/tamper detection + cross-context recompute probes (name kept off anything public — trademarked) |
| **fp-collect / fp-scanner** | MIT | Collection checklist + per-test consistency verdicts |
| **FingerprintJS (OSS)** | MIT | Canvas/WebGL/font collection |
| **MixVisit `@mix-visit/lite`** | MIT | Engine-vs-UA consistency + WebRTC leak |

AmIUnique and EFF Cover Your Tracks are collection-surface references only
(uniqueness tools, not detectors; Cover Your Tracks is AGPLv3, so read-only).
The server scorer is our own.

The npm-based automation harness is a separate, gitignored test tool, not
part of the product; see [testing/README.md](testing/README.md).
