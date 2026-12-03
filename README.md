# site-of-tools (`corpberry.com`)

[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Go 1.27](https://img.shields.io/badge/Go-1.27+-00ADD8?logo=go&logoColor=white)](go.mod)
[![CI/CD](https://github.com/Landver/site-of-tools/actions/workflows/ci.yml/badge.svg)](https://github.com/Landver/site-of-tools/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/Landver/site-of-tools?include_prereleases&logo=github)](https://github.com/Landver/site-of-tools/releases)
[![MCP Enabled](https://img.shields.io/badge/MCP-enabled-8A2BE2)](https://mcp.corpberry.com)
[![Privacy: No Ads / No Tracking](https://img.shields.io/badge/privacy-no%20ads%20%7C%20no%20analytics-success)](https://corpberry.com)

Privacy-first web utilities and diagnostics, plus a Model Context Protocol
(MCP) server for AI agents, all served by one standalone Go binary.

## Highlights

- **One binary**: templates, CSS and the client WASM are embedded (`embed.FS`). No Node.js.
- **No ads, no third-party analytics**: private lookup history stays in your browser.
- **Secrets stay local**: Cipher and Mail tools run in browser memory via Go WebAssembly.
- **HTML + JSON + MCP**: every route serves HTML to browsers and JSON to scripts (`Accept: application/json`), and every tool is also an MCP tool.

## Tools

| Subdomain | What it does |
|---|---|
| [botcheck](https://botcheck.corpberry.com) | Browser automation self-test: scores a browser human / suspicious / automated and explains every flag. |
| [cipher](https://cipher.corpberry.com) | In-browser crypto: JWT, password hashes, hashes, HMAC, keys, X.509, TOTP, random/UUID, encodings, DPoP, PKCE, encrypt/decrypt. |
| [dns](https://dns.corpberry.com) | Record lookup, nameserver consistency and GeoDNS, delegation trace from the root with DNSSEC, RDAP and CT subdomains. |
| [ip](https://ip.corpberry.com) | IP geolocation, ASN, proxy/VPN, threat feeds, RPKI, PeeringDB, Shodan InternetDB, subnet calculator, probe list. |
| [link](https://link.corpberry.com) | URL inspector, tracker cleaner and unwrapper, redirect tracer, header/cache audit, diff, extractor, UTM, cURL, encoding, short links. |
| [mail](https://mail.corpberry.com) | Domain mail health (SPF, DMARC, DKIM, MTA-STS, DANE, BIMI, gateway), DNSBL, disposable/webmail classifier, DMARC reports, BIMI, ARC. |
| [mcp](https://mcp.corpberry.com) | MCP endpoint for all of the above: `claude mcp add --scope user --transport http corpberry https://mcp.corpberry.com/mcp` |
| [speed](https://speed.corpberry.com) | Download, upload, latency and bufferbloat from the browser; `/__down?bytes=N` and `/__up` work from curl. |

## Run it

Release binaries for Linux, macOS and Windows, with `checksums.txt`, are on
[GitHub Releases](https://github.com/Landver/site-of-tools/releases).
Extract and run `./site-of-tools`.

With Docker:

```bash
git clone https://github.com/Landver/site-of-tools.git
cd site-of-tools
docker compose up -d --build
```

It listens on `:8080` and routes subdomains locally (`ip.localhost:8080`, …).

## Develop

Needs Go 1.27+ and Make.

```bash
cp .env.example .env   # optional: IP2Location token, MongoDB URI
make tools             # Tailwind CLI, air, git hooks
make css wasm build    # styles, wasm engines, bin/server
make dev               # live reload
make test              # go test -race + wasm vet
```

Design and layout: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md). Deployment:
[docs/DEPLOYMENT.md](docs/DEPLOYMENT.md). Each tool's own notes live in
`tools/<tool>/docs/README.md`.

## License

[MIT](LICENSE). IP tools include IP2Location LITE data under
[CC BY-SA 4.0](https://lite.ip2location.com).
