# Project-wide shrink of site-of-tools

*   **Author:** Stas
*   **Status:** Done. PR A, B and C shipped; the PR C pilot saved 2.3% of
    link+mail Go bytes (357,999 → 349,805), under the 10% gate, so PR D
    onwards is not done.
*   **Date:** 2026-11-28

## Overview

site-of-tools (corpberry.com) is one Go binary that serves the apex site and
seven tool subdomains. AI agents do almost all of its maintenance. This design
cuts the text an agent has to read and keep consistent: Markdown docs, agent
memory, and repeated Go code in tool handlers. It also adds tests that fail
when the duplication or the size grows back.

The work ships as a short sequence of PRs, one at a time. Each PR is complete
on its own, so stopping after any of them leaves nothing half done.

## Problem Statement

When the owner asks an agent to shrink a piece of code, the agent usually
removes a noticeable amount. This was observed, not measured. Code and docs
are written longer than needed, and nothing pushes back when they grow.

Measured on 2026-11-28:

*   Production Go: 30,481 lines, about 1,918 of them comments.
*   Markdown: about 22.4k lines. About 11.8k are research reports in
    `tools/*/docs/reports/`, and about 3.7k are plans for features that
    already shipped. Some docs name files that no longer exist:
    `tools/linktools/docs/03-architecture.md` names `canonical.go` and
    `render.go`.
*   The 429 answer is written seven times: a `limited` function in botcheck,
    ciphertools, dnstools, linktools, mailtools and speedtest, and a `limited`
    method in iptools. Each one answers differently. The error-to-sentence helper
    `sentence` exists twice, in dnstools and linktools.
*   `tools/dnstools/tls_chain.go` (`AuditTLSChain`, about 173 lines) has no
    caller except its own test. It opens connections without going through
    `platform.EgressGuard` in `platform/netgate.go`, the shared guard against
    server-side request forgery (SSRF).
*   The agent memory index (`MEMORY.md`, loaded at the start of every session)
    holds 6 entries about other projects and several stale facts.

An agent that greps or follows links pulls in outdated research and plans.
When it finds several local versions of the same helper, it copies one of
them, and the copies spread.

The solution: delete docs that describe the past, condense each tool's docs
into one current README, move the repeated 429 and `sentence` code into
`platform`, delete dead code, and add tests that fail when these grow back.

The Go part is uncertain. Reviewers estimated that 5-10% of Go can come out
safely. So beyond the shared helpers, the deeper Go work starts with a pilot
on two tools and continues only if the pilot saves at least 10%.

## Goals

*   Delete research reports, plans for shipped features, stale roadmaps and
    the per-check botcheck docs. Each tool keeps one current
    `docs/README.md`.
*   Cut Markdown in the repo (excluding `site/posts/` and `docs/designs/`)
    by at least 1.8 MB. The files A2 deletes total about 2.1 MB today.
*   Every tool answers 429 through one `platform.TooMany`, and formats error
    sentences through one `platform.Sentence`. This happens whatever the
    pilot result is.
*   Delete `AuditTLSChain` and the other dead code that `deadcode` reports.
    `deadcode` is `golang.org/x/tools/cmd/deadcode`, run through `go run`.
*   Run a pilot on linktools + mailtools. If it saves at least 10% of their Go
    bytes, the other tools get the same treatment, one PR each.
*   Add regrowth guards that fail `make test`: a duplicate-helper test, byte
    budgets per Go package and per docs folder, and a check that the files
    named in docs exist.
*   CLAUDE.md states the rules the guards enforce, and corrects the claim
    that only ciphertools builds to wasm (mailtools does too).
*   Prune the agent memory index.

## Non-Goals

*   No feature removal: every tool, route, MCP tool and option stays.
*   No change to JSON response shapes, except the 429 body. The browser
    extension, `botcheck.js`, the wasm workers and the iptools localStorage
    history read these shapes.
*   No change to bson tags or collection names. Stored data depends on them.
*   No change to the fields and map keys that templates read.
*   No change to empty-input or 503 (busy) answers. Each tool keeps its own,
    because their messages, parameters and GET/POST rules differ.
*   No project-wide pass to strip comments. Comments that explain security or
    correctness choices stay.
*   No change to user-facing text, MCP tool names, schemas or descriptions,
    or data tables (`linktools/rules.go`, `platform/catalog.go`, cipher and
    DNS tables).
*   No test cases cut to save lines. The only tests removed belong to
    deleted dead code. Tests that pin the old per-tool 429 bodies change on
    purpose.
*   Out of scope: templates (except deleting the two old 429 templates),
    `site/posts/`, vendored JS, ciphertools domain code, and merging the
    view-model (`vm`) builders.
*   No `platform.Op` registry that derives REST, HTML and MCP from one
    declaration. That is a possible later project.

## Critical User Journeys (CUJs)

### CUJ 1: Agent adds a 429 helper to a tool

*   **Given**: the guards are in `make test`.
*   **When**: an agent adds a function or method named `limited` or
    `sentence` in a tool package.
*   **Then**: the duplicate-helper test fails and names `platform.TooMany`
    or `platform.Sentence`. The check matches names only, so a copy under a
    new name still slips through.

### CUJ 2: Agent grows a package or docs folder past budget

*   **Given**: each Go package and each docs folder has a committed byte
    budget.
*   **When**: a change pushes one of them over budget, or adds a package with
    no budget line.
*   **Then**: `make test` fails and prints the package or folder, its size
    and its budget. The push goes through only if the same diff adds or
    raises the budget line, so the growth shows in review.

### CUJ 3: Agent reads a tool's docs before a task

*   **Given**: the doc cleanup is merged.
*   **When**: an agent opens `tools/<tool>/docs/` or greps the repo for a
    feature name.
*   **Then**: it finds one current README per tool, no research reports and
    no old plans, and every file named in that README exists.

### CUJ 4: Owner uses the site after the shared 429

*   **Given**: all tools use `platform.TooMany`.
*   **When**: the owner uses short links, the browser extension, and the mail,
    DNS and IP tools in a browser, and calls the same tools over MCP.
*   **Then**: everything works as before, with two visible changes. A 429 on
    a full page load shows one unstyled line with no layout. The 429 message
    is the same everywhere. linktools forms still retry after a 429 on their
    own, because `live.html` reacts to the status code, not the body.

## Technical Plan (Architecture)

### Sequence

```text
PR A  docs + guards + dead code
  │
PR B  platform.TooMany + platform.Sentence in ALL tools   (always ships)
  │
PR C  pilot: deeper linktools + mailtools cleanup
  │
  saved ≥ 10% of link+mail Go bytes?
   │yes                                 │no
   ▼                                    ▼
PR D.. one tool each: dns → bot → ip     stop; guards stay
       → cipher (handler.go only)
       → mcptools registration
```

PRs run one at a time. Each starts from a fresh `master` after the previous
one merges, so a later PR may edit files an earlier one created, such as the
budget file. Agent memory is pruned outside git, after PR A merges.

### PR A: docs, guards, dead code

**Docs.** Each tool keeps one `docs/README.md` that describes the current
state: what the tool does, its routes (by pointing to `SitemapPages` and
`Register`, not by copying them), its non-obvious decisions and their reasons,
how to test it, and its open items. Everything about the past is deleted:
`docs/reports/`, `RESEARCH.md`, numbered plan docs for shipped features,
roadmaps of shelved features, changelogs and findings logs. Git history keeps
all of it.

Code comments that cite a doc ("doc 04 §7", "report §3") are fixed first. The
reason is written into the comment in one or two lines, or the citation is
dropped if the code already shows the reason. Only then are the docs deleted.

Docs stop restating what the code already says: counts ("69 signals"),
versions, file listings, route tables and struct fields.

**Guards.** One new test file, `platform/tests/size_test.go`, finds the repo
root by walking up to `go.mod` and runs three tests:

1.  **`TestNoDuplicateHelpers`.** Parses every non-test `.go` file under
    `tools/` except `tools/mcptools` with `go/parser`. It fails on a function
    or method named `limited` or `sentence`. (A check on
    `http.StatusTooManyRequests` was dropped: speedtest legitimately answers
    429 when its traffic cap is full.) The failure message names `platform.TooMany` or `platform.Sentence`. mcptools is
    excluded because it answers MCP clients through `refuseHTTP`, not HTTP
    pages. Until PR B merges, `platform/tests/testdata/duplicate_allow.txt`
    lists today's offenders as `<file> <name>` lines, and an entry that no
    longer matches fails the test, so the list only shrinks. PR B deletes it.
2.  **`TestSizeBudgets`.** Reads `platform/tests/testdata/size_budget.txt`.
    Each line is `<path> <bytes>`. A Go entry is a package directory and
    counts its non-test `.go` files, not recursively. This includes `wasm`
    mains and `platform/goldentest`, and excludes `testdata/`. A docs entry
    is `docs` or `tools/<tool>/docs` and counts every `.md` file under it
    recursively, except `docs/designs/`. The budget is the size after the PR
    that sets it, times 1.05, rounded up to the next 1,024 bytes, with a
    minimum headroom of 2,048 bytes. The test fails when a path is over
    budget, and when a Go package or docs folder has no line. It never fails
    for being under budget.
3.  **`TestDocReferences`.** In every `.md` file under `docs/` (except
    `docs/designs/`) and `tools/*/docs/`, every backticked token ending in
    `.go`, `.md` or `.html` must exist. Same for every relative Markdown link
    target. A token with a `/` is resolved from the repo root. A bare file
    name is looked up in the doc's own folder, then anywhere in the owning
    tool's directory (or anywhere in the repo for `docs/`). The test fails
    with the doc, line and missing path.

Budgets use bytes, not lines, because joining lines or deleting useful
comments to pass a line budget saves no agent tokens.

Known false positives: a tool function that legitimately needs the name
`sentence` or `limited` must be renamed. Raising a budget is a one-line edit,
and agents may learn to make it without thinking. The reviewer's check is
that a budget raise in a diff comes with a reason in the PR body.

Because the tests run in `go test ./...`, they run in `make test`, in the
pre-push hook and in CI, and they block the push.

`scripts/audit-agent-gate.sh` is deleted. It runs the race tests a second
time before the hook's own `go test`, its size step only prints a number, and
its DRY/YAGNI step is empty. Its patch-comment grep is not kept.

**Dead code.** `tools/dnstools/tls_chain.go` and its test are deleted.
`tools/dnstools/domain.go:150` was checked: it dials only the fixed RDAP and
crt.sh hosts from its own `base` map, so it stays. `deadcode ./...` runs on
every package. Its hits are deleted, except `*ForTest` exports and functions
called from `wasm` mains.

**CLAUDE.md** gains three short rules: grep `platform/` and sibling tools
before writing a helper, and move a helper to `platform` once two tools need
it; docs describe the present, never history or counts; budgets exist, and a
budget raise needs a reason in the PR. The wasm line names both ciphertools
and mailtools.

### PR B: shared 429 and sentence in every tool

*   **`platform.TooMany(c *echo.Context) error`.** This is the existing
    private `tooMany` in `platform/ratelimit.go`, renamed and exported. It
    returns JSON `{"error": LimitedMessage}` to API and MCP callers, and a bare
    `<div class="alert-error" role="alert">` to every browser request.
    `shared/templates/partials/htmxerrors.html` already swaps that div into
    htmx pages. Every tool passes it as the `deny` argument of
    `platform.RateLimit`.
*   **`platform.Sentence(s string) string`** is added to `platform/text.go`.
    It trims the string, returns it unchanged if empty, capitalises the first
    letter unless the string starts with `curl ` (a command name keeps its
    case), and adds a final period unless it already ends in `.`, `?` or `!`.
    This merges the dnstools and linktools versions.

The seven tool 429 handlers are deleted. So are the two 429 templates,
`link/ratelimited` and `dns/slowdown`, and the `Retry` key in the templates
that only those two used.

Consequences accepted:

*   A full page load that hits the limit (a link, a form GET, a tab opened by
    the browser extension) shows one unstyled line with no layout or retry
    link. The user presses back or reloads. The extension only opens a tab
    when the user clicks, so this is rare.
*   Tool-specific 429 messages go: dnstools explained that one lookup asks
    several servers, and ciphertools said its pages need no API. Every tool
    says `LimitedMessage`.
*   mailtools' 429 changes from plain text to JSON or HTML by request type.

### PR C: pilot on linktools + mailtools

Only work that keeps every frozen contract:

*   mailtools: the `dmarc` and `bimi` handlers each read "uploaded file or
    pasted text" in their own way. They share one function,
    `readUpload(c *echo.Context, fileField, textField, emptyMsg string) (io.ReadCloser, error)`.
    It opens the uploaded file if present. Otherwise it returns the pasted
    text unchanged, or an error with `emptyMsg` when the trimmed text is
    empty. `dmarc` trims the pasted text itself, as today. `bimi` keeps its
    `io.LimitReader(…, maxBIMIInput+1)`. `dmarcParse` keeps its own body
    reading, because it is JSON-only and reads the body directly.
*   mailtools: `RenderDMARC`, `RenderBIMI` and `RenderARC` keep their names
    and signatures, because `tools/mailtools/wasm/main.go` and three test
    files call them. Their shared body (execute template, return string)
    moves into one unexported helper they all call.
*   Delete comments in both packages that repeat the code. Comments that
    explain security, SSRF or rate-limit choices stay.
*   Delete the code `deadcode` reports in both packages, if PR A did not
    already.

**Pilot measurement.** Take the production Go bytes of `tools/linktools` +
`tools/mailtools` on `master` before PR C, and again after PR C. The pilot
passes if after ≤ 0.90 × before. The PR body reports the number and how the
saving splits between removed logic and removed comments.

### PR D onwards (only if the pilot passes)

One PR per tool, in this order: dnstools, botcheck, iptools, ciphertools
(`handler.go` only), then mcptools registration. Each PR applies the same
kind of cleanup as PR C to its own package, runs `deadcode`, and lowers that
package's budget. The mcptools PR replaces today's mixed registration
(`toolSpec` literals appended in link and ip, a `spec(...)` closure in dns
and mail, a map in cipher) with one way to register a tool. Tool names,
schemas and descriptions stay unchanged.

## Alternatives Considered

### A: three waves with parallel per-tool PRs

Shared code first, then one PR per tool in parallel worktrees, then mcptools.

*   **Pros**: shortest wall-clock time; one PR per tool.
*   **Cons**: parallel PRs collide in `main.go`, `tools/mcptools/handler.go`,
    `owner.go`, `tests/helpers_test.go`, the tools-list golden and the
    hard-coded count in `coverage_test.go`. Helpers designed before any tool
    uses them come out too general.
*   **Rejected because** sequential PRs avoid every collision, and the cost is
    only waiting for merges.

### B: allow JSON shape changes

The site has one user, so response shapes could change freely.

*   **Pros**: more freedom to merge result types.
*   **Cons**: the browser extension (`sw.js` reads `data.short` and
    `/clean/rules`), `botcheck.js`, the wasm workers and the iptools
    localStorage history read these shapes. Installed extensions don't update
    together with the server. bson tags decode stored Mongo data, and the DB
    tests skip in CI.
*   **Rejected because** a silent break in an installed extension or in stored
    data costs more than the bytes saved.

### C: one large PR

*   **Pros**: one review, one merge.
*   **Cons**: no point to stop if the Go savings are small. Doc deletions,
    guards and behaviour changes in one diff hide regressions.
*   **Rejected because** a measured pilot needs a stopping point.

### D: a line-count target and line budgets

*   **Pros**: easy to read.
*   **Cons**: rewards joining lines and deleting useful comments, neither of
    which saves agent tokens.
*   **Rejected because** bytes track what an agent pays for.

### E: archive research reports instead of deleting them

Move them to `docs/archive/` and tell agents not to read them.

*   **Pros**: easy to find again.
*   **Cons**: they still show up in grep results, and git history already
    keeps them.
*   **Rejected because** git history gives the same recovery without the grep
    noise.

### F: route `AuditTLSChain` through `EgressGuard`

*   **Pros**: keeps a working TLS chain audit for later.
*   **Cons**: nothing calls it.
*   **Rejected because** fixing dead code costs effort and adds no feature.

### G: keep the per-tool 429 answers

*   **Pros**: tool-specific messages and full tool pages on 429 stay.
*   **Cons**: seven handlers to maintain, and seven versions for agents to copy.
*   **Rejected because** the copying is the problem this design targets.
    Losing tool-specific wording costs less.

### H: a styled 429 page

Two variants: (1) one shared template with the site layout, the message and
a Retry link; (2) re-render each tool's own page with the error, keeping the
form filled.

*   **Pros**: a styled page on full page loads; variant 2 keeps the form.
*   **Cons**: variant 1 adds about 30 lines of template. Variant 2 needs a
    view-model function per tool, and iptools also needs `platform.Conn`.
*   **Rejected because** on a one-user site an unstyled line on a rare full
    page 429 costs less than the code.

### I: shared empty-input, busy (503) and error-status helpers

`platform.NeedInput`, `platform.Capped` middleware and
`platform.StatusFor(err, table)`.

*   **Pros**: fewer lines per handler.
*   **Cons**: messages and parameters differ at every empty-input site
    ("pass ?u=", "pass both ?a= and ?b=", "POST a headers field"). mailtools
    answers an empty POST with 400 but an empty GET with a page. A middleware
    cap runs before the empty-input check, and it can't render the tool-page
    503s that dnstools and linktools send today. A Go map walk in `StatusFor`
    gives a random result when an error wraps two sentinels. And the existing
    `statusFor` switches are 4-8 lines each.
*   **Rejected because** each helper either breaks a frozen contract or
    doesn't remove code.

### J: stronger guards

An AST check for any 429 logic, a dialer check outside `netgate.go`, a general
`platform.APIError` helper, and budgets that fail when far under.

*   **Pros**: harder to dodge.
*   **Cons**: each is new machinery in a project meant to remove machinery.
    There are 15 plain-400 `c.JSON` error calls today, and they are not
    duplicated glue.
*   **Rejected because** the cheap name-and-constant check covers today's
    pattern.

### K: Go work only if the pilot passes

Gate all Go changes, including the shared 429, on the 10% result.

*   **Pros**: less churn if the pilot fails.
*   **Cons**: if it fails, four tools keep their own 429 forever, and the
    guard has to allow them forever.
*   **Rejected because** the shared 429 is what removes the copy source, so
    it ships regardless.

### L: docs only, no Go changes

*   **Pros**: lowest risk; carries most of the byte savings.
*   **Cons**: the duplicated 429 code stays.
*   **Status**: this is the fallback state if the pilot fails after PR B.

### M: `platform.Op` registry

Declare each feature once (name, args, domain function, limiter, cap) and
derive REST, HTML, MCP, nav, sitemap and coverage from it.

*   **Pros**: removes the reason glue gets copied.
*   **Cons**: high effort. It needs escape hatches for the dnstools `domain`
    502 that carries a partial report, `/s/:code` with two limiters, and
    `HX-Reswap`.
*   **Status**: deferred to a possible later project.

### N: project-wide comment-stripping pass

*   **Cons**: comments in `linktools/trace.go` and `linktools/handler.go`
    explain SSRF and rate-limit choices. Once those comments go, the code
    they explain looks removable too.
*   **Rejected because** only comments that repeat the code go, inside each
    PR.

## Non-Functional Requirements

*   **Security**: deleting `AuditTLSChain` removes a dialer that bypassed
    `EgressGuard`. `domain.go:150` dials fixed hosts only. Changes that
    delete a test or touch `netgate.go`, `headers_security.go` or SSRF paths
    are made by the agent session the owner is talking to, not by delegated
    subagents. Subagents have been blocked from removing security gates
    before.
*   **Rollback**: each PR is a plain revert. There is no data migration.

## Detailed Implementation Plan

Rules for every PR: branch from a fresh `master` after the previous PR
merges. Record the "before" numbers on that `master` first (see Verification
Plan).

### PR A

#### A1. Doc citations in code (Modify, before any doc is deleted)

Files: `platform/netgate.go`, `tools/botcheck/scoring.go`,
`tools/ciphertools/cert.go`, `tools/ciphertools/identify.go`,
`tools/ciphertools/password.go`, `tools/ciphertools/templates/jwt.html`,
`tools/linktools/clean.go`, `tools/linktools/curlgen.go`,
`tools/linktools/diff.go`, `tools/linktools/handler.go`,
`tools/linktools/rules.go`, `tools/ciphertools/tests/totp_test.go`,
`tools/linktools/tests/pure_test.go`, `tools/linktools/tests/url_test.go`,
`.env.example`.

*   For each citation of a file that A2 deletes, write the reason into the
    comment in one or two lines, or drop the citation. `rules.go` has 11
    citations of the form `(report §N)`, at lines 9, 60, 71, 103, 108, 122,
    136, 154, 174, 181 and 219. `clean.go:437` cites "wrapper report §4".
    `§` followed by an RFC number is an RFC citation: leave it.
*   `.env.example` cites `docs/ARCHITECTURE.md §6`. Point it at the
    section's new heading after A3.
*   Done when this command prints no line that names a deleted file:
    `grep -rnE "docs/|reports?/|report §|RESEARCH|doc [0-9]{2}" --include='*.go' --include='*.html' --include='*.js' platform tools shared site main.go .env.example`

#### A2. Docs deleted (Delete)

*   `tools/dnstools/docs/reports/` (37 files),
    `tools/linktools/docs/reports/` (13), `tools/iptools/docs/reports/` (12),
    `tools/botcheck/docs/reports/` (12).
*   `tools/dnstools/docs/RESEARCH.md`, `tools/botcheck/docs/RESEARCH.md`.
*   `tools/linktools/docs/00-landscape.md` through `08-delivery-plan.md`
    (9 files).
*   `tools/dnstools/docs/00-landscape-and-ideas.md`, `01-feature-inventory.md`
    and `02-build-fit.md`.
*   `tools/ciphertools/docs/00-landscape.md`, `01-feature-inventory.md`,
    `02-build-plan.md` and `03-correctness-traps.md`. The traps still true go
    into the README first.
*   `tools/iptools/docs/roadmap/port-scanner-plan.md`.
*   `tools/botcheck/docs/roadmap/` (15 files),
    `tools/botcheck/docs/testing/findings/` (6 files),
    `tools/botcheck/docs/testing/findings-log.md`,
    `tools/botcheck/docs/testing/next-steps.md` and
    `tools/botcheck/docs/go-test-suite.md` (merged into
    `testing/README.md`).
*   `tools/botcheck/docs/testing/checks/*.md`: all 69 per-check files.
    `checks/README.md` stays and is rewritten in A3.
*   `docs/DATABASE_INTEGRATIONS_ROADMAP.md`.
*   `concepts_brief.md`, `design_draft.md` and the six review reports
    (`*_report.md`) at the repo root.

Before deleting a roadmap, findings, next-steps or DB roadmap file, copy
every unchecked or open item verbatim into the owning tool's README "Open
items" list, or into `tools/botcheck/docs/backlog.md` for botcheck.

#### A3. Docs rewritten (Modify / Create)

Each tool README ends up with these sections only: what it does; routes (a
pointer to `SitemapPages` and `Register`); decisions and their reasons; how
to test; open items. No counts, versions, file listings or history.

*   `tools/linktools/docs/README.md`: takes the current facts from 03
    (architecture), 04 (short links), 05 (extension), 06 (security and abuse)
    and 07 (testing). Drops the duplicate route table and the "decisions the
    owner needs to make" section.
*   `tools/dnstools/docs/README.md`: drops the package layout listings.
*   `tools/iptools/docs/README.md`, `tools/mailtools/docs/README.md` and
    `tools/mcptools/docs/*.md`: remove counts, history and file listings.
*   `tools/ciphertools/docs/README.md`: takes the correctness traps that are
    still true.
*   `tools/botcheck/docs/README.md`, `architecture.md`, `scoring-model.md`,
    `signals-client.md`, `signals-server.md`, `storage.md`,
    `collector-provenance.md` and `testing/README.md`: remove counts and
    history.
*   `tools/botcheck/docs/testing/checks/README.md`: one table with one row
    per check (rule ID, how it was tested, result). No copy of explanation,
    tier or weight.
*   `tools/botcheck/docs/backlog.md` (Create): open items from A2.
*   `tools/linktools/extension/README.md`: replace the link to
    `05-extension.md` §7 with the reason in one or two lines.
*   `docs/ARCHITECTURE.md`: link to CLAUDE.md for versions and Echo notes
    instead of repeating them.
*   `README.md`: remove the hard-coded counts.
*   Not touched: `docs/DEPLOYMENT.md`, `site/posts/*.md`.

#### A4. Dead code (Delete)

*   `tools/dnstools/tls_chain.go` and `tools/dnstools/tests/tls_chain_test.go`.
    The owner approved this. The session the owner talks to does it, not a
    subagent.
*   Run `go run golang.org/x/tools/cmd/deadcode@latest ./...` without adding
    it to `go.mod`. Delete each reported function and its tests, except
    `*ForTest` exports and functions the `wasm` mains call. List every
    deleted test in the PR body.

#### A5. Guards (Create / Delete / Modify)

*   `platform/tests/size_test.go` (Create): `TestNoDuplicateHelpers`,
    `TestSizeBudgets` and `TestDocReferences`, as in the Technical Plan. Uses
    the standard library and `go-cmp` only.
*   `platform/tests/testdata/size_budget.txt` (Create): one line per Go
    package directory and per docs folder, computed after A1-A4.
*   `platform/tests/testdata/duplicate_allow.txt` (Create): the seven
    `limited` and the two `sentence`.
*   `scripts/audit-agent-gate.sh` (Delete).
*   `.githooks/pre-push` (Modify): delete the whole `while read` loop that
    calls the script. Keep the gofmt, vet, test and wasm vet steps.
*   `CLAUDE.md` (Modify): the three rules, and the wasm line.
*   `tools/mcptools/tests/routes_test.go` (Create) and
    `tools/mcptools/tests/testdata/routes.golden.txt` (Create): a test that
    writes the sorted output of `restRoutes` to a golden file. Every later PR
    proves that its routes are unchanged with this.

#### A6. Agent memory (outside git, after PR A merges)

*   Move the six other-project entries (proxmox05, proxmox04, Dating Engine
    ES logs, Dating Engine PR, VIDA Notion sync, moto g84) into the Dating
    Engine project's memory folder, with their index lines. They belong to
    VIDA infrastructure, which is the Dating Engine project.
*   Replace the old check counts in the botcheck memories with "see
    `report.go`". Fix the gone path in `botornot-research`.
*   Add one memory that records the guards, where the budgets live, and the
    pilot result.

### PR B

*   `platform/ratelimit.go` (Modify): rename `tooMany` to `TooMany` and
    export it. `ClientLimit` uses the new name.
*   `platform/text.go` (Modify): add `Sentence`.
*   `platform/tests/ratelimit_test.go` (Modify): `TooMany` cases for JSON,
    htmx and a full page.
*   `platform/tests/text_test.go` (Modify): `Sentence` cases moved from the
    dnstools and linktools tests (empty, lower-case start, `curl ` start,
    existing `.` `?` `!`).
*   `tools/botcheck/handler.go`: delete `limited`, pass `platform.TooMany`.
    `refuse` stays, because it also serves 400 and 503.
*   `tools/ciphertools/handler.go`: delete `limited`.
*   `tools/dnstools/handler.go`: delete `limited` and `sentence`, and call
    `platform.Sentence`.
*   `tools/dnstools/templates/page.html`: delete the `dns/slowdown`
    template and the `{{if .Retry}}` block.
*   `tools/iptools/handler.go`: delete the `limited` method.
*   `tools/linktools/handler.go`: delete `limited` and `sentence`, and call
    `platform.Sentence`.
*   `tools/linktools/templates/error.html`: delete the `link/ratelimited`
    template and its `Retry` link.
*   `tools/mailtools/handler.go`: delete `limited`.
*   `tools/speedtest/handler.go`: delete `limited`. Its traffic-cap 429
    (`BusyMessage`) stays.
*   Tests updated for the new 429 body: `tools/botcheck/tests/limits_test.go`,
    `tools/ciphertools/tests/limits_test.go`, `totp_test.go` and
    `hash_test.go`, `tools/dnstools/tests/limits_test.go`, `flow_test.go` and
    `handler_test.go`, `tools/iptools/tests/handler_test.go`,
    `limits_test.go` and `cidr_test.go`, `tools/linktools/tests/limits_test.go`
    and `ux_test.go`. Any mailtools test that asserts the old plain-text 429
    is updated too. Every changed assertion is listed in the PR body.
*   `platform/tests/testdata/duplicate_allow.txt` (Delete).
*   `platform/tests/testdata/size_budget.txt` (Modify): new sizes for the
    touched packages.

### PR C

*   `tools/mailtools/handler.go` (Modify): add `readUpload`, and have
    `dmarc` and `bimi` call it.
*   `tools/mailtools/engine.go` (Modify): an unexported `render` helper
    behind `RenderDMARC`, `RenderBIMI` and `RenderARC`. Their signatures don't
    change, so `tools/mailtools/wasm/main.go`, `tests/intelligence_test.go`,
    `tests/mail_test.go` and `tests/bimi_test.go` need no edit.
*   `tools/linktools/*.go` and `tools/mailtools/*.go` (Modify): delete
    comments that repeat the code, and any `deadcode` hits.
*   `platform/tests/testdata/size_budget.txt` (Modify): lower both packages.
*   PR body: the pilot measurement.

### PR D onwards (only if the pilot passes)

One PR per package: `tools/dnstools`, `tools/botcheck`, `tools/iptools`,
`tools/ciphertools/handler.go`, then `tools/mcptools/registry.go`, `link.go`,
`dns.go`, `cipher.go`, `mail.go`, `ip.go`, `botcheck.go`, `site.go` and
`owner.go`. Each PR does the same kind of work as PR C and lowers its budget
line. The mcptools PR must leave every
`tools/mcptools/tests/testdata/tools-list-*.golden.json` file byte-identical.

### Verification Plan

Run on the fresh `master` before the PR ("before") and on the branch
("after"), on the same machine, in the same environment (Mongo and the
IP2Location BINs present in both or absent in both).

*   **Build**: `make build` and `make wasm`.
*   **Tests**: `make test`. This includes the new guards and both wasm vets.
*   **Test count**: count the `"Action":"pass"` events in
    `go test -json ./...`, subtests included. The rule is
    after ≥ before − (tests deleted with dead code). The deleted tests are
    listed in the PR body.
*   **Coverage**: `go test ./... -coverpkg=./... -coverprofile=c.out`, then
    `go tool cover -func=c.out`. A drop of more than 1 percentage point in
    any package needs a reason in the PR body.
*   **Routes**: `routes.golden.txt` is unchanged.
*   **MCP**: the `tools-list-*.golden.json` files are unchanged.
*   **Goldens**: if `UPDATE_GOLDEN=1` was run, the PR body lists each changed
    key per file. Outside the 429 body, no key may change.
*   **bson**: `git diff master -G'bson:"'` is empty.
*   **Size**: Go bytes per package and docs bytes per folder, before and
    after, in the PR body.
*   **Browser**: start the server locally and click through each changed
    tool in the Claude desktop app's built-in browser: a normal result, an
    empty submit, and a 429. Limits are not configurable, so get the 429 by
    repeating the request until the limiter answers. For linktools also check
    the extension's short link. For mail and cipher also check the
    in-browser wasm pages.

*Drafted with EGM*
