# Changelog

All notable changes to `@ismalicious/mcp-server` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.12.0] - 2026-12-18

First-run fixes, from an audit of what a developer without a key meets on
each path (npx, the remote URL in Claude Code, Cursor and VS Code, Glama),
and the API's own advised action on `check_indicator` (owner decision D-9).

### Changed

- `createServer`'s option `rustBaseUrl` is now `keyedBaseUrl` (same meaning,
  same default). The package no longer ships source maps.
- **`check_indicator` relays the API's `recommendedAction`, and its verdict
  reads it.** Until now the tool ran a ladder of its own and answered
  `block` for an IP the API sent to `escalate` — a high risk level without
  an explicit malicious flag — while `check_indicators`, the site and the
  SOC connectors relayed `escalate`. The action is now
  `evidence.recommendedAction` as the API writes it: `block`, `escalate`,
  `review`, `monitor`, or `unverified` where the API says `allow` (D-03), and
  `review` when a body carries none, as `/bulk/check` does. `verdict` is a
  reading of that action (`block` → `malicious`; `escalate`, `review` →
  `suspicious`; `monitor` → `suspicious` on a threat listing, `not_listed`
  otherwise; `allow` → `not_listed`), `malicious` is the API's flag and
  `risk.level` its level. One function relays the action for both tools.
  The headline words `escalate` (« listed by 20 sources at high risk;
  escalate to an analyst before blocking ») and `monitor`. A hash nobody has
  seen now advises the API's `review` (was `unverified`); its verdict stays
  `unknown`. The NSRL rule (a known file a feed lists is never `block`) moved
  into the API's ladder, so every surface applies it.

- **Remote: a tool call without a key is answered as a tool result, not an
  HTTP 401.** It is `isError: true` with `error: "unauthorized"`, a message
  naming the tool and a hint giving the ways to a key. With a 401, Claude
  Code, VS Code, Cursor and every client built on the MCP SDKs start an OAuth
  discovery, which this endpoint does not offer them, and the agent saw
  `HTTP 503 trying to load OAuth metadata` instead of the hint. Still no
  anonymous call: every tool is refused without a key, `exploited_cves`
  included, before any request reaches the API. A keyless `resources/read`,
  an oversized keyless body and a sent key that is malformed or refused keep
  their 401.
- **Key hints name a way in for someone with no account.**
  `https://ismalicious.com/app/account` alone sent newcomers to a login form.
  Local server: call `bootstrap_key` with the user's email, or sign up at
  `https://ismalicious.com/auth/register?ref=mcp-stdio`. Remote: sign up at
  `…?ref=mcp-remote`, or one request to `POST /api/keys/instant`, then the
  `Authorization` header, with the Claude Code command line.
- A key the local server was given and the API refused no longer points to
  `bootstrap_key`, which is not offered when a key is configured: the hint
  says to compare the pair with the account page.
- `bootstrap_key`'s description says to call it first without a key, that it
  unlocks the other tools at once, and never to invent an email. The keyless
  `instructions` line names the tools a key unlocks, and the startup log says
  how to get one.
- Tool descriptions open with when to call them: `check_indicator`,
  `get_cve`, `recent_cves`, `search_indicators`, `exploited_cves`,
  `detection_rules`, `check_package`; `check_url` says to use
  `check_indicator` when the user asks about a reputation. `exploited_cves`
  no longer says it works without a key on the remote endpoint.
- `server.json`: the key descriptions give the signup and one-request key.

### Added

- `handleStreamableHttp` takes an `onRequest` observer: once per parsed
  POST, whether a key was sent and, for each request, its JSON-RPC method,
  the tool name of a `tools/call` and the `clientInfo.name` of an
  `initialize`. Names only, never arguments or the credential; it runs before
  a keyless tool call is refused, so the attempt can be counted. A host uses
  it to tell agents that call tools from directory crawlers that only list.

## [0.11.0] - 2026-12-16

### Added

- `check_package`: whether a package dependency is listed as malicious, or
  the release installed as a compromised release of a legitimate package (the
  supply-chain worm waves), in npm, PyPI, Go, Maven, crates.io, RubyGems,
  NuGet, Packagist, Hex, GitHub Actions, VS Code and browser extensions.
  `name` with `version` and `registry`, or `packages` with up to 1,000 at once
  (a lockfile). `verdict` is `malicious`, `compromised-release`,
  `compromised-other-release`, `not-listed` or `no-verdict` (`reason`:
  `held`, `stale`, `reviewed`), the answer of the package's page on
  ismalicious.com, which it links; it names no source. A batch's headline
  counts an entry sent without a version apart: its `compromised-release`
  says the package has listed compromised releases, not that one is
  installed. One request of the
  monthly quota per distinct package. It calls `GET /check/package` and
  `POST /check/packages`, which only the website serves, so it follows
  `ISMALICIOUS_WEB_BASE` (`surface: "web"`).
- The remote transport takes `webBaseUrl` (and `webHttp` for tests): the base
  of the tools only the website serves. Without it they went to `baseUrl`,
  an internal address, which has no such route.

## [0.10.0] - 2026-11-21

Not published on its own: first shipped on npm in 0.11.0.

### Added

- `check_indicator` keeps `attribution` when the API sends it (2026-12-06):
  the C2 framework an address serves (`dualUse` when only a policy listing
  names it, a tunnel or reverse proxy both sides run), the threat actor a
  sample is filed under (with `basis`) and the ransomware group a ransom-note
  address belongs to, by name, at most five each. The source's attribution,
  never part of `verdict` or `recommendedAction`.
- `infrastructure.attributes` derived from categories knows
  `vulnerable-driver` and `dual-use-tool`.

### Fixed

- `list_alerts` and `ack_alert` work on the default base. They called
  `https://ismalicious.com/api/alerts`, which the web app serves to a
  signed-in browser only, so every call answered 401 and was reported as a
  rotated or revoked key while the same key worked for every other tool.
  With `ISMALICIOUS_API_BASE` at its default they now call
  `https://api.ismalicious.com`, which takes the key; any other
  `ISMALICIOUS_API_BASE` is used as set.
- `watch_dependencies`'s description no longer says that sending the same
  project name again replaces its file. Each call creates a new lockfile
  source and uses one unit of the plan's watched-source quota; a project's
  file is updated by re-uploading it at
  https://ismalicious.com/app/surveillance/stack.

### Changed

- `check_indicator` answers `verdict` `not_listed` with `recommendedAction`
  `unverified` for an IP, domain, URL or hash no threat source lists, where
  it answered `clean` / `allow`. The site writes « Not listed » for the same
  indicator, and not being listed is not evidence of safety, whereas an
  agent acts on `allow` (owner decision D-03, 2026-11-20). `clean` and
  `allow` are no longer values of `verdict` and `recommendedAction`; an agent
  that matched `clean` matches `not_listed`, and one that waited for `allow`
  reads `unverified` as nothing to act on either way, like `unknown`. Email
  addresses and phone numbers are unchanged: never `not_listed`, `unknown`
  when no source holds them.
- The `not_listed` headline ends with « not being listed is not evidence of
  safety ». A file NIST's NSRL knows and no threat source lists is
  `not_listed` too (it was `clean`), and its headline says NSRL tells what the
  file is, not that it is harmless.
- An indicator a threat source lists is never `not_listed`, reputation
  counters or not: with zeroed counters it now takes the risk-level fallback
  (`suspicious`, or `malicious` at high and critical) instead of `clean`.
  The gate (`check_url`) still says `clean` for such a document.
- `check_indicators` relays the API's `allow` (the last rung of the Data
  Trust ladder, where a not-listed or below-threshold row lands) as
  `unverified`; no row is `allow` any more. The other actions are relayed as
  the API sends them.
- A headline or row error that said « not a clean verdict » says « not a
  safety verdict ».
- `check_url` and `scan_before_use` are unchanged: they return the gate's
  `block | warn | allow` decision.

## [0.9.0] - 2026-11-16

Not published on its own: first shipped on npm in 0.11.0.

### Added

- `detection_rules`: the YARA and Sigma rules isMalicious redistributes, each
  with its source and licence, and its author when one is named. A search (`GET /rules/{kind}`, `kind`
  `yara` or `sigma`) by `query` (name or description, 100 characters at
  most), `attack` (an ATT&CK technique; `T1059` matches its sub-techniques),
  `cve`, `source`, `minLevel` (Sigma) or `minScore` (YARA), `modifiedSince`,
  `limit` 1-20 (default 10) and `cursor`; each row is id, name, source,
  author, `license`, the Sigma level or the YARA score, techniques, CVEs and
  last change, never the rule text. With `id` (`indicator--<uuid>`): one rule
  (`GET /rules/{kind}/{id}`) with its description (500 characters at most),
  source path, ref and URL, version and text (`content`). A text above 12,000
  bytes, or one whose JSON would pass the result limit, is never cut: it is
  left out with `contentOmitted`, `contentBytes` and the REST URL that returns
  it, on `ISMALICIOUS_API_BASE` (on the public API host for the remote
  endpoint). Every answer carries the rules notice and `untrusted: true`: rule
  text is third-party content. `id` with any search argument, `minLevel` with
  YARA and `minScore` with Sigma are `invalid_params` before any request. A
  403 reads `forbidden` with the API's message (Pro, Enterprise or a running
  feed trial) and a hint built from the offer the API sends: the feed trial's
  link, a payment on hold to settle, or the upgrade link. A 404 reads
  `not_found` with where ids come from; a 410 (a rule its source withdrew)
  `bad_request` with the id served in its place; a 503 `not_ready` (a kind not
  loaded yet) `upstream_error` with a hint to retry after `Retry-After`, not
  an outage one. Read-only, needs a key, cached 15 minutes on the normalised
  arguments, 10 s timeout, no request of the monthly quota.
- `list_alerts`: one page of the alert inbox (`GET /alerts`), open and
  acknowledged alerts by default, most recent activity first. Filters
  `status`, `severity`, `eventType`, `entityType` (subsets of the API's own
  values, checked before the call: an unknown one is `invalid_params`, where
  the API would answer 500) and `search`; `limit` 1-50 (default 20) and
  `offset`. Each alert is a compact line (id, type, severity, status, entity,
  title, description cut at 300 characters, source, confidence, dates); a CVE
  alert (`cve.finding`) adds `findingId`, `cveId`, `priority` and the
  notices its payload carries. `hasMore` says another page follows at
  `offset + returned`, also when the result limit drops tail alerts.
  Read-only (`readOnlyHint: true`, `openWorldHint: false`), needs a key, never
  cached, no request of the monthly quota.
- `ack_alert`: set one alert's status, `ACKNOWLEDGED`, `RESOLVED` or `OPEN`
  (`PATCH /alerts/{id}`); an id outside the inbox reads as not found, with
  where ids come from. A CVE alert's answer names the finding the API moved
  (`finding: { id, status }`) and says that the finding, and every member's
  copy of the alert, follow for the whole organization; the alert's status is
  the one the API returns. `readOnlyHint: false`, `destructiveHint: false`,
  `idempotentHint: true`; needs a key, never cached.
- For an organization API key both tools work on the organization owner's
  inbox, as `GET /alerts` does; their descriptions say so. Neither is in the
  read-only profile of a Google-connected account (`allowedTools`), which is
  unchanged.
- `get_cve` takes an external id as well as a CVE id: GHSA, PYSEC, GO,
  RUSTSEC, PSF, EEF, JLSEC, BIT, EUVD, GCVE…, the bundle advisories (USN,
  RHSA, ALSA, RLSA, DSA, SUSE-SU…), Exploit-DB, ZDI, Microsoft bulletins and
  Metasploit module paths. One CVE comes back as its record with
  `resolvedFrom`; several as `candidates` (at most ten, newest first, `count`
  the total the id names) to look up by CVE id. The advertised `id` pattern
  takes every shape the tool accepts, `ECHO-CVE-…` and `ROOT-CVE-…` included.
  Still one request: the API answers `GET /cve?id=<external id>` with the
  record, or with `300` and the list. Cached per scheme and id, so two GHSA
  ids never share an answer.
- `get_cve` lists the CVE's external ids by relation (`identifiers`: `alias`,
  `bundle`, `exploit-module`, `exploit-reference`; the first six, the total
  in `identifiersTotal` when cut).
- `get_cve` says how many Metasploit Framework modules cite the CVE
  (`exploitation.metasploit`, a count; module metadata © Rapid7, Inc.,
  BSD-3-Clause). The module paths are external ids, under
  `identifiers["exploit-module"]`, after the aliases: a CVE with six aliases
  or more shows none of them here (`GET /cve?id=` lists them all). A module
  is a public exploit, not an observed exploitation.

- `watch_domain`, `watch_dependencies` and `ack_finding` pass on the notices
  the API sends with a finding (`notices`): VulnCheck's Service Terms (§12)
  ask for « This product uses data from VulnCheck (https://vulncheck.com). »
  in every output that carries its ranges. Each finding line names the ones
  it rests on, and `watch_domain`/`watch_dependencies` list them once for all
  the findings counted, the ten shown and the rest. Absent when none applies.
- `get_cve`, `recent_cves` and `exploited_cves` carry an `attribution` block:
  MITRE's CVE copyright designation with the CVE Program Terms of Use
  licence, which the terms require in every copy of a CVE record, and the NVD
  notice. `get_cve` also lists the sources the answer draws on (at most ten;
  the full manifest is `GET /cve/attribution`, free) and the values served
  against their publisher's terms (`restricted`). Read from the API's
  `attribution`; against an older API the notices come from constants held
  equal to the API's own list by a test.

### Changed

- `HttpClient`, the exported type of the client a `createServer({ http })`
  embedder may pass, gains `patch(path, body, options)` (`ack_alert`). The
  default client sends it with a JSON body, never retries it, and follows a
  redirect of it only on 307 or 308, like a POST.

- `server.json` sends the MCP registry's reader to https://ismalicious.com/mcp,
  the page listing every tool and the install, as `package.json` already did;
  it named `/prompt-injection-scanner`, a page about one tool. The registry
  reads it on the next publish, and `mcp-publish.yml` only publishes a
  version npm does not hold yet: 0.8.0 is already on npm, so this change goes
  live with 0.8.1 or later, never with a re-run at 0.8.0.

- Started without a key, the local server's instructions name every tool it
  lists (`bootstrap_key` and `exploited_cves`, the tools with
  `requiresKey: false`) instead of saying only `bootstrap_key` is available,
  which contradicted its own tool list.

- `get_cve` keeps under 4 KB with the attribution block: at most 5 affected
  packages (was 8), 3 vendor advisories (was 4), 5 references (was 8) and a
  400-character description (was 600). The totals still say how many the API
  sent.
- `get_cve` stays under 4 KB with every list full, the CNA's declared
  products, the external identifiers and the Metasploit count included: the
  CNA block (`cnaAffected`, at most 3 entries of 3 ranges) takes the room the
  other lists leave, and when even its count leaves the answer over 4 KB the
  references give way, last first, down to one (`referencesTotal` says how
  many it would have listed; the CVE page at `url` has them all).
- `exploited_cves`: the description states the API's new order — CVEs first
  attested inside the window before those only seen again in it, confirmed
  first in each, then the most recent evidence. It used to say « confirmed
  first » across the whole window, the order the API gave before this change.
- `RemoteSharedState.readingBodyBytes`, the bytes reserved from the body
  budget, is optional and read as 0 when absent, so a shared state built
  as 0.8.0 built it, without the field, still compiles and counts from 0.

### Fixed

- `bootstrap_key` tells the issuance route's two per-IP refusals apart. Only
  the MCP bucket's (« One API key per address per day ») says a key was
  already issued on this channel (`quota.limit: 1`). The shared bucket's
  (« Too many API keys requested from this address »: three keys a day
  across web, curl and this tool) now says that allowance is spent and no
  key was issued here, retry after the wait given or register
  (`quota.limit: 3`); it used to point the agent at a key it never received.
  The mailbox and daily-cap refusals keep the generic envelope.
- README, remote endpoint: `resources/list` and `resources/templates/list`
  are listed among the methods answered without a key, as they always were.
  The key check charges no request and no scan but counts once against the
  per-minute burst limit; the 5-minute window after it only delays the
  endpoint's own 401 (the API authenticates every tool call) and lets that
  key's cached results replay; a check that gets a 5xx or times out lets the
  request through.
- README: `watch_dependencies` is not idempotent, contrary to the 0.8.0
  notes below, which say all three monitoring tools are: each call creates
  a new lockfile source, so a retry after a timeout can use a second one, or
  get 402 on Free. Its `idempotentHint` is unchanged.

### Security

- Remote endpoint: the shared result cache keys a call on the SHA-256 of its
  normalised arguments rather than on their JSON, so an oversized argument
  no longer makes an oversized key. Which calls share an entry is unchanged.
- `check_indicators`: a cached batch keeps each indicator refused before
  sending as its position and rebuilds the row on replay. Refused input,
  which charges no request, could fill the cache shared by every caller
  (~640 KiB an entry for 100 inputs of 2,048 characters) and evict the
  others' entries. The answer, `_cache` marker included, and billing are
  unchanged.
- The result cache drops expired entries among its 16 least recently used
  on each store, besides when their key is read again.
- Remote endpoint: the request bodies one process is reading at once share
  a budget, 256 MiB by default (`bodyBudgetBytes` option, exported as
  `BODY_BUDGET_BYTES`). A declared `Content-Length` is reserved before the
  first byte is read, a chunked body as its bytes arrive, and the
  reservation is released when the read ends, fails or the caller hangs
  up. A request that would pass the budget gets 503 with `Retry-After: 5`
  and a JSON-RPC error (`-32000`, `id: null`), like the transport's other
  refusals. Before, an accepted key could keep any number of 15 MiB bodies
  in memory on calls that never reach the API (`ping`, `tools/list`). The
  per-request limits (15 MiB with a key, 64 KiB without) are unchanged.

## [0.8.0] - 2026-10-23

### Added

- `exploited_cves`: the CVEs with attested exploitation in the last `days`
  (default 7, at most 30), `confirmed` (CISA KEV, CISA SSVC active, or two
  independent catalogues) or `reported` (one catalogue), confirmed first, each
  with severity, CVSS, EPSS, first and last exploitation evidence, KEV date,
  whether a patch exists, the sources, and how many indicators in the dataset
  were tagged with it this week (absent when unknown, never 0). `GET
/cve/exploited`; works without a key (IP rate limit), so it is also offered
  in bootstrap mode. Cached 10 minutes.
- `watch_domain`: start vulnerability monitoring of a public website (`POST
/surveillance/sources`, kind `DOMAIN`). Returns the source, the components
  read and the findings already open with priority and fix. Uses one watched
  source of the plan; a domain already watched is returned as it is.
- `watch_dependencies`: the same for a project's lockfile or SBOM text
  (package-lock.json, composer.lock, requirements.txt, Gemfile.lock,
  Cargo.lock, CycloneDX JSON; at most 5 MiB), dev dependencies left out
  unless `includeDev`. The content is sent, never a path.
- `ack_finding`: set one finding's status (`ACKNOWLEDGED`, `PATCHED`,
  `NOT_AFFECTED`, `SNOOZED` with `snoozedUntil`, at most 90 days ahead)
  through `POST /surveillance/findings/bulk-status`; an id of another
  organization reads as not found.
- The three monitoring tools are the first that change the account:
  `readOnlyHint: false`, `destructiveHint: false`, `idempotentHint: true`.
  A source-quota refusal (402) says how to free or buy a source.

## [0.7.1] - 2026-10-22

### Fixed

- `get_cve` no longer reports `exploitation.weaponized`, `zeroDay` or
  `exploitCount`, and its description no longer promises them. Their source,
  ZeroDayClock, was retired on 2026-09-16; the API still sends the columns,
  and the two booleans default to `false`, so every CVE catalogued since then
  came back "not weaponized, not a zero-day" whatever its exploitation.
  Exploitation evidence is now what is still collected: CISA SSVC
  (`none`/`poc`/`active`), Exploit-DB ids, a Nuclei template and Microsoft's
  exploited flag, with KEV and EPSS beside it. The description says that no
  recorded evidence is not proof a CVE is unexploited.

### Added

- `get_cve` returns `affectedPackages` (OSV.dev: ecosystem, package,
  `introduced`, `fixed`; first 8) and `vendorAdvisories` (CSAF: publisher,
  id, title, url; first 4), which `GET /cve?id=` has sent since the OSV and
  CSAF ingestion. `affectedPackagesTotal` / `vendorAdvisoriesTotal` say how
  many the API sent when the list was cut. The answer stays under 4 KB.
- `recent_cves` points to `get_cve` for EPSS, KEV, exploitation evidence,
  affected packages and advisories.

## [0.7.0] - 2026-10-17

### Added

- A remote transport: MCP Streamable HTTP (2025-03-26 and 2025-06-18),
  served at `https://api.ismalicious.com/mcp` and exported as
  `handleStreamableHttp(request, options)` from
  `@ismalicious/mcp-server/streamable-http`, on web-standard `Request` and
  `Response`. Stateless: one JSON-RPC message (or a batch of up to 10, run
  in order, at most one `tools/call`) per POST, one `application/json`
  answer, 202 for notifications, 405 for GET and DELETE, no session id. A
  message without a string or number id is never run unless it is a
  `notifications/*`: a `tools/call` without an id would be a billed call
  nobody may answer. Anonymous bodies stop at 64 KiB, and a sent key is
  checked before the body is read.
- The key arrives with each request: `Authorization: Bearer
<apiKey>:<apiSecret>`, its base64, `Basic`, or `X-API-KEY`, read in the API's
  order. Both spellings of one key normalise to the same value. Without a
  key, `initialize`, `tools/list` and `ping` answer (directory crawlers) and
  a tool call gets 401. A key that is sent is checked with
  `GET /gate/quota`, which bills nothing, under its own User-Agent
  (`ismalicious-mcp-keycheck/`, not counted as a tool call); a refused key
  gets 401 with a plain `{error, message}` body, which MCP clients report
  as an authentication failure, and an accepted one is not checked again
  for 5 minutes. An outage there does not fail the request.
- Remote deadlines: `check_indicators` stops at 50 s, under the edge's read
  timeout; the timeout hint no longer invites a retry without saying it is
  billed.
- Remote mode in `createServer` (`remote: true`): tools marked `localOnly`
  are neither listed nor run (`check_password_exposure`, whose input must
  not leave the caller's machine), the instructions drop their line,
  `tools.listChanged` is `false`, and an exception's text (a socket error
  naming an internal host) is replaced by a generic message.
- `shared` in `createServer`: a result cache and in-flight calls used by
  several instances. The remote transport builds one instance per request
  and shares one state per process, so a repeat within a tool's cache
  lifetime is free remotely as it is locally. Entries are keyed on who asks.
- `extraHeaders` and `userAgent` in the HTTP client: the remote transport
  forwards the caller's address headers and sends
  `ismalicious-mcp/<version> (streamable-http)`, which the API still counts as
  MCP. The client's own headers (`X-API-KEY`, `User-Agent`, the tool name)
  cannot be replaced through `extraHeaders`.
- `server.json` declares the remote under `remotes`.

### Changed

- On a remote server, the 401 hint names the `Authorization` header instead
  of the environment variables, and timeout and network hints no longer
  point at local settings.

## [0.6.1] - 2026-10-04

### Added

- The `rate_limited` envelope carries `upgrade`, the offer of the 429 body:
  `primary`, `url`, `options` (the plans a Free account's quota refusal
  offers, each with `plan`, `name`, `requests_per_month`, `price_monthly_eur`
  and a checkout `url`), `promo_code`, `upgrade_required` and
  `billing_issue`. Additive.

### Fixed

- The hint of a monthly or scan quota refusal follows the API's offer instead
  of sending every caller to /pricing: the plans on offer with their links for
  a Free key (Basic, which /pricing does not show, included), the Enterprise
  quote form for Pro and Enterprise, the account page for a Basic key, and
  "settle the payment" for a paid subscription on hold. /pricing remains the
  fallback when the body offers nothing.
- The keyless monthly cap per IP (`X-RateLimit-Reason: monthly`) reads as a
  `monthly` quota until the 1st, not as a burst whose `retry_after` was a
  27-day wait.
- `bootstrap_key` reads a 429 as "one key per address per day" only when the
  body is the issuance limiter's own refusal. Any other 429 keeps the generic
  `rate_limited` envelope instead of telling the agent to use a key that was
  never issued.

### Changed

- `search_indicators` says what it costs on the default base: one request of
  the monthly quota, as on the API host. `https://ismalicious.com/api/search`
  used to meter nothing but the burst, so a Free key searched without limit
  there and was charged on `api.ismalicious.com`; the web route now counts it
  (2026-10-04). No behaviour change in the server itself.

## [0.6.0] - 2026-10-01

One new tool: `scan_email` reads a whole email message, not one address, for
phishing and malware. It calls `POST /mail/scan`, so this release is published
after the API that serves it (PUBLISHING.md); against an API without the route
the tool answers `not_found`, and nothing else changes.

### Added

- `scan_email`: send the raw message (`eml`, up to 10 MiB, preferred: its
  attachments are read for structure, never run) or the fields you already
  parsed (`message`: `headers`, `from`, `replyTo`, `returnPath`, `subject`,
  `text`, `html`, `attachments` with names, types and any of `sha256` /
  `sha1` / `md5`), plus what you know about your own receiving system:
  `authservId`,
  `trustAuthenticationResults`, `trustedHops`, `connectingIp`. Exactly one of
  `eml` and `message`; anything else is refused before a request.
- The answer is the API's own verdict, projected under 4 KB: `verdict`
  (`malicious` / `suspicious` / `clean` / `inconclusive`),
  `recommendedAction` (`quarantine` / `review` / `warn` / `deliver`),
  `riskScore`, a `headline` to relay, the six strongest `reasons`, the
  `sender`, `authentication`, `connectingIp`, the links and attachments that
  carry a signal (`links.flagged`, `attachments.flagged`), addresses and
  numbers in the body the dataset flags (`contacts`), prompt-injection findings
  aimed at an AI reading the mail (`injection`, hidden text included) and
  `coverage.skipped`, what the scan could not check and why. Hosts are written
  defanged (`evil[.]example`).
- Beyond hashes and names, the answer carries what the scan read in the message
  itself: brand look-alikes in the sender, `Reply-To`, links and display name
  (`sender.brand_lookalike`, `link.brand_lookalike`,
  `headers.display_name_brand`: the brand and its real site are named);
  whether the sender's domain can be forged (`sender.spoofable`, from its DMARC
  policy); domains registered in the last 45 days that looked like an
  impersonation; and, from a raw message, the structure of attachments
  (`attachments.flagged[].detectedType` and flags such as `disguised_program`,
  `macro_project`, `remote_template`, `archive_risky`, `pdf_launch`,
  `html_smuggling`), the addresses found inside them and inside an attached
  message, read as a message of its own (`links.flagged[].origin` and `from`).
- What the verdict means: `malicious` needs a listing in the dataset (the shape
  of a message alone asks for a `review` at most); `clean` is a positive claim
  and needs your own system's DMARC pass (`authservId` or
  `trustAuthenticationResults`) from a sender domain the dataset knows as
  established, so a message with nothing against it and no such evidence is
  `inconclusive`, which is not safe; `deliver` is no
  objection from this scan, never a reason to release a message another engine
  quarantined. A body the server cannot read is reported as unscanned and sent
  to `review`, never delivered.
- One scan of the scan meter per message, whatever its size, never a request of
  the monthly quota. Never cached (every message is a meter event), 20 s
  timeout (`ISMALICIOUS_TIMEOUT_SCAN_EMAIL_MS`), counted by the API as
  `mcp_tool_scan_email`.

## [0.5.0] - 2026-09-30

Email addresses and phone numbers get a real verdict, and each call waits
less. Until this release an email address or a phone number sent to
`check_indicator` was looked up as the domain `user@host` or `+336…`, came
back `clean` / `allow`, and was charged a request: a false allow for the
indicators an agent triaging mail or calls sends most. The two tools that
take indicators now type them locally before any request, `check_indicator`
asks for the `fast` level (cached data, no live DNS, WHOIS or OTX call) by default, and the client keeps its
connection, caches results briefly and shares identical calls in flight.

The `fast` level, and the email and phone verdicts, need the matching API
deploy, and this release is published after it (PUBLISHING.md). A server that
predates it reads `fast` as `standard` for an IP, a domain or a URL, but for
a hash it stores `enrichmentLevel: "fast"` in the document it caches for 30
days. An email address or phone number it answers as a domain comes back
`unknown` / `unverified` with a note, never `clean` / `allow` (see Fixed).

### Added

- `check_indicator` checks email addresses and phone numbers: same route
  (`GET /check`), same cost (one request). The API answers them from its
  dataset only — listings of the address or number, the sender domain's
  reputation, disposable and MX facts from cached DNS — and never calls one
  clean: not being in our sources is `unknown` / `unverified`. A listing makes
  it malicious at source confidence 70 or more, or with two independent
  publishers at 60 or more; one list below that is `suspicious`. The result
  adds `lookupStatus` (`found` / `unknown`), up to five `reasons`, and an
  `email` block (`domain`, `disposable`, `freeProvider`, `mx` true, false
  for a null MX, or null when no cached DNS answer lists an MX,
  `domainReputation`) or a `phone` block
  (`e164`, `countryCallingCode`, `resolvedWith`). A new optional `country`
  (ISO 3166-1 alpha-2) resolves a number written in national format
  (`06 12 34 56 78` with `FR` is `+33612345678`), sent as `country=`.
- `check_indicators` takes email addresses and phone numbers in the same
  batch as the other kinds, and the same optional `country`. Their rows carry
  `type: "email" | "phone"`, `lookupStatus`, and `recommendedAction`
  `unverified` when nothing is known either way.
- Local typing before any request (`src/indicators.ts`), shared by both
  tools. Input is NFKC-normalised, so full-width digits, `＠`, `－` and `．`
  from CJK text read as ASCII, and `。` separates labels. Defanged input is
  refanged — `hxxp(s)` in any case, `[.]` `(.)` `{.}` `[dot]`, `[:]`, `[@]`
  `[at]`, `[/]`, surrounding brackets or quotes, trailing sentence
  punctuation — and the refanged value is what is sent. A result, or a bulk
  row, carries `input` when it differs. Also read as what they hold: a
  display-name address (`Name <a@b.com>`), a contact link with or without
  `//` (`mailto:` with `?subject=…` when it holds an address; `tel:` with
  `;ext=…`, `sms:` with `?body=…`, `callto:` and `sip:` when what they dial
  is a number, typeset as below or not), a
  spreadsheet export's `=+1…`, `="+1…"` or `'+1…`, a number as typeset
  (no-break or thin spaces, typographic dashes, `(+33)`, `+44 (0)20`,
  `030/1234567`, a trailing extension or line label such as `cell` or
  `(mob)`) and a labelled hash (`sha256:…`,
  `SHA256: …`, `MD5=…`; a label that does not match the length is refused).
- A URL with a scheme is sent as the API reads it: scheme and host
  lowercased (`HTTPS://PHISH.EXAMPLE/login`), an IPv6 host compressed and
  lowercased (`[2001:DB8:0::1]` is `[2001:db8::1]`), `https:/host` read as
  `https://host`, the userinfo dropped (`http://paypal.com@evil.example/` is
  `http://evil.example/`), and the root dot after the host too
  (`http://evil.com./login` is `http://evil.com/login`, as `evil.com.` alone
  is `evil.com`; so is `evil.com./login` without a scheme). An IDN host keeps
  the form it was typed in.
- `check_indicator` `enrichment: "fast"`, now the default: cached
  intelligence only, no live upstream call before the answer. Facets the
  cache did not hold come back in `meta.pending` (`dns`, `whois`, `circl`…),
  the API fetches them in the background, and only then does the headline
  ask for one re-check after a few seconds, saying that the answer stands if
  they are still pending then (each re-check is a billed request); such a
  result is never replayed from the client cache, so that re-check reaches
  the API. A hash nobody has
  cached may still wait up to ~2.5 s on CIRCL. `standard` (may call DNS, OTX
  or CIRCL before answering) and `basic` (no risk score) are unchanged.
- `check_indicator` projection: up to three evidence `reasons` from the API
  (`evidence.reasons`, else the score factors that raised the score), minus
  the risk summary. For a hash: `file` (family, file type, MIME type, name,
  size, signature, tags, the file's other digests), `categories` and
  `lookupStatus`; the malicious headline names the family. A citing source
  reached through another digest of the same file says `via: "alias"`, one
  reached through a listed range `via: "cidr"`. OTX pulse content is not
  surfaced.
- `tools/list` gives every tool a `title` and MCP `annotations`: the lookup
  tools are read-only, idempotent and open-world; `bootstrap_key` is not
  read-only, not idempotent and not destructive. Names, schemas and order
  are unchanged apart from the inputs listed here.
- Connection reuse: requests go through `node:http` / `node:https` with one
  keep-alive pool per scheme (16 sockets, idle sockets kept 30 s) instead of
  the global `fetch`, whose sockets closed after 4 s idle — less than the
  pause between two tool calls of an agent, so nearly every call paid a new
  TCP and TLS handshake. Responses are requested with gzip or brotli.
  A GET that fails on a reused socket before any response (`ECONNRESET`,
  `EPIPE`, socket hang up) is retried once; a POST never is. Only same-host
  redirects are followed, at most three, since the request carries the key;
  the `fetch` wire used behind an env proxy on an older Node follows the
  same rule (`redirect: "manual"`).
- One unauthenticated `GET /health` after `initialize`, only when a key is
  configured, so the first tool call finds the connection open. Never
  awaited, never billed; `ISMALICIOUS_PREWARM=0` turns it off, and the
  Docker image sets it. Listing tools still makes no request.
- Result cache and shared calls: a successful result is replayed to an
  identical call (same key, tool and normalised arguments — a defanged and a
  plain form of one indicator are the same call, and each gets its own
  `input`) for 60 s (`check_indicator`,
  `check_indicators`, `check_url`), 1 h (`get_cve`) or 5 min (`recent_cves`,
  `search_indicators`); `scan_before_use` and `bootstrap_key` never are. 500
  entries at most; errors and results with pending facets never stored. A
  replay costs no request and says so:
  `meta.cached`, `meta.ageSec` and `meta.latencyMs: 0`, or a top-level
  `_cache` on results without `meta`. Identical calls in flight share one
  request, aborted only when every caller has cancelled.
- `meta.latencyMs`: the client-measured time of the call's round trips.
- `check_indicators` rows keep the API's `pending` (`["circl"]` for a hash
  whose lookup outlasted the API's deadline), and the result counts them in
  `pendingRows` with a note to re-check them once: that `unknown` is not
  settled.
- Environment: `ISMALICIOUS_WEB_BASE` (base for `bootstrap_key`, the one
  route only `https://ismalicious.com/api` serves; defaults to
  `ISMALICIOUS_API_BASE`, or to `https://ismalicious.com/api` when that is
  `https://api.ismalicious.com`), `ISMALICIOUS_CACHE_TTL_S` (`0` turns the
  cache off, `N` caps every lifetime at N seconds), `ISMALICIOUS_PREWARM`,
  and `ISMALICIOUS_TIMEOUT_<TOOL>_MS` (one tool's timeout, e.g.
  `ISMALICIOUS_TIMEOUT_CHECK_INDICATOR_MS`, winning over
  `ISMALICIOUS_TIMEOUT_MS`, so failing fast on one call no longer cuts the
  60 s batch).
- `src/__tests__/tools-parity.test.ts`: the tool names, in order, against
  the lists the API and the website keep, run by this package's suite. It
  skips a list that is absent, as in the public mirror.

### Changed

- The domain kind is an allowlist: two or more labels of letters, digits,
  hyphens and underscores (IDN labels with a punycode form too), an
  optional `:port`, 253 characters at most. A label may start or end with a
  hyphen (`secure-login-.blogspot.com`, `foo-.tumblr.com`), as browsers and
  the API's ingestion allow; the last one may not, nor be all digits.
  Anything else — `localhost`,
  `*.evil.com`, a number written with its keypad letters
  (`+1-800-FLOWERS`), a URL whose host is not a dotted domain or an IP
  (`https://intranet/`, `file:///x`) — is refused as below, where it used to
  be sent as a domain and answered `clean` / `allow`.
- SHA-512, SHA-384, TLSH, ssdeep and hexadecimal strings that are neither
  MD5, SHA-1 nor SHA-256 are refused before any request: `invalid_params`
  from `check_indicator`, a per-row `error` from `check_indicators` for a row
  that is never sent and never charged (the result counts them in
  `refused`). They used to go down the domain path, come back `clean` /
  `allow`, and cost a request. An imphash is 32 hex characters and is still
  looked up as an MD5.
- `check_indicators` returns its rows in input order, refused rows in place;
  a row with no match in the answer is appended after them.
- List results no longer shrink to five rows. `check_indicators` (48 KB) and
  `search_indicators` (32 KB) drop whole rows from the end when over their
  cap and say so with `returned`, `omitted`, `truncated: true` and a `note`;
  `malicious` still counts every row, and `check_indicators` adds
  `maliciousReturned` and `maliciousOmitted`. A 100-row batch of SHA-256
  hashes or of 150-character URLs now comes back whole.
- Tool descriptions say which tool to pick and what it costs:
  `check_indicator` is the tool for any single indicator of the six kinds;
  `check_indicators` lists every `recommendedAction` value (`block`,
  `escalate`, `review`, `monitor`, `allow`, `unverified`) and the billing
  rule; `search_indicators` gives its cost per host. Server instructions
  follow.
- `X-Ismalicious-Tool` counters start at this release (see Fixed): from it,
  the API counts each tool under `mcp_tool_<name>`; before, all but the two gate
  tools landed in `mcp_tool_unknown`. The named series starting at the
  release date is that break, not a jump in adoption.

### Fixed

- An email address or phone number was answered `clean` / `allow`. Now it
  gets the API's verdict, and when the API does not type it as one — a
  server from before this release — `check_indicator` returns `unknown` /
  `unverified` with a `note` saying the API did not evaluate it, and
  `check_indicators` gives the row `malicious: false`, `recommendedAction:
unverified`, `lookupStatus: unknown` and an `error`.
- `X-Ismalicious-Tool` was never sent, although 0.2.0 listed it: only a
  helper no call path used set it. Every tool call now carries it.
- `::ffff:1.2.3.4` (an IPv4-mapped IPv6 address) was typed a domain; it is
  an IP, as are a bracketed IPv6 address and a CIDR.
- `check_indicators` said "duplicates and rejects are free". Only exact
  duplicates (after trimming and lowercasing) are; a row the API cannot type
  is charged like any other. The description now says so, and the refusals
  above are what is actually free.
- `check_indicators` sent entries under 3 characters. The API drops them, so
  they vanished from `results` without a row, and a batch of nothing else
  was charged one request. They are now refused rows, never sent.
- Input the API cannot read went down the domain path and came back `clean`
  / `allow`: `Name <a@evil.com>`, `mailto:a@evil.com?subject=…`,
  `"john doe"@x.com`, `+33 6 12…` with no-break spaces, `+1 415‑555‑2671`
  with non-breaking hyphens, `sha256:<hex>`. The forms above are now read as
  what they hold, and what is still unreadable is refused at no cost.
- `check_indicator` typed its input before checking its length, and the
  refanging rescanned the string on every pass: `a` followed by 20,000 `)`
  blocked the stdio server for 9 s. The length is checked first (typing
  itself refuses more than 2,048 characters, NFKC expansion included), and
  refanging is linear: the display-name pattern, which backtracked
  quadratically on `<@@@…` (a hostile 100-item batch held the loop 2 s),
  is a single scan: a hostile 100-item batch is typed in milliseconds.
- Contact values in common non-ASCII or URI forms were typed as a domain or
  a URL, sent, charged and answered `clean` / `allow`: full-width digits
  (`０９０−１２３４−５６７８`), `user＠evil.com`, `sms:+1…`, `callto:+1…`,
  `tel://+1…`, `mailto://user@evil.com`, `+1-800-FLOWERS` and `=+1…` from a
  spreadsheet. The first seven are read as the number or the address; the
  vanity number is refused at no cost.
- A URL kept its upper-case scheme: `HXXPS://EVIL[.]COM/login` refanged to
  `httpS://EVIL.COM/login`, and `HTTPS://PHISH.EXAMPLE/login` and
  `https:/evil.com/login` were sent verbatim. The API looked up the host
  `https`, missed, and a listed URL came back `clean` / `allow`. Such URLs
  are now sent normalised (see Added). A URL with an IPv6 host
  (`http://[2001:db8::1]/x`) is sent as it was: the API looked its host up as
  `[2001`, and what fixes that is the API's own hostname extraction in the
  2026-09-30 deploy, not this client — against an older API it still comes
  back `clean` / `allow`, one more reason the API is deployed first
  (PUBLISHING.md).
- The `fetch` fallback wire (env-proxy mode on a Node whose agents cannot
  proxy) followed a cross-origin redirect with `X-API-KEY`: undici strips
  only `Authorization` and `Cookie`. It now refuses it, as the default wire
  does.
- A replayed or shared result echoed the `input` of the call that fetched
  it: `evil.com` after `evil[.]com` came back with `input: "evil[.]com"`.
- Behind an egress proxy with Node's env-proxy mode on
  (`NODE_USE_ENV_PROXY=1`, `HTTPS_PROXY`), every call failed on DNS: the
  keep-alive agents ignored the proxy the global `fetch` had honoured. They
  now take Node's proxy variables (Node 22.21+ / 24.5+), and an older Node in
  that mode goes through `fetch`.
- `search_indicators` said it costs one request of the monthly quota. That
  holds on the API host (`https://api.ismalicious.com`); through the default
  `https://ismalicious.com/api` the route is not charged on the monthly
  quota, only counted against the burst rate limit.
- `check_indicators` memoised its parse on the identity of the arguments
  object. An embedder of `createServer` that reused one object, or mutated
  it between calls, got the previous batch's parse, sent it, and with the
  cache on got the previous batch's answer: an `allow` for indicators never
  looked up. The batch is typed from the values the arguments hold at each
  call.
- `tools/call` with `arguments` that are not an object (`"abc"`, `5`,
  `true`, an array) reached the tools: `check_indicators` threw (JSON-RPC
  `-32603`) and the others answered with a misleading message
  (`content is required`). Every tool now answers `invalid_params` before
  running; absent or `null` arguments still mean none, and so does an empty
  array, which some encoders write for an empty map (PHP's
  `json_encode([])`).
- A bare host holding a code point IDNA ignores — U+00AD, the soft hyphen a
  hyphenating page inserts (`ev<U+00AD>il.com`), a variation selector, the
  combining grapheme joiner — passed the hostname check on its IDNA form
  (`evil.com`) and was sent as typed; the API missed it and answered
  `clean` / `allow`, while the URL form of the same host was normalised by
  the parser. Those code points are now dropped from every input, as the
  zero-width ones were, and each non-ASCII label of a bare host is sent in
  its IDNA form (`evẞl.com` is `evssl.com`), as a URL's host is.
- `callto:john.doe` and `callto://john.doe` (Skype names) were sent as the
  domain `john.doe`, or as a URL on it, and answered `clean` / `allow`; so
  were a `tel:`, `sms:` or `sip://` link to a host or a user name, and a
  `mailto:` without an address. A `tel:`, `sms:`, `callto:` or `sip:` link
  is now read only when what it dials is a number, as typeset or not
  (`tel:030/1234567`, `tel:+1–415–555–2671`, `Tel: +1 415 555 2671 x123`,
  `Tel: 415-555-2671 (mob)`), a `mailto:` only when it holds an `@`,
  defanged or not; any other is refused at no cost (an unsent, unbilled row
  in a batch).
- The vanity-number rule took any digits-then-letters string for a number
  written with keypad letters: `+1 415 555 2671 cell`, `415-555-2671 (mob)`,
  `0800 FREE CALL`, `5G-ROUTER-01`, `2FA-TOKEN-123` and `3D-SECURE-2024`
  were refused with advice to dial their letters, which bought a billed
  lookup of a number that does not exist. It now takes the keypad shape only
  (digit groups, then letters alone in hyphenated words: `+1-800-FLOWERS`,
  `1-800-GOT-JUNK`). A trailing line label (`cell`, `mobile`, `office`,
  `fax`, `(mob)`…) comes off an otherwise valid number, which is checked,
  and anything else gets the generic refusal.

## [0.4.0] - 2026-09-30

### Added

- `check_password_exposure`: whether a password, or its SHA-1 or NTLM hash,
  is in Have I Been Pwned's Pwned Passwords corpus, and how many times. A
  plaintext password is hashed on the caller's machine; only the first five
  hex digits of the hash are sent (`GET /pwned-passwords/range/{prefix}`),
  and the match is made locally. One request of the monthly quota.
- `check_indicator` on a 40-hex (SHA-1) or 32-hex (NTLM) value now carries
  `pwnedPassword: { hashType, count }` when the value is the hash of a
  breached password, and its headline says so. The file verdict is unchanged.

## [0.3.1] - 2026-09-29

The source is public: <https://github.com/hexablob/ismalicious-mcp-server>
mirrors this package. Until now `repository` named the private monorepo, which
answers 404 outside it.

### Added

- `LICENSE` (MIT) ships in the tarball. `repository` and `bugs` in
  `package.json`, and `repository` in the MCP registry entry, point at the
  public repository.
- `glama.json` (maintainer) and a `Dockerfile` that builds the package and
  runs the stdio server, which Glama needs to list it. The image sets a
  placeholder key pair, so `tools/list` returns the seven keyed tools instead
  of `bootstrap_key` alone. Listing makes no network call; a real pair passed
  with `-e` replaces the placeholder, and empty values restore bootstrap mode.

### Changed

- `search_indicators`: the default API now answers with the domains the corpus
  lists that look like the keyword — typosquats, homoglyphs, the name on other
  TLDs or hosting platforms, phishing-word combinations — most dangerous
  first, up to 500. The 25-per-label index search it replaces had failed on
  every call since the index was lost (2026-09-23). Tool and `keywords`
  descriptions say so; the projection is unchanged.

### Fixed

- `check_indicator`: a hash NSRL knows (`flags.knownGood`) that a threat source
  also lists is no longer `malicious` / `block`. `/check` keeps
  `malicious: true` for the listing and adds `knownGood` for NSRL; the ladder
  read the first and ignored the second, so an agent was told to block known
  software on a feed's word alone. It is now `suspicious` / `review`, with a
  headline that names the conflict; `blocklist` still lists the citing
  sources. `check_indicators` is unchanged: its rows come from `/bulk/check`,
  which carries no NSRL flag, and relay the API's `recommendedAction`.

## [0.3.0] - 2026-09-21

- Search results now identify `total_hits` as the upstream sample size and
  preserve truncation uncertainty (`null`) when the backend cannot prove
  completeness. The default API retains the existing 25-hit per-term bound.

The two v0.3 tools that have a backend route. `history` and `asn` are not
here: nothing serves them.

### Added

- `search_indicators`: `POST /search?keywords=` returns a bounded sample for
  a keyword, projected to `{ keywords, total_hits, total_hits_scope,
returned, truncated, indicators: [{ value, type? }] }` with the dataset key
  prefix (`domain:`, `ip:`, …) split off. `limit` 1–500 (default 50) limits
  the sample returned by the backend. One request.
- `check_indicators`: `POST /bulk/check` for up to 100 indicators, one
  compact row each (`entity`, `type`, `malicious`, `recommendedAction`,
  `riskScore`, `riskLevel`, `sources`, `categories`, `lookupStatus`,
  `infrastructure`, `error`) under `{ submitted, processed, malicious,
notes?, results }`. **Each indicator charges one request**; the plan caps
  the batch (Free 10, Basic 50, Pro 100, Enterprise 500) and a batch over
  the cap is refused whole, relayed as `bad_request`.
- Tools may declare `maxResultBytes`; the two list tools raise the 4 KB
  result cap (16 KB and 24 KB) so a full batch is not clipped to five rows.
- `ISMALICIOUS_TIMEOUT_MS` defaults: `search_indicators` 20 s,
  `check_indicators` 60 s.

### Fixed

- `check_indicator` called a hash no source has seen `clean` and recommended
  `allow`: the API answers such a miss with a full document whose counters
  are zero, which the verdict ladder read as a clean file. A document with
  `lookupStatus: "unknown"` is now `unknown` / `unverified`, its headline says
  that unknown is not clean, and `risk` keeps only the summary (the numeric
  score measures nothing). 0.2.0 has the bug: an agent there was told to
  allow any file missing from every feed.

## [0.2.1] - Unreleased

Listings now carry a class. A cloud provider's published ranges, a Tor exit
list or an ad-blocking list say what an entity is, or what a customer may
choose to block; they are not a malicious verdict, and `check_indicator`
stops treating them as one.

### Added

- `check_indicator` returns `infrastructure` — `{ attributes, sources }` —
  whenever the document carries a listing whose `threatClass` is
  `infrastructure`, `policy` or `allowlist`. `attributes` is the sorted set of
  what the entity is known as (`tor-exit`, `vpn`, `proxy`, `doh-resolver`,
  `dns-resolver`, `sinkhole`, `cloud`, `cdn`, `crawler`, `scanner`,
  `monitoring`, `disposable-email`, `dynamic-dns`, `url-shortener`, `bogon`,
  `saas`, `allowlist`), taken from the API's own `infrastructure` block or,
  for documents that predate it, derived from the listing categories.
  `sources` cites up to ten such listings with their `threatClass`. The
  `headline` names the attributes.

### Changed

- The fallback verdict for documents without reputation counts (every stored
  document) ignores non-threat listings: an IP listed only by a Microsoft 365
  or Azure range, a Tor exit list or an allowlist is `clean` / `allow`, where
  it used to be `suspicious` / `review` (or `malicious` when the risk level
  was high). An indicator cited by a honeypot feed and sitting in a cloud
  range keeps its honeypot verdict. This matches `verdict_from_doc` in the
  gate, so `check_url` and `check_indicator` still agree.
- `blocklist.hits`, `blocklist.listed` and `blocklist.sources` count threat
  listings only; the others moved to `infrastructure`.
- Tool description and server instructions mention `infrastructure`.

## [0.2.0] - 2026-09-04

The server now covers what a client agent has been observed looking for by
hand: indicator enrichment, the CVE catalog on one path, and a verdict it can
relay. `scan_before_use` and `check_url` keep their names, schemas and success
bodies.

### Added

- `check_indicator`: reputation verdict for an IP, domain, URL or hash, projected
  from the `/check` document to under 4 KB — `verdict`, a deterministic
  `headline`, `recommendedAction` (block/review/allow/unverified), risk,
  reputation counts, up to ten citing sources, timeline, network and
  registration context, known CVEs, flags, `reportUrl`.
- `get_cve`: one CVE by id with CVSS, EPSS, CISA KEV status and due date,
  exploitation evidence and references. A 404 explains that `GET /cve?id=` is
  the only route.
- `recent_cves`: latest CVEs, optional severity filter, at most 20.
- `bootstrap_key`: without a configured key the server starts in a reduced
  mode and can mint a free key from an email address (`POST /api/keys/instant`,
  one per IP per day on this channel), then uses it for the session.
- Resource `ismalicious://quota`: scan quota and the request-quota headers of
  the last billed call.
- `initialize` returns `instructions`, echoes a supported client
  `protocolVersion` (`2025-06-18`, `2025-03-26`) and advertises
  `tools.listChanged`.
- Per-tool timeouts (gate 15 s, `check_indicator` 25 s, CVE 10 s) with the
  `ISMALICIOUS_TIMEOUT_MS` override; `notifications/cancelled` aborts the
  in-flight HTTP call and the request gets no response, as the spec requires.
- `X-Ismalicious-Tool` request header naming the calling tool.

### Changed

- Failures return a typed envelope with `isError: true`:
  `{ error: rate_limited | unauthorized | forbidden | not_found | bad_request |
upstream_error | timeout | network_error | invalid_params, status, message,
quota?, hint? }`. A 429 carries `quota.kind` (burst, monthly, daily, scans,
  issuance), `retry_after` and `resets_at`. A 2xx without a JSON body is an
  `upstream_error`, no longer a successful `"null"`.
- Tool results are compact JSON (no pretty-printing) and capped at 4 KB.
- A missing key pair no longer exits the process.
- The version lives in `src/version.ts`; `scripts/check-version.mjs` fails the
  build when `package.json`, `server.json` and the User-Agent disagree.

## [0.1.0] - 2026-09-04

Initial release: `scan_before_use` (`POST /gate/scan`) and `check_url`
(`GET /gate/url`), zero dependencies, stdio transport. Published to npm and to
the official MCP registry as `com.ismalicious/mcp-server`.
