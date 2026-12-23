# @ismalicious/mcp-server

A zero-dependency [Model Context Protocol](https://modelcontextprotocol.io)
server that gives an AI agent isMalicious threat intelligence: reputation
verdicts for IP addresses, domains, URLs, file hashes, email addresses and
phone numbers, the CVE catalog, the isinjected gate that scans untrusted
content for prompt injection before the agent acts on it, a scanner that
reads one whole email message for phishing and malware, vulnerability
monitoring, the account's alert inbox, a search of the YARA and Sigma
rules isMalicious redistributes (Pro, Enterprise or a feed trial), and
whether a package dependency is malicious or installed at a compromised
release, one package or a whole lockfile at once.

## Install

### 1. Get a key

Free keys exist, three ways:

- **No account, from the agent.** Start the local server without a key
  (step 2, leave the two variables out). It offers `bootstrap_key`: give
  your agent your email address and it mints a free key, uses it for the
  session and returns the pair to save in your config.
- **No account, one request.** `curl -d "email=you@example.com" https://ismalicious.com/api/keys/instant`
  returns a free pair at once and emails a link to claim the account.
- **Sign up** at
  <https://ismalicious.com/auth/register?utm_source=mcp-readme&utm_medium=readme&utm_campaign=mcp-server>;
  an existing account's pair is at
  <https://ismalicious.com/app/account?utm_source=mcp-readme&utm_medium=readme&utm_campaign=mcp-server>.

The free plan's allowance is on
<https://ismalicious.com/pricing?utm_source=mcp-readme&utm_medium=readme&utm_campaign=mcp-server>.

### 2. Add the server

Replace `your-api-key` and `your-api-secret` with the pair. A value left as
the placeholder counts as no key: the local server then starts with
`bootstrap_key` only.

**Claude Code** (local server, every project):

```sh
claude mcp add --scope user ismalicious \
  -e ISMALICIOUS_API_KEY=your-api-key -e ISMALICIOUS_API_SECRET=your-api-secret \
  -- npx -y @ismalicious/mcp-server
```

**Claude Desktop** (Settings → Developer → Edit Config) and **Cursor**
(`~/.cursor/mcp.json`), next to your other servers:

```json
{
  "mcpServers": {
    "ismalicious": {
      "command": "npx",
      "args": ["-y", "@ismalicious/mcp-server"],
      "env": {
        "ISMALICIOUS_API_KEY": "your-api-key",
        "ISMALICIOUS_API_SECRET": "your-api-secret"
      }
    }
  }
}
```

**VS Code** (`.vscode/mcp.json`; VS Code asks for the pair once and keeps
it out of the file):

```json
{
  "inputs": [
    { "type": "promptString", "id": "ismalicious-key", "description": "isMalicious API key", "password": true },
    { "type": "promptString", "id": "ismalicious-secret", "description": "isMalicious API secret", "password": true }
  ],
  "servers": {
    "ismalicious": {
      "type": "stdio",
      "command": "npx",
      "args": ["-y", "@ismalicious/mcp-server"],
      "env": {
        "ISMALICIOUS_API_KEY": "${input:ismalicious-key}",
        "ISMALICIOUS_API_SECRET": "${input:ismalicious-secret}"
      }
    }
  }
}
```

### 3. First call

Ask your agent: « Use isMalicious check_indicator on example.com. » Expect
`verdict: "not_listed"` and `recommendedAction: "unverified"`: not listed
is not a safety verdict. Without a key, every tool that needs one answers
with the steps above instead of a result.

Registry name: `com.ismalicious/mcp-server`
(<https://registry.modelcontextprotocol.io/v0/servers?search=ismalicious>).

### Remote (Streamable HTTP)

The same server runs at `https://api.ismalicious.com/mcp`, for clients that
connect to a URL instead of starting a process. Send the key pair with every
request:

```
Authorization: Bearer <apiKey>:<apiSecret>
```

The base64 of `<apiKey>:<apiSecret>`, or an `X-API-KEY` header carrying it,
works too. Claude Code:

```sh
claude mcp add --transport http ismalicious https://api.ismalicious.com/mcp \
  --header "Authorization: Bearer <apiKey>:<apiSecret>"
```

Cursor (`~/.cursor/mcp.json`):

```json
{
  "mcpServers": {
    "ismalicious": {
      "url": "https://api.ismalicious.com/mcp",
      "headers": { "Authorization": "Bearer <apiKey>:<apiSecret>" }
    }
  }
}
```

VS Code (`.vscode/mcp.json`; paste `apiKey:apiSecret` when asked):

```json
{
  "inputs": [
    { "type": "promptString", "id": "ismalicious-pair", "description": "isMalicious apiKey:apiSecret", "password": true }
  ],
  "servers": {
    "ismalicious": {
      "type": "http",
      "url": "https://api.ismalicious.com/mcp",
      "headers": { "Authorization": "Bearer ${input:ismalicious-pair}" }
    }
  }
}
```

Claude Desktop and claude.ai custom connectors cannot send this header:
use the local server there.

What differs from the local server:

- **No `check_password_exposure`.** Its promise is that the password never
  leaves your machine; over HTTP it would reach ours whole. Run the local
  server for it.
- **No `bootstrap_key`.** The key travels in a header only the client can
  set. Get a free one with the `curl` above or by signing up (see
  [Get a key](#1-get-a-key)).
- **Listing needs no key, calling does.** Without a key, `initialize`,
  `tools/list`, `ping`, `resources/list` and `resources/templates/list`
  answer (so directory crawlers see the tools). A tool call answers a tool
  result with `isError: true`, `error: "unauthorized"` and a `hint` giving
  the ways to a key; nothing reaches the API, and no tool runs without a
  key, not even `exploited_cves`. It is not an HTTP 401 since 0.12.0: on a
  401, OAuth-capable clients (Claude Code, VS Code, Cursor, the MCP SDKs)
  start an OAuth discovery this endpoint does not offer them and show its
  failure instead of the hint. A keyless `resources/read` still gets 401.
  A key that is sent is checked against `GET /gate/quota`, which charges no
  request and no scan but counts once against the per-minute burst limit,
  and a refused one gets 401 on any request. An accepted one is not
  checked again for 5 minutes. That window only delays the endpoint's own
  401: the API authenticates every tool call, so a revoked key's calls are
  refused as they reach it, and only results already cached for that key
  can still be replayed until the window ends. When the check itself fails
  (the API answers 5xx, or does not answer within 5 s), the key is not
  refused: the request is served, the API judges each of its tool calls, and
  the next request checks the key again.
- **Stateless.** Each POST carries one JSON-RPC message (or a batch of up to
  10, run in order, with at most one `tools/call`), answered as
  `application/json`; no session, no SSE stream (`GET` answers 405). A
  request needs a string or number `id`: without one only `notifications/*`
  are handled, and anything else is dropped unanswered. Without a key, a body
  is limited to 64 KiB. When the request bodies the server is reading at
  once would pass 256 MiB, a request gets 503 with `Retry-After: 5`: send it
  again then. A `notifications/cancelled` arrives in another
  request and cancels nothing; closing the connection cancels the call it
  carries. The `ismalicious://quota` resource reports the scan meter, never
  the request headers of earlier calls.
- **Deadlines.** `check_indicators` stops at 50 s instead of 60 s, under the
  edge's own timeout; the others keep theirs. A call the client stopped
  waiting for is still billed, so give the client at least 60 s per call
  (OpenSRE's MCP gateway: `timeout_seconds` of 90, since its 30 s default
  covers a listing session and a calling session together).
- **Billing is the same.** Each tool call costs what it costs locally, and
  the result cache (see [Latency](#latency)) is shared across your requests
  for the same key, so a repeat within its lifetime is still free. The
  environment variables below do not apply.

Every lookup tool is read-only (`readOnlyHint: true`), and so are
`list_alerts` and `detection_rules`. For a gateway that only lets certified
read-only tools run without confirmation, such as OpenSRE's MCP gateway,
eleven remote tools qualify: `scan_before_use`, `check_url`,
`check_indicator`, `get_cve`, `recent_cves`, `search_indicators`,
`check_indicators`, `scan_email`, `exploited_cves`, `list_alerts`,
`detection_rules`. The three vulnerability-monitoring tools
added in 0.8.0 change the account and say so (`readOnlyHint: false`,
`destructiveHint: false`): `watch_domain` and `watch_dependencies` start
watching a source, `ack_finding` sets a finding's status; so does
`ack_alert`, which sets an alert's status. `watch_domain` is idempotent:
adding a domain again returns the one already watched. `watch_dependencies`
is not, whatever its `idempotentHint` says: each call creates a new lockfile
source, so a retry after a timeout can use a second watched source, or get
402 on Free.

To serve it yourself, `@ismalicious/mcp-server/streamable-http` exports
`handleStreamableHttp(request, options)` on web-standard `Request` and
`Response`.

## Tools

| Tool                      | What it answers                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                    | Cost                                                                     |
| ------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ | ------------------------------------------------------------------------ |
| `scan_before_use`         | Prompt-injection scan plus link reputation over a block of untrusted text. `block \| warn \| allow`.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                               | 1 scan                                                                   |
| `check_url`               | Reputation of one URL, domain or IP before fetching it. `block \| warn \| allow`.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                  | 1 scan                                                                   |
| `check_indicator`         | The one tool for any single indicator: IP, domain, URL, file hash (MD5, SHA-1, SHA-256), email address or phone number, defanged or not. `verdict` (malicious/suspicious/not_listed/unknown — never not_listed for an email address or phone number), a `headline` you can relay verbatim, `recommendedAction` — the API's own (block/escalate/review/monitor/unverified; the API's `allow` reads `unverified`) — risk 0-100 with the API's level, citing threat blocklists, up to three evidence `reasons`, `infrastructure` (cloud, CDN, Tor exit…), `attribution` (the C2 framework, threat actor or ransomware group a source names, never part of the verdict), first/last seen, network, registration or file context. `fast` by default (no live DNS, WHOIS or OTX call; a cold hash may wait ~2.5 s on CIRCL). Under 4 KB.                                                                 | 1 request                                                                |
| `get_cve`                 | One CVE by id: description, CVSS, EPSS, CISA KEV status and due date, exploitation evidence where recorded (SSVC, Exploit-DB, Nuclei, MSRC), affected packages and fixed versions (OSV.dev), vendor advisories (CSAF), external ids (GHSA, PYSEC, EUVD, USN…), references, and the attribution block (MITRE's CVE designation and licence, the NVD notice, the sources). Also takes an external id (GHSA, PYSEC, GO, EUVD, USN, RHSA…): one CVE comes back as its record, several as candidates. No recorded evidence is not proof of no exploitation. The only CVE path.                                                                                                                                                                                                                                          | 1 request                                                                |
| `recent_cves`             | Latest CVEs, optional `severity`, at most 20, with the CVE and NVD notices once.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                   | 1 request                                                                |
| `search_indicators`       | Domains the corpus lists that look like a brand or domain — typosquats, homoglyphs, other TLDs or hosts, phishing-word combinations — most dangerous first. `total_hits` counts the upstream sample; `truncated` is true when omission is known, null when unknown. Follow up with `check_indicators` for verdicts.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                | 1 request on `api.ismalicious.com`; burst limit only on the default base |
| `check_indicators`        | Up to 100 indicators of any of the six kinds in one call: per row `malicious`, `recommendedAction` (block/escalate/review/monitor/unverified; the API's `allow` is relayed as `unverified`), risk, blocklist count, categories, `lookupStatus`, `infrastructure`. **Each unique indicator sent charges one request**, including rows the API cannot type; SHA-512, TLSH and ssdeep rows are refused locally and cost nothing. Plans cap the batch (Free 10, Basic 50, Pro 100).                                                                                                                                                                                                                                                                                                                                    | 1 request per indicator                                                  |
| `check_password_exposure` | Whether a password, or its SHA-1 or NTLM hash, is in known breach dumps (Have I Been Pwned's Pwned Passwords) and how many times. A password is hashed locally; only the first 5 hex digits of the hash are sent.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                  | 1 request                                                                |
| `scan_email`              | Scan one email message for phishing and malware: raw `eml` or parsed `message`. `verdict` (malicious/suspicious/clean/inconclusive), `recommendedAction` (quarantine/review/warn/deliver), risk 0-100, a `headline` to relay, the strongest `reasons`, `coverage.skipped`. `malicious` needs a listing in the dataset; `clean` needs your own system's DMARC pass and a sender domain the dataset knows as established; `deliver` never releases a message another engine held. From a raw message, attachments are also read for structure; it never runs an attachment or fetches a link.                                                                                                                                                                                                                        | 1 scan per message                                                       |
| `exploited_cves`          | CVEs with attested exploitation in the last `days` (default 7): `confirmed` (CISA KEV, CISA SSVC active, or two independent catalogues) or `reported` (one); first attested in the window first, then seen again, confirmed first in each; with severity, CVSS, EPSS, first and last evidence, KEV date, patch, sources and the indicators tagged with each this week (absent when unknown). Works without a key.                                                                                                                                                                                                                                                                                                                                                                                                  | 1 request with a key; IP rate limit without                              |
| `watch_domain`            | Start vulnerability monitoring of a public website: its headers, generator tag, versioned scripts and ports are read now and daily, each versioned component matched against CVEs. Returns the source, the components and the open findings with priority and fix.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                 | 1 watched source of the plan                                             |
| `watch_dependencies`      | Start vulnerability monitoring of a project from its lockfile or SBOM text (package-lock.json, composer.lock, requirements.txt, Gemfile.lock, Cargo.lock, CycloneDX JSON; at most 5 MiB). Dependencies matched by version against OSV and NVD ranges, dev dependencies left out by default.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                        | 1 watched source of the plan                                             |
| `ack_finding`             | Set one finding's status: `ACKNOWLEDGED`, `PATCHED`, `NOT_AFFECTED`, or `SNOOZED` until a date (90 days at most). It reopens by itself on KEV or reported exploitation.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                            | —                                                                        |
| `list_alerts`             | One page of the alert inbox, `OPEN` and `ACKNOWLEDGED` by default, most recent activity first; filters `status`, `severity`, `eventType`, `entityType`, `search`; `limit` 1-50 (default 20), `offset`. Per alert: id, type, severity, status, entity, title, description (300 characters at most), source, confidence, dates; a CVE alert (`cve.finding`) adds `findingId`, `cveId` and `priority`. `hasMore` says another page follows at `offset + returned`. With an organization key, the inbox is the organization owner's.                                                                                                                                                                                                                                                                                   | — (burst limit only)                                                     |
| `ack_alert`               | Set one alert's status: `ACKNOWLEDGED`, `RESOLVED` or `OPEN` again. A CVE alert follows its finding for the whole organization (`RESOLVED` marks it patched, `ACKNOWLEDGED` acknowledges it, `OPEN` reopens it); the answer names it under `finding`. An alert outside the inbox reads as not found.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                               | — (burst limit only)                                                     |
| `detection_rules`         | Search the YARA and Sigma rules isMalicious redistributes, by `query` (name or description), `attack` (ATT&CK technique, sub-techniques included), `cve`, `source`, Sigma `minLevel` or YARA `minScore`; `limit` 1-20 (default 10), `cursor`. Each row: id, name, source, author, `license`, Sigma level or YARA score, techniques, CVEs, last change. With `id`: one rule with its description, source (path, ref, URL), version and text (`content`) up to 12,000 bytes; a longer text is never cut but left out (`contentOmitted`, `contentBytes`, and the REST URL that returns it). Every answer says `untrusted: true`: rule text is third-party content. Pro, Enterprise or a running feed trial.                                                                                                           | — (burst limit only)                                                     |
| `check_package`           | Whether a dependency is listed as malicious, or the release installed as a compromised release of a legitimate package (the supply-chain worm waves): npm, PyPI, Go, Maven, crates.io, RubyGems, NuGet, Packagist, Hex, GitHub Actions, VS Code and browser extensions. `name` with `version` and `registry`, or `packages` with up to 1,000 (`{ name, version?, registry? }` or `name@version`). `verdict`: `malicious` (every release), `compromised-release`, `compromised-other-release` (listed releases, not this one), `not-listed`, or `no-verdict` with `reason` `held`, `stale` or `reviewed`; neither of the last two is a safety verdict. The answer of the package's page on ismalicious.com, which it links. A batch lists every package that is not `not-listed`, worst first, and counts the rest. | 1 request per distinct package                                           |
| `bootstrap_key`           | Only without a configured key: mint a free key from an email, one per IP per day.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                  | —                                                                        |

The default search API reads a bare keyword as its `.com` (`paypal` →
`paypal.com`) and returns at most 500 listed lookalikes. `limit` only reduces
that sample. Only listed domains are returned and a name buried in a longer
hostname is not matched, so an empty answer does not prove that no lookalike
exists.
The MCP result labels `total_hits_scope` as `upstream_sample`. Legacy or custom
API responses without completeness metadata produce `truncated: null`.

Scans and requests are two meters:
<https://ismalicious.com/api-docs?utm_source=mcp-readme&utm_medium=readme&utm_campaign=mcp-server>.

### Indicator types

`check_indicator` and `check_indicators` type each indicator before any
request, the way the API does:

| Kind          | Recognised as                                                                                                                                                                                                                                            |
| ------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| IP            | IPv4, IPv6 (including `::ffff:1.2.3.4` and `[2001:db8::1]`), or a CIDR.                                                                                                                                                                                  |
| URL           | A scheme (`https://…`, or the typo `https:/…`) and a host that is a dotted domain or an IP, or a `/` after such a host. Sent with the scheme and host lowercased, the userinfo and a root dot after the host (`evil.com./`) dropped. Judged on its host. |
| File hash     | MD5 (32 hex), SHA-1 (40) or SHA-256 (64), bare or labelled (`sha256:…`, `SHA256: …`, `MD5=…`). An imphash is 32 hex characters and is looked up as an MD5.                                                                                               |
| Email address | One `@`, no `/` or `://` (so `http://user@host/` stays a URL), a domain of two or more labels. Lowercased. `Name <user@host>` and `mailto:user@host?subject=…` are read as the address.                                                                  |
| Phone number  | Digits, spaces and `+ - . ( )` only, `+` first if at all, 7 to 15 digits. `+…` and `00…` are international; pass `country` (ISO 3166-1 alpha-2) for a national number such as `06 12 34 56 78`; without it, 10 digits read as North American.            |
| Domain        | Two or more labels of letters, digits, hyphens and underscores (non-ASCII letters too, when the label has a punycode form), an optional `:port`, 253 characters at most. An allowlist: nothing else is sent as a domain.                                 |

Every value is NFKC-normalised first, so full-width forms from CJK text
(`０９０−１２３４−５６７８`, `user＠evil.com`, `ｅｖｉｌ．ｃｏｍ`) read as their ASCII
selves, and an ideographic full stop (`。`) separates labels. Numbers are read
as typeset before the phone rule applies, and that form is what is sent:
no-break and thin spaces become spaces, typographic dashes and the minus sign
become `-`, `(+33) 6 …` becomes `+33 6 …`, `+44 (0)20 …` loses the national
`(0)`, `030/1234567` its slash, `tel:` links their `;ext=…` parameters, and a
trailing extension (`x123`, `ext. 123`) is dropped. A contact link is read as
the address or number it holds, with or without `//`: `mailto:`, `tel:`,
`sms:` (and its `?body=…`), `callto:`, and `sip:` when its user part is a
number. So is a spreadsheet export's `=+1…`, `="+1…"` or `'+1…`.

Input that is none of these is refused before any request (`invalid_params`;
in a batch, a row with an `error`, not sent and not charged), never sent as a
domain: an `@` the email rule rejects (`"john doe"@example.com`,
`user@localhost`, `user@evil.com/`), digits and separators the phone rule
rejects (`12345`), a number written with its keypad letters
(`+1-800-FLOWERS`), a URL whose host is not a dotted domain or an IP
(`https://intranet/`), and anything else that is not a hostname (`localhost`,
`*.evil.com`, spaces, quotes or brackets). Sent as a domain, each came back
"not listed", which read as `clean` / `allow`.

Defanged input is refanged first, and the refanged value is what is sent:
`hxxp(s)` in any case, `[.]` `(.)` `{.}` `[dot]`, `[:]`, `[@]` `[at]`, `[/]`,
surrounding brackets or quotes, a contact scheme, a display name around an
address, trailing sentence punctuation. The result carries `input` when it differs from `indicator` by
more than letter case.

SHA-512, SHA-384, TLSH, ssdeep and other hexadecimal strings of 32 characters
or more are refused before any request (`invalid_params`; in a batch, a row
with an `error`, not sent and not charged): the API indexes MD5, SHA-1 and
SHA-256 only.

An email address or a phone number is never `not_listed`. The API's email
and phone sources are a few feeds, so not being in them is `unknown` /
`unverified`, not evidence of safety. Its verdict comes from the address or
number's own listings and, for an email address, the sender domain. A listing
makes it malicious when its source's confidence is 70 or more, or when two
independent publishers at 60 or more agree; one list below that (the
consumer-complaint number feeds and the one address blacklist sit at 55) makes
it suspicious, because such lists name a displayed caller ID or From address,
often forged. For an email address, a
malicious domain that is not a shared mail provider makes the address
malicious; a domain with threat listings, a disposable domain or a domain
whose null MX says it accepts no mail makes it suspicious. Everything is read
from the API's dataset and cached DNS: `mx` is `false` only for a null MX,
and `null` when no DNS answer is cached or the cached one lists no MX. An API server
that predates email and phone support answers them as domains; the result is
then `unknown` / `unverified` with a `note`, never the `not_listed` of a
domain miss.

`not_listed` is what the site writes « Not listed »: the dataset holds the
IP, domain, URL or hash, and no threat source lists it (a file NIST's NSRL
knows included: that says what the file is, not that it is harmless). The
risk band stays in `risk.level`: where it is above the lowest one, the site
writes the band instead (a medium risk with no listing reads « Medium
risk »), and the verdict is still `not_listed`.
`unknown` means no data, or a hash no source has seen. Neither is a safety
verdict.

`recommendedAction` is the API's own (`evidence.recommendedAction` on
`/check`, the row's on `/bulk/check`), relayed as it comes since 0.12.0
(owner decision D-9): `block` (an explicit malicious flag at a critical level
or with strong source agreement), `escalate` (a high or critical risk level
without it: an analyst decides, not a blocklist), `review`, `monitor` (low
risk), and `unverified` where the API says `allow`. `verdict` reads that
action, it is not a second decision: `block` is `malicious`; `escalate` and
`review` are `suspicious`; `monitor` is `suspicious` when a threat source lists
the indicator and `not_listed` otherwise; `allow` is `not_listed`. `malicious`
is the API's flag and `risk.level` its level. Until 0.12.0 `check_indicator`
computed its own action and answered `block` for an IP the API, the site,
`check_indicators` and the SOC connectors sent to `escalate`.
`check_indicator` and `check_indicators` never answer `allow`; until 0.9.0,
`not_listed` read `clean` / `allow`. `check_url` and `scan_before_use` relay
the gate's answer as it is: its `block | warn | allow` decision, where `allow`
means no objection, not safe, and its link verdict, where `clean` means below
the risk thresholds.

### `check_indicator` example

```json
{
  "indicator": "45.148.10.242",
  "type": "ip",
  "verdict": "suspicious",
  "headline": "45.148.10.242 is listed by 7 sources at high risk; escalate to an analyst before blocking; risk 78/100; seen from 2026-06-02 to 2026-09-01.",
  "recommendedAction": "escalate",
  "malicious": false,
  "risk": { "score": 78, "level": "high" },
  "reputation": {
    "malicious": 7,
    "suspicious": 0,
    "harmless": 0,
    "undetected": 0
  },
  "blocklist": {
    "hits": 7,
    "listed": true,
    "sources": [{ "name": "…", "category": "ip" }]
  },
  "network": { "countryCode": "NL", "asn": "AS…", "org": "…" },
  "flags": {
    "delisted": false,
    "knownGood": false,
    "microsoftTenant": false,
    "ransomware": false,
    "relatedInfrastructure": true
  },
  "reportUrl": "https://ismalicious.com/report?query=45.148.10.242"
}
```

`blocklist` counts threat listings only. Listings whose `threatClass` is
`infrastructure`, `policy` or `allowlist` — a cloud provider's published
ranges, a Tor exit list, an ad-blocking list — say what the entity is or what
a customer may choose to block, not that it attacked anyone, so they never
reach the verdict. They are reported under `infrastructure`, which is absent
when there are none:

```json
{
  "indicator": "13.107.6.152",
  "type": "ip",
  "verdict": "not_listed",
  "headline": "13.107.6.152 is not listed by any threat source; known infrastructure: cloud, saas; risk 12/100; not being listed is not evidence of safety.",
  "recommendedAction": "monitor",
  "malicious": false,
  "risk": { "score": 12, "level": "low" },
  "blocklist": { "hits": 0, "listed": false, "sources": [] },
  "infrastructure": {
    "attributes": ["cloud", "saas"],
    "sources": [
      {
        "name": "Azure IP Ranges",
        "category": "infrastructure",
        "threatClass": "infrastructure"
      },
      {
        "name": "Microsoft 365 endpoints",
        "category": "infrastructure",
        "threatClass": "infrastructure"
      }
    ]
  },
  "network": {
    "countryCode": "US",
    "asn": "AS8075",
    "org": "Microsoft Azure Cloud (eastus2)"
  },
  "reportUrl": "https://ismalicious.com/report?query=13.107.6.152"
}
```

`attributes` is one or more of `tor-exit`, `vpn`, `proxy`, `doh-resolver`,
`dns-resolver`, `sinkhole`, `cloud`, `cdn`, `crawler`, `scanner`,
`monitoring`, `disposable-email`, `dynamic-dns`, `url-shortener`, `bogon`,
`saas`, `allowlist`; new ones may appear. An indicator cited by a honeypot
feed _and_ sitting in a cloud range keeps its honeypot verdict.

### Email address and phone number examples

```json
{
  "indicator": "billing@invoices-portal.example",
  "type": "email",
  "verdict": "suspicious",
  "headline": "billing@invoices-portal.example is listed by 1 threat source (spam, scam); the domain invoices-portal.example is not in our dataset; risk 50/100.",
  "recommendedAction": "review",
  "malicious": false,
  "lookupStatus": "found",
  "risk": {
    "score": 50,
    "level": "medium",
    "summary": "billing@invoices-portal.example is on a low-confidence list: review before trusting it"
  },
  "reasons": [
    "Address listed by 1 threat feed: Sefinek - Blacklisted Emails (spam, scam, abuse)",
    "Highest source confidence 55/100: below 70, one list is not enough for a malicious verdict"
  ],
  "categories": ["spam", "scam", "abuse"],
  "blocklist": {
    "hits": 1,
    "listed": true,
    "sources": [{ "name": "Sefinek - Blacklisted Emails", "category": "spam" }]
  },
  "timeline": { "firstSeen": "2026-09-01", "lastSeen": "2026-09-29" },
  "email": {
    "domain": "invoices-portal.example",
    "disposable": false,
    "freeProvider": false,
    "mx": true,
    "domainReputation": {
      "lookupStatus": "unknown",
      "malicious": false,
      "blocklistHits": 0,
      "sources": []
    }
  },
  "flags": { "delisted": false },
  "meta": { "enrichment": "fast", "processingMs": 2, "latencyMs": 41 }
}
```

`check_indicator` with `{ "indicator": "06 12 34 56 78", "country": "FR" }`:

```json
{
  "indicator": "+33612345678",
  "input": "06 12 34 56 78",
  "type": "phone",
  "verdict": "unknown",
  "headline": "+33612345678 is not in any source we hold; absence is not evidence of safety.",
  "recommendedAction": "unverified",
  "malicious": false,
  "lookupStatus": "unknown",
  "risk": {
    "summary": "No evidence about +33612345678: unverified, not a clean verdict"
  },
  "reasons": [
    "No phone feed lists this number",
    "Absence from our dataset is not evidence that the number is safe"
  ],
  "blocklist": { "hits": 0, "listed": false, "sources": [] },
  "phone": {
    "e164": "+33612345678",
    "countryCallingCode": "33",
    "resolvedWith": "country"
  },
  "flags": { "delisted": false },
  "meta": { "enrichment": "fast", "processingMs": 1, "latencyMs": 38 }
}
```

`resolvedWith` is `e164` (written with `+` or `00`), `country` (resolved with
`country`), `nanp-guess` (10 digits read as North American) or `digits` (no
country could be told; `e164` is then `null`).

A hash the dataset knows also carries `file` (family, file type, MIME type,
name, size, signature, tags, the file's other digests) and `lookupStatus`; a
citing source reached through another digest of the same file says
`via: "alias"`, one reached through a listed range `via: "cidr"`.

A hash NSRL knows (`flags.knownGood`) that a threat blocklist also lists comes
back `suspicious` with the API's `escalate` (or `review` below a high level),
never `malicious` / `block`: NSRL identifies known software, it does not clear
it, and the two sources disagree, which is a call for an analyst. The API's
ladder skips its `block` rung for such a hash, so `check_indicators` and the
REST answer say the same since 0.12.0. The headline names the conflict
(`<sha256> is known software (NSRL), yet 2 sources list it; review before
blocking.`) and `blocklist` still lists the citing sources.

`check_indicators` returns its rows in input order. When the result would pass
48 KB, whole rows are dropped from the end and the result says so with
`returned`, `omitted`, `truncated: true` and a `note`; `malicious` still counts
every row, split into `maliciousReturned` and `maliciousOmitted`.
`search_indicators` does the same with `indicators` past 32 KB.

### `scan_email` example

`scan_email` with a parsed message whose shape alone is suspicious (nothing in
the dataset lists any of it, so it is a review, never a quarantine):

```json
{
  "message": {
    "headers": [
      {
        "name": "From",
        "value": "\"support@paypal.com\" <noreply@paypal-secure.test>"
      },
      { "name": "Reply-To", "value": "helpdesk@gmail.com" }
    ],
    "subject": "Your account is limited",
    "html": "<p>Confirm now: <a href=\"https://login.lookalike.test/verify\">www.paypal.com</a></p>"
  }
}
```

```json
{
  "verdict": "suspicious",
  "recommendedAction": "review",
  "riskScore": 85,
  "headline": "Review: The sender's domain imitates a well-known brand.",
  "reasons": [
    {
      "code": "sender.brand_lookalike",
      "severity": "high",
      "summary": "The sender's domain imitates a well-known brand.",
      "evidence": "paypal-secure[.]test pairs PayPal (paypal[.]com) with a word phishing uses"
    },
    {
      "code": "headers.display_name_address",
      "severity": "high",
      "summary": "The display name shows one address while the message comes from another.",
      "evidence": "support@paypal.com <noreply@paypal-secure.test>"
    },
    {
      "code": "link.anchor_mismatch",
      "severity": "high",
      "summary": "A link shows one site and opens another.",
      "evidence": "shows paypal.com opens login[.]lookalike[.]test"
    },
    {
      "code": "headers.display_name_brand",
      "severity": "medium",
      "summary": "The display name claims a well-known brand while the message comes from another domain.",
      "evidence": "PayPal claimed, From noreply@paypal-secure[.]test"
    },
    {
      "code": "headers.reply_to_freemail",
      "severity": "medium",
      "summary": "Replies go to a free mail address while the message claims a company domain.",
      "evidence": "From noreply@paypal-secure.test / Reply-To helpdesk@gmail.com"
    },
    {
      "code": "sender.no_mail_authentication",
      "severity": "low",
      "summary": "The sender's domain publishes neither SPF nor DMARC: anyone can send as it.",
      "evidence": "paypal-secure.test"
    }
  ],
  "sender": {
    "address": "noreply@paypal-secure.test",
    "domain": "paypal-secure.test",
    "displayName": "support@paypal.com",
    "verdict": "unknown",
    "replyTo": ["helpdesk@gmail.com"],
    "posture": "F",
    "spoofable": true
  },
  "authentication": {
    "status": "unverified",
    "hint": "No Authentication-Results header from a system you vouched for was read, so a message with nothing against it is inconclusive, never clean. Pass authservId (the id your receiving system writes in that header) or trustAuthenticationResults to let a DMARC pass count."
  },
  "links": {
    "total": 1,
    "flagged": [
      {
        "host": "login[.]lookalike[.]test",
        "verdict": "unknown",
        "flags": ["anchor_mismatch"],
        "shownDomain": "paypal.com"
      }
    ]
  },
  "attachments": {
    "total": 0,
    "unknown": 0,
    "flagged": []
  },
  "injection": {
    "score": 0
  },
  "coverage": {
    "skipped": [
      {
        "check": "authentication",
        "reason": "no Authentication-Results header from a system you vouched for (context.authservId or trustAuthenticationResults); SPF, DKIM and DMARC are not verified by this scan yet"
      },
      {
        "check": "connecting_ip",
        "reason": "no public address in the Received chain at or below the trusted boundary"
      }
    ]
  },
  "meta": {
    "apiLatencyMs": 2
  }
}
```

The verdict, the action, the score and the headline are the API's; the server
only keeps the strongest six `reasons`, the links and attachments that carry a
signal, and what was not checked, and writes hosts defanged (`evil[.]example`)
so the text can be pasted into a ticket or a chat. `authentication.status` is
`unverified` unless you name your receiving system (`authservId`, the id it
writes in `Authentication-Results`) or vouch for every such header
(`trustAuthenticationResults`): anyone can write one into a message, so
nothing else is believed, and without it a message with nothing against it is
`inconclusive`, never `clean`. Even with it, `clean` is kept for a sender domain
the dataset knows as established (among the 100 000 most visited, not a free
mailbox): attackers publish DMARC for the domains they register.
`trustedHops` and `connectingIp` say which
server delivered the message to yours. Sent as `eml`, attachments are also read
for structure and never run (`attachments.flagged[].detectedType` and `flags`:
a program under a document name, macros and remote templates in Office files,
risky entries or a password in an archive, PDF actions, HTML that rebuilds a
file), the addresses found inside them are looked up as links
(`links.flagged[].origin: "attachment"`), and a message attached to it is read
as a message of its own (`origin: "attached_message"`). Sent as `message`, an
attachment is its digests and its name, and `coverage.skipped` says so. A
message over 10 MiB is refused (send `message` with the attachments' digests
instead). Each message costs one scan of the scan meter, not a request.

### Alert inbox example

`list_alerts` with `{ "severity": ["critical", "high"], "limit": 2 }` sends
`GET /alerts` with `severity=critical,high`, `limit=2` and `offset=0`, and
answers:

```json
{
  "statuses": ["OPEN", "ACKNOWLEDGED"],
  "returned": 2,
  "offset": 0,
  "hasMore": true,
  "alerts": [
    {
      "id": "clx0leak0000000000000001",
      "eventType": "threat.detected",
      "severity": "high",
      "status": "OPEN",
      "entity": { "type": "domain", "value": "acme.example" },
      "title": "Named on a ransomware leak site: acme.example",
      "description": "…",
      "source": "ransomware-leak-site",
      "confidence": 80,
      "createdAt": "2026-11-07T10:00:00Z",
      "lastSeenAt": "2026-11-07T11:00:00Z"
    },
    {
      "id": "clx0cve00000000000000002",
      "eventType": "cve.finding",
      "severity": "critical",
      "status": "OPEN",
      "entity": { "type": "system", "value": "CVE-2026-109618" },
      "title": "P1 · CVE-2026-109618 (PHP2Shell)",
      "description": "PHP 8.3.12 · shop.example.com — fix 8.3.36",
      "source": "surveillance",
      "confidence": 95,
      "createdAt": "2026-11-06T09:00:00Z",
      "lastSeenAt": "2026-11-07T09:00:00Z",
      "findingId": "xfnd_1",
      "cveId": "CVE-2026-109618",
      "priority": "P1",
      "findingUrl": "https://ismalicious.com/app/surveillance?finding=xfnd_1"
    }
  ],
  "inbox": "https://ismalicious.com/app/alerts"
}
```

The next page is `offset: 2`. Without `status` the page holds the open and
acknowledged alerts, the API's default; `status: ["RESOLVED"]` lists the
handled ones. A CVE alert that rests on VulnCheck's ranges carries its notice
in `notices`, on the line and once for the page. Each value is checked
against the API's own lists before the call, so a type the API does not know
is an `invalid_params` error, not an empty page.

`ack_alert` with `{ "alertId": "clx0cve00000000000000002", "status": "RESOLVED" }`
sends `PATCH /alerts/clx0cve00000000000000002` with `{ "status": "RESOLVED" }`.
On a CVE alert the answer names the finding it moved:

```json
{
  "alert": {
    "id": "clx0cve00000000000000002",
    "status": "RESOLVED",
    "eventType": "cve.finding",
    "severity": "critical",
    "entity": { "type": "system", "value": "CVE-2026-109618" },
    "title": "P1 · CVE-2026-109618 (PHP2Shell)",
    "acknowledgedAt": "2026-11-08T08:00:00Z",
    "resolvedAt": "2026-11-08T08:00:00Z",
    "updatedAt": "2026-11-08T08:00:00Z"
  },
  "finding": {
    "id": "xfnd_1",
    "status": "PATCHED",
    "url": "https://ismalicious.com/app/surveillance?finding=xfnd_1"
  },
  "note": "A CVE alert follows its vulnerability finding, for the whole organization: the finding is now PATCHED, and every member's copy of this alert follows it. ack_finding sets NOT_AFFECTED or SNOOZED instead."
}
```

`alert.status` is the API's after the change: a CVE alert takes its finding's
status, so a finding already closed keeps its alert `RESOLVED`. Any other
alert's answer has no `finding` and no `note`. Both tools read and change the inbox
of the user the key belongs to: for an organization API key, the
organization owner's. An alert in another member's inbox reads as
`not_found`. Neither costs a request of the monthly quota; the key's burst
limit applies.

### Detection rules example

`detection_rules` with `{ "kind": "sigma", "attack": "T1059.001", "minLevel": "high", "limit": 2 }`
sends `GET /rules/sigma?attack=T1059.001&minLevel=high&limit=2` and answers
the page without rule text:

```json
{
  "kind": "sigma",
  "count": 2,
  "rules": [
    {
      "id": "indicator--d75fb35d-5b82-5cd3-9683-c787f1736a14",
      "name": "Suspicious Encoded PowerShell Command Line",
      "source": "example-source",
      "author": "Example Author",
      "license": "MIT",
      "level": "high",
      "attack": ["T1059.001"],
      "cves": [],
      "modified": "2026-11-16T02:14:00.000002Z"
    }
  ],
  "nextCursor": "eyJtIjoxNzk…",
  "ruleset": { "version": "20261116T0214Z", "builtAt": "2026-11-16T02:14:07Z" },
  "notice": "Third-party rules, each under its own licence (see license and source). isMalicious grants no licence to them and gives no warranty that any use is permitted. The download carries NOTICE.md.",
  "untrusted": true
}
```

(One row shown; the figures are illustrative.) The next page is the same
call with `cursor` set to `nextCursor`. `{ "kind": "sigma", "id": "indicator--…" }`
reads one rule (`GET /rules/sigma/{id}`) with its description, source path,
ref and URL, version and `content`, the rule text to load. A text above
12,000 bytes is left out, never cut: the answer says `contentOmitted`, its
size and the REST URL (`?format=raw`, on `ISMALICIOUS_API_BASE`) that
returns it whole. `id` takes no other argument but `kind`; `minLevel` is for Sigma and `minScore` for YARA.
A withdrawn rule answers `bad_request` (HTTP 410) with the id served in its
place, when there is one. Below Pro, Enterprise or a running feed trial, the
tool answers `forbidden` with the API's message. For the whole set, the zip
is `GET /rules/{kind}/download`. Neither call costs a request of the monthly
quota; the key's burst limit applies.

### Package check example

`check_package` with `{ "name": "chalk", "version": "5.6.1" }` sends
`GET /check/package?name=chalk&version=5.6.1` to the website's API and answers:

```json
{
  "package": "chalk",
  "registry": "npm",
  "version": "5.6.1",
  "verdict": "compromised-release",
  "headline": "chalk 5.6.1 is a listed compromised release.",
  "advice": "Move off this release: pin one that is not listed, reinstall from a clean lockfile, and rotate the secrets an install could read.",
  "releases": ["5.6.1"],
  "firstSeen": "2026-12-05",
  "lastSeen": "2026-12-08",
  "page": "https://ismalicious.com/package/chalk"
}
```

`{ "packages": [{ "name": "chalk", "version": "5.6.1" }, "debug@4.4.2", "left-pad@1.3.0"] }`
sends one `POST /check/packages` and answers with `counts` per verdict, a
`headline`, and `findings`: every package that is not `not-listed`, worst
first. A `no-verdict` package is listed with its `reason`: a widely used
name, an extension its lists do not accuse, or compromised releases that
explain the listing (`held`), listings no list carries any more (`stale`),
or a name cleared after a review (`reviewed`). An entry sent without a
version and answered `compromised-release` only says the package has listed
compromised releases: the headline counts it apart and asks for the version,
never as installed. The answer is the one the
package's page gives, and names no source. Each distinct package costs one
request of the monthly quota; an entry the API cannot read costs nothing and
is listed under `refused`.

## Errors

Every failure is a result with `isError: true` and this body:

```json
{
  "error": "rate_limited",
  "status": 429,
  "message": "Rate limit exceeded",
  "quota": {
    "kind": "burst",
    "limit": 60,
    "remaining": 0,
    "plan": "FREE",
    "retry_after": 30,
    "resets_at": "…"
  },
  "hint": "Wait 30s before retrying."
}
```

`error` is one of `rate_limited`, `unauthorized`, `forbidden`, `not_found`,
`bad_request`, `upstream_error`, `timeout`, `network_error`, `invalid_params`.
`quota.kind` is `burst`, `monthly`, `daily`, `scans` or `issuance`. A 401 says
whether no key is configured or the configured one was refused.

A `monthly` or `scans` refusal lasts until `quota.resets_at` (the 1st of next
month, 00:00 UTC): its `hint` says not to retry before then, and gives the
next step the API's body offers, also returned as an `upgrade` block:

```json
"upgrade": {
  "primary": "upgrade",
  "url": "https://ismalicious.com/subscribe/pro-monthly?promo=QUOTA10…",
  "options": [
    { "plan": "BASIC_MONTHLY", "name": "Basic", "requests_per_month": 2000, "price_monthly_eur": 49, "url": "…" },
    { "plan": "PRO_MONTHLY", "name": "Pro", "requests_per_month": 10000, "price_monthly_eur": 99, "url": "…" }
  ],
  "promo_code": "QUOTA10",
  "upgrade_required": true
}
```

`options` comes with a Free account's refusal; identify one by its `plan`. A
Basic account gets one `url`, to its account page. `primary: "contact"` (Pro,
Enterprise) is the Enterprise quote form. `billing_issue: true` (with
`primary: "billing"`) is a paid subscription on hold: settle the payment, buy
nothing.

## Timeouts and cancellation

Gate tools 15 s, `check_indicator` 25 s, CVE tools 10 s (`exploited_cves`
included), `search_indicators` 20 s, `check_indicators` 60 s,
`check_password_exposure` 10 s, `scan_email` 20 s, `watch_domain` 30 s,
`watch_dependencies` 45 s, `ack_finding` 10 s, `list_alerts` 10 s, `ack_alert` 10 s,
`detection_rules` 10 s, `check_package` 30 s, `bootstrap_key` 15 s. `ISMALICIOUS_TIMEOUT_MS`
replaces all of them; `ISMALICIOUS_TIMEOUT_<TOOL>_MS` (for example
`ISMALICIOUS_TIMEOUT_CHECK_INDICATOR_MS=3000`) sets one tool's and wins. A
`notifications/cancelled` from the client aborts the HTTP call; the cancelled
request gets no response.

## Latency

What the server itself does to answer sooner:

- **`fast` enrichment** is `check_indicator`'s default: the API answers from
  cached intelligence without calling a live upstream first. Facets it did
  not have cached are listed in `meta.pending` and fetched in the
  background; only then does the headline ask for one re-check after a few
  seconds, and it says that a facet still pending after it is not coming
  (the answer stands; each re-check is a billed request). A hash no source
  has cached may still wait a few seconds on CIRCL before the answer. `standard` may call DNS, OTX or CIRCL before
  answering. `fast` needs an API deploy from 2026-09-30 or later: an older
  server reads it as `standard` for an IP, a domain or a URL, but stores
  `enrichmentLevel: "fast"` in the hash document it caches, which is why this
  release follows that deploy. Email addresses and phone numbers are
  answered from cached data at every level.
- **Connection reuse**: one keep-alive pool per scheme (16 sockets, idle
  sockets kept 30 s), gzip or brotli responses, so a call a few seconds after
  the previous one does not pay a new TCP and TLS handshake. After
  `initialize`, when a key is set, one unauthenticated `GET /health` opens
  the connection before the first tool call (`ISMALICIOUS_PREWARM=0` to
  skip).
- **Result cache**: a successful result is replayed to an identical call —
  same key, tool and normalised arguments — for 60 s (`check_indicator`,
  `check_indicators`, `check_url`), 1 h (`get_cve`), 15 min
  (`detection_rules`), 10 min (`exploited_cves`) or 5 min (`recent_cves`,
  `search_indicators`). A result that lists pending facets is never
  replayed: the re-check it invites goes to the API. A
  replay costs no request and says so (`meta.cached`, `meta.ageSec`, or a
  top-level `_cache`). `scan_before_use`, `scan_email`, `bootstrap_key`, the
  three monitoring writes, the two alert tools (an inbox read must show what
  `ack_alert` just changed) and errors are never cached. `ISMALICIOUS_CACHE_TTL_S` caps or (with `0`) disables it.
- **Shared calls**: identical calls in flight share one request, a result
  with pending facets included. A defanged and a plain form of one indicator
  are one call; each caller still gets its own `input`.

`meta.latencyMs` on a `check_indicator` result is the client-measured round
trip; `meta.processingMs` is the API's own time.

### Calling the API host directly

By default the server calls `https://ismalicious.com/api`, which forwards to
the API. Setting `ISMALICIOUS_API_BASE=https://api.ismalicious.com` calls the
API host directly and skips that hop. `bootstrap_key` still goes to
`https://ismalicious.com/api` (its route exists only there; see
`ISMALICIOUS_WEB_BASE`). Billing is the same on both: `search_indicators`
is charged one request of the monthly quota on either base.

`list_alerts` and `ack_alert` call `https://api.ismalicious.com` while
`ISMALICIOUS_API_BASE` is the default: `https://ismalicious.com/api/alerts`
answers a signed-in browser only, and refused the key with a 401. Any other
`ISMALICIOUS_API_BASE` is used for them as set.

## Resource

`ismalicious://quota` (`application/json`): the scan meter from
`GET /gate/quota` and the request-quota headers seen on the last billed call
of this session.

## Environment

| Variable                                        | Meaning                                                                                                                                                                                                     |
| ----------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `ISMALICIOUS_API_KEY`, `ISMALICIOUS_API_SECRET` | Key pair; optional (bootstrap mode without them).                                                                                                                                                           |
| `ISMALICIOUS_API_BASE`                          | Defaults to `https://ismalicious.com/api`; `https://api.ismalicious.com` calls the API host directly (see above).                                                                                           |
| `ISMALICIOUS_WEB_BASE`                          | Base for `bootstrap_key` and `check_package`, which only the website serves. Defaults to `ISMALICIOUS_API_BASE`, or to `https://ismalicious.com/api` when that is `https://api.ismalicious.com`.            |
| `ISMALICIOUS_TIMEOUT_MS`                        | Overrides every tool timeout.                                                                                                                                                                               |
| `ISMALICIOUS_TIMEOUT_<TOOL>_MS`                 | One tool's timeout, e.g. `ISMALICIOUS_TIMEOUT_CHECK_INDICATOR_MS`; wins over `ISMALICIOUS_TIMEOUT_MS`.                                                                                                      |
| `ISMALICIOUS_CACHE_TTL_S`                       | `0` turns the result cache off; `N` caps every cache lifetime at N seconds (never raises one).                                                                                                              |
| `ISMALICIOUS_PREWARM`                           | `0` (or `false`, `off`, `no`) skips the connection warm-up after `initialize`.                                                                                                                              |
| `NODE_USE_ENV_PROXY`, `HTTPS_PROXY`, `NO_PROXY` | Node's env-proxy mode (`NODE_USE_ENV_PROXY=1` or `--use-env-proxy`): calls go through the proxy, keeping the connection pool on Node 22.21+ / 24.5+. Off, the proxy variables are ignored, as with `fetch`. |

## Development

```bash
npm install
npm run typecheck && npm test && npm run build
node scripts/check-version.mjs   # versions and server.json shape
node scripts/smoke.mjs           # stdio end-to-end against a stub API
```

The version is declared once in `src/version.ts`; `CHANGELOG.md` lists what changed.
This repository mirrors `packages/mcp-server` from the isMalicious monorepo, where
releases to npm and the MCP registry are cut. Issues and pull requests are welcome here.

The `Dockerfile` is the build Glama runs to list the server. It sets a
placeholder key pair so `tools/list` shows every tool; pass a real pair with
`docker run -i -e ISMALICIOUS_API_KEY=… -e ISMALICIOUS_API_SECRET=…`, or empty
values for bootstrap mode.
