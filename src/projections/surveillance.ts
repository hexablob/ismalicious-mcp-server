/**
 * Projections of the vulnerability-monitoring answers (`/cve/exploited`,
 * `/surveillance/sources`, `/surveillance/findings/bulk-status`), added in
 * 0.8.0. Every field is optional: the server keeps working against an API
 * that answers less. A count the API does not know stays absent — never 0.
 *
 * A finding matched on VulnCheck's ranges arrives with VulnCheck's notice in
 * `notices` (its Service Terms §12 want one « in its outputs », and a tool
 * answer is one): the text is passed on verbatim, once per answer and on
 * each finding line that rests on it.
 */

import {
  type CveAttributionProjection,
  projectAttribution,
} from "./attribution.js";
import {
  arr,
  bool,
  clip,
  compact,
  day,
  isRec,
  num,
  rec,
  str,
  strs,
  type Rec,
} from "./fields.js";

const SITE = "https://ismalicious.com";

/** One line of `exploited_cves`. */
export interface ExploitedCveProjection {
  id: string;
  name?: string;
  title?: string;
  severity?: string;
  cvss?: number;
  epssPercent?: number;
  /** `confirmed` (KEV, CISA SSVC active, or two sources) or `reported` (one). */
  exploitation: string;
  firstSeen?: string;
  lastSeen?: string;
  kev?: { listed: true; dateAdded?: string; leadDays?: number };
  patchAvailable?: boolean;
  sources?: string[];
  /** Indicators tagged with the CVE in our data, last 7 days; absent = unknown. */
  indicators7d?: number;
  url: string;
}

export function projectExploitedCves(
  json: unknown,
  limit: number,
): {
  days?: number;
  generatedAt?: string;
  count: number;
  cves: ExploitedCveProjection[];
  note: string;
  attribution: CveAttributionProjection;
} {
  const body = rec(json) ?? {};
  const cves = arr(body.cves)
    .filter(isRec)
    .slice(0, limit)
    .map((c): ExploitedCveProjection => {
      const id = str(c.cveId) ?? "";
      const epss = num(c.epssScore);
      const kev = c.isKev === true;
      return compact({
        id,
        name: str(c.commonName),
        title: clip(str(c.title), 160),
        severity: str(c.severity),
        cvss: num(c.cvssScore),
        epssPercent:
          epss === undefined ? undefined : Math.round(epss * 1000) / 10,
        exploitation: str(c.exploitationStatus) ?? "reported",
        firstSeen: day(str(c.exploitationFirstSeenAt)),
        lastSeen: day(str(c.exploitationLastSeenAt)),
        kev: kev
          ? {
              listed: true as const,
              dateAdded: day(str(c.kevDateAdded)),
              leadDays: num(c.kevLeadDays),
            }
          : undefined,
        patchAvailable: bool(c.patchAvailable),
        sources: strs(c.exploitationSources, 6),
        indicators7d: num(c.iocCount7d),
        url: `${SITE}/cve/${encodeURIComponent(id)}`,
      }) as ExploitedCveProjection;
    });
  return compact({
    days: num(body.days),
    generatedAt: str(body.generatedAt),
    count: num(body.count) ?? cves.length,
    cves,
    note: "confirmed = CISA KEV, CISA SSVC active, or two independent catalogues; reported = one catalogue. Not in this list does not mean not exploited.",
    attribution: projectAttribution(body.attribution),
  }) as {
    days?: number;
    generatedAt?: string;
    count: number;
    cves: ExploitedCveProjection[];
    note: string;
    attribution: CveAttributionProjection;
  };
}

/** The notice texts of `notices` (API `SourceNotice[]`), once each. */
function noticeTexts(...lists: unknown[]): string[] {
  const out: string[] = [];
  for (const list of lists) {
    for (const notice of arr(list).filter(isRec)) {
      const text = str(notice.text);
      if (text && !out.includes(text)) out.push(text);
    }
  }
  return out;
}

/** `undefined` for no notice, so `compact` leaves the key out. */
function noticesField(texts: string[]): string[] | undefined {
  return texts.length > 0 ? texts : undefined;
}

function findingLine(f: Rec): Rec {
  const id = str(f.id) ?? "";
  const components = arr(f.components)
    .filter(isRec)
    .slice(0, 3)
    .map((c) =>
      compact({
        name: str(c.name),
        version: str(c.observedVersion),
        source: str(c.sourceName),
        versionState: str(c.versionState),
        range: str(c.affectedRange),
        fixedVersion: str(c.fixedVersion),
      }),
    );
  return compact({
    id,
    cve: str(f.cveId),
    name: str(f.commonName),
    priority: str(f.priority),
    proof: str(f.proof),
    status: str(f.status),
    versionState: str(f.versionState),
    fixedVersion: str(f.fixedVersion),
    kev: bool(f.isKev),
    components,
    url: `${SITE}/app/surveillance?finding=${encodeURIComponent(id)}`,
    notices: noticesField(noticeTexts(f.notices)),
  });
}

/** `POST /surveillance/sources`: the source, what was read, what matched. */
export function projectCreatedSource(json: unknown): Rec {
  const body = rec(json) ?? {};
  const source = rec(body.source) ?? {};
  const components = arr(body.components).filter(isRec);
  const findings = arr(body.findings).filter(isRec);
  const monitored = components.filter((c) => c.monitored !== false);
  return compact({
    existing: bool(body.existing),
    source: compact({
      id: str(source.id),
      kind: str(source.kind),
      name: str(source.name),
      domain: str(source.domain),
      lockfileFormat: str(source.lockfileFormat),
      readStatus: str(source.lastReadStatus),
      readError: str(source.lastReadError),
      nextReadAt: str(source.nextReadAt),
    }),
    components: {
      total: components.length,
      monitored: monitored.length,
      sample: monitored.slice(0, 15).map((c) =>
        compact({
          name: str(c.name),
          version: str(c.version) ?? str(c.versionBranch),
          verified: bool(c.versionVerified),
          scope: str(c.dependencyScope),
        }),
      ),
    },
    findings: {
      total: findings.length,
      p1: findings.filter((f) => f.priority === "P1").length,
      top: findings
        .slice()
        .sort((a, b) =>
          String(a.priority ?? "P9").localeCompare(String(b.priority ?? "P9")),
        )
        .slice(0, 10)
        .map(findingLine),
    },
    exposureUrl: `${SITE}/app/surveillance`,
    // Every finding counted above, not only the ten listed.
    notices: noticesField(noticeTexts(...findings.map((f) => f.notices))),
  });
}

/** `POST /surveillance/findings/bulk-status` for one finding. */
export function projectAckedFinding(json: unknown): Rec {
  const body = rec(json) ?? {};
  const finding = arr(body.findings).filter(isRec)[0];
  return compact({
    updated: num(body.updated) ?? 0,
    finding: finding ? findingLine(finding) : undefined,
    snoozedUntil: finding ? str(finding.snoozedUntil) : undefined,
  });
}
