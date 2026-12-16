/**
 * `get_cve` and `recent_cves` projections.
 *
 * Every field the Rust enrichment added in v0.2 (EPSS, KEV, exploitation
 * evidence, references) is optional here, so the server keeps working against
 * an API that has not been redeployed yet — it just says less.
 *
 * The API still sends `zdcIsWeaponized`, `zdcIsZeroDay` and
 * `zdcExploitCount`, and they are deliberately not read. Their source,
 * ZeroDayClock, was retired on 2026-09-16, and the two booleans are NOT NULL
 * DEFAULT false: every CVE catalogued since then arrives "not weaponized,
 * not a zero-day", which an agent reads as a reassurance the data cannot
 * give.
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
  isRec,
  num,
  rec,
  str,
  strs,
} from "./fields.js";

export const CVE_ID_RE = /^CVE-\d{4}-\d{4,}$/;

/** Uppercase and validate; `null` when the id is not a CVE id at all. */
export function normalizeCveId(input: unknown): string | null {
  if (typeof input !== "string") return null;
  const id = input.trim().toUpperCase();
  return CVE_ID_RE.test(id) ? id : null;
}

export interface CveReference {
  source: string;
  url: string;
}

/**
 * External ids of a CVE by relation: `alias` the ids other databases give
 * the same flaw (GHSA, PYSEC, EUVD…), `bundle` the advisories that fix it
 * with others (USN, RHSA, ALSA…), `exploit-module` / `exploit-reference`
 * the exploit material citing it. Each id's page is one `GET /cve?id=` away
 * (`externalIds[].url`).
 */
export type CveIdentifiers = Partial<Record<string, string[]>>;

/** Where an external id led: the id asked for and how it names the CVE. */
export interface CveResolvedFrom {
  id: string;
  scheme: string;
  relation?: string;
}

export interface CveProjection {
  id: string;
  title?: string;
  description: string;
  severity: string;
  cvss?: { score?: number; vector?: string };
  epss?: { score: number; percent: number };
  kev: {
    listed: boolean;
    dateAdded?: string;
    dueDate?: string;
    requiredAction?: string;
    ransomwareUse?: string;
    shortDescription?: string;
  };
  exploitation?: {
    ssvc?: string;
    msrcExploited?: boolean;
    nucleiTemplate?: boolean;
    exploitdbIds?: string[];
    /**
     * The number of Metasploit Framework modules citing the CVE (metadata
     * © Rapid7, Inc., BSD-3-Clause). Their paths are external ids:
     * `identifiers["exploit-module"]`, right after the aliases. A public
     * exploit, not observed exploitation.
     */
    metasploit?: number;
  };
  /** OSV.dev: the first `AFFECTED_PACKAGES_MAX` rows the API sent. */
  affectedPackages?: CveAffectedPackage[];
  /** Set only when `affectedPackages` was cut: how many the API sent. */
  affectedPackagesTotal?: number;
  /** CSAF vendor advisories, newest first, the first `VENDOR_ADVISORIES_MAX`. */
  vendorAdvisories?: CveVendorAdvisory[];
  /** Set only when `vendorAdvisories` was cut: how many the API sent. */
  vendorAdvisoriesTotal?: number;
  /** External ids by relation, aliases first, the first `IDENTIFIERS_MAX`. */
  identifiers?: CveIdentifiers;
  /** Set only when `identifiers` was cut: how many the API sent. */
  identifiersTotal?: number;
  /** Set when the CVE was asked for by an external id. */
  resolvedFrom?: CveResolvedFrom;
  /**
   * The CNA's own declaration of affected products, from the CVE record (CVE
   * Terms of Use): often the only product data before NVD analyses the CVE.
   * The first `CNA_AFFECTED_MAX` entries the API sent.
   */
  cnaAffected?: CveCnaAffected[];
  /** Set only when `cnaAffected` was cut: how many the API sent. */
  cnaAffectedTotal?: number;
  published?: string;
  lastModified?: string;
  references: CveReference[];
  /**
   * Set only when `references` gave way to the 4 KB ceiling: how many it
   * would have listed (the CVE page at `url` has them all).
   */
  referencesTotal?: number;
  url: string;
  /**
   * MITRE's CVE designation and licence, the NVD notice, the sources this
   * answer draws on: the CVE Program terms ask for the first two in every
   * copy.
   */
  attribution: CveAttributionProjection;
}

export interface CveAffectedPackage {
  ecosystem: string;
  package: string;
  introduced?: string;
  fixed?: string;
}

export interface CveCnaAffected {
  /** `Palo Alto Networks PAN-OS`, or the package name. */
  product: string;
  package?: string;
  /** The status of every version the entry does not list. */
  defaultStatus?: string;
  /** The affected ranges as written (`>= 10.2.0, < 10.2.9-h1`), capped. */
  affected?: string[];
}

export interface CveVendorAdvisory {
  publisher: string;
  id: string;
  title?: string;
  url?: string;
}

/**
 * Caps that keep a `get_cve` answer under 4 KB with every list full. Set
 * when the attribution block (up to about 1 KB, the CVE licence included)
 * joined the answer: three packages, one advisory, three references and 200
 * characters of description made the room. The full lists stay one
 * `/cve?id=` away.
 */
export const AFFECTED_PACKAGES_MAX = 5;
export const VENDOR_ADVISORIES_MAX = 3;
/**
 * CNA entries kept, and affected ranges kept per entry, at most: the block
 * takes whatever room the other lists leave under the 4 KB ceiling
 * (`fitCnaAffected`), so a CVE NVD has not analysed yet — no packages, no
 * advisories — gets the whole list, and a full answer keeps its lists.
 */
export const CNA_AFFECTED_MAX = 3;
export const CNA_RANGES_MAX = 3;
/** What `get_cve` may weigh with the CNA block in. */
export const CVE_RESULT_BUDGET = 4096;
export const REFERENCES_MAX = 5;
export const DESCRIPTION_MAX = 400;
export const IDENTIFIERS_MAX = 6;

export const CVE_NOT_FOUND_HINT =
  "The canonical CVE route is GET /cve?id=CVE-YYYY-NNNNN (alias GET /cve/{id}); it also takes an external id (GHSA, PYSEC, GO, EUVD, USN…). /check/cve, /vulnerability/{id} and /vulnerabilities/{id} do not exist. A 404 here means the id is not in the catalog yet.";

/**
 * An external id `get_cve` accepts, by its full shape (the Rust accept-list,
 * `external_ids::scheme_of`, is the authority; this mirrors it so a malformed
 * id never spends a request): GHSA, PYSEC, GO, RUSTSEC, PSF, EEF, JLSEC,
 * RSEC, HSEC, OSEC, DRUPAL, CURL, BIT, MAL, ASB/PUB, OSV, GSD, AZL, CGA,
 * MINI, EUVD, GCVE; the bundle advisories (USN, LSN, RHSA/RHBA/RHEA,
 * ALSA/ALBA/ALEA, RLSA/RLBA/RXSA, DSA/DLA/DTSA, SUSE-xx, openSUSE-xx, MGASA,
 * OESA, CLSA, ELSA, ALAS); exploit material (EDB, ZDI, MS bulletins,
 * Metasploit module paths); and ids that spell a CVE id out
 * (`UBUNTU-CVE-…`, `GCVE-0-…`). Matched upper-cased.
 */
export const EXTERNAL_ID_SHAPES: ReadonlyArray<[string, RegExp]> = [
  ["GHSA", /^GHSA(-[0-9A-Z]{4}){3}$/],
  ["PYSEC", /^PYSEC-\d{4}-\d+$/],
  ["GO", /^GO-\d{4}-\d+$/],
  ["RUSTSEC", /^RUSTSEC-\d{4}-\d+$/],
  ["PSF", /^PSF-\d{4}-\d+$/],
  ["EEF", /^EEF-[0-9A-Z]+(-[0-9A-Z]+){1,6}$/],
  ["JLSEC", /^JLSEC-\d{4}-\d+$/],
  ["RSEC", /^RSEC-\d{4}-\d+$/],
  ["HSEC", /^HSEC-\d{4}-\d+$/],
  ["OSEC", /^OSEC-\d{4}-\d+$/],
  ["DRUPAL", /^DRUPAL-[A-Z]+-\d{4}-\d+$/],
  ["CURL", /^CURL-CVE-\d{4}-\d{4,}$/],
  ["BIT", /^BIT-[0-9A-Z][0-9A-Z._+-]*-\d{4}-\d+$/],
  ["MAL", /^MAL-\d{4}-\d+$/],
  ["ASB", /^ASB-A-\d+$/],
  ["PUB", /^PUB-A-\d+$/],
  ["OSV", /^OSV-\d{4}-\d+$/],
  ["GSD", /^GSD-\d{4}-\d+$/],
  ["AZL", /^AZL-\d+$/],
  ["CGA", /^CGA(-[0-9A-Z]{4}){3}$/],
  ["MINI", /^MINI(-[0-9A-Z]{4}){3}$/],
  ["EUVD", /^EUVD-\d{4}-\d+$/],
  ["GCVE", /^GCVE-\d+-\d{4}-\d+$/],
  ["ALSA", /^AL[SBE]A-\d{4}:\d+$/],
  ["RLSA", /^(RL[SB]A|RXSA)-\d{4}:\d+$/],
  ["RHSA", /^RH[SBE]A-\d{4}:\d+$/],
  ["USN", /^[UL]SN-\d+-\d+$/],
  ["DSA", /^(DSA|DLA|DTSA)-\d+(-\d+)?$/],
  ["SUSE", /^(OPEN)?SUSE-[A-Z]{2}-\d{4}:\d+(-\d+)?$/],
  ["MGASA", /^(MGASA|OESA|ELSA)-\d{4}-\d+$/],
  ["CLSA", /^CLSA-\d{4}:\d+$/],
  ["ALAS", /^ALAS(2|2022|2023)?-\d{4}-\d+$/],
  ["EDB", /^EDB-\d+$/],
  ["ZDI", /^ZDI-(\d{2}-\d{3,}|CAN-\d+)$/],
  ["MSB", /^MS\d{2}-\d{3}$/],
  ["MSF", /^(EXPLOIT|AUXILIARY|POST)\/[0-9A-Z_]+(\/[0-9A-Z_.-]+)+$/],
  [
    "EMBEDDED",
    /^((UBUNTU|DEBIAN|ALPINE|BELL|SUSE|OPENSUSE|ECHO|ROOT)-CVE-\d{4}-\d{4,}|GCVE-0-\d{4}-\d{4,})$/,
  ],
];

/**
 * `{scheme, id}` of an external id (the id upper-cased, the key it is looked
 * up and cached under), or `null` when it is no external id at all. The
 * scheme is the family the shape belongs to; the API answers with the exact
 * one.
 */
export function normalizeExternalId(
  input: unknown,
): { scheme: string; id: string } | null {
  if (typeof input !== "string") return null;
  const raw = input.trim();
  const id = raw.toUpperCase();
  if (!id || id.length > 200 || CVE_ID_RE.test(id)) return null;
  const hit = EXTERNAL_ID_SHAPES.find(([, shape]) => shape.test(id));
  return hit ? { scheme: hit[0], id } : null;
}

function idList(v: unknown, max: number): string[] {
  if (typeof v === "string") {
    return v
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean)
      .slice(0, max);
  }
  return strs(v, max);
}

/** Build the reference list client-side when the API did not send one. */
export function deriveReferences(
  raw: Record<string, unknown>,
  id: string,
): CveReference[] {
  const refs: CveReference[] = [
    { source: "nvd", url: `https://nvd.nist.gov/vuln/detail/${id}` },
  ];
  const kev = rec(raw.kev);
  if (raw.isKev === true || kev?.listed === true) {
    refs.push({
      source: "cisa-kev",
      url: `https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search_api_fulltext=${id}`,
    });
  }
  if (raw.epssScore !== undefined && raw.epssScore !== null) {
    refs.push({
      source: "first-epss",
      url: `https://api.first.org/data/v1/epss?cve=${id}`,
    });
  }
  const certfr = str(raw.certfrLink);
  if (certfr) refs.push({ source: "cert-fr", url: certfr });
  const vendor = str(raw.vendorAdvisoryLink);
  if (vendor)
    refs.push({ source: str(raw.vendorAdvisoryId) ?? "vendor", url: vendor });
  for (const ghsa of idList(raw.ghsaIds, 3)) {
    refs.push({
      source: "github-advisory",
      url: `https://github.com/advisories/${ghsa}`,
    });
  }
  for (const edb of idList(raw.exploitdbIds, 2)) {
    refs.push({
      source: "exploit-db",
      url: `https://www.exploit-db.com/exploits/${edb}`,
    });
  }
  return refs;
}

function readReferences(
  raw: Record<string, unknown>,
  id: string,
  max: number,
): CveReference[] {
  const sent = arr(raw.references)
    .map((r) => {
      if (!isRec(r)) return undefined;
      const url = str(r.url);
      if (!url) return undefined;
      return { source: str(r.source) ?? str(r.name) ?? "reference", url };
    })
    .filter((r): r is CveReference => r !== undefined);
  return (sent.length > 0 ? sent : deriveReferences(raw, id)).slice(0, max);
}

function readAffectedPackages(raw: Record<string, unknown>): {
  items: CveAffectedPackage[];
  total: number;
} {
  const all = arr(raw.affectedPackages)
    .map((p) => {
      if (!isRec(p)) return undefined;
      const ecosystem = str(p.ecosystem);
      const name = str(p.package);
      if (!ecosystem || !name) return undefined;
      return compact({
        ecosystem: clip(ecosystem, 40),
        package: clip(name, 80),
        introduced: clip(str(p.introduced), 40),
        fixed: clip(str(p.fixed), 40),
      }) as CveAffectedPackage;
    })
    .filter((p): p is CveAffectedPackage => p !== undefined);
  return { items: all.slice(0, AFFECTED_PACKAGES_MAX), total: all.length };
}

function readVendorAdvisories(raw: Record<string, unknown>): {
  items: CveVendorAdvisory[];
  total: number;
} {
  const all = arr(raw.vendorAdvisories)
    .map((a) => {
      if (!isRec(a)) return undefined;
      const publisher = str(a.publisher);
      const id = str(a.advisoryId);
      if (!publisher || !id) return undefined;
      return compact({
        publisher: clip(publisher, 40),
        id: clip(id, 60),
        title: clip(str(a.title), 100),
        url: clip(str(a.url), 200),
      }) as CveVendorAdvisory;
    })
    .filter((a): a is CveVendorAdvisory => a !== undefined);
  return { items: all.slice(0, VENDOR_ADVISORIES_MAX), total: all.length };
}

/** A placeholder value of a CVE record: `n/a`, `unspecified`, empty. */
function cnaText(v: unknown): string | undefined {
  const text = str(v)?.trim();
  return text && !["n/a", "unspecified"].includes(text.toLowerCase())
    ? text
    : undefined;
}

/** One affected `versions[]` item as `>= 10.2.0, < 10.2.9-h1`. */
function cnaRange(item: Record<string, unknown>): string | undefined {
  if (cnaText(item.status) !== "affected") return undefined;
  const version = cnaText(item.version);
  const lessThan = cnaText(item.lessThan);
  const lessThanOrEqual = cnaText(item.lessThanOrEqual);
  if (!lessThan && !lessThanOrEqual) {
    if (!version) return undefined;
    return version === "*" || version.toLowerCase() === "all"
      ? "all versions"
      : `= ${version}`;
  }
  const parts: string[] = [];
  if (version && version !== "0" && version !== "*")
    parts.push(`>= ${version}`);
  if (lessThan && lessThan !== "*") parts.push(`< ${lessThan}`);
  else if (lessThanOrEqual && lessThanOrEqual !== "*")
    parts.push(`<= ${lessThanOrEqual}`);
  return parts.length ? parts.join(", ") : "all versions";
}

/**
 * The CNA block that fits `budget` bytes beside `head` and `tail`: entries in
 * the CNA's order, each with up to `CNA_RANGES_MAX` ranges, then fewer ranges,
 * then fewer entries; `cnaAffectedTotal` says how many the API sent whenever
 * some were left out (alone, when none fit).
 */
function fitCnaAffected(
  head: Record<string, unknown>,
  tail: Record<string, unknown>,
  cna: { items: CveCnaAffected[]; total: number },
  budget: number,
): Record<string, unknown> {
  if (cna.total === 0) return {};
  const part = (items: CveCnaAffected[]) => ({
    ...(items.length ? { cnaAffected: items } : {}),
    ...(cna.total > items.length ? { cnaAffectedTotal: cna.total } : {}),
  });
  const fits = (items: CveCnaAffected[]) =>
    Buffer.byteLength(JSON.stringify({ ...head, ...part(items), ...tail })) <=
    budget;
  for (let ranges = CNA_RANGES_MAX; ranges >= 1; ranges--) {
    for (let count = cna.items.length; count >= 1; count--) {
      const items = cna.items
        .slice(0, count)
        .map((item) =>
          item.affected && item.affected.length > ranges
            ? { ...item, affected: item.affected.slice(0, ranges) }
            : item,
        );
      if (fits(items)) return part(items);
    }
  }
  return part([]);
}

function readCnaAffected(raw: Record<string, unknown>): {
  items: CveCnaAffected[];
  total: number;
} {
  const all = arr(raw.cnaAffected)
    .map((entry) => {
      if (!isRec(entry)) return undefined;
      const vendor = cnaText(entry.vendor);
      const product = cnaText(entry.product);
      const pkg = cnaText(entry.packageName);
      const name =
        vendor && product
          ? product.toLowerCase().startsWith(vendor.toLowerCase())
            ? product
            : `${vendor} ${product}`
          : (product ?? pkg ?? vendor);
      if (!name) return undefined;
      const ranges = arr(entry.versions)
        .filter(isRec)
        .map(cnaRange)
        .filter((r): r is string => r !== undefined)
        .map((r) => clip(r, 60) as string);
      return compact({
        product: clip(name, 80),
        package: pkg && pkg !== name ? clip(pkg, 60) : undefined,
        defaultStatus: cnaText(entry.defaultStatus),
        affected: ranges.length ? ranges.slice(0, CNA_RANGES_MAX) : undefined,
      }) as CveCnaAffected;
    })
    .filter((e): e is CveCnaAffected => e !== undefined);
  return { items: all.slice(0, CNA_AFFECTED_MAX), total: all.length };
}

function readIdentifiers(raw: Record<string, unknown>): {
  items: CveIdentifiers;
  shown: number;
  total: number;
} {
  const all = arr(raw.externalIds)
    .map((e) => {
      if (!isRec(e)) return undefined;
      const id = str(e.id);
      if (!id) return undefined;
      return { id: clip(id, 80)!, relation: str(e.relation) ?? "alias" };
    })
    .filter((e) => e !== undefined);
  const items: CveIdentifiers = {};
  const kept = all.slice(0, IDENTIFIERS_MAX);
  for (const { id, relation } of kept) {
    (items[relation] ??= []).push(id);
  }
  return { items, shown: kept.length, total: all.length };
}

/**
 * The module count of the record's `metasploit/exploit_module` signal. Only
 * the count, under a short key, where the plan had `metasploitModules` with
 * the first three paths: with every list full a `get_cve` answer measures
 * 4,092 of its 4,096 bytes. The paths travel as external ids
 * (`identifiers["exploit-module"]`), after the aliases, so a CVE with
 * `IDENTIFIERS_MAX` aliases or more names no module here (docs/cve-data.md).
 */
function readMetasploitModules(
  raw: Record<string, unknown>,
): number | undefined {
  const signal = arr(raw.signals).find(
    (s) => isRec(s) && s.source === "metasploit" && s.kind === "exploit_module",
  );
  const value = isRec(signal) ? rec(signal.value) : undefined;
  if (!value) return undefined;
  const count = num(value.count) ?? arr(value.modules).length;
  return count > 0 ? Math.trunc(count) : undefined;
}

function readResolvedFrom(
  raw: Record<string, unknown>,
): CveResolvedFrom | undefined {
  const from = rec(raw.resolvedFrom);
  const id = str(from?.id);
  const scheme = str(from?.scheme);
  if (!id || !scheme) return undefined;
  return compact({
    id: clip(id, 80),
    scheme,
    relation: str(from?.relation),
  }) as CveResolvedFrom;
}

export function projectCve(
  rawInput: unknown,
  requestedId: string,
): CveProjection {
  const raw = rec(rawInput) ?? {};
  const id = str(raw.id) ?? str(raw.cveId) ?? requestedId;
  const kev = rec(raw.kev);
  const listed = bool(raw.isKev) ?? bool(kev?.listed) ?? false;
  const epss = num(raw.epssScore) ?? num(rec(raw.epss)?.score);
  const cvssScore = num(raw.cvssScore) ?? num(raw.cvssV3Score);
  const cvssVector = str(raw.cvssVector) ?? str(raw.cvssV3Vector);
  const description =
    clip(str(raw.description) ?? str(raw.summary), DESCRIPTION_MAX) ??
    "No description available";

  const exploitation = compact({
    ssvc: str(raw.ssvcExploitation),
    msrcExploited: bool(raw.msrcExploited),
    nucleiTemplate: bool(raw.hasNucleiTemplate),
    exploitdbIds: (() => {
      const ids = idList(raw.exploitdbIds, 5);
      return ids.length ? ids : undefined;
    })(),
    metasploit: readMetasploitModules(raw),
  });

  const cvss = compact({ score: cvssScore, vector: cvssVector });
  const packages = readAffectedPackages(raw);
  const advisories = readVendorAdvisories(raw);
  const cna = readCnaAffected(raw);
  const identifiers = readIdentifiers(raw);
  const resolvedFrom = readResolvedFrom(raw);

  const head = {
    id,
    ...((str(raw.opencveTitle) ?? str(raw.title))
      ? { title: clip(str(raw.opencveTitle) ?? str(raw.title), 160) }
      : {}),
    description,
    severity: (str(raw.severity) ?? "UNKNOWN").toUpperCase(),
    ...(Object.keys(cvss).length ? { cvss } : {}),
    ...(epss !== undefined
      ? {
          epss: {
            score: epss,
            percent: num(raw.epssPercent) ?? Math.round(epss * 1000) / 10,
          },
        }
      : {}),
    kev: compact({
      listed,
      dateAdded: str(kev?.dateAdded) ?? str(raw.kevDateAdded),
      dueDate: str(kev?.dueDate) ?? str(raw.kevDueDate),
      requiredAction: clip(
        str(kev?.requiredAction) ?? str(raw.kevRequiredAction),
        240,
      ),
      ransomwareUse: str(kev?.ransomwareUse) ?? str(raw.kevRansomwareUse),
      shortDescription: clip(
        str(kev?.shortDescription) ?? str(raw.kevShortDescription),
        240,
      ),
    }) as CveProjection["kev"],
    ...(Object.keys(exploitation).length ? { exploitation } : {}),
    ...(packages.items.length ? { affectedPackages: packages.items } : {}),
    ...(packages.total > packages.items.length
      ? { affectedPackagesTotal: packages.total }
      : {}),
    ...(advisories.items.length ? { vendorAdvisories: advisories.items } : {}),
    ...(advisories.total > advisories.items.length
      ? { vendorAdvisoriesTotal: advisories.total }
      : {}),
    ...(identifiers.shown ? { identifiers: identifiers.items } : {}),
    ...(identifiers.total > identifiers.shown
      ? { identifiersTotal: identifiers.total }
      : {}),
    ...(resolvedFrom ? { resolvedFrom } : {}),
  };
  const references = readReferences(raw, id, REFERENCES_MAX);
  const published = str(raw.published) ?? str(raw.publishedAt);
  const lastModified = str(raw.lastModified) ?? str(raw.lastModifiedAt);
  const attribution = projectAttribution(raw.attribution, {
    withSources: true,
  });
  const tail = (kept: number) => ({
    ...(published ? { published } : {}),
    ...(lastModified ? { lastModified } : {}),
    references: references.slice(0, kept),
    ...(kept < references.length ? { referencesTotal: references.length } : {}),
    url: `https://ismalicious.com/cve/${id}`,
    attribution,
  });
  return fitReferences(head, tail, references.length, (t) =>
    fitCnaAffected(head, t, cna, CVE_RESULT_BUDGET),
  ) as CveProjection;
}

/**
 * The answer with as many references as fit: they give way, last first, only
 * once the CNA block is down to its count and the answer is still over
 * `CVE_RESULT_BUDGET` (every other list full). One stays; the CVE page at
 * `url` has them all.
 */
function fitReferences<H extends object, T extends object>(
  head: H,
  tail: (kept: number) => T,
  total: number,
  cnaPart: (tail: T) => Record<string, unknown>,
): H & Record<string, unknown> & T {
  const answer = (kept: number) => {
    const t = tail(kept);
    return { ...head, ...cnaPart(t), ...t };
  };
  let kept = total;
  let out = answer(kept);
  while (
    kept > 1 &&
    Buffer.byteLength(JSON.stringify(out)) > CVE_RESULT_BUDGET
  ) {
    kept -= 1;
    out = answer(kept);
  }
  return out;
}

export interface RecentCveItem {
  id: string;
  severity: string;
  cvssScore?: number;
  published?: string;
  title?: string;
  kev?: boolean;
}

export interface RecentCvesProjection {
  count: number;
  days?: number;
  severity?: string;
  cves: RecentCveItem[];
  truncated?: boolean;
  /** MITRE's CVE designation and licence and the NVD notice, once. */
  attribution: CveAttributionProjection;
}

export function projectRecentCves(
  rawInput: unknown,
  requested: { limit: number; severity?: string },
): RecentCvesProjection {
  const raw = rec(rawInput) ?? {};
  const items = arr(raw.cves)
    .map((c): RecentCveItem | undefined => {
      if (!isRec(c)) return undefined;
      const id = str(c.id) ?? str(c.cveId);
      if (!id) return undefined;
      return compact({
        id,
        severity: (str(c.severity) ?? "UNKNOWN").toUpperCase(),
        cvssScore: num(c.cvssScore) ?? num(c.cvssV3Score),
        published: str(c.published) ?? str(c.publishedAt),
        title: clip(
          str(c.opencveTitle) ??
            str(c.kevShortDescription) ??
            str(c.summary) ??
            str(c.description),
          120,
        ),
        kev: bool(c.isKev),
      }) as RecentCveItem;
    })
    .filter((c): c is RecentCveItem => c !== undefined);
  const cves = items.slice(0, requested.limit);
  return {
    count: cves.length,
    ...(num(raw.days) !== undefined ? { days: num(raw.days) } : {}),
    ...(requested.severity ? { severity: requested.severity } : {}),
    cves,
    ...(items.length > cves.length ? { truncated: true } : {}),
    attribution: projectAttribution(raw.attribution),
  };
}
