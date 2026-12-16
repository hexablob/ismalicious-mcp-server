/**
 * `check_package`'s answers, from `GET /check/package` and
 * `POST /check/packages` (the website's API: the answer of the package page
 * `/package/{name}`). Never a source: the API names none, and nothing here
 * adds one.
 */

import { arr, compact, day, isRec, num, str, type Rec } from "./fields.js";

/** The verdicts the API answers, in the order a batch lists its findings. */
export const PACKAGE_VERDICTS = [
  "malicious",
  "compromised-release",
  "compromised-other-release",
  "no-verdict",
  "not-listed",
] as const;

export type PackageVerdict = (typeof PACKAGE_VERDICTS)[number];

/** One package of a batch, as `check_package` sends it. */
export interface PackageEntry {
  name: string;
  version?: string;
  registry?: string;
}

/** Releases named per package: the API sends up to fifty. */
export const RELEASES_SHOWN = 10;

/** A batch names this many refused entries, and counts the rest. */
export const REFUSED_SHOWN = 20;

function verdictOf(v: unknown): PackageVerdict | undefined {
  return (PACKAGE_VERDICTS as readonly string[]).includes(v as string)
    ? (v as PackageVerdict)
    : undefined;
}

function releasesOf(body: Rec): string[] {
  return arr(body.releases)
    .map((r) => (isRec(r) ? str(r.version) : undefined))
    .filter((v): v is string => v !== undefined);
}

function listOf(releases: string[]): string {
  const shown = releases.slice(0, RELEASES_SHOWN).join(", ");
  return releases.length > RELEASES_SHOWN ? `${shown}, …` : shown;
}

/** The sentence an agent may relay as is. */
function headline(
  name: string,
  version: string | undefined,
  verdict: PackageVerdict,
  reason: string | undefined,
  releases: string[],
): string {
  const what = version ? `${name} ${version}` : name;
  switch (verdict) {
    case "malicious":
      return `${name} is listed as a malicious package: every release.`;
    case "compromised-release":
      return version
        ? `${what} is a listed compromised release.`
        : `${name} has listed compromised releases: ${listOf(releases)}.`;
    case "compromised-other-release":
      return `${what} is not one of the listed compromised releases of ${name} (${listOf(releases)}).`;
    case "not-listed":
      return `${name} is not listed. That is not a safety verdict.`;
    case "no-verdict":
      return reason === "stale"
        ? `No verdict on ${name}: no list carries its listings any more.`
        : reason === "reviewed"
          ? `No verdict on ${name}: it was cleared after a review.`
          : `No verdict on ${name}: its listings are set aside (a widely used name, an extension its lists do not accuse, or compromised releases that explain them).`;
  }
}

/** What to do, for the verdicts that call for something. */
function advice(
  verdict: PackageVerdict,
  version: string | undefined,
): string | undefined {
  switch (verdict) {
    case "malicious":
      return "Remove it from the dependencies and the lockfile, and treat a machine or CI runner that installed it as exposed: rotate the secrets it could read.";
    case "compromised-release":
      return version
        ? "Move off this release: pin one that is not listed, reinstall from a clean lockfile, and rotate the secrets an install could read."
        : "Compare the release your lockfile pins with the listed ones.";
    case "compromised-other-release":
      return "This release is not listed; keep away from the listed ones.";
    default:
      return undefined;
  }
}

/** The name an entry of the batch gave, to tell a refused entry by. */
function inputOf(entry: unknown): string | undefined {
  if (typeof entry === "string") return entry;
  return isRec(entry) ? str(entry.name) : undefined;
}

/** One answer of the API, compact. Null when it is not one. */
export function projectPackage(raw: unknown): Rec | null {
  if (!isRec(raw)) return null;
  const name = str(raw.name);
  const verdict = verdictOf(raw.verdict);
  if (!name || !verdict) return null;
  const version = str(raw.version);
  const reason = str(raw.reason);
  const releases = releasesOf(raw);
  const known = num(raw.releasesKnown);
  return compact({
    package: name,
    registry: str(raw.registry),
    version,
    verdict,
    reason,
    headline: headline(name, version, verdict, reason, releases),
    advice: advice(verdict, version),
    releases:
      releases.length > 0 ? releases.slice(0, RELEASES_SHOWN) : undefined,
    releasesKnown:
      known !== undefined && known > Math.min(releases.length, RELEASES_SHOWN)
        ? known
        : undefined,
    firstSeen: day(str(raw.firstSeen)),
    lastSeen: day(str(raw.lastSeen)),
    page: str(raw.pageUrl),
  });
}

function plural(n: number, one: string, many: string): string {
  return `${n} ${n === 1 ? one : many}`;
}

/**
 * The sentence an agent relays for a batch, whose rows carry no headline of
 * their own. A `compromised-release` row sent without a version only says the
 * package has listed compromised releases: it is never counted as installed.
 */
function batchHeadline(
  malicious: number,
  installed: number,
  unversioned: number,
): string {
  const flagged = malicious + installed;
  const lead =
    flagged > 0
      ? `${plural(flagged, "package", "packages")} malicious or installed at a compromised release.`
      : unversioned > 0
        ? "No package is listed as malicious."
        : "No package is listed as malicious or at a compromised release. That is not a safety verdict.";
  if (unversioned === 0) return lead;
  return `${lead} ${plural(unversioned, "package sent without a version has", "packages sent without a version have")} listed compromised releases; give the version to check yours.`;
}

/**
 * A batch: how many of each verdict, the packages that call for a look (every
 * verdict but `not-listed`, worst first), and the entries refused. A
 * `not-listed` package is only counted: it is most of any lockfile, and
 * naming it says nothing a count does not.
 */
export function projectPackages(raw: unknown, inputs: readonly unknown[]): Rec {
  const body = isRec(raw) ? raw : {};
  const results = arr(body.results);
  const counts: Record<string, number> = Object.fromEntries(
    PACKAGE_VERDICTS.map((v) => [v, 0]),
  );
  const findings: Array<{ rank: number; row: Rec }> = [];
  const refused: Rec[] = [];
  let refusedCount = 0;
  // `compromised-release` without a version says the package has listed
  // compromised releases, not that one is installed: counted apart.
  let installed = 0;
  let unversioned = 0;
  results.forEach((result, index) => {
    const row = projectPackage(result);
    if (!row) {
      refusedCount++;
      if (refused.length < REFUSED_SHOWN) {
        const message = isRec(result)
          ? (str(result.message) ?? str(result.error))
          : undefined;
        refused.push(
          compact({
            index,
            input: inputOf(inputs[index]),
            error: message ?? "Not answered.",
          }),
        );
      }
      return;
    }
    const verdict = row.verdict as PackageVerdict;
    counts[verdict] = (counts[verdict] ?? 0) + 1;
    if (verdict === "compromised-release") {
      if (row.version === undefined) unversioned++;
      else installed++;
    }
    if (verdict !== "not-listed") {
      const { headline: _h, advice: _a, ...compactRow } = row;
      findings.push({
        rank: PACKAGE_VERDICTS.indexOf(verdict),
        row: compactRow,
      });
    }
  });
  findings.sort((a, b) => a.rank - b.rank);
  return compact({
    checked: num(body.processed),
    total: num(body.total) ?? results.length,
    counts: { ...counts, refused: refusedCount },
    headline: batchHeadline(counts.malicious, installed, unversioned),
    findings: findings.map(({ row }) => row),
    refused: refused.length > 0 ? refused : undefined,
  });
}
