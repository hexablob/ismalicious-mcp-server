/**
 * The CVE notices a CVE answer carries (C5a).
 *
 * The CVE Program Terms of Use license CVE records « provided that you
 * reproduce MITRE's copyright designation and this license in any such
 * copy », and an MCP answer is such a copy. So `get_cve` carries MITRE's
 * designation and the licence, the NVD notice and the sources the answer
 * draws on; `recent_cves` and `exploited_cves` carry the notices once.
 *
 * The API sends them (`attribution` on `/cve` answers since 2026-10-31);
 * against an API that does not yet, the constants below stand in. They copy
 * `apps/rust-api/assets/cve-attribution.json`, and a test holds them to it.
 */

import { arr, isRec, rec, str } from "./fields.js";

/** MITRE's copyright designation; `{year}` is the current UTC year. */
export const CVE_DESIGNATION =
  "Copyright © 1999-{year}, The MITRE Corporation. CVE is a trademark and the CVE logo is a registered trademark of The MITRE Corporation.";

/** The CVE Program Terms of Use grant, verbatim. */
export const CVE_LICENCE =
  "MITRE hereby grants you a perpetual, worldwide, non-exclusive, no-charge, royalty-free, irrevocable copyright license to reproduce, prepare derivative works of, publicly display, publicly perform, sublicense, and distribute Common Vulnerabilities and Exposures (CVE®). Any copy you make for such purposes is authorized provided that you reproduce MITRE's copyright designation and this license in any such copy.";

/** The notice NIST asks every product using the NVD API to show. */
export const NVD_NOTICE =
  "This product uses data from the NVD API but is not endorsed or certified by the NVD.";

/** What a CVE answer says about its terms. */
export interface CveAttributionProjection {
  /** MITRE's designation and the CVE licence: keep them with any CVE text you reproduce. */
  notice: string;
  nvd: string;
  /** The sources this answer draws on (get_cve). */
  sources?: string[];
  /** Sources served against their publisher's terms, and the fields they fill. */
  restricted?: string[];
}

/** Source names a `get_cve` answer lists; the rest are at `/cve/attribution`. */
export const ATTRIBUTION_SOURCES_MAX = 10;

function fillYear(text: string, now: Date): string {
  return text.replace(/\{year\}/g, String(now.getUTCFullYear()));
}

/** The notice whose `id` is `id` in the API's `attribution.notices`. */
function sentNotice(
  attribution: Record<string, unknown> | undefined,
  id: string,
): Record<string, unknown> | undefined {
  return arr(attribution?.notices)
    .filter(isRec)
    .find((n) => n.id === id);
}

/**
 * The notices from the API's `attribution` block, else the constants;
 * with `withSources`, the names of the credited sources too.
 */
export function projectAttribution(
  raw: unknown,
  {
    withSources = false,
    now = new Date(),
  }: { withSources?: boolean; now?: Date } = {},
): CveAttributionProjection {
  const attribution = rec(raw);
  const mitre = sentNotice(attribution, "cve-program");
  const nvd = sentNotice(attribution, "nvd");
  const designation = str(mitre?.text) ?? fillYear(CVE_DESIGNATION, now);
  const licence = str(mitre?.licence) ?? CVE_LICENCE;
  const restricted = arr(attribution?.restricted)
    .filter(isRec)
    .map((r) => {
      const name = str(r.name) ?? str(r.id);
      const fields = arr(r.fields).filter(
        (f): f is string => typeof f === "string",
      );
      return name && fields.length ? `${name} (${fields.join(", ")})` : name;
    })
    .filter((r): r is string => r !== undefined);
  const sources = withSources
    ? arr(attribution?.sources)
        .filter(isRec)
        .map((s) => str(s.name))
        .filter((s): s is string => s !== undefined)
        .slice(0, ATTRIBUTION_SOURCES_MAX)
    : [];
  return {
    notice: `${designation} ${licence}`,
    nvd: str(nvd?.text) ?? NVD_NOTICE,
    ...(sources.length ? { sources } : {}),
    ...(restricted.length ? { restricted } : {}),
  };
}
