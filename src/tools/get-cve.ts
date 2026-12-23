import { invalidParams } from "../errors.js";
import {
  CVE_NOT_FOUND_HINT,
  normalizeCveId,
  normalizeExternalId,
  projectCve,
} from "../projections/cve.js";
import { arr, isRec, num, rec, str } from "../projections/fields.js";
import { fetchJson } from "./request.js";
import { fail, ok, READ_ONLY_TOOL, type ToolDefinition } from "./types.js";

/** Candidates listed when an external id names several CVEs. */
export const CANDIDATES_MAX = 10;

/**
 * A CVE id, or an external id (case-insensitive prefix). The full shapes
 * are checked in `normalizeExternalId`; this is what a client can validate,
 * so it must accept every shape there (a test holds the two together).
 */
export const ID_PATTERN =
  "^(?:[Cc][Vv][Ee]-\\d{4}-\\d{4,}" +
  "|(?:[Gg][Hh][Ss][Aa]|[Pp][Yy][Ss][Ee][Cc]|[Gg][Oo]|[Rr][Uu][Ss][Tt][Ss][Ee][Cc]|[Pp][Ss][Ff]" +
  "|[Ee][Ee][Ff]|[Jj][Ll][Ss][Ee][Cc]|[Rr][Ss][Ee][Cc]|[Hh][Ss][Ee][Cc]|[Oo][Ss][Ee][Cc]" +
  "|[Dd][Rr][Uu][Pp][Aa][Ll]|[Cc][Uu][Rr][Ll]|[Bb][Ii][Tt]|[Mm][Aa][Ll]|[Aa][Ss][Bb]|[Pp][Uu][Bb]" +
  "|[Oo][Ss][Vv]|[Gg][Ss][Dd]|[Aa][Zz][Ll]|[Cc][Gg][Aa]|[Mm][Ii][Nn][Ii]|[Ee][Uu][Vv][Dd]" +
  "|[Gg][Cc][Vv][Ee]|[Aa][Ll][SsBbEe][Aa]|[Rr][LlXx][SsBbEe][Aa]|[Rr][Hh][SsBbEe][Aa]" +
  "|[UuLl][Ss][Nn]|[Dd][Ss][Aa]|[Dd][Ll][Aa]|[Dd][Tt][Ss][Aa]|(?:[Oo][Pp][Ee][Nn])?[Ss][Uu][Ss][Ee]" +
  "|[Mm][Gg][Aa][Ss][Aa]|[Oo][Ee][Ss][Aa]|[Cc][Ll][Ss][Aa]|[Ee][Ll][Ss][Aa]|[Aa][Ll][Aa][Ss](?:2|2022|2023)?" +
  "|[Ee][Dd][Bb]|[Zz][Dd][Ii]|[Uu][Bb][Uu][Nn][Tt][Uu]|[Dd][Ee][Bb][Ii][Aa][Nn]|[Aa][Ll][Pp][Ii][Nn][Ee]" +
  "|[Bb][Ee][Ll][Ll]|[Ee][Cc][Hh][Oo]|[Rr][Oo][Oo][Tt])-[A-Za-z0-9:._+-]{1,80}" +
  "|[Mm][Ss]\\d{2}-\\d{3}" +
  "|(?:[Ee][Xx][Pp][Ll][Oo][Ii][Tt]|[Aa][Uu][Xx][Ii][Ll][Ii][Aa][Rr][Yy]|[Pp][Oo][Ss][Tt])" +
  "/[A-Za-z0-9_./-]{3,180})$";

export const getCve: ToolDefinition = {
  name: "get_cve",
  title: "Look up a CVE",
  description:
    "Use whenever a CVE id, or an advisory id such as GHSA or RHSA, comes up. One CVE by id: description, severity, CVSS score and vector, EPSS exploitation probability, CISA KEV status (date added, due date, required action, known ransomware use), exploitation evidence where recorded (CISA SSVC none/poc/active, Exploit-DB ids, Nuclei template, the number of Metasploit modules, Microsoft's exploited flag), affected packages with introduced and fixed versions (OSV.dev, first 5), vendor advisories (CSAF, first 3), external identifiers (GHSA, PYSEC, GO, EUVD ids, bundle advisories such as USN or RHSA, first 6), the products the CNA itself declares affected in the CVE record with their version ranges (often the only product data before NVD analyses a CVE; as many as fit), publication dates and references (NVD, KEV, EPSS, CERT-FR, GitHub advisories, Exploit-DB), and an attribution block: MITRE's CVE designation and licence and the NVD notice, to keep with any CVE text you reproduce, and the sources the answer draws on. Also takes an external id (GHSA-…, PYSEC-…, GO-…, RUSTSEC-…, EUVD-…, USN-…, RHSA-…, ALSA-…, a Metasploit module path…): one CVE comes back as its record with resolvedFrom, several as a list of candidate CVE ids to look up. No recorded exploitation evidence does not mean the CVE is not exploited. This is the only CVE lookup path; do not guess other routes. Costs one request of the monthly quota.",
  inputSchema: {
    type: "object",
    properties: {
      id: {
        type: "string",
        description:
          "CVE identifier, e.g. CVE-2021-44228, or an external id naming it, e.g. GHSA-jfh8-c2jp-5v3q, PYSEC-2021-101, EUVD-2025-1234, USN-7000-1. Case-insensitive.",
        pattern: ID_PATTERN,
      },
    },
    required: ["id"],
    additionalProperties: false,
  },
  annotations: READ_ONLY_TOOL,
  requiresKey: true,
  timeoutMs: 10_000,
  // A CVE record changes a few times a day at most (EPSS daily, KEV rarely).
  cacheTtlSec: 3600,
  // Keyed on the scheme and the id: two different GHSA ids are two answers.
  cacheArgs: (args) => {
    const cve = normalizeCveId(args.id);
    if (cve) return { id: cve };
    const external = normalizeExternalId(args.id);
    return external
      ? { scheme: external.scheme, id: external.id }
      : { invalid: String(args.id ?? "") };
  },
  async call(args, ctx) {
    const cveId = normalizeCveId(args.id);
    const external = cveId ? null : normalizeExternalId(args.id);
    const id = cveId ?? external?.id;
    if (!id) {
      return fail(
        invalidParams(
          "id must look like CVE-YYYY-NNNNN (at least four digits after the year), or an external id such as GHSA-jfh8-c2jp-5v3q, PYSEC-2021-101, GO-2024-2730, EUVD-2025-1234, USN-7000-1 or RHSA-2024:1234.",
        ),
      );
    }
    // One request either way: the API answers an external id with the
    // record when it names one CVE, and with 300 and the list otherwise.
    const fetched = await fetchJson(
      ctx,
      () =>
        ctx.http.get(`/cve?id=${encodeURIComponent(id)}`, {
          signal: ctx.signal,
          timeoutMs: ctx.timeoutMs,
        }),
      { notFoundHint: CVE_NOT_FOUND_HINT },
    );
    if (!fetched.ok) return fail(fetched.error);
    if (external && fetched.response.status === 300) {
      return ok(projectCandidates(fetched.json, external));
    }
    const raw = rec(fetched.json) ?? {};
    return ok(projectCve(raw, str(raw.id) ?? id));
  },
};

/** The CVEs an external id names, when it names several. */
function projectCandidates(
  json: unknown,
  external: { scheme: string; id: string },
) {
  const raw = rec(json) ?? {};
  const matches = arr(raw.matches)
    .map((m) => {
      if (!isRec(m)) return undefined;
      const cveId = str(m.cveId);
      if (!cveId) return undefined;
      return {
        cveId,
        relation: str(m.relation) ?? "alias",
        url: `https://ismalicious.com/cve/${cveId}`,
      };
    })
    .filter((m) => m !== undefined);
  const count = num(raw.count) ?? matches.length;
  return {
    resolvedFrom: {
      id: str(raw.id) ?? external.id,
      scheme: str(raw.scheme) ?? external.scheme,
    },
    count,
    candidates: matches.slice(0, CANDIDATES_MAX),
    ...(count > CANDIDATES_MAX ? { truncated: true } : {}),
    hint: "This id names several CVEs: call get_cve with one of the candidate CVE ids for its record.",
  };
}
