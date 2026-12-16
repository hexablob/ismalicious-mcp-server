import { existsSync, readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import {
  CVE_DESIGNATION,
  CVE_LICENCE,
  NVD_NOTICE,
  projectAttribution,
} from "../attribution.js";
import {
  AFFECTED_PACKAGES_MAX,
  CNA_AFFECTED_MAX,
  CNA_RANGES_MAX,
  DESCRIPTION_MAX,
  deriveReferences,
  IDENTIFIERS_MAX,
  normalizeCveId,
  EXTERNAL_ID_SHAPES,
  normalizeExternalId,
  projectCve,
  projectRecentCves,
  REFERENCES_MAX,
  VENDOR_ADVISORIES_MAX,
} from "../cve.js";
import { ID_PATTERN } from "../../tools/get-cve.js";

/**
 * The manifest the API serves (`apps/rust-api/assets/cve-attribution.json`).
 * The package is mirrored to a public repository without the monorepo, so the
 * tests that read it skip there instead of failing.
 */
const MANIFEST_PATH = fileURLToPath(
  new URL(
    "../../../../../apps/rust-api/assets/cve-attribution.json",
    import.meta.url,
  ),
);
const hasManifest = existsSync(MANIFEST_PATH);
const manifest = (
  hasManifest
    ? JSON.parse(readFileSync(MANIFEST_PATH, "utf8"))
    : { notices: [], sources: {} }
) as {
  notices: Array<{ id: string; text: string; licence: string | null }>;
  sources: Record<string, { name: string }>;
};

/** `attribution` as `/cve/{id}` sends it, every manifest source credited. */
function apiAttribution(year = 2026) {
  const fill = (t: string) => t.replace("{year}", String(year));
  return {
    notices: manifest.notices.map((n) => ({ ...n, text: fill(n.text) })),
    sources: Object.entries(manifest.sources).map(([id, s]) => ({
      id,
      name: s.name,
      licence: "x",
      url: "https://example.org",
      licences: [],
      lastUpdated: null,
    })),
    restricted: [
      {
        id: "opencve",
        name: "OpenCVE",
        fields: ["opencveTitle", "title"],
        terms: "…",
        note: "…",
      },
    ],
    manifest: "https://api.ismalicious.com/cve/attribution",
  };
}

describe("normalizeCveId", () => {
  it("uppercases valid ids and rejects the rest", () => {
    expect(normalizeCveId(" cve-2021-44228 ")).toBe("CVE-2021-44228");
    expect(normalizeCveId("CVE-2021-1")).toBeNull();
    expect(normalizeCveId("log4shell")).toBeNull();
    expect(normalizeCveId(42)).toBeNull();
  });
});

describe("projectCve", () => {
  const enriched = {
    id: "CVE-2021-44228",
    description:
      "Apache Log4j2 JNDI features do not protect against attacker controlled LDAP.",
    severity: "CRITICAL",
    cvssScore: 10,
    cvssVector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
    published: "2021-12-10T10:15:00+00:00",
    lastModified: "2025-01-01T00:00:00+00:00",
    opencveTitle: "Log4Shell",
    epssScore: 0.97565,
    epssPercent: 97.6,
    isKev: true,
    kev: {
      listed: true,
      dateAdded: "2021-12-10",
      dueDate: "2021-12-24",
      requiredAction: "Apply updates per vendor instructions.",
      ransomwareUse: "Known",
      shortDescription: "JNDI RCE",
    },
    ssvcExploitation: "active",
    zdcIsWeaponized: true,
    zdcIsZeroDay: true,
    zdcExploitCount: 12,
    msrcExploited: false,
    hasNucleiTemplate: true,
    exploitdbIds: "50592,50590,50593,50594,50595,50596",
    ghsaIds: ["GHSA-jfh8-c2jp-5v3q"],
    certfrLink: "https://www.cert.ssi.gouv.fr/alerte/CERTFR-2021-ALE-022/",
    references: [
      { source: "nvd", url: "https://nvd.nist.gov/vuln/detail/CVE-2021-44228" },
      { source: "cisa-kev", url: "https://www.cisa.gov/kev" },
    ],
  };

  it("projects the enriched Rust body", () => {
    const p = projectCve(enriched, "CVE-2021-44228");
    expect(p).toMatchObject({
      id: "CVE-2021-44228",
      title: "Log4Shell",
      severity: "CRITICAL",
      cvss: { score: 10, vector: enriched.cvssVector },
      epss: { score: 0.97565, percent: 97.6 },
      kev: {
        listed: true,
        dateAdded: "2021-12-10",
        dueDate: "2021-12-24",
        ransomwareUse: "Known",
      },
      exploitation: {
        ssvc: "active",
        msrcExploited: false,
        nucleiTemplate: true,
      },
      url: "https://ismalicious.com/cve/CVE-2021-44228",
    });
    expect(p.exploitation?.exploitdbIds).toEqual([
      "50592",
      "50590",
      "50593",
      "50594",
      "50595",
    ]);
    expect(p.references).toEqual(enriched.references);
    // Pre-attribution API: the notices still travel, from the constants.
    expect(p.attribution.notice).toContain("MITRE hereby grants");
    expect(p.attribution.notice).toContain(
      `1999-${new Date().getUTCFullYear()}, The MITRE Corporation`,
    );
    expect(p.attribution.nvd).toContain("not endorsed or certified by the NVD");
    expect(Buffer.byteLength(JSON.stringify(p))).toBeLessThanOrEqual(4096);
  });

  it.skipIf(!hasManifest)(
    "carries the API's attribution: its notices, its sources and what is restricted",
    () => {
      const p = projectCve(
        { ...enriched, attribution: apiAttribution(2031) },
        "CVE-2021-44228",
      );
      expect(p.attribution.notice).toBe(
        `${CVE_DESIGNATION.replace("{year}", "2031")} ${CVE_LICENCE}`,
      );
      // Capped: the full list is at /cve/attribution.
      expect(p.attribution.sources).toHaveLength(10);
      expect(p.attribution.sources).toContain("CVE Program");
      expect(p.attribution.restricted).toEqual([
        "OpenCVE (opencveTitle, title)",
      ]);
    },
  );

  it("never reports the retired ZeroDayClock fields", () => {
    // NOT NULL DEFAULT false since the source died on 2026-09-16: a CVE
    // catalogued after that reads "not weaponized, not a zero-day".
    const p = projectCve(
      {
        id: "CVE-2026-50000",
        ssvcExploitation: "active",
        zdcIsWeaponized: false,
        zdcIsZeroDay: false,
        zdcExploitCount: 0,
      },
      "CVE-2026-50000",
    );
    expect(p.exploitation).toEqual({ ssvc: "active" });
    expect(JSON.stringify(p)).not.toMatch(/weaponi|zero.?day|exploitCount/i);
    expect(JSON.stringify(projectCve(enriched, enriched.id))).not.toMatch(
      /weaponi|zero.?day|exploitCount/i,
    );
  });

  it.skipIf(!hasManifest)(
    "carries affected packages and vendor advisories, capped, with the totals",
    () => {
      const affectedPackages = Array.from({ length: 30 }, (_, i) => ({
        ecosystem: "Ubuntu:22.04:LTS",
        package: `liblog4j2-java-${i}`,
        introduced: "0",
        fixed: i % 2 ? null : "2.17.1-0ubuntu1",
        osvId: `UBUNTU-CVE-2021-44228-${i}`,
        source: "osv",
        sourceLicense: "CC-BY-4.0",
      }));
      const vendorAdvisories = Array.from({ length: 12 }, (_, i) => ({
        advisoryId: `RHSA-2021:${5000 + i}`,
        publisher: "Red Hat",
        title: `Important: log4j security update ${"x".repeat(200)}`,
        url: `https://access.redhat.com/errata/RHSA-2021:${5000 + i}`,
        productStatus: { known_affected: ["a", "b"] },
        publishedAt: "2021-12-14T00:00:00+00:00",
        updatedAt: "2021-12-15T00:00:00+00:00",
        source: "csaf-redhat",
        sourceLicense: "CC-BY-4.0",
      }));
      const p = projectCve(
        {
          ...enriched,
          description: "d".repeat(2000),
          affectedPackages: [{ ecosystem: "npm" }, ...affectedPackages],
          vendorAdvisories,
          // Every manifest source credited: the largest attribution block.
          attribution: apiAttribution(),
          references: Array.from({ length: 12 }, (_, i) => ({
            source: `source-${i}`,
            url: `https://example.org/a/very/long/reference/path/${"x".repeat(60)}/${i}`,
          })),
          // The CNA's block at its largest: long names, many ranges.
          cnaAffected: Array.from({ length: 20 }, (_, i) => ({
            vendor: `Vendor ${"v".repeat(60)} ${i}`,
            product: `Product ${"p".repeat(60)}`,
            packageName: `package-${"k".repeat(60)}`,
            defaultStatus: "unaffected",
            versions: Array.from({ length: 10 }, (_, j) => ({
              status: "affected",
              version: `${j}.0.0-${"r".repeat(30)}`,
              lessThan: `${j}.9.9-${"r".repeat(30)}`,
              versionType: "semver",
            })),
            source: "cna",
            sourceLicense: "CVE Terms of Use",
          })),
          // The longest module paths in the file run to 82 characters.
          signals: [
            {
              source: "metasploit",
              kind: "exploit_module",
              value: {
                count: 12,
                modules: Array.from({ length: 10 }, (_, i) => ({
                  fullname: `exploit/windows/http/${"a_very_long_module_name_".repeat(3)}${i}`,
                  rank: 600,
                  rankLabel: "excellent",
                })),
              },
            },
          ],
          externalIds: Array.from({ length: 40 }, (_, i) => ({
            scheme: "USN",
            id: `USN-${7000 + i}-1`,
            relation: "bundle",
            sources: ["osv-affected"],
            url: `https://ubuntu.com/security/notices/USN-${7000 + i}-1`,
            licenses: [],
          })),
          resolvedFrom: {
            id: "GHSA-JFH8-C2JP-5V3Q",
            scheme: "GHSA",
            externalId: "GHSA-jfh8-c2jp-5v3q",
            relation: "alias",
          },
        },
        "CVE-2021-44228",
      );
      // The lists keep their room: the CNA block takes what is left.
      expect(p.cnaAffectedTotal).toBe(20);
      expect(p.cnaAffected?.length ?? 0).toBeLessThan(CNA_AFFECTED_MAX);

      expect(p.identifiers?.bundle).toHaveLength(IDENTIFIERS_MAX);
      expect(p.identifiers?.bundle?.[0]).toBe("USN-7000-1");
      expect(p.identifiersTotal).toBe(40);
      expect(p.resolvedFrom).toEqual({
        id: "GHSA-JFH8-C2JP-5V3Q",
        scheme: "GHSA",
        relation: "alias",
      });
      expect(p.affectedPackages).toHaveLength(AFFECTED_PACKAGES_MAX);
      expect(p.affectedPackages?.[0]).toEqual({
        ecosystem: "Ubuntu:22.04:LTS",
        package: "liblog4j2-java-0",
        introduced: "0",
        fixed: "2.17.1-0ubuntu1",
      });
      expect(p.affectedPackages?.[1]).not.toHaveProperty("fixed");
      // The row without a package name is dropped, not counted.
      expect(p.affectedPackagesTotal).toBe(30);
      expect(p.vendorAdvisories).toHaveLength(VENDOR_ADVISORIES_MAX);
      expect(p.vendorAdvisories?.[0]).toMatchObject({
        publisher: "Red Hat",
        id: "RHSA-2021:5000",
        url: "https://access.redhat.com/errata/RHSA-2021:5000",
      });
      expect(p.vendorAdvisories?.[0]?.title?.length).toBe(100);
      expect(p.vendorAdvisoriesTotal).toBe(12);
      expect(p.exploitation?.metasploit).toBe(12);
      // Every list full and the CNA block down to its count: the references
      // give way, last first, and say how many there were.
      expect(p.references.length).toBeGreaterThanOrEqual(1);
      expect(p.references.length).toBeLessThan(REFERENCES_MAX);
      expect(p.references[0]?.source).toBe("source-0");
      expect(p.referencesTotal).toBe(REFERENCES_MAX);
      expect(Buffer.byteLength(JSON.stringify(p))).toBeLessThanOrEqual(4096);
    },
  );

  it.skipIf(!hasManifest)(
    "keeps every reference while the answer fits, the CNA block included",
    () => {
      const references = Array.from({ length: 12 }, (_, i) => ({
        source: `source-${i}`,
        url: `https://example.org/a/very/long/reference/path/${"x".repeat(60)}/${i}`,
      }));
      const full = projectCve(
        { ...enriched, attribution: apiAttribution(), references },
        "CVE-2021-44228",
      );
      expect(full.references).toHaveLength(REFERENCES_MAX);
      expect(full).not.toHaveProperty("referencesTotal");
      // A CNA entry that fits takes the room left; the references keep theirs.
      const withCna = projectCve(
        {
          ...enriched,
          attribution: apiAttribution(),
          references,
          cnaAffected: [
            {
              vendor: "Apache Software Foundation",
              product: "Apache Log4j2",
              versions: [
                { status: "affected", version: "2.0", lessThan: "2.15.0" },
              ],
            },
          ],
        },
        "CVE-2021-44228",
      );
      expect(withCna.cnaAffected).toHaveLength(1);
      expect(withCna.references).toHaveLength(REFERENCES_MAX);
      expect(withCna).not.toHaveProperty("referencesTotal");
    },
  );

  it("counts the Metasploit modules a record's signal lists", () => {
    const p = projectCve(
      {
        id: "CVE-2024-3400",
        signals: [
          { source: "nuclei", kind: "detection", value: { nuclei: true } },
          {
            source: "metasploit",
            kind: "exploit_module",
            value: {
              count: 1,
              modules: [
                {
                  fullname: "exploit/linux/http/panos_telemetry_cmd_exec",
                  rank: 600,
                  rankLabel: "excellent",
                },
              ],
              references: { edb: ["EDB-51996"], zdi: [], msb: [] },
              retrievedVia: ["metasploit"],
            },
          },
        ],
      },
      "CVE-2024-3400",
    );
    expect(p.exploitation).toEqual({ metasploit: 1 });
    // No signal, or one listing nothing: no key.
    expect(
      projectCve({ id: "CVE-2024-3401" }, "CVE-2024-3401").exploitation,
    ).toBeUndefined();
    expect(
      projectCve(
        {
          id: "CVE-2024-3402",
          signals: [
            {
              source: "metasploit",
              kind: "exploit_module",
              value: { count: 0, modules: [] },
            },
          ],
        },
        "CVE-2024-3402",
      ).exploitation,
    ).toBeUndefined();
  });

  it("omits the lists and totals when the API sends none, or all of them fit", () => {
    const none = projectCve(enriched, "CVE-2021-44228");
    expect(none).not.toHaveProperty("affectedPackages");
    expect(none).not.toHaveProperty("vendorAdvisories");

    const few = projectCve(
      {
        affectedPackages: [
          {
            ecosystem: "Maven",
            package: "org.apache.logging.log4j:log4j-core",
          },
        ],
        vendorAdvisories: [{ advisoryId: "cisco-sa-1", publisher: "Cisco" }],
      },
      "CVE-2021-44228",
    );
    expect(few.affectedPackages).toEqual([
      { ecosystem: "Maven", package: "org.apache.logging.log4j:log4j-core" },
    ]);
    expect(few.vendorAdvisories).toEqual([
      { publisher: "Cisco", id: "cisco-sa-1" },
    ]);
    expect(few).not.toHaveProperty("affectedPackagesTotal");
    expect(few).not.toHaveProperty("vendorAdvisoriesTotal");
  });

  it("works against the pre-0.2 body: no KEV, no EPSS, derived references", () => {
    const p = projectCve(
      {
        id: "CVE-2024-0001",
        description: "x",
        severity: "HIGH",
        cvssScore: 7.5,
        published: "2024-01-01T00:00:00Z",
        lastModified: "",
      },
      "CVE-2024-0001",
    );
    expect(p.kev).toEqual({ listed: false });
    expect(p.epss).toBeUndefined();
    expect(p.exploitation).toBeUndefined();
    expect(p.lastModified).toBeUndefined();
    expect(p.references).toEqual([
      { source: "nvd", url: "https://nvd.nist.gov/vuln/detail/CVE-2024-0001" },
    ]);
  });

  it("computes EPSS percent when the API only sends the probability", () => {
    expect(projectCve({ epssScore: 0.12345 }, "CVE-2024-1").epss).toEqual({
      score: 0.12345,
      percent: 12.3,
    });
  });

  it("clips a long description at DESCRIPTION_MAX characters", () => {
    const p = projectCve({ description: "a".repeat(2000) }, "CVE-2024-1");
    expect(p.description.length).toBe(DESCRIPTION_MAX);
    expect(p.description.endsWith("…")).toBe(true);
  });

  it("derives references from KEV, EPSS, CERT-FR, vendor, GHSA and Exploit-DB", () => {
    const refs = deriveReferences(
      {
        isKev: true,
        epssScore: 0.5,
        certfrLink: "https://cert.fr/a",
        vendorAdvisoryId: "DSA-2026-1",
        vendorAdvisoryLink: "https://dell/x",
        ghsaIds: ["GHSA-1"],
        exploitdbIds: "1,2,3",
      },
      "CVE-2024-1",
    );
    expect(refs.map((r) => r.source)).toEqual([
      "nvd",
      "cisa-kev",
      "first-epss",
      "cert-fr",
      "DSA-2026-1",
      "github-advisory",
      "exploit-db",
      "exploit-db",
    ]);
  });
});

describe("projectRecentCves", () => {
  it("maps the recent list, applies the limit and flags truncation", () => {
    const raw = {
      count: 3,
      days: 7,
      cves: [
        {
          cveId: "CVE-2026-1",
          severity: "critical",
          cvssV3Score: "9.8",
          publishedAt: "2026-09-01T00:00:00Z",
          opencveTitle: "A",
          isKev: true,
        },
        {
          id: "CVE-2026-2",
          severity: "HIGH",
          cvssScore: 8.1,
          published: "2026-08-31T00:00:00Z",
          summary: "B",
        },
        { id: "CVE-2026-3" },
      ],
    };
    const p = projectRecentCves(raw, { limit: 2, severity: "CRITICAL" });
    expect(p.attribution.notice).toContain("MITRE hereby grants");
    expect(p.attribution.nvd).toBe(NVD_NOTICE);
    expect(p).toEqual({
      attribution: p.attribution,
      count: 2,
      days: 7,
      severity: "CRITICAL",
      cves: [
        {
          id: "CVE-2026-1",
          severity: "CRITICAL",
          cvssScore: 9.8,
          published: "2026-09-01T00:00:00Z",
          title: "A",
          kev: true,
        },
        {
          id: "CVE-2026-2",
          severity: "HIGH",
          cvssScore: 8.1,
          published: "2026-08-31T00:00:00Z",
          title: "B",
        },
      ],
      truncated: true,
    });
  });
});

describe("attribution constants", () => {
  it.skipIf(!hasManifest)("copy the manifest the API serves", () => {
    const mitre = manifest.notices.find((n) => n.id === "cve-program")!;
    const nvd = manifest.notices.find((n) => n.id === "nvd")!;
    expect(CVE_DESIGNATION).toBe(mitre.text);
    expect(CVE_LICENCE).toBe(mitre.licence);
    expect(NVD_NOTICE).toBe(nvd.text);
  });

  it.skipIf(!hasManifest)(
    "keeps the notices once on a list, without the sources",
    () => {
      const list = projectAttribution(apiAttribution());
      expect(list.sources).toBeUndefined();
      expect(list.restricted).toEqual(["OpenCVE (opencveTitle, title)"]);
      expect(projectAttribution(undefined).notice).toContain(
        "MITRE hereby grants",
      );
    },
  );
});

describe("get_cve: the CNA's declared products", () => {
  it("reads the CNA block as written, affected ranges only", () => {
    const p = projectCve(
      {
        id: "CVE-2024-3400",
        cnaAffected: [
          {
            vendor: "Palo Alto Networks",
            product: "PAN-OS",
            defaultStatus: "unaffected",
            versions: [
              { status: "unaffected", version: "9.0.0" },
              {
                status: "affected",
                version: "10.2.0",
                lessThan: "10.2.9-h1",
                versionType: "custom",
              },
              {
                status: "affected",
                version: "0",
                lessThanOrEqual: "11.1.2",
              },
              { status: "affected", version: "11.2.1" },
            ],
          },
          {
            vendor: "PHP Group",
            product: "PHP",
            packageName: "php-src",
            versions: [{ status: "affected", version: "All" }],
          },
          { vendor: "n/a", product: "n/a", versions: [] },
        ],
      },
      "CVE-2024-3400",
    );
    expect(p.cnaAffected).toEqual([
      {
        product: "Palo Alto Networks PAN-OS",
        defaultStatus: "unaffected",
        affected: [">= 10.2.0, < 10.2.9-h1", "<= 11.1.2", "= 11.2.1"],
      },
      {
        product: "PHP Group PHP",
        package: "php-src",
        affected: ["all versions"],
      },
    ]);
    expect(p).not.toHaveProperty("cnaAffectedTotal");
    expect(projectCve({ id: "CVE-2024-1" }, "CVE-2024-1")).not.toHaveProperty(
      "cnaAffected",
    );
  });

  it("gives an unanalysed CVE the whole block, capped, under 4 KB", () => {
    const p = projectCve(
      {
        id: "CVE-2026-111115",
        description: "d".repeat(2000),
        cnaAffected: Array.from({ length: 20 }, (_, i) => ({
          vendor: "Apache Software Foundation",
          product: `Apache Kafka ${i}`,
          packageName: "org.apache.kafka:kafka",
          collectionURL: "https://repo.maven.apache.org/maven2",
          defaultStatus: "unaffected",
          versions: Array.from({ length: 10 }, (_, j) => ({
            status: "affected",
            version: `${j}.0.0`,
            lessThan: `${j}.4.1`,
            versionType: "maven",
          })),
        })),
      },
      "CVE-2026-111115",
    );
    expect(p.cnaAffected).toHaveLength(CNA_AFFECTED_MAX);
    expect(p.cnaAffected?.[0]).toEqual({
      product: "Apache Software Foundation Apache Kafka 0",
      package: "org.apache.kafka:kafka",
      defaultStatus: "unaffected",
      affected: [">= 0.0.0, < 0.4.1", ">= 1.0.0, < 1.4.1", ">= 2.0.0, < 2.4.1"],
    });
    expect(p.cnaAffected?.[0]?.affected).toHaveLength(CNA_RANGES_MAX);
    expect(p.cnaAffectedTotal).toBe(20);
    expect(Buffer.byteLength(JSON.stringify(p))).toBeLessThanOrEqual(4096);
  });
});

describe("normalizeExternalId", () => {
  // One id per shape, in the spelling a user types: get_cve's advertised
  // pattern (what a client checks before the call) must let each through.
  const SAMPLES: Record<string, string[]> = {
    GHSA: ["ghsa-jfh8-c2jp-5v3q"],
    PYSEC: ["PYSEC-2021-101"],
    GO: ["GO-2024-2730"],
    RUSTSEC: ["RUSTSEC-2024-0001"],
    PSF: ["PSF-2024-1"],
    EEF: ["EEF-CVE-2026-28807"],
    JLSEC: ["JLSEC-2025-1"],
    RSEC: ["RSEC-2023-1"],
    HSEC: ["HSEC-2023-0001"],
    OSEC: ["OSEC-2024-01"],
    DRUPAL: ["DRUPAL-CORE-2024-001"],
    CURL: ["CURL-CVE-2023-38545"],
    BIT: ["BIT-node-2024-1234"],
    MAL: ["MAL-2024-1"],
    ASB: ["ASB-A-123456"],
    PUB: ["PUB-A-123456"],
    OSV: ["OSV-2021-1"],
    GSD: ["GSD-2021-1"],
    AZL: ["AZL-12345"],
    CGA: ["CGA-2x3c-4v5b-6n7m"],
    MINI: ["MINI-2x3c-4v5b-6n7m"],
    EUVD: ["EUVD-2025-1234"],
    // GCVE-0 spells the CVE id out; the API answers it as embedded.
    GCVE: ["GCVE-1-2025-0001", "gcve-0-2024-3094"],
    ALSA: ["ALSA-2022:6224", "ALBA-2022:1", "ALEA-2022:1"],
    RLSA: ["RLSA-2022:7288", "RLBA-2022:1", "RXSA-2022:1"],
    RHSA: ["RHSA-2024:1234", "RHBA-2024:1", "RHEA-2024:1"],
    USN: ["USN-7000-1", "LSN-0100-1"],
    DSA: ["DSA-5000-1", "DLA-3000-1", "DTSA-100-1"],
    SUSE: ["SUSE-SU-2024:0001-1", "openSUSE-SU-2024:0001-1"],
    MGASA: ["MGASA-2024-0001", "OESA-2024-1000", "ELSA-2024-1234"],
    CLSA: ["CLSA-2024:1"],
    ALAS: ["ALAS-2024-1", "ALAS2-2024-1", "ALAS2023-2024-1"],
    EDB: ["EDB-50592"],
    ZDI: ["ZDI-24-123", "ZDI-CAN-12345"],
    MSB: ["MS17-010"],
    MSF: [
      "exploit/linux/http/panos_telemetry_cmd_exec",
      "Auxiliary/scanner/http/log4shell_scanner",
    ],
    EMBEDDED: [
      "UBUNTU-CVE-2024-3094",
      "debian-CVE-2024-3094",
      "ALPINE-CVE-2024-3094",
      "BELL-CVE-2024-3094",
      "SUSE-CVE-2024-3094",
      "openSUSE-CVE-2024-3094",
      "ECHO-CVE-2024-3094",
      "root-CVE-2024-3094",
    ],
  };

  it("has a sample for every shape, and get_cve's pattern accepts each", () => {
    expect(Object.keys(SAMPLES).sort()).toEqual(
      EXTERNAL_ID_SHAPES.map(([scheme]) => scheme).sort(),
    );
    const pattern = new RegExp(ID_PATTERN);
    for (const [scheme, ids] of Object.entries(SAMPLES)) {
      for (const id of ids) {
        expect(normalizeExternalId(id)?.scheme, id).toBe(scheme);
        expect(pattern.test(id), id).toBe(true);
      }
    }
    expect(pattern.test("CVE-2024-3094")).toBe(true);
    expect(pattern.test("log4shell")).toBe(false);
  });

  // Rocky publishes RLSA, RLBA and RXSA; RLEA, RXBA and RXEA are no
  // scheme of the Rust accept-list, so get_cve must not spend a request on
  // them.
  it("refuses the Rocky shapes Rocky does not publish", () => {
    for (const id of ["RLEA-2024:1234", "RXBA-2024:1", "RXEA-2024:1"]) {
      expect(normalizeExternalId(id), id).toBeNull();
    }
  });

  it("reads the scheme family of an external id, upper-cased", () => {
    expect(normalizeExternalId(" ghsa-jfh8-c2jp-5v3q ")).toEqual({
      scheme: "GHSA",
      id: "GHSA-JFH8-C2JP-5V3Q",
    });
    expect(normalizeExternalId("RHSA-2024:1234")?.scheme).toBe("RHSA");
    expect(normalizeExternalId("openSUSE-SU-2024:0001-1")?.scheme).toBe("SUSE");
    expect(normalizeExternalId("MS17-010")?.scheme).toBe("MSB");
    expect(
      normalizeExternalId("exploit/linux/http/panos_telemetry_cmd_exec")
        ?.scheme,
    ).toBe("MSF");
    expect(normalizeExternalId("UBUNTU-CVE-2024-3094")?.scheme).toBe(
      "EMBEDDED",
    );
  });

  it("refuses CVE ids and free text", () => {
    for (const id of ["CVE-2024-3400", "log4shell", "GO", "GHSA-1234", 42]) {
      expect(normalizeExternalId(id)).toBeNull();
    }
  });
});
