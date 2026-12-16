/**
 * External-id shape parity, from this side.
 *
 * `normalizeExternalId` mirrors the Rust accept-list
 * (`external_ids::SCHEMES`) so that a malformed id never spends a request:
 * Rust answers 400 for an id outside it, after `require_any_auth` metered
 * the call. The Rust table is written out for the web as
 * `apps/web/lib/cve/external-id-schemes.json` (`contract_fixtures`); this
 * test holds the two together on every scheme's samples and on the near
 * misses of each prefix family (`R[LX][SBE]A` once let RLEA, RXBA and RXEA
 * through).
 *
 * The package is mirrored to a public repository without the monorepo, so a
 * missing file skips the check instead of failing.
 */
import { existsSync, readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { normalizeExternalId } from "../projections/cve.js";

const here = dirname(fileURLToPath(import.meta.url));
const repoRoot = join(here, "..", "..", "..", "..");
const RUST_TABLE = join(repoRoot, "apps/web/lib/cve/external-id-schemes.json");

interface SchemeTable {
  schemes: Array<{ name: string; shape: string }>;
  embedded: string;
  gcveZero: string;
}

/** Whether the Rust accept-list takes `id` (matched upper-cased). */
function rustAccepts(table: SchemeTable, id: string): boolean {
  const upper = id.trim().toUpperCase();
  return (
    table.schemes.some((s) => new RegExp(s.shape).test(upper)) ||
    new RegExp(table.embedded).test(upper) ||
    new RegExp(table.gcveZero).test(upper)
  );
}

/** One accepted id per Rust scheme, and the ids around each prefix family. */
const CORPUS: string[] = [
  "GHSA-jfh8-c2jp-5v3q",
  "PYSEC-2021-101",
  "GO-2024-2730",
  "RUSTSEC-2024-0001",
  "PSF-2024-1",
  "EEF-CVE-2026-28807",
  "JLSEC-2025-1",
  "RSEC-2023-1",
  "HSEC-2023-0001",
  "OSEC-2024-01",
  "DRUPAL-CORE-2024-001",
  "CURL-CVE-2023-38545",
  "BIT-node-2024-1234",
  "MAL-2024-1",
  "ASB-A-123456",
  "PUB-A-123456",
  "OSV-2021-1",
  "GSD-2021-1",
  "AZL-12345",
  "CGA-2x3c-4v5b-6n7m",
  "MINI-2x3c-4v5b-6n7m",
  "EUVD-2025-1234",
  "GCVE-1-2025-0001",
  "GCVE-0-2024-3094",
  "USN-7000-1",
  "LSN-0100-1",
  "DSA-5000-1",
  "DLA-3000-1",
  "DTSA-100-1",
  "SUSE-SU-2024:0001-1",
  "openSUSE-SU-2024:0001-1",
  "MGASA-2024-0001",
  "OESA-2024-1000",
  "ELSA-2024-1234",
  "CLSA-2024:1",
  "ALAS-2024-1",
  "ALAS2-2024-1",
  "ALAS2022-2024-1",
  "ALAS2023-2024-1",
  "ALAS2024-2024-1",
  "EDB-50592",
  "ZDI-24-123",
  "ZDI-CAN-12345",
  "MS17-010",
  "exploit/linux/http/panos_telemetry_cmd_exec",
  "UBUNTU-CVE-2024-3094",
  "debian-CVE-2024-3094",
  "root-CVE-2024-3094",
  "FEDORA-CVE-2024-3094",
  // `XY?A-YYYY:N` bundles: every pairing of the prefixes the families use.
  ...["AL", "RL", "RX", "RH", "CL", "EL", "OE"].flatMap((head) =>
    ["S", "B", "E"].map((kind) => `${head}${kind}A-2024:1234`),
  ),
  ...["AL", "RL", "RX", "RH", "MG", "OE", "EL"].flatMap((head) =>
    ["S", "B", "E"].map((kind) => `${head}${kind}A-2024-1234`),
  ),
  ...["U", "L", "D", "X"].map((head) => `${head}SN-7000-1`),
];

describe("external id shapes", () => {
  it.skipIf(!existsSync(RUST_TABLE))(
    "accept exactly what the Rust accept-list accepts",
    () => {
      const table = JSON.parse(readFileSync(RUST_TABLE, "utf8")) as SchemeTable;
      const disagreements = CORPUS.filter(
        (id) => (normalizeExternalId(id) !== null) !== rustAccepts(table, id),
      ).map(
        (id) =>
          `${id}: mcp ${normalizeExternalId(id)?.scheme ?? "null"}, rust ${rustAccepts(table, id)}`,
      );
      expect(disagreements).toEqual([]);
      // Every Rust scheme has an accepted id in the corpus.
      for (const scheme of table.schemes) {
        const re = new RegExp(scheme.shape);
        expect(
          CORPUS.some((id) => re.test(id.toUpperCase())),
          scheme.name,
        ).toBe(true);
      }
    },
  );
});
