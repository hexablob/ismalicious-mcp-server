/**
 * The vulnerability-monitoring tools of 0.8.0: what each sends, what it
 * refuses before sending, and what it hands back.
 */
import { describe, expect, it, vi } from "vitest";
import { createServer } from "../server.js";
import { normalizeDomain } from "../tools/watch-domain.js";
import { isError, parsed, response, stubHttp } from "./helpers.js";

function make(
  http = stubHttp(),
  extra: Partial<Parameters<typeof createServer>[0]> = {},
) {
  return createServer({
    baseUrl: "https://x/api",
    apiKeyHeader: "abc",
    http,
    now: () => new Date("2026-10-23T08:00:00Z"),
    ...extra,
  });
}

function call(name: string, args: Record<string, unknown>, id = 9) {
  return {
    jsonrpc: "2.0" as const,
    id,
    method: "tools/call",
    params: { name, arguments: args },
  };
}

const EXPLOITED = {
  days: 7,
  generatedAt: "2026-10-23T07:00:00Z",
  count: 2,
  cves: [
    {
      cveId: "CVE-2026-109618",
      commonName: "PHP2Shell",
      title: "PHP session upload progress heap overflow",
      severity: "CRITICAL",
      cvssScore: 9.8,
      epssScore: 0.0532,
      isKev: true,
      kevDateAdded: "2026-10-21T00:00:00Z",
      kevLeadDays: 4,
      exploitationStatus: "confirmed",
      exploitationFirstSeenAt: "2026-10-17T00:00:00Z",
      exploitationLastSeenAt: "2026-10-22T00:00:00Z",
      exploitationSources: ["CISA KEV", "GCVE"],
      patchAvailable: true,
      iocCount7d: 41,
      iocCount24h: 3,
    },
    {
      cveId: "CVE-2026-0002",
      exploitationStatus: "reported",
      isKev: false,
      iocCount7d: null,
    },
  ],
};

describe("exploited_cves", () => {
  it("GETs /cve/exploited with the window and projects each CVE", async () => {
    const http = stubHttp({ get: vi.fn(async () => response(200, EXPLOITED)) });
    const res = await make(http).handle(
      call("exploited_cves", { days: 14, limit: 5 }),
    );
    expect(http.get).toHaveBeenCalledWith(
      "/cve/exploited?days=14&limit=5",
      expect.anything(),
    );
    const body = parsed<{
      count: number;
      cves: Array<Record<string, unknown>>;
      note: string;
    }>(res);
    expect(body.count).toBe(2);
    expect(body.cves[0]).toEqual({
      id: "CVE-2026-109618",
      name: "PHP2Shell",
      title: "PHP session upload progress heap overflow",
      severity: "CRITICAL",
      cvss: 9.8,
      epssPercent: 5.3,
      exploitation: "confirmed",
      firstSeen: "2026-10-17",
      lastSeen: "2026-10-22",
      kev: { listed: true, dateAdded: "2026-10-21", leadDays: 4 },
      patchAvailable: true,
      sources: ["CISA KEV", "GCVE"],
      indicators7d: 41,
      url: "https://ismalicious.com/cve/CVE-2026-109618",
    });
    // An unknown count stays absent: never a 0 the model would repeat.
    expect(body.cves[1]).not.toHaveProperty("indicators7d");
    expect(body.cves[1]).not.toHaveProperty("kev");
    expect(body.note).toContain("Not in this list does not mean");
  });

  it("works without a key and refuses a bad window before any request", async () => {
    const http = stubHttp({ get: vi.fn(async () => response(200, EXPLOITED)) });
    const keyless = make(http, { apiKeyHeader: null });
    const ok = await keyless.handle(call("exploited_cves", {}));
    expect(isError(ok)).toBe(false);
    expect(http.get).toHaveBeenCalledWith(
      "/cve/exploited?days=7&limit=20",
      expect.anything(),
    );
    for (const args of [
      { days: 0 },
      { days: 31 },
      { limit: 51 },
      { days: 2.5 },
    ]) {
      const res = await keyless.handle(call("exploited_cves", args));
      expect(isError(res)).toBe(true);
      expect(parsed<{ error: string }>(res).error).toBe("invalid_params");
    }
    expect(http.get).toHaveBeenCalledTimes(1);
  });
});

const CREATED = {
  existing: false,
  source: {
    id: "wsrc_1",
    kind: "DOMAIN",
    name: "shop.example.com",
    domain: "shop.example.com",
    lastReadStatus: "ok",
  },
  components: [
    { name: "PHP", version: "8.3.12", versionVerified: true, monitored: true },
    { name: "Cloudflare", monitored: false },
  ],
  findings: [
    {
      id: "xfnd_2",
      cveId: "CVE-2026-0002",
      priority: "P3",
      status: "OPEN",
      components: [],
    },
    {
      id: "xfnd_1",
      cveId: "CVE-2026-109618",
      commonName: "PHP2Shell",
      priority: "P1",
      proof: "KEV",
      status: "OPEN",
      versionState: "AFFECTED",
      fixedVersion: "8.3.36",
      isKev: true,
      components: [
        {
          name: "PHP",
          observedVersion: "8.3.12",
          sourceName: "shop.example.com",
          versionState: "AFFECTED",
          affectedRange: "8.3.12 < 8.3.36",
          fixedVersion: "8.3.36",
        },
      ],
    },
  ],
};

describe("watch_domain", () => {
  it("reduces a URL to its host", () => {
    expect(normalizeDomain("https://Shop.Example.com:8443/cart?x=1")).toBe(
      "shop.example.com",
    );
    expect(normalizeDomain("shop.example.com.")).toBe("shop.example.com");
    expect(normalizeDomain("localhost")).toBeNull();
    expect(normalizeDomain("not a host")).toBeNull();
  });

  it("POSTs a DOMAIN source and returns the components and the P1 first", async () => {
    const http = stubHttp({ post: vi.fn(async () => response(201, CREATED)) });
    const res = await make(http).handle(
      call("watch_domain", { domain: "https://shop.example.com/" }),
    );
    expect(http.post).toHaveBeenCalledWith(
      "/surveillance/sources",
      { kind: "DOMAIN", domain: "shop.example.com" },
      expect.anything(),
    );
    const body = parsed<{
      source: Record<string, unknown>;
      components: { total: number; monitored: number };
      findings: {
        total: number;
        p1: number;
        top: Array<Record<string, unknown>>;
      };
    }>(res);
    expect(body.source).toMatchObject({ id: "wsrc_1", readStatus: "ok" });
    expect(body.components).toMatchObject({ total: 2, monitored: 1 });
    expect(body.findings.p1).toBe(1);
    expect(body.findings.top[0]).toMatchObject({
      id: "xfnd_1",
      priority: "P1",
      fixedVersion: "8.3.36",
      url: "https://ismalicious.com/app/surveillance?finding=xfnd_1",
    });
    // No source behind these findings asks for a notice.
    expect(body).not.toHaveProperty("notices");
    expect(body.findings.top[0]).not.toHaveProperty("notices");
  });

  it("passes VulnCheck's notice on, once, with the findings that rest on it", async () => {
    const notice = {
      source: "vulncheck",
      matchSource: "VULNCHECK",
      name: "VulnCheck",
      text: "This product uses data from VulnCheck (https://vulncheck.com).",
      url: "https://vulncheck.com/",
      termsUrl: "https://vulncheck.com/terms",
    };
    // Twelve findings: the eleventh and twelfth fall outside the ten listed.
    const findings = Array.from({ length: 12 }, (_, i) => ({
      id: `xfnd_${i}`,
      cveId: `CVE-2026-${1000 + i}`,
      priority: "P3",
      status: "OPEN",
      components: [],
      notices: i >= 10 ? [notice] : [],
    }));
    const http = stubHttp({
      post: vi.fn(async () => response(201, { ...CREATED, findings })),
    });
    const res = await make(http).handle(
      call("watch_domain", { domain: "shop.example.com" }),
    );
    const body = parsed<{
      notices?: string[];
      findings: { top: Array<Record<string, unknown>> };
    }>(res);
    expect(body.notices).toEqual([notice.text]);
    expect(body.findings.top).toHaveLength(10);

    const acked = stubHttp({
      post: vi.fn(async () =>
        response(200, {
          updated: 1,
          findings: [{ ...findings[11], notices: [notice, notice] }],
        }),
      ),
    });
    const ack = await make(acked).handle(
      call("ack_finding", { findingId: "xfnd_11", status: "ACKNOWLEDGED" }),
    );
    expect(parsed(ack)).toMatchObject({
      finding: { id: "xfnd_11", notices: [notice.text] },
    });
  });

  it("explains the source quota, and reads an existing domain as success", async () => {
    const quota = stubHttp({
      post: vi.fn(async () =>
        response(402, {
          error: "quota_exceeded",
          message: "Your plan watches 2 sources.",
          kind: "DOMAIN",
          used: 1,
          limit: 1,
        }),
      ),
    });
    const refused = await make(quota).handle(
      call("watch_domain", { domain: "shop.example.com" }),
    );
    expect(isError(refused)).toBe(true);
    const error = parsed<{ status: number; message: string; hint: string }>(
      refused,
    );
    expect(error.status).toBe(402);
    expect(error.message).toBe("Your plan watches 2 sources.");
    expect(error.hint).toContain("/pricing");

    const exists = stubHttp({
      post: vi.fn(async () =>
        response(409, { error: "source_exists", sourceId: "wsrc_1" }),
      ),
    });
    const again = await make(exists).handle(
      call("watch_domain", { domain: "shop.example.com" }),
    );
    expect(isError(again)).toBe(false);
    expect(parsed(again)).toMatchObject({ existing: true });
  });

  it("is a write the client can tell apart, and needs a key", async () => {
    const list = await make().handle({
      jsonrpc: "2.0",
      id: 1,
      method: "tools/list",
    });
    const tool = (
      list?.result as { tools: Array<{ name: string; annotations: unknown }> }
    ).tools.find((t) => t.name === "watch_domain");
    expect(tool?.annotations).toEqual({
      readOnlyHint: false,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: true,
    });
  });
});

describe("watch_dependencies", () => {
  it("marks uploads as non-idempotent because repeating one creates a source", async () => {
    const list = await make().handle({
      jsonrpc: "2.0",
      id: 1,
      method: "tools/list",
    });
    const tool = (
      list?.result as { tools: Array<{ name: string; annotations: unknown }> }
    ).tools.find((t) => t.name === "watch_dependencies");
    expect(tool?.annotations).toMatchObject({
      readOnlyHint: false,
      destructiveHint: false,
      idempotentHint: false,
    });
  });

  it("sends the lockfile text with dev dependencies left out by default", async () => {
    const http = stubHttp({ post: vi.fn(async () => response(201, CREATED)) });
    const content = '{"name":"shop","lockfileVersion":3,"packages":{}}';
    await make(http).handle(
      call("watch_dependencies", {
        content,
        name: "shop",
        format: "package-lock.json",
      }),
    );
    expect(http.post).toHaveBeenCalledWith(
      "/surveillance/sources",
      {
        kind: "LOCKFILE",
        name: "shop",
        content,
        excludeDev: true,
        format: "package-lock.json",
      },
      expect.anything(),
    );
  });

  it("refuses an empty file, an unknown format and an oversized one before sending", async () => {
    const http = stubHttp();
    const server = make(http);
    for (const args of [
      { content: "  ", name: "shop" },
      { content: "x", name: "" },
      { content: "x", name: "shop", format: "yarn.lock" },
      { content: "x".repeat(5 * 1024 * 1024 + 1), name: "shop" },
      { content: "x", name: "shop", includeDev: "yes" },
    ]) {
      const res = await server.handle(call("watch_dependencies", args));
      expect(isError(res)).toBe(true);
      expect(parsed<{ error: string }>(res).error).toBe("invalid_params");
    }
    expect(http.post).not.toHaveBeenCalled();
  });
});

describe("ack_finding", () => {
  it("POSTs one id to bulk-status and returns the finding", async () => {
    const http = stubHttp({
      post: vi.fn(async () =>
        response(200, {
          updated: 1,
          findings: [{ ...CREATED.findings[1], status: "ACKNOWLEDGED" }],
        }),
      ),
    });
    const res = await make(http).handle(
      call("ack_finding", { findingId: "xfnd_1", status: "ACKNOWLEDGED" }),
    );
    expect(http.post).toHaveBeenCalledWith(
      "/surveillance/findings/bulk-status",
      { ids: ["xfnd_1"], status: "ACKNOWLEDGED" },
      expect.anything(),
    );
    expect(parsed(res)).toMatchObject({
      updated: 1,
      finding: { id: "xfnd_1", status: "ACKNOWLEDGED" },
    });
  });

  it("snoozes until a date within 90 days, and nothing else", async () => {
    const http = stubHttp({
      post: vi.fn(async () =>
        response(200, { updated: 1, findings: [{ id: "xfnd_1" }] }),
      ),
    });
    const server = make(http);
    const ok = await server.handle(
      call("ack_finding", {
        findingId: "xfnd_1",
        status: "SNOOZED",
        snoozedUntil: "2026-11-01T00:00:00Z",
      }),
    );
    expect(isError(ok)).toBe(false);
    expect(http.post).toHaveBeenCalledWith(
      "/surveillance/findings/bulk-status",
      {
        ids: ["xfnd_1"],
        status: "SNOOZED",
        snoozedUntil: "2026-11-01T00:00:00.000Z",
      },
      expect.anything(),
    );
    for (const args of [
      { findingId: "xfnd_1", status: "SNOOZED" },
      {
        findingId: "xfnd_1",
        status: "SNOOZED",
        snoozedUntil: "2026-10-01T00:00:00Z",
      },
      {
        findingId: "xfnd_1",
        status: "SNOOZED",
        snoozedUntil: "2027-06-01T00:00:00Z",
      },
      {
        findingId: "xfnd_1",
        status: "ACKNOWLEDGED",
        snoozedUntil: "2026-11-01T00:00:00Z",
      },
      { findingId: "xfnd_1", status: "FIXED" },
      { findingId: "../x", status: "PATCHED" },
    ]) {
      const res = await server.handle(call("ack_finding", args));
      expect(parsed<{ error: string }>(res).error).toBe("invalid_params");
    }
    expect(http.post).toHaveBeenCalledTimes(1);
  });

  it("reads an id the organization does not hold as not found", async () => {
    const http = stubHttp({
      post: vi.fn(async () => response(200, { updated: 0, findings: [] })),
    });
    const res = await make(http).handle(
      call("ack_finding", { findingId: "xfnd_other", status: "PATCHED" }),
    );
    expect(isError(res)).toBe(true);
    expect(parsed<{ error: string; status: number }>(res)).toMatchObject({
      error: "not_found",
      status: 404,
    });
  });
});
