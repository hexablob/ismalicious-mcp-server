/**
 * The alert inbox tools: what `list_alerts` and `ack_alert` send, what they
 * refuse before sending, and what they hand back.
 */
import { describe, expect, it, vi } from "vitest";
import { createServer } from "../server.js";
import { isError, parsed, response, stubHttp } from "./helpers.js";

function make(
  http = stubHttp(),
  extra: Partial<Parameters<typeof createServer>[0]> = {},
) {
  return createServer({
    baseUrl: "https://x/api",
    apiKeyHeader: "abc",
    http,
    now: () => new Date("2026-11-08T08:00:00Z"),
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

const VULNCHECK =
  "This product uses data from VulnCheck (https://vulncheck.com).";

/** Rows as `AlertRow::to_json` (`apps/rust-api/src/api/alerts.rs`) writes them. */
const LEAK = {
  id: "clx0leak0000000000000001",
  eventType: "threat.detected",
  severity: "high",
  status: "OPEN",
  entityType: "domain",
  entityValue: "acme.example",
  title: "Named on a ransomware leak site: acme.example",
  description: "x".repeat(400),
  source: "ransomware-leak-site",
  confidence: 80,
  payload: { kind: "ransomware.leak", group: "lockbit", matchType: "exact" },
  firstSeenAt: "2026-11-07T10:00:00Z",
  lastSeenAt: "2026-11-07T11:00:00Z",
  acknowledgedAt: null,
  resolvedAt: null,
  createdAt: "2026-11-07T10:00:00Z",
  updatedAt: "2026-11-07T11:00:00Z",
};

const CVE = {
  id: "clx0cve00000000000000002",
  eventType: "cve.finding",
  severity: "critical",
  status: "ACKNOWLEDGED",
  entityType: "system",
  entityValue: "CVE-2026-109618",
  title: "P1 · CVE-2026-109618 (PHP2Shell)",
  description: `PHP 8.3.12 · shop.example.com — fix 8.3.36 — ${VULNCHECK}`,
  source: "surveillance",
  confidence: 95,
  payload: {
    findingId: "xfnd_1",
    cveId: "CVE-2026-109618",
    commonName: "PHP2Shell",
    priority: "P1",
    signalState: { kev: true },
    signalHash: "abc",
    notices: [
      {
        source: "vulncheck",
        name: "VulnCheck",
        text: VULNCHECK,
        url: "https://vulncheck.com/",
      },
    ],
  },
  firstSeenAt: "2026-11-06T09:00:00Z",
  lastSeenAt: "2026-11-07T09:00:00Z",
  acknowledgedAt: "2026-11-07T12:00:00Z",
  resolvedAt: null,
  createdAt: "2026-11-06T09:00:00Z",
  updatedAt: "2026-11-07T12:00:00Z",
};

function page(alerts: unknown[], pagination: Record<string, unknown> = {}) {
  return {
    alerts,
    pagination: { offset: 0, limit: 20, hasMore: false, ...pagination },
  };
}

describe("list_alerts", () => {
  it("GETs the default page and projects each alert compactly", async () => {
    const http = stubHttp({
      get: vi.fn(async () =>
        response(200, page([LEAK, CVE], { hasMore: true })),
      ),
    });
    const res = await make(http).handle(call("list_alerts", {}));
    // No status sent: the API's default (open and acknowledged) applies.
    expect(http.get).toHaveBeenCalledWith(
      "/alerts?limit=20&offset=0",
      expect.anything(),
    );
    const body = parsed<{
      statuses: string[];
      returned: number;
      offset: number;
      hasMore: boolean;
      alerts: Array<Record<string, unknown>>;
      notices: string[];
      inbox: string;
    }>(res);
    expect(body).toMatchObject({
      statuses: ["OPEN", "ACKNOWLEDGED"],
      returned: 2,
      offset: 0,
      hasMore: true,
      inbox: "https://ismalicious.com/app/alerts",
    });
    expect(body.alerts[0]).toEqual({
      id: LEAK.id,
      eventType: "threat.detected",
      severity: "high",
      status: "OPEN",
      entity: { type: "domain", value: "acme.example" },
      title: LEAK.title,
      description: `${"x".repeat(299)}…`,
      source: "ransomware-leak-site",
      confidence: 80,
      createdAt: "2026-11-07T10:00:00Z",
      lastSeenAt: "2026-11-07T11:00:00Z",
    });
    // A CVE alert names its finding, for ack_finding, and the notice it owes.
    expect(body.alerts[1]).toMatchObject({
      id: CVE.id,
      eventType: "cve.finding",
      status: "ACKNOWLEDGED",
      entity: { type: "system", value: "CVE-2026-109618" },
      findingId: "xfnd_1",
      cveId: "CVE-2026-109618",
      priority: "P1",
      findingUrl: "https://ismalicious.com/app/surveillance?finding=xfnd_1",
      notices: [VULNCHECK],
    });
    expect(body.notices).toEqual([VULNCHECK]);
    // The raw payload stays behind; a non-CVE alert names no finding.
    expect(JSON.stringify(body)).not.toContain("signalHash");
    expect(body.alerts[0]).not.toHaveProperty("findingId");
    expect(body.alerts[0]).not.toHaveProperty("notices");
  });

  it("maps every filter to the API's query, in the API's value order", async () => {
    const http = stubHttp({
      get: vi.fn(async () => response(200, page([]))),
    });
    const server = make(http);
    await server.handle(
      call("list_alerts", {
        status: ["RESOLVED", "OPEN", "RESOLVED"],
        severity: ["high", "critical"],
        eventType: ["cve.finding", "threat.detected"],
        entityType: ["system", "domain"],
        search: "  acme.example ",
        limit: 50,
        offset: 40,
      }),
    );
    const sent = new URL(
      `https://x${(http.get as ReturnType<typeof vi.fn>).mock.calls[0][0]}`,
    );
    expect(sent.pathname).toBe("/alerts");
    expect(Object.fromEntries(sent.searchParams)).toEqual({
      status: "OPEN,RESOLVED",
      severity: "critical,high",
      eventType: "threat.detected,cve.finding",
      entityType: "domain,system",
      search: "acme.example",
      limit: "50",
      offset: "40",
    });
    // One value as a string, or several comma-separated, reads the same.
    await server.handle(
      call("list_alerts", { status: "RESOLVED", severity: "low, medium" }),
    );
    expect((http.get as ReturnType<typeof vi.fn>).mock.calls[1][0]).toBe(
      "/alerts?status=RESOLVED&severity=medium%2Clow&limit=20&offset=0",
    );
    const answered = parsed<{ statuses: string[] }>(
      await server.handle(call("list_alerts", { status: ["RESOLVED"] })),
    );
    expect(answered.statuses).toEqual(["RESOLVED"]);
  });

  it("refuses a value the API would not take before any request", async () => {
    const http = stubHttp();
    const server = make(http);
    for (const args of [
      { status: ["CLOSED"] },
      { status: [] },
      { status: "" },
      { status: { OPEN: true } },
      { severity: ["HIGH"] },
      { eventType: ["threat"] },
      { entityType: ["url"] },
      { search: "" },
      { search: "   " },
      { search: "x".repeat(201) },
      { search: 42 },
      { limit: 0 },
      { limit: 51 },
      { limit: 2.5 },
      { limit: "10" },
      { offset: -1 },
      { offset: 100_001 },
    ]) {
      const res = await server.handle(call("list_alerts", args));
      expect(isError(res), JSON.stringify(args)).toBe(true);
      expect(parsed<{ error: string }>(res).error).toBe("invalid_params");
    }
    expect(http.get).not.toHaveBeenCalled();
  });

  it("keeps at most the page asked for, and says when more follow", async () => {
    // An API that sends its look-ahead row: still one page, and hasMore.
    const rows = Array.from({ length: 4 }, (_, i) => ({
      ...LEAK,
      id: `clx0leak00000000000000${i}`,
    }));
    const http = stubHttp({
      get: vi.fn(async () => response(200, { alerts: rows })),
    });
    const body = parsed<{
      returned: number;
      hasMore: boolean;
      alerts: unknown[];
    }>(await make(http).handle(call("list_alerts", { limit: 3, offset: 6 })));
    expect(body).toMatchObject({ returned: 3, hasMore: true, offset: 6 });
    expect(body.alerts).toHaveLength(3);
  });

  it("drops tail alerts to fit, and then says another page follows", async () => {
    const rows = Array.from({ length: 50 }, (_, i) => ({
      ...LEAK,
      id: `clx0leak0000000000000${String(i).padStart(3, "0")}`,
      // Values are not clipped: 50 long ones pass the result limit.
      entityValue: `${"a".repeat(1_000)}${i}.example`,
    }));
    const http = stubHttp({
      get: vi.fn(async () => response(200, page(rows))),
    });
    const res = await make(http).handle(call("list_alerts", { limit: 50 }));
    const text = (res?.result as { content: { text: string }[] }).content[0]
      .text;
    expect(Buffer.byteLength(text)).toBeLessThanOrEqual(40_960);
    const body = JSON.parse(text) as {
      returned: number;
      omitted: number;
      hasMore: boolean;
      truncated: boolean;
      alerts: Array<{ id: string }>;
    };
    expect(body.truncated).toBe(true);
    expect(body.hasMore).toBe(true);
    expect(body.returned).toBe(body.alerts.length);
    expect(body.returned + body.omitted).toBe(50);
    expect(body.alerts[0].id).toBe(rows[0].id);
  });

  it("passes on a degraded answer instead of an empty inbox", async () => {
    const http = stubHttp({
      get: vi.fn(async () =>
        response(200, {
          alerts: [],
          pagination: { offset: 0, limit: 20, hasMore: false },
          degraded: true,
          message: "Alert storage is initializing.",
        }),
      ),
    });
    expect(
      parsed(await make(http).handle(call("list_alerts", {}))),
    ).toMatchObject({
      returned: 0,
      degraded: true,
      message: "Alert storage is initializing.",
    });
  });

  it("is never cached: an alert just acknowledged shows as it is now", async () => {
    const get = vi
      .fn()
      .mockResolvedValueOnce(response(200, page([LEAK])))
      .mockResolvedValueOnce(
        response(200, page([{ ...LEAK, status: "ACKNOWLEDGED" }])),
      );
    const server = make(stubHttp({ get }));
    await server.handle(call("list_alerts", {}));
    const again = parsed<{
      alerts: Array<{ status: string }>;
      _cache?: unknown;
    }>(await server.handle(call("list_alerts", {})));
    expect(get).toHaveBeenCalledTimes(2);
    expect(again._cache).toBeUndefined();
    expect(again.alerts[0].status).toBe("ACKNOWLEDGED");
  });

  it("reports the API's refusal as it is", async () => {
    const http = stubHttp({
      get: vi.fn(async () => response(401, { error: "Unauthorized" })),
    });
    const res = await make(http).handle(call("list_alerts", {}));
    expect(isError(res)).toBe(true);
    expect(parsed(res)).toMatchObject({ error: "unauthorized", status: 401 });
  });
});

describe("ack_alert", () => {
  it("PATCHes the status and returns the alert as the API now has it", async () => {
    // The answer of `update_status` today: the status and the dates.
    const http = stubHttp({
      patch: vi.fn(async () =>
        response(200, {
          id: LEAK.id,
          status: "RESOLVED",
          acknowledgedAt: "2026-11-08T08:00:00Z",
          resolvedAt: "2026-11-08T08:00:00Z",
          updatedAt: "2026-11-08T08:00:00Z",
        }),
      ),
    });
    const res = await make(http).handle(
      call("ack_alert", { alertId: ` ${LEAK.id} `, status: "RESOLVED" }),
    );
    expect(http.patch).toHaveBeenCalledWith(
      `/alerts/${LEAK.id}`,
      { status: "RESOLVED" },
      expect.anything(),
    );
    expect(parsed(res)).toEqual({
      alert: {
        id: LEAK.id,
        status: "RESOLVED",
        acknowledgedAt: "2026-11-08T08:00:00Z",
        resolvedAt: "2026-11-08T08:00:00Z",
        updatedAt: "2026-11-08T08:00:00Z",
      },
    });
  });

  it("names the finding a CVE alert moved, and takes the status the API returns", async () => {
    // A CVE alert whose finding is already patched stays resolved.
    const http = stubHttp({
      patch: vi.fn(async () =>
        response(200, {
          ...CVE,
          status: "RESOLVED",
          finding: { id: "xfnd_1", status: "PATCHED" },
        }),
      ),
    });
    const body = parsed<{
      alert: Record<string, unknown>;
      finding: Record<string, unknown>;
      note: string;
    }>(
      await make(http).handle(
        call("ack_alert", { alertId: CVE.id, status: "ACKNOWLEDGED" }),
      ),
    );
    expect(body.alert).toMatchObject({
      id: CVE.id,
      status: "RESOLVED",
      eventType: "cve.finding",
      entity: { type: "system", value: "CVE-2026-109618" },
    });
    expect(body.finding).toEqual({
      id: "xfnd_1",
      status: "PATCHED",
      url: "https://ismalicious.com/app/surveillance?finding=xfnd_1",
    });
    expect(body.note).toMatch(/whole organization/);
    expect(body.note).toContain("PATCHED");
  });

  it("says nothing of a finding the API did not report", async () => {
    const http = stubHttp({
      patch: vi.fn(async () =>
        response(200, { ...CVE, status: "OPEN", finding: null }),
      ),
    });
    const body = parsed<Record<string, unknown>>(
      await make(http).handle(
        call("ack_alert", { alertId: CVE.id, status: "OPEN" }),
      ),
    );
    expect(body).not.toHaveProperty("finding");
    expect(body).not.toHaveProperty("note");
  });

  it("refuses a bad id or status before any request", async () => {
    const http = stubHttp();
    const server = make(http);
    for (const args of [
      { alertId: "../alerts", status: "OPEN" },
      { alertId: "a/b/c/d", status: "OPEN" },
      { alertId: "abc", status: "OPEN" },
      { alertId: "a".repeat(65), status: "OPEN" },
      { alertId: "", status: "OPEN" },
      { alertId: 42, status: "OPEN" },
      { status: "OPEN" },
      { alertId: LEAK.id, status: "CLOSED" },
      { alertId: LEAK.id, status: "resolved" },
      { alertId: LEAK.id },
    ]) {
      const res = await server.handle(call("ack_alert", args));
      expect(isError(res), JSON.stringify(args)).toBe(true);
      expect(parsed<{ error: string }>(res).error).toBe("invalid_params");
    }
    expect(http.patch).not.toHaveBeenCalled();
  });

  it("reads an alert outside the inbox as not found, and says where ids come from", async () => {
    const http = stubHttp({
      patch: vi.fn(async () => response(404, { error: "Alert not found" })),
    });
    const res = await make(http).handle(
      call("ack_alert", {
        alertId: "clx0other000000000000000",
        status: "OPEN",
      }),
    );
    expect(isError(res)).toBe(true);
    const error = parsed<{
      error: string;
      status: number;
      message: string;
      hint: string;
    }>(res);
    expect(error).toMatchObject({ error: "not_found", status: 404 });
    expect(error.message).toBe(
      "No alert clx0other000000000000000 in this inbox.",
    );
    expect(error.hint).toContain("list_alerts");
    expect(error.hint).toContain("organization owner");
  });

  it("is never cached: each call reaches the API", async () => {
    const http = stubHttp({
      patch: vi.fn(async () =>
        response(200, { id: LEAK.id, status: "ACKNOWLEDGED" }),
      ),
    });
    const server = make(http);
    const args = { alertId: LEAK.id, status: "ACKNOWLEDGED" };
    await server.handle(call("ack_alert", args));
    await server.handle(call("ack_alert", args));
    expect(http.patch).toHaveBeenCalledTimes(2);
  });
});

describe("the alert tools in the tool list", () => {
  it("need a key: hidden and refused without one", async () => {
    const http = stubHttp();
    const keyless = make(http, { apiKeyHeader: null });
    const list = await keyless.handle({
      jsonrpc: "2.0",
      id: 1,
      method: "tools/list",
    });
    const names = (
      list?.result as { tools: Array<{ name: string }> }
    ).tools.map((t) => t.name);
    expect(names).not.toContain("list_alerts");
    expect(names).not.toContain("ack_alert");
    for (const [name, args] of [
      ["list_alerts", {}],
      ["ack_alert", { alertId: LEAK.id, status: "OPEN" }],
    ] as const) {
      const res = await keyless.handle(call(name, args));
      expect(parsed<{ error: string }>(res).error).toBe("unauthorized");
    }
    expect(http.get).not.toHaveBeenCalled();
    expect(http.patch).not.toHaveBeenCalled();
  });

  it("say that a key's inbox is its organization owner's", async () => {
    const list = await make().handle({
      jsonrpc: "2.0",
      id: 1,
      method: "tools/list",
    });
    const tools = (
      list?.result as {
        tools: Array<{ name: string; description: string }>;
      }
    ).tools.filter((t) => t.name === "list_alerts" || t.name === "ack_alert");
    expect(tools).toHaveLength(2);
    for (const tool of tools) {
      expect(tool.description).toMatch(/organization owner's/);
    }
  });
});
