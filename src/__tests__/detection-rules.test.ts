/**
 * `detection_rules` (0.9.0): what it sends for a search and for one rule,
 * what it refuses before sending, how a rule's text is kept whole, how the
 * API's refusals read, and what the cache shares.
 */
import { existsSync, readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it, vi } from "vitest";
import {
  projectRule,
  rawRuleUrl,
  RULE_CONTENT_MAX_BYTES,
  ruleDownloadUrl,
  RULES_NOTICE,
} from "../projections/rules.js";
import { createServer } from "../server.js";
import { isError, parsed, response, stubHttp, text } from "./helpers.js";

function make(
  http = stubHttp(),
  extra: Partial<Parameters<typeof createServer>[0]> = {},
) {
  return createServer({
    baseUrl: "https://x/api",
    apiKeyHeader: "abc",
    http,
    now: () => new Date("2026-11-16T08:00:00Z"),
    ...extra,
  });
}

function call(args: Record<string, unknown>, id = 9) {
  return {
    jsonrpc: "2.0" as const,
    id,
    method: "tools/call",
    params: { name: "detection_rules", arguments: args },
  };
}

const RULE_ID = "indicator--d75fb35d-5b82-5cd3-9683-c787f1736a14";
const YARA_ID = "indicator--0b1c2d3e-4f50-5617-8899-aabbccddeeff";

/** One row of `GET /rules/sigma`, as the API serialises `DetectionRule`. */
const SIGMA_ROW = {
  id: RULE_ID,
  name: "Suspicious Encoded PowerShell Command Line",
  description: "Detects an encoded PowerShell command line.",
  status: "active",
  level: "high",
  score: 75,
  upstreamStatus: "test",
  tags: ["sigmahq-core"],
  attack: ["T1059.001"],
  tactics: ["execution"],
  cves: [],
  logsource: { category: "process_creation", product: "windows" },
  source: {
    id: "sigmahq",
    name: "SigmaHQ",
    path: "rules/windows/process_creation/proc_creation_win_powershell_encode.yml",
    ref: "54967d64aa0c",
    url: "https://github.com/SigmaHQ/sigma/blob/54967d64aa0c/rules/windows/process_creation/proc_creation_win_powershell_encode.yml",
  },
  author: "Florian Roth (Nextron Systems)",
  license: "DRL-1.1",
  licenseOrigin: "repository",
  licenseUrl:
    "https://github.com/SigmaHQ/Detection-Rule-License/blob/main/LICENSE.Detection.Rules.md",
  version: 1,
  created: "2026-11-16T02:14:00.000001Z",
  modified: "2026-11-16T02:14:00.000002Z",
  withdrawnAt: null,
  withdrawReason: null,
  patternSha256: "ab".repeat(32),
};

const SIGMA_PAGE = {
  kind: "sigma",
  ruleset: {
    version: "20261116T0214Z",
    builtAt: "2026-11-16T02:14:07Z",
    ruleCount: 5399,
    sha256: "cd".repeat(32),
  },
  count: 1,
  rules: [SIGMA_ROW],
  nextCursor: "eyJtIjoxfQ",
  syncFrom: null,
  notice: RULES_NOTICE,
};

/** One rule of `GET /rules/yara/{id}`: the row with its text. */
function yaraRule(content: string, description = "Cobalt Strike beacon") {
  return {
    id: YARA_ID,
    name: "CobaltStrike_Beacon",
    description,
    status: "active",
    level: null,
    score: 80,
    upstreamStatus: null,
    tags: ["vendor"],
    attack: [],
    tactics: [],
    cves: ["CVE-2021-44228"],
    logsource: null,
    source: {
      id: "elastic-protections-artifacts",
      name: "Elastic Security protections-artifacts",
      path: "yara/rules/Windows_Trojan_CobaltStrike.yar",
      ref: "9f1c2e7",
      url: null,
    },
    author: "Elastic Security",
    license: "Elastic License v2",
    licenseOrigin: "rule",
    licenseUrl: null,
    version: 3,
    created: "2026-11-16T02:14:00.000003Z",
    modified: "2026-11-16T02:14:00.000004Z",
    withdrawnAt: null,
    withdrawReason: null,
    patternSha256: "ef".repeat(32),
    content,
  };
}

describe("detection_rules: a search", () => {
  it("GETs /rules/{kind} with each filter mapped, never include=content", async () => {
    const http = stubHttp({
      get: vi.fn(async () => response(200, SIGMA_PAGE)),
    });
    const res = await make(http).handle(
      call({
        kind: "sigma",
        query: " encoded powershell ",
        attack: "t1059.001",
        cve: "cve-2021-44228",
        source: "SigmaHQ",
        minLevel: "High",
        modifiedSince: "2026-11-01",
        limit: 5,
        cursor: "eyJtIjoxfQ",
      }),
    );
    expect(isError(res)).toBe(false);
    expect(http.get).toHaveBeenCalledTimes(1);
    const [path] = (http.get as ReturnType<typeof vi.fn>).mock.calls[0] as [
      string,
    ];
    expect(path).toBe(
      "/rules/sigma?q=encoded+powershell&attack=T1059.001&cve=CVE-2021-44228&source=sigmahq&minLevel=high&modifiedSince=2026-11-01&limit=5&cursor=eyJtIjoxfQ",
    );
    expect(path).not.toContain("include");
    expect(path).not.toContain("syncFrom");
    expect(path).not.toContain("order");
  });

  it("projects each row to REST's names, Sigma ranked by level", async () => {
    const http = stubHttp({
      get: vi.fn(async () => response(200, SIGMA_PAGE)),
    });
    const body = parsed(await make(http).handle(call({ kind: "sigma" })));
    expect(body).toEqual({
      kind: "sigma",
      count: 1,
      rules: [
        {
          id: RULE_ID,
          name: "Suspicious Encoded PowerShell Command Line",
          source: "sigmahq",
          author: "Florian Roth (Nextron Systems)",
          license: "DRL-1.1",
          level: "high",
          attack: ["T1059.001"],
          cves: [],
          modified: "2026-11-16T02:14:00.000002Z",
        },
      ],
      nextCursor: "eyJtIjoxfQ",
      ruleset: { version: "20261116T0214Z", builtAt: "2026-11-16T02:14:07Z" },
      notice: RULES_NOTICE,
      untrusted: true,
    });
    expect(http.get).toHaveBeenCalledWith(
      "/rules/sigma?limit=10",
      expect.anything(),
    );
    // A search never carries rule text, nor the licence spelt « licence ».
    expect(text(await make(http).handle(call({ kind: "sigma" })))).not.toMatch(
      /"content"|"licence"/,
    );
  });

  it("ranks YARA by score, and says null before the kind's first zip", async () => {
    const http = stubHttp({
      get: vi.fn(async () =>
        response(200, {
          kind: "yara",
          ruleset: null,
          count: 1,
          rules: [{ ...yaraRule("rule a { condition: true }") }],
          nextCursor: null,
          syncFrom: null,
          notice: RULES_NOTICE,
        }),
      ),
    });
    const body = parsed<{
      ruleset: unknown;
      rules: Array<Record<string, unknown>>;
    }>(await make(http).handle(call({ kind: "YARA", minScore: 70 })));
    expect(http.get).toHaveBeenCalledWith(
      "/rules/yara?minScore=70&limit=10",
      expect.anything(),
    );
    expect(body.ruleset).toBeNull();
    expect(body).not.toHaveProperty("nextCursor");
    expect(body.rules[0]).toMatchObject({
      score: 80,
      source: "elastic-protections-artifacts",
      cves: ["CVE-2021-44228"],
    });
    expect(body.rules[0]).not.toHaveProperty("level");
    expect(body.rules[0]).not.toHaveProperty("content");
  });

  it("drops tail rows past the result limit and withholds the cursor that would skip them", async () => {
    const rows = Array.from({ length: 20 }, (_, i) => ({
      ...SIGMA_ROW,
      id: `indicator--${String(i).padStart(8, "0")}-5b82-5cd3-9683-c787f1736a14`,
      author: "A".repeat(1_200),
    }));
    const http = stubHttp({
      get: vi.fn(async () =>
        response(200, { ...SIGMA_PAGE, count: 20, rules: rows }),
      ),
    });
    const res = await make(http).handle(call({ kind: "sigma", limit: 20 }));
    expect(Buffer.byteLength(text(res))).toBeLessThanOrEqual(16_384);
    const body = parsed<{
      count: number;
      rules: unknown[];
      returned: number;
      omitted: number;
      hint: string;
    }>(res);
    expect(body.rules.length).toBe(body.returned);
    expect(body.omitted).toBe(20 - body.returned);
    expect(body).not.toHaveProperty("nextCursor");
    expect(body.hint).toContain(`limit ${body.returned}`);
    // `count` stays the API's page, and the hint says which number is which.
    expect(body.count).toBe(20);
    expect(body.hint).toContain(
      `${body.omitted} of the 20 rules the API sent (count)`,
    );
    expect(body.hint).toContain(`carries ${body.returned} (returned)`);
    // Rows are dropped whole, never clipped.
    expect((body.rules[0] as { author: string }).author).toHaveLength(1_200);
  });
});

describe("detection_rules: one rule", () => {
  it("GETs /rules/{kind}/{id} and returns the text, the source and the notice", async () => {
    const pattern =
      'rule CobaltStrike_Beacon {\n  strings:\n    $a = "beacon"\n  condition:\n    $a\n}\n';
    const http = stubHttp({
      get: vi.fn(async () => response(200, yaraRule(pattern, "d".repeat(900)))),
    });
    const body = parsed<Record<string, unknown>>(
      await make(http).handle(
        call({
          kind: "yara",
          id: ` ${YARA_ID.toUpperCase().replace("INDICATOR", "indicator")} `,
        }),
      ),
    );
    expect(http.get).toHaveBeenCalledWith(
      `/rules/yara/${YARA_ID}`,
      expect.anything(),
    );
    expect(body).toMatchObject({
      id: YARA_ID,
      kind: "yara",
      name: "CobaltStrike_Beacon",
      source: {
        id: "elastic-protections-artifacts",
        name: "Elastic Security protections-artifacts",
        path: "yara/rules/Windows_Trojan_CobaltStrike.yar",
        ref: "9f1c2e7",
      },
      author: "Elastic Security",
      license: "Elastic License v2",
      score: 80,
      attack: [],
      cves: ["CVE-2021-44228"],
      modified: "2026-11-16T02:14:00.000004Z",
      version: 3,
      content: pattern,
      notice: RULES_NOTICE,
      untrusted: true,
    });
    expect((body.description as string).length).toBeLessThanOrEqual(500);
    expect(body).not.toHaveProperty("level");
    expect(body.source).not.toHaveProperty("url");
  });

  it("keeps a text of exactly 12,000 bytes whole", async () => {
    const pattern = `rule big {\n condition:\n  true\n}\n${"/".repeat(
      RULE_CONTENT_MAX_BYTES - 32,
    )}`;
    expect(Buffer.byteLength(pattern)).toBe(RULE_CONTENT_MAX_BYTES);
    const http = stubHttp({
      get: vi.fn(async () => response(200, yaraRule(pattern))),
    });
    const res = await make(http).handle(call({ kind: "yara", id: YARA_ID }));
    const body = parsed<Record<string, unknown>>(res);
    expect(body.content).toBe(pattern);
    expect(body).not.toHaveProperty("truncated");
    expect(body).not.toHaveProperty("contentOmitted");
  });

  it("omits a text above 12,000 bytes, never clips it, and names the REST URL", async () => {
    const pattern = "x".repeat(RULE_CONTENT_MAX_BYTES + 1);
    const http = stubHttp({
      get: vi.fn(async () => response(200, yaraRule(pattern))),
    });
    const res = await make(http).handle(call({ kind: "yara", id: YARA_ID }));
    expect(isError(res)).toBe(false);
    const body = parsed<Record<string, unknown>>(res);
    expect(body).not.toHaveProperty("content");
    expect(body.contentOmitted).toBe(true);
    expect(body.contentBytes).toBe(RULE_CONTENT_MAX_BYTES + 1);
    // On the base the server reads, never production behind its back.
    expect(body.hint).toContain(
      `https://x/api/rules/yara/${YARA_ID}?format=raw`,
    );
    expect(body.hint).toContain("https://x/api/rules/yara/download");
    expect(body.hint).not.toContain("api.ismalicious.com");
    expect(text(res)).not.toContain("xxxxxxxxxx");
  });

  it("names the URLs on a self-hosted base, its trailing slash dropped", async () => {
    const pattern = "x".repeat(RULE_CONTENT_MAX_BYTES + 1);
    const http = stubHttp({
      get: vi.fn(async () => response(200, yaraRule(pattern))),
    });
    const res = await make(http, {
      baseUrl: "https://staging.example.test/api/",
    }).handle(call({ kind: "yara", id: YARA_ID }));
    const body = parsed<{ hint: string }>(res);
    expect(body.hint).toContain(
      `GET https://staging.example.test/api/rules/yara/${YARA_ID}?format=raw `,
    );
    expect(body.hint).toContain(
      "GET https://staging.example.test/api/rules/yara/download ",
    );
  });

  it("never names the remote transport's internal base", async () => {
    const pattern = "x".repeat(RULE_CONTENT_MAX_BYTES + 1);
    const http = stubHttp({
      get: vi.fn(async () => response(200, yaraRule(pattern))),
    });
    const res = await make(http, {
      baseUrl: "http://ismalicious-rust-api:3001",
      remote: true,
    }).handle(call({ kind: "yara", id: YARA_ID }));
    const body = parsed<{ hint: string }>(res);
    expect(body.hint).toContain(
      `GET https://api.ismalicious.com/rules/yara/${YARA_ID}?format=raw `,
    );
    expect(body.hint).not.toContain("ismalicious-rust-api");
  });

  it("falls back to the production host when no base is known", () => {
    expect(rawRuleUrl("sigma", RULE_ID)).toBe(
      `https://api.ismalicious.com/rules/sigma/${RULE_ID}?format=raw`,
    );
    expect(ruleDownloadUrl("yara", " ")).toBe(
      "https://api.ismalicious.com/rules/yara/download",
    );
    const omitted = projectRule(
      yaraRule("x".repeat(RULE_CONTENT_MAX_BYTES + 1)),
      "yara",
      YARA_ID,
    );
    expect(omitted.hint).toContain(
      "GET https://api.ismalicious.com/rules/yara/download ",
    );
  });

  it("omits a text whose JSON escaping would pass the result limit, rather than clipping it", async () => {
    // 11,000 bytes, but every backslash doubles in JSON.
    const pattern = "\\".repeat(11_000);
    const http = stubHttp({
      get: vi.fn(async () => response(200, yaraRule(pattern))),
    });
    const res = await make(http).handle(call({ kind: "yara", id: YARA_ID }));
    const body = parsed<Record<string, unknown>>(res);
    expect(body).not.toHaveProperty("content");
    expect(body.contentOmitted).toBe(true);
    expect(body.contentBytes).toBe(11_000);
    expect(body).not.toHaveProperty("truncated");
  });
});

describe("detection_rules: arguments refused before any request", () => {
  it.each([
    ["no kind", {}],
    ["an unknown kind", { kind: "snort" }],
    ["id with query", { kind: "sigma", id: RULE_ID, query: "x" }],
    ["id with attack", { kind: "sigma", id: RULE_ID, attack: "T1059" }],
    ["id with cve", { kind: "yara", id: YARA_ID, cve: "CVE-2021-44228" }],
    ["id with source", { kind: "sigma", id: RULE_ID, source: "sigmahq" }],
    ["id with minLevel", { kind: "sigma", id: RULE_ID, minLevel: "high" }],
    ["id with minScore", { kind: "yara", id: YARA_ID, minScore: 50 }],
    [
      "id with modifiedSince",
      { kind: "sigma", id: RULE_ID, modifiedSince: "2026-11-01" },
    ],
    ["id with limit", { kind: "sigma", id: RULE_ID, limit: 5 }],
    ["id with cursor", { kind: "sigma", id: RULE_ID, cursor: "abc" }],
    ["minLevel with YARA", { kind: "yara", minLevel: "high" }],
    ["minScore with Sigma", { kind: "sigma", minScore: 50 }],
    ["a malformed id", { kind: "sigma", id: "rule-42" }],
    ["an unknown level", { kind: "sigma", minLevel: "severe" }],
    ["a score above 100", { kind: "yara", minScore: 101 }],
    ["a fractional score", { kind: "yara", minScore: 50.5 }],
    ["a technique that is not one", { kind: "sigma", attack: "TA0002" }],
    ["a CVE that is not one", { kind: "sigma", cve: "CVE-21-1" }],
    ["a query over 100 characters", { kind: "sigma", query: "q".repeat(101) }],
    ["a source over 64 characters", { kind: "sigma", source: "s".repeat(65) }],
    ["a limit above 20", { kind: "sigma", limit: 21 }],
    ["a limit of 0", { kind: "sigma", limit: 0 }],
    ["a query that is not text", { kind: "sigma", query: 5 }],
  ])("refuses %s", async (_label, args) => {
    const http = stubHttp();
    const res = await make(http).handle(call(args));
    expect(isError(res)).toBe(true);
    expect(parsed<{ error: string }>(res).error).toBe("invalid_params");
    expect(http.get).not.toHaveBeenCalled();
  });

  it("counts query characters, not UTF-16 units", async () => {
    const http = stubHttp({
      get: vi.fn(async () => response(200, SIGMA_PAGE)),
    });
    // 100 characters, 200 UTF-16 units.
    const res = await make(http).handle(
      call({ kind: "sigma", query: "😀".repeat(100) }),
    );
    expect(isError(res)).toBe(false);
  });
});

/** The 403 of `plan_refusal` (`apps/rust-api/src/api/rules.rs`), per audience. */
const UPGRADE_URL =
  "https://ismalicious.com/subscribe/pro-monthly?promo=QUOTA10&trigger=feature_gate&feature=detection_rules";
const ACCOUNT_URL = "https://ismalicious.com/app/account";
const TRIAL_URL = "https://ismalicious.com/app/feed-trial?source=rules_403";

function planRefusal(extra: Record<string, unknown>) {
  return {
    error: "plan_required",
    message: "YARA and Sigma rules are included in Pro and Enterprise.",
    requiredPlan: "PRO",
    upgradeRequired: true,
    upgradeUrl: UPGRADE_URL,
    cta: { primary: "upgrade", url: UPGRADE_URL, reason: "Use code QUOTA10" },
    ...extra,
  };
}

async function refusedWith(
  body: unknown,
  args: Record<string, unknown> = { kind: "sigma" },
) {
  const http = stubHttp({ get: vi.fn(async () => response(403, body)) });
  const res = await make(http).handle(call(args));
  expect(isError(res)).toBe(true);
  return parsed<{
    error: string;
    status: number;
    message: string;
    hint: string;
  }>(res);
}

describe("detection_rules: the API's refusals", () => {
  it("maps 403 to forbidden with the server's message, and points a Free caller to the feed trial", async () => {
    const body = await refusedWith(planRefusal({ trialUrl: TRIAL_URL }));
    expect(body).toMatchObject({
      error: "forbidden",
      status: 403,
      message: "YARA and Sigma rules are included in Pro and Enterprise.",
    });
    expect(body.hint).toContain(TRIAL_URL);
    expect(body.hint).toContain(UPGRADE_URL);
    expect(body.hint).not.toContain("/pricing");
  });

  it("reads the same offer on a single-rule read", async () => {
    const body = await refusedWith(planRefusal({ trialUrl: TRIAL_URL }), {
      kind: "yara",
      id: YARA_ID,
    });
    expect(body.error).toBe("forbidden");
    expect(body.hint).toContain(TRIAL_URL);
  });

  it("says when the feed trial ended, and offers no second one", async () => {
    const body = await refusedWith(
      planRefusal({ trialEnded: true, trialEndedAt: "2026-10-08T07:00:00Z" }),
    );
    expect(body.hint).toContain("ended on 2026-10-08T07:00:00Z");
    expect(body.hint).toContain(UPGRADE_URL);
    expect(body.hint).not.toContain("feed-trial");
  });

  it("sends a payer whose subscription is on hold to settle it, not to a checkout", async () => {
    const body = await refusedWith(
      planRefusal({
        upgradeRequired: false,
        billingIssue: true,
        cta: { primary: "billing", url: ACCOUNT_URL, reason: "Update" },
      }),
    );
    expect(body.hint).toContain("settle the payment");
    expect(body.hint).toContain(ACCOUNT_URL);
    expect(body.hint).not.toContain("subscribe/pro-monthly");
  });

  it("sends Basic to the account page the cta names", async () => {
    const body = await refusedWith(
      planRefusal({
        cta: { primary: "upgrade", url: ACCOUNT_URL, reason: "Switch to Pro" },
      }),
    );
    expect(body.hint).toBe(`Upgrade to Pro: ${ACCOUNT_URL}.`);
  });

  it("falls back to /pricing when the 403 names no link", async () => {
    const body = await refusedWith({ error: "plan_required", message: "Pro." });
    expect(body.hint).toBe(
      "Plan limits are at https://ismalicious.com/pricing.",
    );
  });

  it("reads 503 not_ready as a set not built yet, not an outage, keeping the API's message", async () => {
    const notReady = response(
      503,
      {
        error: "not_ready",
        message: "The sigma rules has not been built yet; retry later.",
      },
      { retryAfterSec: 600 },
    );
    for (const args of [
      { kind: "sigma" },
      { kind: "sigma", id: RULE_ID },
    ] as Record<string, unknown>[]) {
      const http = stubHttp({ get: vi.fn(async () => notReady) });
      const body = parsed<{
        error: string;
        status: number;
        message: string;
        hint: string;
      }>(await make(http).handle(call(args)));
      expect(body.error).toBe("upstream_error");
      expect(body.status).toBe(503);
      expect(body.message).toBe(
        "The sigma rules has not been built yet; retry later.",
      );
      expect(body.hint).toContain("Sigma rule set has not been built yet");
      expect(body.hint).toContain("600s");
      expect(body.hint).not.toContain("outage on our side");
    }
  });

  it("keeps the outage hint on any other 503", async () => {
    const http = stubHttp({
      get: vi.fn(async () =>
        response(
          503,
          {
            error: "unavailable",
            message: "Detection rules could not be read; retry shortly.",
          },
          { retryAfterSec: 30 },
        ),
      ),
    });
    const body = parsed<{ error: string; hint: string }>(
      await make(http).handle(call({ kind: "yara" })),
    );
    expect(body.error).toBe("upstream_error");
    expect(body.hint).toContain("outage on our side");
  });

  it("maps 404 to not_found, saying where ids come from", async () => {
    const http = stubHttp({
      get: vi.fn(async () =>
        response(404, {
          error: "not_found",
          message: "No served rule has this id.",
        }),
      ),
    });
    const res = await make(http).handle(call({ kind: "sigma", id: RULE_ID }));
    expect(parsed(res)).toEqual({
      error: "not_found",
      status: 404,
      message: "No served rule has this id.",
      hint: "ids come from a detection_rules search",
    });
  });

  it("maps 410 to bad_request with the server's message and the rule served in its place", async () => {
    const replacedBy = "indicator--11111111-2222-5333-8444-555555555555";
    const http = stubHttp({
      get: vi.fn(async () =>
        response(410, {
          error: "withdrawn",
          message: "This rule was withdrawn by its source.",
          withdrawnAt: "2026-11-15T02:14:00.000001Z",
          reason: "handover",
          replacedBy,
        }),
      ),
    });
    const res = await make(http).handle(call({ kind: "sigma", id: RULE_ID }));
    const body = parsed<{
      error: string;
      status: number;
      message: string;
      hint: string;
    }>(res);
    expect(body.error).toBe("bad_request");
    expect(body.status).toBe(410);
    expect(body.message).toBe("This rule was withdrawn by its source.");
    expect(body.hint).toContain(replacedBy);
    expect(body.hint).toContain("handover");

    const alone = stubHttp({
      get: vi.fn(async () =>
        response(410, {
          error: "withdrawn",
          message: "This rule was withdrawn by its source.",
          withdrawnAt: "2026-11-15T02:14:00.000001Z",
          reason: "absent",
          replacedBy: null,
        }),
      ),
    });
    const gone = parsed<{ hint: string }>(
      await make(alone).handle(call({ kind: "sigma", id: RULE_ID })),
    );
    expect(gone.hint).toContain("No rule is served in its place");
  });
});

describe("detection_rules: the cache", () => {
  it("keys on the request as sent: equal requests share, different ones do not", async () => {
    const get = vi.fn(async () => response(200, SIGMA_PAGE));
    const server = make(stubHttp({ get }), {
      cache: { maxEntries: 50, maxTtlSec: 3600 },
    });
    await server.handle(call({ kind: "sigma", query: "powershell" }, 1));
    // Same request once normalised: the kind's case, spaces, the default limit.
    const again = parsed<{ _cache?: unknown }>(
      await server.handle(
        call({ kind: "Sigma", query: "  powershell ", limit: 10 }, 2),
      ),
    );
    expect(get).toHaveBeenCalledTimes(1);
    expect(again._cache).toEqual({ cached: true, ageSec: 0 });
    await server.handle(
      call({ kind: "sigma", query: "powershell", limit: 11 }, 3),
    );
    await server.handle(call({ kind: "yara", query: "powershell" }, 4));
    await server.handle(call({ kind: "sigma", id: RULE_ID }, 5));
    expect(get).toHaveBeenCalledTimes(4);
  });

  it("never caches a refusal", async () => {
    const get = vi.fn(async () =>
      response(403, { error: "plan_required", message: "Pro." }),
    );
    const server = make(stubHttp({ get }), {
      cache: { maxEntries: 50, maxTtlSec: 3600 },
    });
    await server.handle(call({ kind: "sigma" }, 1));
    await server.handle(call({ kind: "sigma" }, 2));
    expect(get).toHaveBeenCalledTimes(2);
  });
});

/**
 * `RULES_NOTICE` is a copy of the owner-held `RULES_LIST_NOTICE`
 * (`apps/rust-api/src/api/rules.rs`): the single-rule REST answer sends no
 * notice, so this copy is what one rule's answer carries. Rust's
 * `rules_notice_matches_the_mcp_copy` checks the same pair from its side, in
 * the job a change to rules.rs runs. The package is mirrored to a public
 * repository without the monorepo, so a missing file skips the check.
 */
const RUST_RULES = join(
  dirname(fileURLToPath(import.meta.url)),
  "..",
  "..",
  "..",
  "..",
  "apps/rust-api/src/api/rules.rs",
);

describe("detection_rules: the notice", () => {
  it.skipIf(!existsSync(RUST_RULES))(
    "is RULES_LIST_NOTICE of apps/rust-api/src/api/rules.rs, word for word",
    () => {
      const source = readFileSync(RUST_RULES, "utf8");
      const m =
        /pub const RULES_LIST_NOTICE: &str =\s*"((?:[^"\\]|\\.)*)";/.exec(
          source,
        );
      expect(m, "RULES_LIST_NOTICE not found in rules.rs").not.toBeNull();
      const rust = (m?.[1] ?? "").replace(/\\(["\\])/g, "$1");
      expect(RULES_NOTICE).toBe(rust);
    },
  );
});
