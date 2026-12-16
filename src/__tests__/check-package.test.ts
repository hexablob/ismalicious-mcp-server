/**
 * `check_package`: the request it builds (one package, or a batch), what it
 * refuses before any call, and the projection of the website API's answer
 * (`GET /check/package`, `POST /check/packages`). The bodies are the shape
 * `apps/web/data/package-check.ts` answers.
 */
import { describe, expect, it, vi } from "vitest";
import { createServer } from "../server.js";
import { CHECK_PACKAGES_MAX } from "../tools/check-package.js";
import { isError, parsed, response, stubHttp } from "./helpers.js";

const CHALK = {
  name: "chalk",
  registry: "npm",
  version: "5.6.1",
  verdict: "compromised-release",
  reason: null,
  releases: [
    {
      version: "5.6.1",
      firstSeen: "2026-12-05T20:47:53.967172161+00:00",
      lastSeen: "2026-12-08T02:22:36.349643063+00:00",
    },
  ],
  releasesKnown: 1,
  firstSeen: "2026-12-05T20:47:53.967172161+00:00",
  lastSeen: "2026-12-08T02:22:36.349643063+00:00",
  pageUrl: "https://ismalicious.com/package/chalk",
  checkedAt: "2026-12-08T10:00:00.000Z",
};

const answer = (overrides: Record<string, unknown>) => ({
  ...CHALK,
  ...overrides,
});

function make(webHttp = stubHttp(), http = stubHttp()) {
  return createServer({
    baseUrl: "https://x/api",
    apiKeyHeader: "abc",
    http,
    webHttp,
  });
}

function call(args: Record<string, unknown>, id = 9) {
  return {
    jsonrpc: "2.0" as const,
    id,
    method: "tools/call",
    params: { name: "check_package", arguments: args },
  };
}

describe("check_package, one package", () => {
  it("GETs /check/package on the website's base, never the API host", async () => {
    const web = stubHttp({ get: vi.fn(async () => response(200, CHALK)) });
    const api = stubHttp();
    const res = await make(web, api).handle(
      call({ name: " chalk ", version: "5.6.1", registry: "npm" }),
    );
    expect(isError(res)).toBe(false);
    expect(web.get).toHaveBeenCalledWith(
      "/check/package?name=chalk&version=5.6.1&registry=npm",
      expect.objectContaining({ timeoutMs: 30_000 }),
    );
    expect(api.get).not.toHaveBeenCalled();
    const body = parsed<Record<string, unknown>>(res);
    expect(body).toMatchObject({
      package: "chalk",
      registry: "npm",
      version: "5.6.1",
      verdict: "compromised-release",
      headline: "chalk 5.6.1 is a listed compromised release.",
      releases: ["5.6.1"],
      firstSeen: "2026-12-05",
      lastSeen: "2026-12-08",
      page: "https://ismalicious.com/package/chalk",
    });
    expect(body.advice).toMatch(/Move off this release/);
    // One release listed and shown: no count beside it.
    expect(body.releasesKnown).toBeUndefined();
  });

  it.each([
    [
      answer({ verdict: "malicious", version: null, releases: [] }),
      "chalk is listed as a malicious package: every release.",
    ],
    [
      answer({ verdict: "compromised-release", version: null }),
      "chalk has listed compromised releases: 5.6.1.",
    ],
    [
      answer({ verdict: "compromised-other-release", version: "5.6.0" }),
      "chalk 5.6.0 is not one of the listed compromised releases of chalk (5.6.1).",
    ],
    [
      answer({ verdict: "not-listed", releases: [], version: null }),
      "chalk is not listed. That is not a safety verdict.",
    ],
    [
      answer({ verdict: "no-verdict", reason: "stale", releases: [] }),
      "No verdict on chalk: no list carries its listings any more.",
    ],
    [
      answer({ verdict: "no-verdict", reason: "reviewed", releases: [] }),
      "No verdict on chalk: it was cleared after a review.",
    ],
  ])("says what the verdict means (%#)", async (body, headline) => {
    const web = stubHttp({ get: vi.fn(async () => response(200, body)) });
    const out = parsed<Record<string, unknown>>(
      await make(web).handle(call({ name: "chalk" })),
    );
    expect(out.headline).toBe(headline);
    expect(out.verdict).toBe(body.verdict);
    if (body.verdict === "not-listed" || body.verdict === "no-verdict")
      expect(out.advice).toBeUndefined();
  });

  it("names at most ten releases and counts the rest", async () => {
    const releases = Array.from({ length: 30 }, (_, i) => ({
      version: `1.0.${29 - i}`,
      firstSeen: null,
      lastSeen: null,
    }));
    const web = stubHttp({
      get: vi.fn(async () =>
        response(200, answer({ version: null, releases, releasesKnown: 30 })),
      ),
    });
    const out = parsed<Record<string, unknown>>(
      await make(web).handle(call({ name: "chalk" })),
    );
    expect(out.releases).toHaveLength(10);
    expect(out.releasesKnown).toBe(30);
    expect(String(out.headline)).toMatch(/1\.0\.29, .*…\.$/);
  });

  it("names no source, whatever the API sends", async () => {
    const web = stubHttp({
      get: vi.fn(async () =>
        response(200, answer({ sources: [{ name: "Some Feed" }] })),
      ),
    });
    const res = await make(web).handle(call({ name: "chalk" }));
    expect(JSON.stringify(parsed(res))).not.toContain("Some Feed");
  });

  it.each([
    [{}, "name is required"],
    [{ name: "  " }, "name is required"],
    [{ name: "x", packages: ["y"] }, "not both"],
    [{ name: "x".repeat(400) }, "longer than"],
    [{ name: "x", version: "1".repeat(129) }, "version is longer"],
  ])("refuses %j before any call", async (args, message) => {
    const web = stubHttp();
    const res = await make(web).handle(call(args));
    expect(isError(res)).toBe(true);
    const body = parsed<{ error: string; message: string }>(res);
    expect(body.error).toBe("invalid_params");
    expect(body.message).toContain(message);
    expect(web.get).not.toHaveBeenCalled();
    expect(web.post).not.toHaveBeenCalled();
  });

  it("relays the API's refusal and its 503", async () => {
    const refused = stubHttp({
      get: vi.fn(async () =>
        response(400, {
          error: "Unsupported registry",
          message: "registry must be one of npm, pypi.",
        }),
      ),
    });
    const res = await make(refused).handle(
      call({ name: "x", registry: "pub" }),
    );
    expect(isError(res)).toBe(true);
    expect(parsed<{ error: string }>(res).error).toBe("bad_request");

    const unread = stubHttp({
      get: vi.fn(async () =>
        response(503, {
          error: "Package data unavailable",
          message: "The package corpus could not be read.",
        }),
      ),
    });
    const down = await make(unread).handle(call({ name: "x" }));
    expect(isError(down)).toBe(true);
    expect(parsed<{ status: number }>(down).status).toBe(503);
  });

  it("refuses an answer that is no verdict", async () => {
    const web = stubHttp({
      get: vi.fn(async () => response(200, { verdict: "allow" })),
    });
    const res = await make(web).handle(call({ name: "x" }));
    expect(isError(res)).toBe(true);
    expect(parsed<{ error: string }>(res).error).toBe("upstream_error");
  });
});

describe("check_package, a batch", () => {
  const PACKAGES = [
    { name: "chalk", version: "5.6.1" },
    "debug@4.4.2",
    { name: "left-pad", version: "1.3.0", registry: "npm" },
    { name: "react", version: "19.0.0" },
    "a b",
  ];
  const BODY = {
    total: 5,
    processed: 4,
    results: [
      CHALK,
      answer({ name: "debug", version: "4.4.2" }),
      answer({
        name: "left-pad",
        version: "1.3.0",
        verdict: "not-listed",
        releases: [],
      }),
      answer({
        name: "react",
        version: "19.0.0",
        verdict: "no-verdict",
        reason: "held",
        releases: [],
      }),
      { error: "Invalid package", message: "name is not a package name." },
    ],
  };

  it("POSTs every entry once and answers counts, findings worst first, refusals", async () => {
    const web = stubHttp({ post: vi.fn(async () => response(200, BODY)) });
    const res = await make(web).handle(call({ packages: PACKAGES }));
    expect(isError(res)).toBe(false);
    expect(web.post).toHaveBeenCalledWith(
      "/check/packages",
      { packages: PACKAGES },
      expect.objectContaining({ timeoutMs: 30_000 }),
    );
    const out = parsed<Record<string, unknown>>(res);
    expect(out.checked).toBe(4);
    expect(out.total).toBe(5);
    expect(out.counts).toEqual({
      malicious: 0,
      "compromised-release": 2,
      "compromised-other-release": 0,
      "no-verdict": 1,
      "not-listed": 1,
      refused: 1,
    });
    expect(out.headline).toBe(
      "2 packages malicious or installed at a compromised release.",
    );
    const findings = out.findings as Array<Record<string, unknown>>;
    expect(findings.map((f) => [f.package, f.verdict])).toEqual([
      ["chalk", "compromised-release"],
      ["debug", "compromised-release"],
      ["react", "no-verdict"],
    ]);
    // A not-listed package is counted, never listed.
    expect(JSON.stringify(findings)).not.toContain("left-pad");
    expect(out.refused).toEqual([
      { index: 4, input: "a b", error: "name is not a package name." },
    ]);
  });

  it("never counts a compromised-release sent without a version as installed", async () => {
    const versionless = (name: string) =>
      answer({ name, version: null, verdict: "compromised-release" });
    const web = stubHttp({
      post: vi.fn(async () =>
        response(200, {
          total: 3,
          processed: 3,
          results: [
            versionless("chalk"),
            versionless("debug"),
            answer({
              name: "express",
              version: null,
              verdict: "not-listed",
              releases: [],
            }),
          ],
        }),
      ),
    });
    const out = parsed<Record<string, unknown>>(
      await make(web).handle(call({ packages: ["chalk", "debug", "express"] })),
    );
    expect(out.headline).toBe(
      "No package is listed as malicious. 2 packages sent without a version have listed compromised releases; give the version to check yours.",
    );
    expect(
      (out.findings as Array<Record<string, unknown>>).map((f) => [
        f.package,
        f.verdict,
        f.version,
      ]),
    ).toEqual([
      ["chalk", "compromised-release", undefined],
      ["debug", "compromised-release", undefined],
    ]);
  });

  it("counts a versioned and a versionless compromised-release apart", async () => {
    const web = stubHttp({
      post: vi.fn(async () =>
        response(200, {
          total: 2,
          processed: 2,
          results: [
            CHALK,
            answer({
              name: "debug",
              version: null,
              verdict: "compromised-release",
            }),
          ],
        }),
      ),
    });
    const out = parsed<Record<string, unknown>>(
      await make(web).handle(
        call({ packages: [{ name: "chalk", version: "5.6.1" }, "debug"] }),
      ),
    );
    expect(out.headline).toBe(
      "1 package malicious or installed at a compromised release. 1 package sent without a version has listed compromised releases; give the version to check yours.",
    );
  });

  it("says when nothing is flagged that it is no safety verdict", async () => {
    const web = stubHttp({
      post: vi.fn(async () =>
        response(200, { total: 1, processed: 1, results: [BODY.results[2]] }),
      ),
    });
    const out = parsed<Record<string, unknown>>(
      await make(web).handle(call({ packages: ["left-pad"] })),
    );
    expect(out.headline).toMatch(/not a safety verdict/);
    expect(out.findings).toEqual([]);
  });

  it("drops findings from the end to fit, and says how many", async () => {
    const results = Array.from({ length: CHECK_PACKAGES_MAX }, (_, i) =>
      answer({ name: `pkg-${i}`, version: "1.0.0", verdict: "malicious" }),
    );
    const web = stubHttp({
      post: vi.fn(async () =>
        response(200, {
          total: results.length,
          processed: results.length,
          results,
        }),
      ),
    });
    const res = await make(web).handle(
      call({ packages: results.map((r) => r.name) }),
    );
    const out = parsed<Record<string, unknown>>(res);
    expect(Buffer.byteLength(JSON.stringify(out))).toBeLessThanOrEqual(49_152);
    expect(out.truncated).toBe(true);
    expect((out.counts as Record<string, number>).malicious).toBe(
      CHECK_PACKAGES_MAX,
    );
    expect(Number(out.findingsOmitted)).toBeGreaterThan(0);
  });

  it.each([
    [{ packages: [] }, "non-empty array"],
    [{ packages: "chalk" }, "non-empty array"],
    [
      { packages: Array.from({ length: CHECK_PACKAGES_MAX + 1 }, () => "x") },
      "ceiling",
    ],
    [{ packages: [{ version: "1.0.0" }] }, "needs a name"],
    [{ packages: [42] }, "or a string"],
    [{ packages: [""] }, "empty string"],
  ])("refuses %j before any call", async (args, message) => {
    const web = stubHttp();
    const res = await make(web).handle(call(args));
    expect(isError(res)).toBe(true);
    expect(parsed<{ message: string }>(res).message).toContain(message);
    expect(web.post).not.toHaveBeenCalled();
  });
});
