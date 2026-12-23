/**
 * Tests for the remote transport (`streamable-http.ts`) against a real local
 * server standing in for Rust: the status codes and headers MCP clients key
 * on, the credential forms, what a remote caller is never offered, the
 * headers each tool call carries, and the cache shared across requests.
 */
import { setFlagsFromString } from "node:v8";
import { runInNewContext } from "node:vm";
import { afterEach, describe, expect, it, vi } from "vitest";
import { keyIdentity, type ResultCache } from "../cache.js";
import {
  HttpCancelledError,
  type HttpResponse,
  type RequestOptions,
} from "../http.js";
import {
  BODY_BUDGET_BYTES,
  BODY_BUDGET_RETRY_AFTER_S,
  createRemoteSharedState,
  credentialFrom,
  handleStreamableHttp,
  KEY_CHECK_TTL_MS,
  KEY_CHECK_USER_AGENT,
  MAX_BODY_BYTES,
  normalizeCredential,
  REMOTE_USER_AGENT,
  type RemoteSharedState,
  type StreamableHttpOptions,
} from "../streamable-http.js";
import {
  deferred,
  response,
  sendJson,
  startLocalServer,
  stubHttp,
  until,
  type LocalServer,
} from "./helpers.js";

const KEY = "key_123:secret_456";
const KEY_B64 = Buffer.from(KEY).toString("base64");
const ENDPOINT = "https://ismalicious.com/api/mcp";

const cleanup: Array<() => Promise<void>> = [];

afterEach(async () => {
  while (cleanup.length) await cleanup.pop()?.();
});

/** Rust stand-in: refuses any key but KEY, answers the quota and a CVE. */
const THROTTLED_B64 = Buffer.from("key_789:secret_000").toString("base64");

async function rust(): Promise<LocalServer> {
  const server = await startLocalServer((req, res, seen) => {
    if (seen.headers["x-api-key"] === THROTTLED_B64) {
      sendJson(res, { error: "Rate limit exceeded" }, 429);
      return;
    }
    if (seen.headers["x-api-key"] !== KEY_B64) {
      sendJson(res, { error: "Unauthorized" }, 401);
      return;
    }
    if (seen.path.startsWith("/gate/quota")) {
      sendJson(res, { used: 0, limit: 100, remaining: 100, plan: "free" });
      return;
    }
    if (seen.path.startsWith("/cve")) {
      sendJson(res, { id: "CVE-2021-44228", cvss: 10, severity: "critical" });
      return;
    }
    if (seen.path.startsWith("/gate/url")) {
      sendJson(res, { verdict: "allow" });
      return;
    }
    sendJson(res, { error: "not found" }, 404);
  });
  cleanup.push(() => server.close());
  return server;
}

function post(
  body: unknown,
  headers: Record<string, string> = {},
  init: RequestInit = {},
): Request {
  return new Request(ENDPOINT, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      Accept: "application/json, text/event-stream",
      Authorization: `Bearer ${KEY}`,
      ...headers,
    },
    body: typeof body === "string" ? body : JSON.stringify(body),
    ...init,
  });
}

function options(
  server: LocalServer,
  extra: Partial<StreamableHttpOptions> = {},
): StreamableHttpOptions {
  return {
    baseUrl: server.origin,
    allowedOrigins: ["https://ismalicious.com"],
    forwardHeaders: ["x-real-ip"],
    shared: createRemoteSharedState(),
    ...extra,
  };
}

const initialize = {
  jsonrpc: "2.0",
  id: 1,
  method: "initialize",
  params: {
    protocolVersion: "2025-06-18",
    capabilities: {},
    clientInfo: { name: "test", version: "0" },
  },
};

function call(name: string, args: Record<string, unknown>, id = 7) {
  return {
    jsonrpc: "2.0",
    id,
    method: "tools/call",
    params: { name, arguments: args },
  };
}

function toolPayload(body: { result: { content: { text: string }[] } }) {
  return JSON.parse(body.result.content[0].text) as Record<string, unknown>;
}

async function payloadOf(res: Response) {
  return toolPayload(
    (await res.json()) as { result: { content: { text: string }[] } },
  );
}

/** Shared state whose cache reports each key it is asked for and each value it keeps. */
function recordingState() {
  const state = createRemoteSharedState();
  const keys: string[] = [];
  const stored: unknown[] = [];
  const cache: ResultCache = {
    get: (key, nowMs) => {
      keys.push(key);
      return state.cache.get(key, nowMs);
    },
    set: (key, value, ttlSec, nowMs) => {
      keys.push(key);
      stored.push(value);
      state.cache.set(key, value, ttlSec, nowMs);
    },
    get size() {
      return state.cache.size;
    },
  };
  const shared: RemoteSharedState = { ...state, cache };
  return { shared, keys, stored };
}

/** Rust stand-in without a socket: accepts the key, answers nothing else. */
function keyOnlyHttp() {
  return stubHttp({
    get: vi.fn(async () => response(200, { remaining: 100 })),
    post: vi.fn(async () => response(500, { error: "unexpected" })),
  });
}

describe("credentials", () => {
  it("normalises the raw pair and its base64 to one X-API-KEY value", () => {
    expect(normalizeCredential(KEY)).toBe(KEY_B64);
    expect(normalizeCredential(KEY_B64)).toBe(KEY_B64);
    expect(normalizeCredential(` ${KEY} `)).toBe(KEY_B64);
  });

  it("refuses what is not a key pair", () => {
    for (const bad of [
      "",
      "nocolon",
      ":secret",
      "key:",
      Buffer.from("nocolon").toString("base64"),
      Buffer.from([0xff, 0x3a, 0x00]).toString("base64"),
      `${"a".repeat(600)}:${"b".repeat(600)}`,
    ]) {
      expect(normalizeCredential(bad)).toBeNull();
    }
  });

  it("reads Bearer, Basic and X-API-KEY, and tells absent from malformed", () => {
    const h = (init: Record<string, string>) => new Headers(init);
    expect(credentialFrom(h({ authorization: `Bearer ${KEY}` }))).toBe(KEY_B64);
    expect(credentialFrom(h({ authorization: `bearer ${KEY_B64}` }))).toBe(
      KEY_B64,
    );
    expect(credentialFrom(h({ authorization: `Basic ${KEY_B64}` }))).toBe(
      KEY_B64,
    );
    expect(credentialFrom(h({ "x-api-key": KEY_B64 }))).toBe(KEY_B64);
    expect(credentialFrom(h({}))).toBeUndefined();
    expect(credentialFrom(h({ authorization: "Token abc" }))).toBeNull();
  });

  it("skips an empty X-API-KEY, as Rust does, instead of hiding the Bearer", () => {
    const headers = new Headers({
      "x-api-key": " ",
      authorization: `Bearer ${KEY}`,
    });
    expect(credentialFrom(headers)).toBe(KEY_B64);
  });
});

describe("restricted tool profiles", () => {
  const readOnlyTools = [
    "scan_before_use",
    "check_url",
    "check_indicator",
    "get_cve",
    "recent_cves",
    "search_indicators",
    "check_indicators",
    "scan_email",
    "exploited_cves",
  ];

  it("lists only the allowed remote tools without changing the unrestricted list", async () => {
    const server = await rust();
    const request = { jsonrpc: "2.0", id: 2, method: "tools/list" };
    const filtered = await handleStreamableHttp(
      post(request, { Authorization: "" }),
      options(server, { allowedTools: readOnlyTools }),
    );
    const listed = (await filtered.json()) as {
      result: {
        tools: { name: string; annotations: { readOnlyHint: boolean } }[];
      };
    };
    expect(listed.result.tools.map((t) => t.name)).toEqual(readOnlyTools);
    expect(listed.result.tools.every((t) => t.annotations.readOnlyHint)).toBe(
      true,
    );

    const unrestricted = await handleStreamableHttp(
      post(request, { Authorization: "" }),
      options(server),
    );
    const full = (await unrestricted.json()) as {
      result: { tools: { name: string }[] };
    };
    expect(full.result.tools.map((t) => t.name)).toEqual([
      ...readOnlyTools,
      "watch_domain",
      "watch_dependencies",
      "ack_finding",
      "list_alerts",
      "ack_alert",
      "detection_rules",
      "check_package",
    ]);
    expect(server.requests).toHaveLength(0);
  });

  it("refuses direct calls outside the profile before arguments or any tool HTTP work", async () => {
    const http = keyOnlyHttp();
    const shared = createRemoteSharedState();
    shared.checkedKeys.set(keyIdentity(KEY_B64), Date.now() + KEY_CHECK_TTL_MS);
    // The account writes, and the alert inbox: a read-only consent does not
    // reach the caller's alerts either.
    for (const name of [
      "watch_domain",
      "watch_dependencies",
      "ack_finding",
      "list_alerts",
      "ack_alert",
    ]) {
      const res = await handleStreamableHttp(post(call(name, {})), {
        baseUrl: "https://api.invalid",
        allowedTools: readOnlyTools,
        shared,
        http,
      });
      expect(res.status).toBe(200);
      expect(await res.json()).toEqual({
        jsonrpc: "2.0",
        id: 7,
        error: {
          code: -32602,
          message: "Tool not available for this connection.",
        },
      });
    }
    expect(http.get).not.toHaveBeenCalled();
    expect(http.post).not.toHaveBeenCalled();
    expect(http.patch).not.toHaveBeenCalled();
  });

  it("enforces the allowlist inside a batch containing discovery and a write", async () => {
    const http = keyOnlyHttp();
    const shared = createRemoteSharedState();
    shared.checkedKeys.set(keyIdentity(KEY_B64), Date.now() + KEY_CHECK_TTL_MS);
    const res = await handleStreamableHttp(
      post([
        { jsonrpc: "2.0", id: 1, method: "tools/list" },
        call("watch_domain", { domain: "example.org" }, 2),
      ]),
      {
        baseUrl: "https://api.invalid",
        allowedTools: ["get_cve"],
        shared,
        http,
      },
    );
    const answers = (await res.json()) as {
      result?: { tools: { name: string }[] };
      error?: { code: number };
    }[];
    expect(answers[0].result?.tools.map((t) => t.name)).toEqual(["get_cve"]);
    expect(answers[1].error?.code).toBe(-32602);
    expect(http.get).not.toHaveBeenCalled();
    expect(http.post).not.toHaveBeenCalled();
  });

  it("treats an empty allowlist as no permissions", async () => {
    const server = await rust();
    const opts = options(server, { allowedTools: [] });
    const list = await handleStreamableHttp(
      post(
        { jsonrpc: "2.0", id: 1, method: "tools/list" },
        { Authorization: "" },
      ),
      opts,
    );
    expect(await list.json()).toMatchObject({ result: { tools: [] } });
    const res = await handleStreamableHttp(
      post(call("get_cve", { id: "CVE-2021-44228" })),
      opts,
    );
    expect(await res.json()).toMatchObject({ error: { code: -32602 } });
    expect(server.requests.map((r) => r.path)).toEqual(["/gate/quota"]);
  });

  it("returns an allowed result as JSON in TextContent for Google clients", async () => {
    const server = await rust();
    const res = await handleStreamableHttp(
      post(call("get_cve", { id: "CVE-2021-44228" })),
      options(server, { allowedTools: ["get_cve"] }),
    );
    const body = (await res.json()) as {
      result: { content: { type: string; text: string }[]; isError: boolean };
    };
    expect(body.result.isError).toBe(false);
    expect(body.result.content).toHaveLength(1);
    expect(body.result.content[0].type).toBe("text");
    expect(JSON.parse(body.result.content[0].text)).toMatchObject({
      id: "CVE-2021-44228",
    });
    expect(server.requests.map((r) => r.path)).toEqual([
      "/gate/quota",
      "/cve?id=CVE-2021-44228",
    ]);
  });

  it("publishes the supplied profile instructions at initialization", async () => {
    const server = await rust();
    const instructions =
      "IsMalicious provides read-only threat reputation and vulnerability evidence.";
    const res = await handleStreamableHttp(
      post(initialize, { Authorization: "" }),
      options(server, {
        allowedTools: readOnlyTools,
        serverInstructions: instructions,
      }),
    );
    expect(await res.json()).toMatchObject({ result: { instructions } });
    expect(server.requests).toHaveLength(0);
  });
});

describe("transport refusals", () => {
  it("answers GET and DELETE with 405 and Allow: POST", async () => {
    const server = await rust();
    for (const method of ["GET", "DELETE"]) {
      const res = await handleStreamableHttp(
        new Request(ENDPOINT, { method }),
        options(server),
      );
      expect(res.status).toBe(405);
      expect(res.headers.get("allow")).toBe("POST");
    }
  });

  it("answers a keyless tool call with a tool error saying how to get a key, and calls nothing", async () => {
    const server = await rust();
    const res = await handleStreamableHttp(
      post(call("get_cve", { id: "CVE-2021-44228" }), { Authorization: "" }),
      options(server),
    );
    // Not a 401: OAuth-capable clients turn one into an OAuth discovery and
    // show its failure instead of this text.
    expect(res.status).toBe(200);
    expect(res.headers.get("www-authenticate")).toBeNull();
    const body = (await res.json()) as {
      id: number;
      result: { isError: boolean; content: { text: string }[] };
    };
    expect(body.id).toBe(7);
    expect(body.result.isError).toBe(true);
    const envelope = JSON.parse(body.result.content[0].text) as {
      error: string;
      message: string;
      hint: string;
    };
    expect(envelope.error).toBe("unauthorized");
    expect(envelope.message).toBe(
      "get_cve needs an API key and none was sent.",
    );
    expect(envelope.hint).toContain("Authorization: Bearer");
    expect(envelope.hint).toContain("/auth/register?ref=mcp-remote");
    expect(envelope.hint).toContain("/api/keys/instant");
    expect(envelope.hint).toContain("claude mcp add --transport http");
    expect(server.requests).toHaveLength(0);
  });

  it("gives no anonymous call, not even to a tool the local server runs without a key", async () => {
    const server = await rust();
    for (const [name, args] of [
      ["exploited_cves", {}],
      ["bootstrap_key", { email: "a@b.co" }],
    ] as const) {
      const res = await handleStreamableHttp(
        post(call(name, args), { Authorization: "" }),
        options(server),
      );
      expect(res.status).toBe(200);
      const body = (await res.json()) as {
        result: { isError: boolean; content: { text: string }[] };
      };
      expect(body.result.isError).toBe(true);
      expect(JSON.parse(body.result.content[0].text).error).toBe(
        "unauthorized",
      );
    }
    expect(server.requests).toHaveLength(0);
  });

  it("still refuses a keyless resources/read with 401", async () => {
    const server = await rust();
    const res = await handleStreamableHttp(
      post(
        {
          jsonrpc: "2.0",
          id: 4,
          method: "resources/read",
          params: { uri: "ismalicious://quota" },
        },
        { Authorization: "" },
      ),
      options(server),
    );
    expect(res.status).toBe(401);
    expect(res.headers.get("www-authenticate")).toBe(
      'Bearer realm="ismalicious"',
    );
    expect(server.requests).toHaveLength(0);
  });

  it("lists the tools without a key, for directory crawlers, and calls nothing", async () => {
    const server = await rust();
    const init = await handleStreamableHttp(
      post(initialize, { Authorization: "" }),
      options(server),
    );
    expect(init.status).toBe(200);
    const instructions = (
      (await init.json()) as { result: { instructions: string } }
    ).result.instructions;
    expect(instructions).toContain("No API key was sent");
    const list = await handleStreamableHttp(
      post(
        { jsonrpc: "2.0", id: 2, method: "tools/list" },
        { Authorization: "" },
      ),
      options(server),
    );
    const names = (
      (await list.json()) as { result: { tools: { name: string }[] } }
    ).result.tools.map((t) => t.name);
    expect(names).toContain("check_indicator");
    expect(names).not.toContain("bootstrap_key");
    expect(server.requests).toHaveLength(0);
  });

  it("refuses a malformed credential even for a listing", async () => {
    const server = await rust();
    const res = await handleStreamableHttp(
      post(
        { jsonrpc: "2.0", id: 2, method: "tools/list" },
        { Authorization: "Bearer nocolon" },
      ),
      options(server),
    );
    expect(res.status).toBe(401);
    expect(res.headers.get("www-authenticate")).toContain(
      'error="invalid_token"',
    );
  });

  it("refuses a key Rust refuses, without echoing it, and checks it as no tool call", async () => {
    const server = await rust();
    const res = await handleStreamableHttp(
      post(initialize, { Authorization: "Bearer key_123:wrong" }),
      options(server),
    );
    expect(res.status).toBe(401);
    expect(await res.text()).not.toContain("wrong");
    const check = server.requests.find((r) => r.path.startsWith("/gate/quota"));
    expect(check?.headers["user-agent"]).toBe(KEY_CHECK_USER_AGENT);
    expect(check?.headers["x-ismalicious-tool"]).toBeUndefined();
  });

  it("checks an accepted key once for several requests, not once per session", async () => {
    const server = await rust();
    const opts = options(server);
    await handleStreamableHttp(post(initialize), opts);
    await handleStreamableHttp(post(initialize), opts);
    await handleStreamableHttp(
      post({ jsonrpc: "2.0", id: 2, method: "tools/list" }),
      opts,
    );
    const checks = server.requests.filter((r) =>
      r.path.startsWith("/gate/quota"),
    );
    expect(checks).toHaveLength(1);
  });

  it("refuses a foreign Origin and lets an allowed or absent one through", async () => {
    const server = await rust();
    const foreign = await handleStreamableHttp(
      post(initialize, { Origin: "https://evil.example" }),
      options(server),
    );
    expect(foreign.status).toBe(403);
    const own = await handleStreamableHttp(
      post(initialize, { Origin: "https://ismalicious.com" }),
      options(server),
    );
    expect(own.status).toBe(200);
  });

  it("maps a bad body to 415, 413 and a 400 parse error", async () => {
    const server = await rust();
    const plain = await handleStreamableHttp(
      post(initialize, { "Content-Type": "text/plain" }),
      options(server),
    );
    expect(plain.status).toBe(415);
    const big = await handleStreamableHttp(
      post(initialize),
      options(server, { maxBodyBytes: 32 }),
    );
    expect(big.status).toBe(413);
    const broken = await handleStreamableHttp(
      post("{not json"),
      options(server),
    );
    expect(broken.status).toBe(400);
    expect(
      ((await broken.json()) as { error: { code: number } }).error.code,
    ).toBe(-32700);
  });

  it("refuses an empty or oversized batch", async () => {
    const server = await rust();
    const empty = await handleStreamableHttp(post([]), options(server));
    expect(empty.status).toBe(400);
    const ping = { jsonrpc: "2.0", method: "ping" };
    const many = Array.from({ length: 11 }, (_, i) => ({ ...ping, id: i }));
    const tooMany = await handleStreamableHttp(post(many), options(server));
    expect(tooMany.status).toBe(400);
  });

  it("refuses an unsupported MCP-Protocol-Version after initialize, not on it", async () => {
    const server = await rust();
    const list = { jsonrpc: "2.0", id: 2, method: "tools/list" };
    const after = await handleStreamableHttp(
      post(list, { "MCP-Protocol-Version": "1999-01-01" }),
      options(server),
    );
    expect(after.status).toBe(400);
    const supported = await handleStreamableHttp(
      post(list, { "MCP-Protocol-Version": "2025-06-18" }),
      options(server),
    );
    expect(supported.status).toBe(200);
    const onInit = await handleStreamableHttp(
      post(initialize, { "MCP-Protocol-Version": "1999-01-01" }),
      options(server),
    );
    expect(onInit.status).toBe(200);
  });
});

describe("JSON-RPC over POST", () => {
  it("answers initialize with a fixed tool list and the remote instructions", async () => {
    const server = await rust();
    const res = await handleStreamableHttp(post(initialize), options(server));
    expect(res.status).toBe(200);
    expect(res.headers.get("content-type")).toBe("application/json");
    expect(res.headers.get("mcp-session-id")).toBeNull();
    const body = (await res.json()) as {
      result: {
        protocolVersion: string;
        capabilities: { tools: { listChanged: boolean } };
        instructions: string;
      };
    };
    expect(body.result.protocolVersion).toBe("2025-06-18");
    expect(body.result.capabilities.tools.listChanged).toBe(false);
    expect(body.result.instructions).not.toContain("check_password_exposure");
    expect(body.result.instructions).toContain("check_indicator");
  });

  it("acknowledges a notification with 202 and no body", async () => {
    const server = await rust();
    const res = await handleStreamableHttp(
      post({ jsonrpc: "2.0", method: "notifications/initialized" }),
      options(server),
    );
    expect(res.status).toBe(202);
    expect(await res.text()).toBe("");
  });

  it("never lists the local-only password check nor bootstrap_key", async () => {
    const server = await rust();
    const res = await handleStreamableHttp(
      post({ jsonrpc: "2.0", id: 3, method: "tools/list" }),
      options(server),
    );
    const names = (
      (await res.json()) as { result: { tools: { name: string }[] } }
    ).result.tools.map((t) => t.name);
    expect(names).toContain("check_indicator");
    expect(names).not.toContain("check_password_exposure");
    expect(names).not.toContain("bootstrap_key");
  });

  it("refuses the password check by name without sending anything upstream", async () => {
    const server = await rust();
    const res = await handleStreamableHttp(
      post(call("check_password_exposure", { password: "hunter2" })),
      options(server),
    );
    const body = (await res.json()) as {
      result: { isError: boolean; content: { text: string }[] };
    };
    expect(body.result.isError).toBe(true);
    expect(toolPayload(body).message).toContain(
      "npx -y @ismalicious/mcp-server",
    );
    // Only the key check went out: nothing derived from the password did.
    expect(server.requests.map((r) => r.path)).toEqual(["/gate/quota"]);
  });

  it("answers a batch with an array, in order", async () => {
    const server = await rust();
    const res = await handleStreamableHttp(
      post([
        { jsonrpc: "2.0", id: "a", method: "ping" },
        { jsonrpc: "2.0", method: "notifications/initialized" },
        { jsonrpc: "2.0", id: "b", method: "tools/list" },
        { id: "c", method: "ping" },
      ]),
      options(server),
    );
    const body = (await res.json()) as {
      id: string;
      error?: { code: number };
    }[];
    expect(body.map((r) => r.id)).toEqual(["a", "b", "c"]);
    expect(body[2].error?.code).toBe(-32600);
  });
});

describe("tool calls", () => {
  it("carry the caller's key, the MCP User-Agent, the tool name and the caller address", async () => {
    const server = await rust();
    await handleStreamableHttp(
      post(call("get_cve", { id: "CVE-2021-44228" }), {
        "X-Real-IP": "203.0.113.9",
        "X-Forwarded-For": "198.51.100.1, 203.0.113.9",
      }),
      options(server),
    );
    const seen = server.requests.find((r) => r.path.startsWith("/cve"));
    expect(seen?.headers["x-api-key"]).toBe(KEY_B64);
    expect(seen?.headers["user-agent"]).toBe(REMOTE_USER_AGENT);
    expect(seen?.headers["user-agent"]).toMatch(/^ismalicious-mcp\//);
    expect(seen?.headers["x-ismalicious-tool"]).toBe("get_cve");
    expect(seen?.headers["x-real-ip"]).toBe("203.0.113.9");
    // The first entry is the caller's to write; it must not reach Rust.
    expect(seen?.headers["x-forwarded-for"]).toBeUndefined();
    expect(seen?.headers.authorization).toBeUndefined();
  });

  it("send a website-only tool to webBaseUrl, with the key, the tool name and the address", async () => {
    const api = await rust();
    const web = await startLocalServer((_req, res) =>
      sendJson(res, {
        name: "chalk",
        registry: "npm",
        version: "5.6.1",
        verdict: "compromised-release",
        reason: null,
        releases: [{ version: "5.6.1", firstSeen: null, lastSeen: null }],
        releasesKnown: 1,
        firstSeen: null,
        lastSeen: null,
        pageUrl: "https://ismalicious.com/package/chalk",
      }),
    );
    cleanup.push(() => web.close());
    const res = await handleStreamableHttp(
      post(call("check_package", { name: "chalk", version: "5.6.1" }), {
        "X-Real-IP": "203.0.113.9",
      }),
      options(api, { webBaseUrl: `${web.origin}/api` }),
    );
    expect((await payloadOf(res)).verdict).toBe("compromised-release");
    expect(web.requests.map((r) => r.path)).toEqual([
      "/api/check/package?name=chalk&version=5.6.1",
    ]);
    const seen = web.requests[0];
    expect(seen?.headers["x-api-key"]).toBe(KEY_B64);
    expect(seen?.headers["x-ismalicious-tool"]).toBe("check_package");
    expect(seen?.headers["x-real-ip"]).toBe("203.0.113.9");
    expect(seen?.headers["user-agent"]).toBe(REMOTE_USER_AGENT);
    // The Rust host saw the key check only, never the package.
    expect(api.requests.some((r) => r.path.includes("package"))).toBe(false);
  });

  it("share the result cache across requests for one key, never across keys", async () => {
    const server = await rust();
    const opts = options(server);
    const cve = call("get_cve", { id: "CVE-2021-44228" });
    await handleStreamableHttp(post(cve), opts);
    await handleStreamableHttp(
      post(cve, { Authorization: `Bearer ${KEY_B64}` }),
      opts,
    );
    const cveCalls = () =>
      server.requests.filter((r) => r.path.startsWith("/cve")).length;
    expect(cveCalls()).toBe(1);

    const other = await handleStreamableHttp(
      post(cve, { Authorization: "Bearer key_123:other" }),
      opts,
    );
    // Refused at the key check: the other key never sees the cached answer.
    expect(other.status).toBe(401);
    expect(cveCalls()).toBe(1);
  });

  it("key the shared cache on a digest of the arguments, whatever their size", async () => {
    const server = await rust();
    const { shared, keys } = recordingState();
    const opts = options(server, { shared });
    const padded = call("check_url", {
      url: "https://evil.example/a",
      pad: "x".repeat(1024 * 1024),
    });
    expect((await handleStreamableHttp(post(padded), opts)).status).toBe(200);
    const again = await handleStreamableHttp(post(padded), opts);
    expect((await payloadOf(again))._cache).toMatchObject({
      cached: true,
    });
    expect(
      server.requests.filter((r) => r.path.startsWith("/gate/url")),
    ).toHaveLength(1);
    // A miss, its store, then the hit.
    expect(keys).toHaveLength(3);
    for (const key of keys) expect(key.length).toBeLessThan(256);
  });

  it("keep batches refused before sending small in the shared cache, and still replay them", async () => {
    setFlagsFromString("--expose-gc");
    const gc = runInNewContext("gc") as () => void;
    const { shared, stored } = recordingState();
    const http = keyOnlyHttp();
    const opts: StreamableHttpOptions = {
      baseUrl: "https://api.invalid",
      shared,
      http,
    };
    // Inputs of 2 KiB that are no indicator (no dot): refused here, never
    // sent, no request charged. A quarter of the 100 a batch may hold, so
    // that typing them stays quick.
    const batch = (n: number) =>
      call("check_indicators", {
        indicators: Array.from(
          { length: 25 },
          (_, i) => `${"x".repeat(2_040)}${n}x${i}`,
        ),
      });
    const first = await handleStreamableHttp(post(batch(0)), opts);
    const firstText = (
      (await first.json()) as { result: { content: { text: string }[] } }
    ).result.content[0].text;
    expect(JSON.parse(firstText).refused).toBe(25);

    gc();
    const before = process.memoryUsage().heapUsed;
    for (let n = 1; n <= 300; n += 1) {
      const res = await handleStreamableHttp(post(batch(n)), opts);
      expect(res.status).toBe(200);
      await res.arrayBuffer();
    }
    gc();
    const grown = process.memoryUsage().heapUsed - before;

    expect(http.post).not.toHaveBeenCalled();
    expect(shared.cache.size).toBe(301);
    // Each entry used to keep every input and its error: these 300 grew the
    // heap by ~33 MiB (~190 MiB with 100 inputs a batch), ~1 MiB now.
    for (const value of stored) {
      expect(JSON.stringify(value).length).toBeLessThan(1_024);
    }
    expect(grown).toBeLessThan(8 * 1024 * 1024);

    const { _cache, ...replayed } = await payloadOf(
      await handleStreamableHttp(post(batch(0)), opts),
    );
    expect(_cache).toMatchObject({ cached: true });
    expect(JSON.stringify(replayed)).toBe(firstText);
  }, 120_000);

  it("do not tell a remote caller where the API lives when it is down", async () => {
    const server = await rust();
    const origin = server.origin;
    await server.close();
    cleanup.length = 0;
    const res = await handleStreamableHttp(
      post(call("get_cve", { id: "CVE-2021-44228" })),
      { baseUrl: origin, shared: createRemoteSharedState() },
    );
    const text = await res.text();
    expect(text).toContain("could not be reached");
    expect(text).not.toContain("127.0.0.1");
    expect(text).not.toContain("ECONNREFUSED");
  });
});

describe("what never reaches the API", () => {
  const upstream = (server: LocalServer) =>
    server.requests.map((r) => r.path).filter((p) => p !== "/gate/quota");

  it("drops a tools/call or resources/read sent without an id, unanswered", async () => {
    const server = await rust();
    const bootstrap = {
      jsonrpc: "2.0",
      method: "tools/call",
      params: { name: "bootstrap_key", arguments: { email: "a@b.co" } },
    };
    const quota = {
      jsonrpc: "2.0",
      method: "resources/read",
      params: { uri: "ismalicious://quota" },
    };
    for (const message of [bootstrap, quota]) {
      const res = await handleStreamableHttp(
        post(message, { Authorization: "" }),
        options(server),
      );
      expect(res.status).toBe(202);
      expect(await res.text()).toBe("");
    }
    const keyed = await handleStreamableHttp(
      post({
        jsonrpc: "2.0",
        method: "tools/call",
        params: { name: "get_cve", arguments: { id: "CVE-2021-44228" } },
      }),
      options(server),
    );
    expect(keyed.status).toBe(202);
    expect(upstream(server)).toEqual([]);
  });

  it("refuses a null id instead of running the call", async () => {
    const server = await rust();
    const res = await handleStreamableHttp(
      post({ ...call("get_cve", { id: "CVE-2021-44228" }), id: null }),
      options(server),
    );
    expect(((await res.json()) as { error: { code: number } }).error.code).toBe(
      -32600,
    );
    expect(upstream(server)).toEqual([]);
  });

  it("refuses bootstrap_key by name even with a key", async () => {
    const server = await rust();
    const res = await handleStreamableHttp(
      post(call("bootstrap_key", { email: "a@b.co" })),
      options(server),
    );
    const body = (await res.json()) as {
      result: { isError: boolean; content: { text: string }[] };
    };
    expect(body.result.isError).toBe(true);
    expect(upstream(server)).toEqual([]);
  });

  it("caps an anonymous body far below a keyed one", async () => {
    const server = await rust();
    const padded = {
      ...initialize,
      params: { ...initialize.params, pad: "x".repeat(100_000) },
    };
    const anonymous = await handleStreamableHttp(
      post(padded, { Authorization: "" }),
      options(server),
    );
    expect(anonymous.status).toBe(401);
    const keyed = await handleStreamableHttp(post(padded), options(server));
    expect(keyed.status).toBe(200);
  });

  it("refuses a bad key before reading the body", async () => {
    const server = await rust();
    const res = await handleStreamableHttp(
      post("x".repeat(1_000), { Authorization: "Bearer key_123:wrong" }),
      options(server),
    );
    // A parse error would mean the body was read first.
    expect(res.status).toBe(401);
  });

  it("starts nothing after the caller hung up during the key check", async () => {
    const server = await rust();
    const controller = new AbortController();
    const request = post(
      call("get_cve", { id: "CVE-2021-44228" }),
      {},
      {
        signal: controller.signal,
      },
    );
    controller.abort();
    await handleStreamableHttp(request, options(server)).catch(() => undefined);
    expect(upstream(server)).toEqual([]);
  });

  it("cancels the API call in flight when the caller hangs up, and answers 202", async () => {
    const received = deferred<AbortSignal | undefined>();
    const http = stubHttp({
      get: vi.fn((path: string, options?: RequestOptions) => {
        if (path === "/gate/quota") return Promise.resolve(response(200, {}));
        received.resolve(options?.signal);
        // As the real transport does: the request fails once its signal aborts.
        return new Promise<HttpResponse>((_, reject) => {
          options?.signal?.addEventListener(
            "abort",
            () => reject(new HttpCancelledError()),
            { once: true },
          );
        });
      }),
    });
    const controller = new AbortController();
    const pending = handleStreamableHttp(
      post(
        call("get_cve", { id: "CVE-2021-44228" }),
        {},
        { signal: controller.signal },
      ),
      {
        baseUrl: "https://api.invalid",
        shared: createRemoteSharedState(),
        http,
      },
    );
    const signal = await received.promise;
    expect(signal?.aborted).toBe(false);
    controller.abort();
    const res = await pending;
    expect(signal?.aborted).toBe(true);
    // Nothing is left to answer: the cancelled call is never replied to.
    expect(res.status).toBe(202);
    expect(await res.text()).toBe("");
  });

  it("runs one tools/call per batch and refuses the rest", async () => {
    const server = await rust();
    const res = await handleStreamableHttp(
      post([
        call("get_cve", { id: "CVE-2021-44228" }, 1),
        call("get_cve", { id: "CVE-2024-3094" }, 2),
        { jsonrpc: "2.0", id: 3, method: "ping" },
      ]),
      options(server),
    );
    const body = (await res.json()) as {
      id: number;
      error?: { code: number };
    }[];
    expect(body.map((r) => r.id)).toEqual([1, 2, 3]);
    expect(body[0].error).toBeUndefined();
    expect(body[1].error?.code).toBe(-32600);
    expect(upstream(server)).toEqual(["/cve?id=CVE-2021-44228"]);
  });

  it("remembers a key Rust throttled rather than re-checking it each time", async () => {
    const server = await rust();
    const opts = options(server);
    const throttled = { Authorization: "Bearer key_789:secret_000" };
    const list = { jsonrpc: "2.0", id: 2, method: "tools/list" };
    expect(
      (await handleStreamableHttp(post(list, throttled), opts)).status,
    ).toBe(200);
    expect(
      (await handleStreamableHttp(post(list, throttled), opts)).status,
    ).toBe(200);
    expect(
      server.requests.filter((r) => r.path === "/gate/quota"),
    ).toHaveLength(1);
  });

  it("does not leak the API address through the quota resource", async () => {
    const server = await rust();
    const origin = server.origin;
    await server.close();
    cleanup.length = 0;
    const res = await handleStreamableHttp(
      post({
        jsonrpc: "2.0",
        id: 4,
        method: "resources/read",
        params: { uri: "ismalicious://quota" },
      }),
      { baseUrl: origin, shared: createRemoteSharedState() },
    );
    const text = await res.text();
    expect(text).toContain("could not be reached");
    expect(text).not.toContain("127.0.0.1");
  });
});

describe("the key check", () => {
  it("is not repeated within its window, while Rust still authenticates every call", async () => {
    const t0 = Date.parse("2026-10-27T12:00:00Z");
    let clock = t0;
    let revoked = false;
    const paths: string[] = [];
    const http = stubHttp({
      get: vi.fn(async (path: string) => {
        paths.push(path);
        if (revoked) return response(401, { error: "Unauthorized" });
        if (path === "/gate/quota") return response(200, { remaining: 100 });
        return response(200, { id: "CVE-2021-44228", cvss: 10 });
      }),
    });
    const opts: StreamableHttpOptions = {
      baseUrl: "https://api.invalid",
      shared: createRemoteSharedState(),
      http,
      now: () => new Date(clock),
    };
    const keyChecks = () => paths.filter((p) => p === "/gate/quota").length;
    const cve = call("get_cve", { id: "CVE-2021-44228" });

    expect((await handleStreamableHttp(post(cve), opts)).status).toBe(200);
    expect(keyChecks()).toBe(1);

    revoked = true;
    clock = t0 + KEY_CHECK_TTL_MS - 1;
    // The same key's cached result is replayed until the window ends…
    const replay = await handleStreamableHttp(post(cve), opts);
    expect(replay.status).toBe(200);
    expect((await payloadOf(replay))._cache).toMatchObject({
      cached: true,
    });
    // …and a call the cache cannot answer reaches Rust, which refuses it.
    const fresh = await handleStreamableHttp(
      post(call("get_cve", { id: "CVE-2024-3094" })),
      opts,
    );
    expect(fresh.status).toBe(200);
    expect(
      ((await fresh.json()) as { result: { isError: boolean } }).result.isError,
    ).toBe(true);
    expect(keyChecks()).toBe(1);

    clock = t0 + KEY_CHECK_TTL_MS;
    expect((await handleStreamableHttp(post(cve), opts)).status).toBe(401);
    expect(keyChecks()).toBe(2);
  });

  it("remembers at most 10,000 accepted keys, forgetting the oldest", async () => {
    const shared = createRemoteSharedState();
    const opts: StreamableHttpOptions = {
      baseUrl: "https://api.invalid",
      shared,
      http: keyOnlyHttp(),
    };
    const ping = { jsonrpc: "2.0", id: 1, method: "ping" };
    const identity = (i: number) =>
      keyIdentity(normalizeCredential(`key_${i}:secret`));
    // MAX_CHECKED_KEYS (streamable-http.ts) is 10,000; one more goes in.
    for (let i = 0; i <= 10_000; i += 1) {
      const res = await handleStreamableHttp(
        post(ping, { Authorization: `Bearer key_${i}:secret` }),
        opts,
      );
      expect(res.status).toBe(200);
    }
    expect(shared.checkedKeys.size).toBe(10_000);
    expect(shared.checkedKeys.has(identity(0))).toBe(false);
    expect(shared.checkedKeys.has(identity(1))).toBe(true);
    expect(shared.checkedKeys.has(identity(10_000))).toBe(true);
  }, 60_000);
});

/** A body the test sends piece by piece, as a slow or chunked client does. */
function streamedBody() {
  let controller!: ReadableStreamDefaultController<Uint8Array>;
  const stream = new ReadableStream<Uint8Array>({
    start(c) {
      controller = c;
    },
  });
  return {
    stream,
    send: (text: string) => controller.enqueue(new TextEncoder().encode(text)),
    end: () => controller.close(),
    fail: () => controller.error(new Error("connection reset")),
  };
}

function streamedPost(
  stream: ReadableStream<Uint8Array>,
  headers: Record<string, string> = {},
  signal?: AbortSignal,
): Request {
  return new Request(ENDPOINT, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      Authorization: `Bearer ${KEY}`,
      ...headers,
    },
    body: stream,
    duplex: "half",
    signal,
  } as RequestInit);
}

describe("the body budget", () => {
  const ping = JSON.stringify({ jsonrpc: "2.0", id: 1, method: "ping" });
  /** The opening of a ping whose `pad` is still being sent, `bytes` long. */
  const padded = (bytes: number) => {
    const head = '{"jsonrpc":"2.0","id":1,"method":"ping","params":{"pad":"';
    return head + "x".repeat(bytes - head.length);
  };
  const padEnd = '"}}';

  function budgetOptions(
    shared: RemoteSharedState,
    extra: Partial<StreamableHttpOptions> = {},
  ): StreamableHttpOptions {
    return {
      baseUrl: "https://api.invalid",
      shared,
      http: keyOnlyHttp(),
      bodyBudgetBytes: 1_000,
      ...extra,
    };
  }

  async function expectBusy(res: Response) {
    expect(res.status).toBe(503);
    expect(res.headers.get("retry-after")).toBe(
      String(BODY_BUDGET_RETRY_AFTER_S),
    );
    expect(res.headers.get("cache-control")).toBe("no-store");
    expect(await res.json()).toMatchObject({
      jsonrpc: "2.0",
      id: null,
      error: { code: -32000 },
    });
  }

  it("refuses a declared body that would pass the budget, without reading it", async () => {
    const shared = createRemoteSharedState();
    const opts = budgetOptions(shared);
    const first = streamedBody();
    const pending = handleStreamableHttp(
      streamedPost(first.stream, { "Content-Length": "600" }),
      opts,
    );
    // Reserved as declared, before a byte has arrived.
    await until(() => shared.readingBodyBytes === 600);

    const second = streamedBody();
    await expectBusy(
      await handleStreamableHttp(
        streamedPost(second.stream, { "Content-Length": "600" }),
        opts,
      ),
    );

    first.send(ping);
    first.end();
    expect((await pending).status).toBe(200);
    expect(shared.readingBodyBytes).toBe(0);

    // Released, the budget takes the same body again.
    const third = streamedBody();
    third.send(ping);
    third.end();
    const res = await handleStreamableHttp(
      streamedPost(third.stream, { "Content-Length": "600" }),
      opts,
    );
    expect(res.status).toBe(200);
  });

  it("counts a chunked body as its bytes arrive", async () => {
    const shared = createRemoteSharedState();
    const opts = budgetOptions(shared);
    const first = streamedBody();
    const pending = handleStreamableHttp(streamedPost(first.stream), opts);
    first.send(padded(700));
    await until(() => shared.readingBodyBytes === 700);

    const second = streamedBody();
    second.send(padded(400));
    await expectBusy(
      await handleStreamableHttp(streamedPost(second.stream), opts),
    );
    expect(shared.readingBodyBytes).toBe(700);

    first.send(padEnd);
    first.end();
    expect((await pending).status).toBe(200);
    expect(shared.readingBodyBytes).toBe(0);
  });

  it("trips the default budget only past 256 MiB of bodies at once", async () => {
    expect(BODY_BUDGET_BYTES).toBe(256 * 1024 * 1024);
    const shared = createRemoteSharedState();
    const opts = budgetOptions(shared, { bodyBudgetBytes: undefined });
    // 17 bodies at the per-request cap fit; an 18th would not.
    const bodies = Array.from({ length: 17 }, () => streamedBody());
    const pending = bodies.map((b) =>
      handleStreamableHttp(
        streamedPost(b.stream, { "Content-Length": String(MAX_BODY_BYTES) }),
        opts,
      ),
    );
    await until(() => shared.readingBodyBytes === 17 * MAX_BODY_BYTES);
    await expectBusy(
      await handleStreamableHttp(
        streamedPost(streamedBody().stream, {
          "Content-Length": String(MAX_BODY_BYTES),
        }),
        opts,
      ),
    );
    for (const b of bodies) {
      b.send(ping);
      b.end();
    }
    for (const res of await Promise.all(pending)) expect(res.status).toBe(200);
    expect(shared.readingBodyBytes).toBe(0);
  });

  it("hands the reservation back when the caller hangs up mid-body", async () => {
    const shared = createRemoteSharedState();
    const http = keyOnlyHttp();
    const opts = budgetOptions(shared, { http });
    for (const headers of [{ "Content-Length": "600" }, {}]) {
      const body = streamedBody();
      const controller = new AbortController();
      const pending = handleStreamableHttp(
        streamedPost(body.stream, headers, controller.signal),
        opts,
      );
      body.send(padded(100));
      await until(() => (shared.readingBodyBytes ?? 0) > 0);
      controller.abort();
      await pending;
      expect(shared.readingBodyBytes).toBe(0);
    }
    expect(http.post).not.toHaveBeenCalled();
  });

  it("hands it back when the body fails mid-read, or passes the per-request cap", async () => {
    const shared = createRemoteSharedState();
    const opts = budgetOptions(shared, { maxBodyBytes: 500 });

    const failing = streamedBody();
    const failed = handleStreamableHttp(streamedPost(failing.stream), opts);
    failing.send(padded(100));
    await until(() => shared.readingBodyBytes === 100);
    failing.fail();
    const res = await failed;
    expect(res.status).toBe(400);
    expect(((await res.json()) as { error: { code: number } }).error.code).toBe(
      -32700,
    );
    expect(shared.readingBodyBytes).toBe(0);

    const large = streamedBody();
    const refused = handleStreamableHttp(streamedPost(large.stream), opts);
    large.send(padded(400));
    await until(() => shared.readingBodyBytes === 400);
    large.send("x".repeat(200));
    expect((await refused).status).toBe(413);
    expect(shared.readingBodyBytes).toBe(0);
  });

  it("leaves the per-request cap and normal traffic as they were", async () => {
    const shared = createRemoteSharedState();
    const opts: StreamableHttpOptions = {
      baseUrl: "https://api.invalid",
      shared,
      http: keyOnlyHttp(),
    };
    expect(MAX_BODY_BYTES).toBe(15 * 1024 * 1024);
    // Past the per-request cap is still 413, never 503.
    const over = await handleStreamableHttp(
      streamedPost(streamedBody().stream, {
        "Content-Length": String(MAX_BODY_BYTES + 1),
      }),
      opts,
    );
    expect(over.status).toBe(413);

    const list = {
      jsonrpc: "2.0",
      method: "tools/list",
      params: { pad: "x".repeat(100_000) },
    };
    const answers = await Promise.all(
      Array.from({ length: 20 }, (_, i) =>
        handleStreamableHttp(post({ ...list, id: i }), opts),
      ),
    );
    for (const res of answers) expect(res.status).toBe(200);
    expect(shared.readingBodyBytes).toBe(0);
  });

  it("counts from zero in a shared state built without the field, as 0.8.0 built it", async () => {
    const shared = createRemoteSharedState();
    delete shared.readingBodyBytes;
    const opts = budgetOptions(shared);
    const first = streamedBody();
    const pending = handleStreamableHttp(
      streamedPost(first.stream, { "Content-Length": "600" }),
      opts,
    );
    await until(() => shared.readingBodyBytes === 600);

    await expectBusy(
      await handleStreamableHttp(
        streamedPost(streamedBody().stream, { "Content-Length": "600" }),
        opts,
      ),
    );

    first.send(ping);
    first.end();
    expect((await pending).status).toBe(200);
    expect(shared.readingBodyBytes).toBe(0);
  });
});

describe("onRequest", () => {
  it("names each request of a POST, keyed or not, before a keyless call is refused", async () => {
    const server = await rust();
    const seen: unknown[] = [];
    const onRequest = (summary: unknown) => seen.push(summary);
    await handleStreamableHttp(
      post(
        {
          ...initialize,
          params: {
            ...initialize.params,
            clientInfo: { name: "claude-code", version: "2.1" },
          },
        },
        { Authorization: "" },
      ),
      options(server, { onRequest }),
    );
    const refused = await handleStreamableHttp(
      post(call("get_cve", { id: "CVE-2021-44228" }), { Authorization: "" }),
      options(server, { onRequest }),
    );
    expect(refused.status).toBe(200);
    await handleStreamableHttp(
      post([
        { jsonrpc: "2.0", id: 2, method: "tools/list" },
        { jsonrpc: "2.0", method: "notifications/initialized" },
        call("get_cve", { id: "CVE-2021-44228" }, 3),
      ]),
      options(server, { onRequest }),
    );
    expect(seen).toEqual([
      {
        keyed: false,
        messages: [{ method: "initialize", clientName: "claude-code" }],
      },
      { keyed: false, messages: [{ method: "tools/call", tool: "get_cve" }] },
      {
        keyed: true,
        messages: [
          { method: "tools/list" },
          { method: "tools/call", tool: "get_cve" },
        ],
      },
    ]);
    // Names only: no argument and no credential reaches the observer.
    expect(JSON.stringify(seen)).not.toContain("CVE-2021-44228");
    expect(JSON.stringify(seen)).not.toContain("secret_456");
  });

  it("is not told about a refused key, and its own failure never fails the request", async () => {
    const server = await rust();
    const onRequest = vi.fn(() => {
      throw new Error("telemetry down");
    });
    const refused = await handleStreamableHttp(
      post(initialize, { Authorization: "Bearer nope:nope" }),
      options(server, { onRequest }),
    );
    expect(refused.status).toBe(401);
    expect(onRequest).not.toHaveBeenCalled();
    const res = await handleStreamableHttp(
      post(initialize),
      options(server, { onRequest }),
    );
    expect(res.status).toBe(200);
    expect(onRequest).toHaveBeenCalledTimes(1);
  });

  it("bounds the names it passes on", async () => {
    const server = await rust();
    const seen: Array<{ messages: Array<{ tool?: string }> }> = [];
    await handleStreamableHttp(
      post(call("x".repeat(500), {})),
      options(server, { onRequest: (s) => seen.push(s) }),
    );
    expect(seen[0]?.messages[0]?.tool).toHaveLength(64);
  });
});
