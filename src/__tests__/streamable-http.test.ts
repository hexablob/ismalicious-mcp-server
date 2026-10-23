/**
 * Tests for the remote transport (`streamable-http.ts`) against a real local
 * server standing in for Rust: the status codes and headers MCP clients key
 * on, the credential forms, what a remote caller is never offered, the
 * headers each tool call carries, and the cache shared across requests.
 */
import { afterEach, describe, expect, it } from "vitest";
import {
  createRemoteSharedState,
  credentialFrom,
  handleStreamableHttp,
  KEY_CHECK_USER_AGENT,
  normalizeCredential,
  REMOTE_USER_AGENT,
  type StreamableHttpOptions,
} from "../streamable-http.js";
import { sendJson, startLocalServer, type LocalServer } from "./helpers.js";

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

  it("asks for a key before a tool call: 401, a plain body, WWW-Authenticate", async () => {
    const server = await rust();
    const res = await handleStreamableHttp(
      post(call("get_cve", { id: "CVE-2021-44228" }), { Authorization: "" }),
      options(server),
    );
    expect(res.status).toBe(401);
    expect(res.headers.get("www-authenticate")).toBe(
      'Bearer realm="ismalicious"',
    );
    const body = (await res.json()) as { error: string; message: string };
    expect(body.error).toBe("unauthorized");
    expect(body.message).toContain("Authorization: Bearer");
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
