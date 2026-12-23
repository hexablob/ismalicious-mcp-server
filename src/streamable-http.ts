/**
 * The remote transport: MCP Streamable HTTP (revisions 2025-03-26 and
 * 2025-06-18) on web-standard `Request` / `Response`, so any Node 18+ HTTP
 * framework can mount it. isMalicious serves it at
 * `https://api.ismalicious.com/mcp`.
 *
 * Stateless by design. Every POST carries one JSON-RPC message (or a
 * 2025-03-26 batch, run in order) and gets one `application/json` answer;
 * there is no session id, no SSE stream, and GET or DELETE answer 405, which
 * the spec allows. Nothing the server does needs a session: the tool list is
 * fixed and the caller's key arrives with every request. What a session would
 * have bought, the shared state gives back across requests: the result cache
 * (keyed on who asks, so safe across callers) and the keys the API accepted.
 *
 * Without a key, the endpoint still answers what a directory crawler asks
 * (`initialize`, `tools/list`, `ping`); anything that would reach the API needs
 * one, in the header the API already reads: `Authorization: Bearer
 * <apiKey>:<apiSecret>` (or its base64, `Basic`, `X-API-KEY`). A key that is
 * sent is checked once against `GET /gate/quota`, which bills nothing, and the
 * answer is kept a few minutes: a client that opens a session per tool call
 * (OpenSRE's gateway opens two) does not pay a check for each.
 */

import { REMOTE_KEY_HINT } from "./errors.js";
import { keyIdentity } from "./cache.js";
import {
  createKeepAliveAgents,
  createNodeTransport,
  defaultHttpClient,
  type HttpClient,
  type HttpTransport,
} from "./http.js";
import {
  createServer,
  createSharedDispatchState,
  type JsonRpcRequest,
  type JsonRpcResponse,
  type SharedDispatchState,
  SUPPORTED_PROTOCOL_VERSIONS,
} from "./server.js";
import { SERVER_VERSION } from "./version.js";

/**
 * Above `/mail/scan`'s own limit (14 MiB), so `scan_email` keeps its 10 Mi
 * characters. The host must let a body this size reach the handler: the website's
 * proxy keeps only the first 10 MiB, which is why `/api/mcp` is outside its
 * matcher.
 */
export const MAX_BODY_BYTES = 15 * 1024 * 1024;
/** Messages in one 2025-03-26 batch. */
export const MAX_BATCH = 10;
/**
 * Bodies a caller without a key may send. What it may ask (a listing, a
 * ping) fits in a few hundred bytes; reading and parsing 15 MiB for it would
 * stall the process that also serves the website, on a host with no per-IP
 * limit.
 */
export const ANONYMOUS_MAX_BODY_BYTES = 64 * 1024;
/**
 * Bytes of request bodies being read at once, across every request the
 * process serves. The per-request cap bounds one body; without this, an
 * accepted key could hold any number of 15 MiB bodies in the memory of the
 * process that also serves the website, on calls (`ping`, `tools/list`) that
 * never reach the API and so are never rate limited.
 */
export const BODY_BUDGET_BYTES = 256 * 1024 * 1024;
/** Seconds a request refused for the body budget is told to wait. */
export const BODY_BUDGET_RETRY_AFTER_S = 5;
/** One process serves every caller from this cache; ~1 000 projections. */
export const SHARED_CACHE_ENTRIES = 1_000;
/** Product token the API counts as MCP, plus the transport. */
export const REMOTE_USER_AGENT = `ismalicious-mcp/${SERVER_VERSION} (streamable-http)`;
/**
 * Its own token, as the pre-warm has: the API counts every request carrying the
 * MCP User-Agent in `mcp_tool_*`, and a key check is not a tool call.
 */
export const KEY_CHECK_USER_AGENT = `ismalicious-mcp-keycheck/${SERVER_VERSION}`;
/** How long a key the API accepted is taken as valid without asking again. */
export const KEY_CHECK_TTL_MS = 5 * 60_000;
/**
 * Tool deadlines a remote caller gets, under the edge's own read timeout.
 * A call the client has stopped waiting for is still billed, so none may
 * outlive the request carrying it.
 */
export const REMOTE_TOOL_TIMEOUTS_MS: Readonly<Record<string, number>> = {
  check_indicators: 50_000,
  // A lockfile is parsed and matched in the request; under the edge's read
  // timeout like check_indicators.
  watch_dependencies: 45_000,
  watch_domain: 30_000,
};

/**
 * Sockets to the API from one process serving every caller. The stdio
 * default (16) bounds one agent's fan-out; here it would queue the 17th
 * concurrent tool call of the whole endpoint, and a queued call spends its
 * own deadline waiting.
 */
export const REMOTE_MAX_SOCKETS = 128;

/** Methods answered without a key: nothing in them reaches the API. */
const ANONYMOUS_METHODS = new Set([
  "initialize",
  "ping",
  "tools/list",
  "resources/list",
  "resources/templates/list",
]);

/** A key pair is two short tokens; anything longer is not one. */
const MAX_CREDENTIAL_CHARS = 1_024;
const MAX_CHECKED_KEYS = 10_000;
const KEY_CHECK_PATH = "/gate/quota";
const KEY_CHECK_TIMEOUT_MS = 5_000;

export interface StreamableHttpOptions {
  /** API base the tool calls go to, e.g. `https://api.ismalicious.com`. */
  baseUrl: string;
  /**
   * Browser origins allowed to call. A request whose `Origin` is anything
   * else gets 403 (the spec's DNS-rebinding rule); one without `Origin` is a
   * server-side client and passes.
   */
  allowedOrigins?: readonly string[];
  /**
   * Request headers copied onto every API call, by name. Only headers the
   * edge sets itself belong here (`x-real-ip`): one the caller can write,
   * such as the first `x-forwarded-for` entry, would let it pick the address
   * the API reads.
   */
  forwardHeaders?: readonly string[];
  maxBodyBytes?: number;
  /**
   * `BODY_BUDGET_BYTES` by default. Counted in the shared state, so requests
   * given different values still share one counter.
   */
  bodyBudgetBytes?: number;
  maxBatch?: number;
  /** Defaults to one module-level state for the process. */
  shared?: RemoteSharedState;
  /** Client for every API call (tests); replaces the default clients. */
  http?: HttpClient;
  /**
   * Base of the tools only the website serves (`surface: "web"`:
   * `check_package`, whose `/check/package` is a website route the API does not
   * have). Defaults to `baseUrl`, which on ismalicious.com is an address
   * without that route: the website passes its own.
   */
  webBaseUrl?: string;
  /** Client for the web-surface tools (tests); defaults to `http`. */
  webHttp?: HttpClient;
  /** Win over `REMOTE_TOOL_TIMEOUTS_MS` and each tool's default. */
  toolTimeoutsMs?: Readonly<Record<string, number>>;
  /**
   * Tool permissions for this request. Both discovery and execution are
   * restricted; an empty list permits none. Omitted keeps the remote set.
   */
  allowedTools?: readonly string[];
  /** Instructions captured by clients registering a narrower tool profile. */
  serverInstructions?: string;
  /**
   * Told what each parsed request asked for, once per POST whose body is
   * valid JSON-RPC, before any refusal of a tool call without a key (so the
   * host can count the attempt). For usage measurement: it receives names
   * only, never arguments or the credential. Called synchronously; whatever
   * it throws is swallowed, and anything slow belongs in a deferred task.
   */
  onRequest?: (summary: RemoteRequestSummary) => void;
  now?: () => Date;
}

/** One JSON-RPC request of a POST, as `onRequest` sees it. */
export interface RemoteMessageSummary {
  /** The JSON-RPC method, at most 64 characters. */
  method: string;
  /** `tools/call` only: `params.name` as sent, at most 64 characters. */
  tool?: string;
  /** `initialize` only: `params.clientInfo.name`, at most 64 characters. */
  clientName?: string;
}

/** What one POST asked for: its requests (notifications left out). */
export interface RemoteRequestSummary {
  /** A key pair was sent and the API did not refuse it. */
  keyed: boolean;
  messages: RemoteMessageSummary[];
}

/**
 * Dispatch state, plus the keys the API accepted (identity → valid until, ms)
 * and the bytes the bodies being read have reserved from the body budget.
 */
export interface RemoteSharedState extends SharedDispatchState {
  checkedKeys: Map<string, number>;
  /**
   * Optional so a state built without it (0.8.0 had no body budget) still
   * fits; absent reads as 0.
   */
  readingBodyBytes?: number;
}

export function createRemoteSharedState(
  maxEntries: number = SHARED_CACHE_ENTRIES,
): RemoteSharedState {
  return {
    ...createSharedDispatchState(maxEntries),
    checkedKeys: new Map(),
    readingBodyBytes: 0,
  };
}

const DEFAULT_SHARED = createRemoteSharedState();

let remoteTransport: HttpTransport | undefined;

/** Built on first use, so importing the module opens no pool. */
function sharedTransport(): HttpTransport {
  remoteTransport ??= createNodeTransport({
    agents: createKeepAliveAgents(undefined, undefined, REMOTE_MAX_SOCKETS),
  });
  return remoteTransport;
}

type JsonRpcId = string | number | null;

function json(
  status: number,
  body: unknown,
  headers: Record<string, string> = {},
): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      "Content-Type": "application/json",
      "Cache-Control": "no-store",
      ...headers,
    },
  });
}

/** A transport-level refusal: a JSON-RPC error without an id. */
function refusal(
  status: number,
  code: number,
  message: string,
  headers: Record<string, string> = {},
): Response {
  return json(
    status,
    { jsonrpc: "2.0", id: null, error: { code, message } },
    headers,
  );
}

/**
 * The repo's error shape, not a JSON-RPC error. The MCP Python SDK turns a
 * JSON-RPC body into an `MCPError` and drops the status, and a client built
 * on it (OpenSRE) then shows the exception's type name instead of its own
 * "check your token" advice, which it gives on a bare 401.
 */
function unauthorized(message: string, tokenSent: boolean): Response {
  return json(
    401,
    { error: "unauthorized", message: `${message} ${REMOTE_KEY_HINT}` },
    {
      "WWW-Authenticate": tokenSent
        ? 'Bearer realm="ismalicious", error="invalid_token"'
        : 'Bearer realm="ismalicious"',
    },
  );
}

const STRICT_UTF8 = new TextDecoder("utf-8", { fatal: true });

/** `apiKey:apiSecret` from one candidate, as the API parses it. */
function parsePair(candidate: string): string | null {
  const value = candidate.trim();
  if (value.length === 0 || value.length > MAX_CREDENTIAL_CHARS) return null;
  if (/^[A-Za-z0-9+/]+={0,2}$/.test(value)) {
    try {
      const decoded = STRICT_UTF8.decode(Buffer.from(value, "base64"));
      const colon = decoded.indexOf(":");
      if (colon > 0 && colon < decoded.length - 1) return decoded;
    } catch {
      // Not UTF-8: the API falls through to the raw form too.
    }
  }
  const colon = value.indexOf(":");
  return colon > 0 && colon < value.length - 1 ? value : null;
}

/**
 * The `X-API-KEY` value (base64 of `apiKey:apiSecret`) for a credential
 * given raw or already encoded, or `null` when it is neither. One canonical
 * form matters beyond the API: the shared cache keys on it, so the two
 * spellings of one key must land on the same entries.
 */
export function normalizeCredential(raw: string): string | null {
  const pair = parsePair(raw);
  return pair === null ? null : Buffer.from(pair, "utf8").toString("base64");
}

/**
 * The caller's credential, in the API's order: a
 * non-empty `X-API-KEY`, then `Authorization: Bearer`, or `Basic` whose token
 * is the credential. For these forms the API parses the value exactly as
 * `normalizeCredential` does, so the canonical value it forwards names the
 * same key. The legacy Basic form whose password carries the credential
 * (TAXII clients) is not read here. `undefined` when nothing was sent, `null`
 * when something was and is not a key pair.
 */
export function credentialFrom(headers: Headers): string | null | undefined {
  const apiKey = headers.get("x-api-key")?.trim();
  if (apiKey) return normalizeCredential(apiKey);
  const authorization = headers.get("authorization")?.trim();
  if (!authorization) return undefined;
  const match = /^(?:bearer|basic) +(.+)$/i.exec(authorization);
  return match ? normalizeCredential(match[1]) : null;
}

function originAllowed(
  origin: string | null,
  allowed: readonly string[],
): boolean {
  if (origin === null) return true;
  return allowed.includes(origin);
}

/** One request's share of the body budget, held in the shared state. */
interface BodyReservation {
  /** Hold `total` bytes in all, or `false` if the process would pass the budget. */
  holdUpTo(total: number): boolean;
  /** Hand back everything held. */
  release(): void;
}

function reserveBody(
  shared: RemoteSharedState,
  budget: number,
): BodyReservation {
  let held = 0;
  return {
    holdUpTo(total) {
      if (total <= held) return true;
      const reading = shared.readingBodyBytes ?? 0;
      if (reading + (total - held) > budget) return false;
      shared.readingBodyBytes = reading + (total - held);
      held = total;
      return true;
    },
    release() {
      shared.readingBodyBytes = (shared.readingBodyBytes ?? 0) - held;
      held = 0;
    },
  };
}

type BodyRead =
  | { kind: "read"; text: string }
  | { kind: "too-large" }
  | { kind: "over-budget" };

const HUNG_UP = "The caller hung up while sending the body.";

/**
 * The body, unless it passes the cap or the budget. Reads the stream itself
 * rather than trusting `Content-Length`, which a chunked request does not
 * send. A declared length is reserved before the first byte is read, and
 * bytes beyond it (all of a chunked body) as they arrive, before they are
 * kept; the caller releases the reservation. Throws when the stream fails or
 * the caller hangs up.
 */
async function readBody(
  request: Request,
  max: number,
  reservation: BodyReservation,
): Promise<BodyRead> {
  const declared = Number(request.headers.get("content-length"));
  if (Number.isFinite(declared) && declared > max) return { kind: "too-large" };
  if (!request.body) return { kind: "read", text: "" };
  // Refused before the stream is touched, as the declared cap above is: on
  // Node, cancelling it closes the connection before the answer goes out.
  if (declared > 0 && !reservation.holdUpTo(declared)) {
    return { kind: "over-budget" };
  }
  const signal = request.signal;
  const reader = request.body.getReader();
  const stop = () => reader.cancel().catch(() => undefined);
  // A hang-up does not end the body stream by itself: cancelling it ends the
  // pending read, which the check after each read reports as the hang-up.
  const onAbort = () => void stop();
  signal?.addEventListener("abort", onAbort, { once: true });
  try {
    if (signal?.aborted) {
      await stop();
      throw new Error(HUNG_UP);
    }
    const chunks: Uint8Array[] = [];
    let size = 0;
    for (;;) {
      const { done, value } = await reader.read();
      if (signal?.aborted) throw new Error(HUNG_UP);
      if (done) break;
      size += value.byteLength;
      if (size > max) {
        await stop();
        return { kind: "too-large" };
      }
      if (!reservation.holdUpTo(size)) {
        await stop();
        return { kind: "over-budget" };
      }
      chunks.push(value);
    }
    return { kind: "read", text: Buffer.concat(chunks).toString("utf8") };
  } finally {
    signal?.removeEventListener("abort", onAbort);
  }
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function validId(value: unknown): value is string | number {
  return typeof value === "string" || typeof value === "number";
}

type Message =
  | { kind: "request"; request: JsonRpcRequest & { id: string | number } }
  | { kind: "notification"; request: JsonRpcRequest }
  | { kind: "ignored" }
  | { kind: "invalid"; id: JsonRpcId };

/**
 * One element of the body, sorted into what dispatch can take. Only a
 * message with a string or number id is a request: MCP forbids a null id,
 * and a `tools/call` without one would be a notification that runs a billed
 * tool and must not be answered. Without an id, only `notifications/*` are
 * dispatched; anything else is dropped unanswered, as JSON-RPC says of a
 * notification.
 */
function classify(value: unknown): Message {
  if (!isRecord(value) || value.jsonrpc !== "2.0") {
    return {
      kind: "invalid",
      id: isRecord(value) && validId(value.id) ? value.id : null,
    };
  }
  if (typeof value.method === "string") {
    if (validId(value.id)) {
      return {
        kind: "request",
        request: value as unknown as JsonRpcRequest & { id: string | number },
      };
    }
    if ("id" in value && value.id !== undefined) {
      return { kind: "invalid", id: null };
    }
    return value.method.startsWith("notifications/")
      ? { kind: "notification", request: value as unknown as JsonRpcRequest }
      : { kind: "ignored" };
  }
  // A client's answer to a server request. This server sends none.
  if ("result" in value || "error" in value) return { kind: "ignored" };
  return { kind: "invalid", id: validId(value.id) ? value.id : null };
}

const SUMMARY_MAX_CHARS = 64;

function bounded(value: unknown): string | undefined {
  return typeof value === "string" && value.length > 0
    ? value.slice(0, SUMMARY_MAX_CHARS)
    : undefined;
}

/** The requests of a POST by name, for `onRequest`. */
function summarize(messages: readonly Message[]): RemoteMessageSummary[] {
  const out: RemoteMessageSummary[] = [];
  for (const m of messages) {
    if (m.kind !== "request") continue;
    const { method, params } = m.request;
    const summary: RemoteMessageSummary = {
      method: method.slice(0, SUMMARY_MAX_CHARS),
    };
    if (isRecord(params)) {
      if (method === "tools/call") {
        const tool = bounded(params.name);
        if (tool) summary.tool = tool;
      } else if (method === "initialize" && isRecord(params.clientInfo)) {
        const clientName = bounded(params.clientInfo.name);
        if (clientName) summary.clientName = clientName;
      }
    }
    out.push(summary);
  }
  return out;
}

function isInitialize(messages: readonly Message[]): boolean {
  return messages.some(
    (m) => m.kind === "request" && m.request.method === "initialize",
  );
}

/** A request that could reach the API (notifications never do). */
/**
 * Methods refused with a 401 without a key. A `tools/call` is not one of
 * them: the server answers it with a tool result saying how to get a key
 * (`createServer`, remote mode), without calling the API. An HTTP 401 there
 * made OAuth-capable clients (Claude Code, VS Code, Cursor, the MCP SDKs)
 * try an OAuth discovery this endpoint does not serve to them, and show its
 * failure ("HTTP 503 trying to load OAuth metadata") in place of the hint.
 */
function needsKey(messages: readonly Message[]): boolean {
  return messages.some(
    (m) =>
      m.kind === "request" &&
      m.request.method !== "tools/call" &&
      !ANONYMOUS_METHODS.has(m.request.method),
  );
}

/**
 * Whether the API refuses the key (401), from the shared state when it said yes
 * recently. An outage or a timeout is not the caller's fault and does not
 * fail the request: the tool calls report it.
 */
async function keyRefused(
  client: HttpClient,
  credential: string,
  checked: Map<string, number>,
  nowMs: number,
): Promise<boolean> {
  const identity = keyIdentity(credential);
  const validUntil = checked.get(identity);
  if (validUntil !== undefined && validUntil > nowMs) return false;
  try {
    const res = await client.get(KEY_CHECK_PATH, {
      timeoutMs: KEY_CHECK_TIMEOUT_MS,
    });
    if (res.status === 401) {
      checked.delete(identity);
      return true;
    }
    // Any other answer below 500 came after the API authenticated the key (a
    // 429 or a 403 is about the plan or the burst, not the key), so it is
    // remembered too: re-checking would only add to that burst counter.
    if (res.status < 500) {
      checked.delete(identity);
      checked.set(identity, nowMs + KEY_CHECK_TTL_MS);
      while (checked.size > MAX_CHECKED_KEYS) {
        const oldest = checked.keys().next().value;
        if (oldest === undefined) break;
        checked.delete(oldest);
      }
    }
    return false;
  } catch {
    return false;
  }
}

function copiedHeaders(
  headers: Headers,
  names: readonly string[],
): Record<string, string> {
  const out: Record<string, string> = {};
  for (const name of names) {
    const value = headers.get(name);
    if (value !== null) out[name] = value;
  }
  return out;
}

/** Serve one Streamable HTTP request. Never throws. */
export async function handleStreamableHttp(
  request: Request,
  options: StreamableHttpOptions,
): Promise<Response> {
  if (request.method !== "POST") {
    return refusal(
      405,
      -32000,
      "Method not allowed: this endpoint takes POST.",
      { Allow: "POST" },
    );
  }
  if (
    !originAllowed(request.headers.get("origin"), options.allowedOrigins ?? [])
  ) {
    return refusal(403, -32000, "Origin not allowed.");
  }

  const credential = credentialFrom(request.headers);
  if (credential === null) {
    return unauthorized("The credential is not an isMalicious key pair.", true);
  }

  const contentType = request.headers.get("content-type");
  if (contentType !== null && !/^application\/json\b/i.test(contentType)) {
    return refusal(415, -32000, "Content-Type must be application/json.");
  }

  const shared = options.shared ?? DEFAULT_SHARED;
  const now = options.now ?? (() => new Date());
  const extraHeaders = copiedHeaders(
    request.headers,
    options.forwardHeaders ?? [],
  );
  const client = (userAgent: string, baseUrl = options.baseUrl) =>
    options.http ??
    defaultHttpClient({
      baseUrl,
      apiKeyHeader: credential ?? null,
      extraHeaders,
      userAgent,
      transport: sharedTransport(),
    });

  // Before the body: a refused key is not worth reading 15 MiB for.
  if (
    credential !== undefined &&
    (await keyRefused(
      client(KEY_CHECK_USER_AGENT),
      credential,
      shared.checkedKeys,
      now().getTime(),
    ))
  ) {
    return unauthorized("The API key was refused.", true);
  }

  const maxBody =
    credential === undefined
      ? Math.min(
          ANONYMOUS_MAX_BODY_BYTES,
          options.maxBodyBytes ?? MAX_BODY_BYTES,
        )
      : (options.maxBodyBytes ?? MAX_BODY_BYTES);
  const reservation = reserveBody(
    shared,
    options.bodyBudgetBytes ?? BODY_BUDGET_BYTES,
  );
  let read: BodyRead;
  try {
    read = await readBody(request, maxBody, reservation);
  } catch {
    return refusal(400, -32700, "Parse error: the body could not be read.");
  } finally {
    // Read, refused, failed or abandoned: nothing of it is being read now.
    reservation.release();
  }
  if (read.kind === "over-budget") {
    return refusal(
      503,
      -32000,
      "Server busy: too many request bodies are being read. Retry in a few seconds.",
      { "Retry-After": String(BODY_BUDGET_RETRY_AFTER_S) },
    );
  }
  if (read.kind === "too-large") {
    return credential === undefined
      ? unauthorized("An API key is required to send a body this large.", false)
      : refusal(413, -32000, "Request body too large.");
  }

  let body: unknown;
  try {
    body = JSON.parse(read.text);
  } catch {
    return refusal(400, -32700, "Parse error: the body is not JSON.");
  }

  const batch = Array.isArray(body);
  const items: unknown[] = batch ? (body as unknown[]) : [body];
  if (items.length === 0) {
    return refusal(400, -32600, "Invalid Request: empty batch.");
  }
  if (items.length > (options.maxBatch ?? MAX_BATCH)) {
    return refusal(400, -32600, "Invalid Request: batch too large.");
  }
  const messages = items.map(classify);

  const version = request.headers.get("mcp-protocol-version");
  if (
    version !== null &&
    !isInitialize(messages) &&
    !SUPPORTED_PROTOCOL_VERSIONS.includes(version)
  ) {
    return refusal(
      400,
      -32000,
      `Unsupported MCP-Protocol-Version: ${version.slice(0, 32)}.`,
    );
  }

  if (options.onRequest) {
    try {
      options.onRequest({
        keyed: credential !== undefined,
        messages: summarize(messages),
      });
    } catch {
      // Measurement never fails a request.
    }
  }

  if (credential === undefined && needsKey(messages)) {
    return unauthorized("An API key is required for this method.", false);
  }

  const server = createServer({
    baseUrl: options.baseUrl,
    apiKeyHeader: credential ?? null,
    http: client(REMOTE_USER_AGENT),
    ...(options.webHttp || options.webBaseUrl
      ? {
          webHttp:
            options.webHttp ??
            client(REMOTE_USER_AGENT, options.webBaseUrl ?? options.baseUrl),
        }
      : {}),
    remote: true,
    shared,
    prewarm: false,
    toolTimeoutsMs: { ...REMOTE_TOOL_TIMEOUTS_MS, ...options.toolTimeoutsMs },
    allowedTools: options.allowedTools,
    serverInstructions: options.serverInstructions,
    now,
  });

  // A client that hangs up has given up on every call in this request. A
  // `notifications/cancelled` sent in a later POST reaches another instance
  // and cancels nothing; request ids repeat across sessions, so no global map
  // could route it safely.
  let current: string | number | undefined;
  let aborted = false;
  const onAbort = () => {
    aborted = true;
    if (current === undefined) return;
    void server.handle({
      jsonrpc: "2.0",
      method: "notifications/cancelled",
      params: { requestId: current },
    });
  };
  request.signal?.addEventListener("abort", onAbort, { once: true });
  // `abort` never fires for a signal already aborted. The body read refuses a
  // caller who hung up before or while it ran; this catches any later one.
  if (request.signal?.aborted) aborted = true;

  try {
    // In order, one at a time: a batch must not hold ten sockets and ten
    // deadlines at once, and nothing past a hang-up is started. One tool call
    // per batch: in sequence, ten of them could outlast the edge's read
    // timeout, and the caller would lose answers already billed.
    const responses: JsonRpcResponse[] = [];
    let toolCalls = 0;
    for (const m of messages) {
      if (aborted) break;
      if (m.kind === "request" && m.request.method === "tools/call") {
        toolCalls += 1;
        if (toolCalls > 1) {
          responses.push({
            jsonrpc: "2.0",
            id: m.request.id,
            error: {
              code: -32600,
              message:
                "Invalid Request: one tools/call per batch; send this one in its own request.",
            },
          });
          continue;
        }
      }
      const answer = await answerOne(server, m, (id) => {
        current = id;
      });
      if (answer) responses.push(answer);
    }
    if (responses.length === 0) {
      return new Response(null, { status: 202 });
    }
    return json(200, batch ? responses : responses[0]);
  } finally {
    request.signal?.removeEventListener("abort", onAbort);
  }
}

async function answerOne(
  server: ReturnType<typeof createServer>,
  m: Message,
  track: (id: string | number | undefined) => void,
): Promise<JsonRpcResponse | null> {
  if (m.kind === "ignored") return null;
  if (m.kind === "invalid") {
    return {
      jsonrpc: "2.0",
      id: m.id,
      error: { code: -32600, message: "Invalid Request" },
    };
  }
  if (m.kind === "notification") {
    await server.handle(m.request).catch(() => null);
    return null;
  }
  const id = m.request.id;
  track(id);
  try {
    return await server.handle(m.request);
  } catch {
    return {
      jsonrpc: "2.0",
      id,
      error: { code: -32603, message: "Internal error" },
    };
  } finally {
    track(undefined);
  }
}
