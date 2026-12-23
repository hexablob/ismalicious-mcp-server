/**
 * The error envelope every tool returns with `isError: true`.
 *
 * v0.1 collapsed the HTTP status to a boolean, so the model could not tell an
 * expired key from an exhausted quota from an outage, and a 200 with a
 * non-JSON body came back as a successful `"null"`. Each case now has a code,
 * the status, a message, the quota block when a limit was hit, and a hint the
 * model can act on.
 */

import {
  HttpCancelledError,
  HttpNetworkError,
  HttpTimeoutError,
  type HttpResponse,
  type QuotaHeaders,
} from "./http.js";

export type ToolErrorCode =
  | "rate_limited"
  | "unauthorized"
  | "forbidden"
  | "not_found"
  | "bad_request"
  | "upstream_error"
  | "timeout"
  | "network_error"
  | "invalid_params";

export interface QuotaBlock {
  kind: "burst" | "monthly" | "daily" | "scans" | "issuance";
  used?: number;
  limit?: number;
  remaining?: number;
  plan?: string;
  /** Seconds to wait before retrying, when the API said so. */
  retry_after?: number | null;
  /** ISO timestamp of the reset, when it can be derived. */
  resets_at?: string | null;
}

/** One plan a quota refusal offers (`cta.options` of the 429). */
export interface UpgradeOption {
  plan: string;
  name?: string;
  requests_per_month?: number;
  scans_per_month?: number;
  price_monthly_eur?: number;
  url?: string;
}

/**
 * What the API offers after a quota refusal, read from the 429 body (`cta`,
 * `promoCode`, `upgradeRequired`, `billingIssue`). Additive since 0.6.1: the
 * hint used to send every caller to /pricing, which does not show Basic,
 * told a Pro or Enterprise caller to change plan, and a payer whose
 * subscription is on hold to buy one.
 */
export interface UpgradeBlock {
  /** `upgrade`, `contact` (quote form), `billing` (payment on hold), `signin`. */
  primary?: string;
  url?: string;
  /** The plans on offer, on a Free account's quota refusal. */
  options?: UpgradeOption[];
  promo_code?: string;
  upgrade_required?: boolean;
  billing_issue?: boolean;
}

export interface ToolErrorEnvelope {
  error: ToolErrorCode;
  status?: number;
  message: string;
  quota?: QuotaBlock;
  upgrade?: UpgradeBlock;
  hint?: string;
}

export interface ErrorContext {
  keyConfigured: boolean;
  /**
   * Served by the remote transport: the key arrives with each HTTP request,
   * not from the environment, so the hints name the header instead.
   */
  remote?: boolean;
  /** Only set for `get_cve`, whose 404 carries a route-specific hint. */
  notFoundHint?: string;
}

/** An existing account's key pair: behind a login, so it suits a returning user only. */
export const ACCOUNT_URL = "https://ismalicious.com/app/account";

/**
 * Where a developer with no account gets a free key. `/app/account` alone
 * sent every newcomer to a login form with no account to log into. The
 * `ref` tag files the signup under the channel that sent it (`ref:mcp-stdio`,
 * `ref:mcp-remote`) in the weekly « signups by referrer » table.
 */
export const SIGNUP_URL_STDIO =
  "https://ismalicious.com/auth/register?ref=mcp-stdio";
export const SIGNUP_URL_REMOTE =
  "https://ismalicious.com/auth/register?ref=mcp-remote";

/**
 * The one-request key of `POST /api/keys/instant` (the API docs' "no account
 * yet" path), for a remote client: `bootstrap_key` cannot be offered there,
 * since the key travels in a header the server cannot set for the client.
 */
export const INSTANT_KEY_COMMAND =
  'curl -d "email=you@example.com" https://ismalicious.com/api/keys/instant';

/** No key in the environment of the local server: how to get one, in order of speed. */
export const KEY_HINT = `Ask the user for their email address and call bootstrap_key with it: it mints a free key at once and unlocks every tool for this session. Or have them create a free account at ${SIGNUP_URL_STDIO} (existing account: ${ACCOUNT_URL}), set ISMALICIOUS_API_KEY and ISMALICIOUS_API_SECRET in the MCP client config, and restart the client.`;

/** The local server's key was refused: bootstrap_key is not offered then. */
const REFUSED_KEY_HINT = `Compare ISMALICIOUS_API_KEY and ISMALICIOUS_API_SECRET in the MCP client config with the pair shown at ${ACCOUNT_URL} (rotate it there if it leaked), then restart the client.`;

/**
 * No key, or a refused one, on the remote server. It names both ways to a
 * free key, because the human reading it may have no account, and the
 * Claude Code command, the one client whose config is a command line.
 */
export const REMOTE_KEY_HINT = `Send the key pair with every request as \`Authorization: Bearer <apiKey>:<apiSecret>\`. No key yet: create a free account at ${SIGNUP_URL_REMOTE}, or get a free pair in one request with \`${INSTANT_KEY_COMMAND}\` (the user's own address; it receives a link to claim the account). Existing account: ${ACCOUNT_URL}. Claude Code: \`claude mcp add --transport http ismalicious https://api.ismalicious.com/mcp --header "Authorization: Bearer <apiKey>:<apiSecret>"\`.`;

function bodyMessage(json: unknown, fallback: string): string {
  if (json && typeof json === "object") {
    const o = json as Record<string, unknown>;
    if (typeof o.message === "string" && o.message) return o.message;
    if (typeof o.error === "string" && o.error) return o.error;
    // `POST /bulk/check` refuses an over-limit or empty batch with only
    // `errors[]` (the plan-limit sentence): without this the agent got the
    // generic fallback and could not tell it should split the batch.
    if (Array.isArray(o.errors)) {
      const first = o.errors.find(
        (e): e is string => typeof e === "string" && e.length > 0,
      );
      if (first) return first;
    }
  }
  return fallback;
}

function bodyString(json: unknown, key: string): string | undefined {
  if (json && typeof json === "object") {
    const v = (json as Record<string, unknown>)[key];
    if (typeof v === "string") return v;
  }
  return undefined;
}

function bodyNumber(json: unknown, path: string[]): number | undefined {
  let cur: unknown = json;
  for (const key of path) {
    if (!cur || typeof cur !== "object") return undefined;
    cur = (cur as Record<string, unknown>)[key];
  }
  return typeof cur === "number" ? cur : undefined;
}

function bodyBoolean(json: unknown, key: string): boolean | undefined {
  if (json && typeof json === "object") {
    const v = (json as Record<string, unknown>)[key];
    if (typeof v === "boolean") return v;
  }
  return undefined;
}

/** The body's `resetsAt`, when it is a valid instant. */
function bodyResetsAt(json: unknown): string | undefined {
  const raw = bodyString(json, "resetsAt");
  if (!raw) return undefined;
  const at = new Date(raw);
  return Number.isNaN(at.getTime()) ? undefined : at.toISOString();
}

/** First instant of next month, UTC — when the monthly quota resets. */
export function nextMonthStart(now: Date): string {
  const y = now.getUTCFullYear();
  const m = now.getUTCMonth();
  return new Date(Date.UTC(y, m + 1, 1)).toISOString();
}

export function quotaFrom429(
  json: unknown,
  headers: QuotaHeaders,
  now: Date,
): QuotaBlock {
  const error = bodyString(json, "error") ?? "";
  if (error === "Scan quota exceeded") {
    return {
      kind: "scans",
      used: bodyNumber(json, ["usage"]),
      limit: bodyNumber(json, ["limit"]),
      plan: headers.plan,
      retry_after: null,
      resets_at: bodyResetsAt(json) ?? nextMonthStart(now),
    };
  }
  // The keyless monthly cap per IP answers with the burst's body and
  // headers, plus `X-RateLimit-Reason: monthly`: its Retry-After counts to
  // the 1st, not to the next minute.
  if (headers.reason === "monthly") {
    return {
      kind: "monthly",
      limit:
        headers.rateLimit?.limit ?? bodyNumber(json, ["rateLimit", "limit"]),
      remaining: 0,
      plan: headers.plan ?? "FREE",
      retry_after: null,
      resets_at: bodyResetsAt(json) ?? nextMonthStart(now),
    };
  }
  if (bodyNumber(json, ["usage", "current"]) !== undefined || headers.monthly) {
    const used =
      bodyNumber(json, ["usage", "current"]) ?? headers.monthly?.usage;
    const limit =
      bodyNumber(json, ["usage", "limit"]) ?? headers.monthly?.limit;
    return {
      kind: headers.daily ? "daily" : "monthly",
      used,
      limit,
      remaining:
        used !== undefined && limit !== undefined
          ? Math.max(0, limit - used)
          : undefined,
      plan: headers.plan,
      retry_after: null,
      resets_at: headers.daily
        ? null
        : (bodyResetsAt(json) ?? nextMonthStart(now)),
    };
  }
  const retry =
    bodyNumber(json, ["retryAfter"]) ?? headers.retryAfterSec ?? null;
  return {
    kind: "burst",
    limit: headers.rateLimit?.limit ?? bodyNumber(json, ["rateLimit", "limit"]),
    remaining:
      headers.rateLimit?.remaining ??
      bodyNumber(json, ["rateLimit", "remaining"]),
    plan: headers.plan ?? bodyString(json, "plan"),
    retry_after: retry,
    resets_at:
      headers.rateLimit?.resetMs !== undefined
        ? new Date(headers.rateLimit.resetMs).toISOString()
        : retry !== null
          ? new Date(now.getTime() + retry * 1000).toISOString()
          : null,
  };
}

/** The offer block of a 429 body, or undefined when it carries none. */
export function upgradeFrom429(json: unknown): UpgradeBlock | undefined {
  if (!json || typeof json !== "object") return undefined;
  const body = json as Record<string, unknown>;
  const cta =
    body.cta && typeof body.cta === "object"
      ? (body.cta as Record<string, unknown>)
      : undefined;
  const rawOptions: unknown = cta?.options;
  const options = Array.isArray(rawOptions)
    ? rawOptions.flatMap((raw: unknown): UpgradeOption[] => {
        if (!raw || typeof raw !== "object") return [];
        const o = raw as Record<string, unknown>;
        if (typeof o.plan !== "string") return [];
        return [
          {
            plan: o.plan,
            ...(typeof o.name === "string" ? { name: o.name } : {}),
            ...(typeof o.requestsPerMonth === "number"
              ? { requests_per_month: o.requestsPerMonth }
              : {}),
            ...(typeof o.scansPerMonth === "number"
              ? { scans_per_month: o.scansPerMonth }
              : {}),
            ...(typeof o.priceMonthlyEur === "number"
              ? { price_monthly_eur: o.priceMonthlyEur }
              : {}),
            ...(typeof o.url === "string" ? { url: o.url } : {}),
          },
        ];
      })
    : [];
  const block: UpgradeBlock = {
    ...(typeof cta?.primary === "string" ? { primary: cta.primary } : {}),
    ...(typeof cta?.url === "string" ? { url: cta.url } : {}),
    ...(options.length > 0 ? { options } : {}),
    ...(typeof body.promoCode === "string"
      ? { promo_code: body.promoCode }
      : {}),
    ...(typeof body.upgradeRequired === "boolean"
      ? { upgrade_required: body.upgradeRequired }
      : {}),
    ...(body.billingIssue === true ? { billing_issue: true } : {}),
  };
  return Object.keys(block).length > 0 ? block : undefined;
}

const ENTERPRISE_QUOTE_URL =
  "https://ismalicious.com/resources/contact?usage=enterprise&source=mcp";
function grouped(n: number): string {
  return n.toLocaleString("en-US");
}

/**
 * The next step of a quota refusal, one step above the caller's plan, as the
 * API's body says it: settle a payment on hold, request an Enterprise quote,
 * or buy one of the plans on offer. /pricing only when the body offers
 * nothing — it does not show Basic, which the Free wall sells.
 */
function quotaNextStep(
  upgrade: UpgradeBlock | undefined,
  kind: QuotaBlock["kind"],
): string {
  if (upgrade?.billing_issue || upgrade?.primary === "billing") {
    return `The paid subscription is on hold, so the Free allowance applies: settle the payment at ${upgrade.url ?? ACCOUNT_URL} to restore the plan.`;
  }
  if (upgrade?.primary === "contact" || upgrade?.upgrade_required === false) {
    return `For a higher allowance, request a quote: ${upgrade.url ?? ENTERPRISE_QUOTE_URL}.`;
  }
  if (upgrade?.options?.length) {
    const offers = upgrade.options
      .map((o) => {
        const volume =
          kind === "scans" && o.scans_per_month !== undefined
            ? `${grouped(o.scans_per_month)} scans/month`
            : o.requests_per_month !== undefined
              ? `${grouped(o.requests_per_month)} requests/month`
              : undefined;
        const price =
          o.price_monthly_eur !== undefined
            ? `€${o.price_monthly_eur}/month`
            : undefined;
        const detail = [volume, price].filter(Boolean).join(", ");
        return `${o.name ?? o.plan}${detail ? ` (${detail})` : ""}${o.url ? `: ${o.url}` : ""}`;
      })
      .join("; ");
    const promo = upgrade.promo_code
      ? ` Promo code ${upgrade.promo_code} is applied to a first payment.`
      : "";
    return `Plans on offer: ${offers}.${promo}`;
  }
  if (upgrade?.url) {
    return upgrade.primary === "signin"
      ? `Sign in or use a free API key: ${upgrade.url}.`
      : `Upgrade: ${upgrade.url}.`;
  }
  return "A higher allowance is a plan change: https://ismalicious.com/pricing.";
}

/**
 * Build the envelope for a response, or return `null` when the response is a
 * usable success (status < 400 and a JSON body).
 */
export function envelopeFromResponse(
  res: HttpResponse,
  ctx: ErrorContext,
  now: Date = new Date(),
): ToolErrorEnvelope | null {
  const { status, json } = res;
  if (status < 400) {
    if (res.invalidBody || json === null) {
      return {
        error: "upstream_error",
        status,
        message: "The API answered without a JSON body.",
        hint: "Retry once; if it persists the API is degraded.",
      };
    }
    return null;
  }
  if (status === 401) {
    return {
      error: "unauthorized",
      status,
      message: bodyMessage(json, "Authentication failed."),
      hint: ctx.keyConfigured
        ? "The configured key was refused: it may have been rotated or revoked. " +
          (ctx.remote ? REMOTE_KEY_HINT : REFUSED_KEY_HINT)
        : ctx.remote
          ? "No API key was sent. " + REMOTE_KEY_HINT
          : "No API key is configured. " + KEY_HINT,
    };
  }
  if (status === 403) {
    return {
      error: "forbidden",
      status,
      message: bodyMessage(
        json,
        "This plan does not include the requested surface.",
      ),
      hint: "Plan limits are at https://ismalicious.com/pricing.",
    };
  }
  if (status === 404) {
    return {
      error: "not_found",
      status,
      message: bodyMessage(json, "Not found."),
      ...(ctx.notFoundHint ? { hint: ctx.notFoundHint } : {}),
    };
  }
  if (status === 429) {
    const quota = quotaFrom429(json, res.headers, now);
    const wait =
      quota.retry_after != null
        ? `Wait ${quota.retry_after}s before retrying.`
        : quota.resets_at
          ? `The quota resets at ${quota.resets_at}; do not retry before then.`
          : "Do not retry in a loop.";
    const upgrade = upgradeFrom429(json);
    return {
      error: "rate_limited",
      status,
      message: bodyMessage(json, "Rate limit exceeded."),
      quota,
      ...(upgrade ? { upgrade } : {}),
      hint:
        quota.kind === "monthly" || quota.kind === "scans"
          ? `${wait} ${quotaNextStep(upgrade, quota.kind)}`
          : wait,
    };
  }
  if (status >= 400 && status < 500) {
    return {
      error: "bad_request",
      status,
      message: bodyMessage(json, "The API rejected the request."),
    };
  }
  return {
    error: "upstream_error",
    status,
    message: bodyMessage(json, `The API answered ${status}.`),
    hint: "Retry once after a short pause; a persistent 5xx is an outage on our side.",
  };
}

/**
 * `remote`: the call failed between our endpoint and the API, so the cause is
 * ours and its text is not the caller's to read: a socket error names an
 * internal host and port. The local hints (environment variables) would not
 * apply either.
 */
export function envelopeFromException(
  e: unknown,
  remote = false,
): ToolErrorEnvelope {
  if (e instanceof HttpTimeoutError) {
    return {
      error: "timeout",
      message: e.message,
      hint: remote
        ? "The API did not answer in time; the call may still have been billed. Wait before one retry: a repeated timeout is on our side."
        : "The API did not answer in time. Retry once; raise ISMALICIOUS_TIMEOUT_<TOOL>_MS (one tool) or ISMALICIOUS_TIMEOUT_MS (every tool) if your network is slow.",
    };
  }
  if (e instanceof HttpCancelledError) {
    return { error: "network_error", message: e.message };
  }
  if (remote) {
    return {
      error: "network_error",
      message: "The isMalicious API could not be reached.",
      hint: "Retry after a short pause; a persistent failure is an outage on our side.",
    };
  }
  if (e instanceof HttpNetworkError) {
    return {
      error: "network_error",
      message: e.message,
      hint: "Check connectivity and ISMALICIOUS_API_BASE (default https://ismalicious.com/api).",
    };
  }
  return {
    error: "network_error",
    message: e instanceof Error ? e.message : String(e),
  };
}

export function invalidParams(message: string): ToolErrorEnvelope {
  return { error: "invalid_params", message };
}
