/**
 * Environment → server configuration, kept apart from `index.ts` (which
 * starts the server on import) so each rule can be tested.
 *
 *   ISMALICIOUS_API_BASE              — keyed tools; default https://ismalicious.com/api
 *   ISMALICIOUS_WEB_BASE              — tools only the website serves (bootstrap_key, check_package)
 *   (derived)                         — keyed tools the website serves to a session only
 *                                       (list_alerts, ack_alert): the API host
 *   ISMALICIOUS_TIMEOUT_MS            — replaces every tool's timeout
 *   ISMALICIOUS_TIMEOUT_<TOOL>_MS     — one tool's timeout, e.g. ISMALICIOUS_TIMEOUT_CHECK_INDICATOR_MS; wins
 *   ISMALICIOUS_CACHE_TTL_S           — 0 turns the result cache off; N caps every TTL at N seconds
 *   ISMALICIOUS_PREWARM               — 0 skips the connection warm-up after initialize
 */

import { ACCOUNT_URL, SIGNUP_URL_STDIO } from "./errors.js";
import type { CacheConfig } from "./server.js";

export type Env = Readonly<Record<string, string | undefined>>;
export type Log = (message: string) => void;

export const DEFAULT_API_BASE = "https://ismalicious.com/api";
export const DEFAULT_WEB_BASE = "https://ismalicious.com/api";
/** The API host: serves every keyed route, but not `/keys/instant`. */
export const API_HOST = "api.ismalicious.com";

function nonEmpty(value: string | undefined): string | undefined {
  const v = value?.trim();
  return v ? v : undefined;
}

function isApiHost(base: string): boolean {
  try {
    return new URL(base).hostname.toLowerCase() === API_HOST;
  } catch {
    return false;
  }
}

/** The API host as a base: its routes sit at the root, with no `/api`. */
export const DEFAULT_KEYED_BASE = `https://${API_HOST}`;

function sameBase(a: string, b: string): boolean {
  return (
    a.replace(/\/+$/, "").toLowerCase() === b.replace(/\/+$/, "").toLowerCase()
  );
}

/**
 * Three bases, because no single host serves every tool the same way:
 *
 * - `/keys/instant` is a website route, so bootstrap_key 404s on the API
 *   host (`webBase`).
 * - `/alerts` and `/alerts/{id}` exist on both, but the website serves them to
 *   a browser session only: through the default base, list_alerts and
 *   ack_alert got a 401 for a key that every other tool used fine. On the
 *   default base they go to the API host, which takes the key (`keyedBase`).
 *
 * A deployment that set ISMALICIOUS_API_BASE to anything else (the API host,
 * a self-hosted copy, a test stub) keeps sending those tools there, as
 * before.
 */
export function resolveBases(env: Env): {
  apiBase: string;
  webBase: string;
  keyedBase: string;
} {
  const apiBase = nonEmpty(env.ISMALICIOUS_API_BASE) ?? DEFAULT_API_BASE;
  const webBase =
    nonEmpty(env.ISMALICIOUS_WEB_BASE) ??
    (isApiHost(apiBase) ? DEFAULT_WEB_BASE : apiBase);
  const keyedBase = sameBase(apiBase, DEFAULT_API_BASE)
    ? DEFAULT_KEYED_BASE
    : apiBase;
  return { apiBase, webBase, keyedBase };
}

function positiveMs(name: string, raw: string, log: Log): number | undefined {
  const n = Number(raw);
  if (!Number.isFinite(n) || n <= 0) {
    log(`ignoring ${name}=${raw} (not a positive number)`);
    return undefined;
  }
  return n;
}

export function resolveTimeoutOverride(env: Env, log: Log): number | undefined {
  const raw = nonEmpty(env.ISMALICIOUS_TIMEOUT_MS);
  return raw ? positiveMs("ISMALICIOUS_TIMEOUT_MS", raw, log) : undefined;
}

export function toolTimeoutVariable(tool: string): string {
  return `ISMALICIOUS_TIMEOUT_${tool.toUpperCase()}_MS`;
}

/**
 * One tool's deadline without touching the others: failing check_indicator
 * fast at 3 s must not cut the 60 s check_indicators batch.
 */
export function resolveToolTimeouts(
  env: Env,
  tools: readonly string[],
  log: Log,
): Record<string, number> {
  const out: Record<string, number> = {};
  for (const tool of tools) {
    const name = toolTimeoutVariable(tool);
    const raw = nonEmpty(env[name]);
    if (!raw) continue;
    const ms = positiveMs(name, raw, log);
    if (ms !== undefined) out[tool] = ms;
  }
  return out;
}

export function resolveCache(env: Env, log: Log): false | CacheConfig {
  const raw = nonEmpty(env.ISMALICIOUS_CACHE_TTL_S);
  if (!raw) return {};
  const n = Number(raw);
  if (!Number.isFinite(n) || n < 0) {
    log(`ignoring ISMALICIOUS_CACHE_TTL_S=${raw} (not a number of seconds)`);
    return {};
  }
  return n === 0 ? false : { maxTtlSec: n };
}

export function resolvePrewarm(env: Env): boolean {
  const raw = nonEmpty(env.ISMALICIOUS_PREWARM);
  return !(raw && /^(0|false|off|no)$/i.test(raw));
}

/**
 * A value copied from a config snippet and never replaced: `YOUR_API_KEY`
 * (ismalicious.com/mcp), `your-api-key` (README), `<apiKey>`, `xxx`. Read as
 * no key, so the server starts in bootstrap mode and the agent can mint one,
 * instead of listing every tool and failing each call on a refused key.
 */
const PLACEHOLDER =
  /^(?:<\s*)?(?:your[-_ ]?)?api[-_ ]?(?:key|secret)(?:\s*>)?$|^x{3,}$|^changeme$|^\.\.\.$/i;

export function isPlaceholderCredential(value: string): boolean {
  return PLACEHOLDER.test(value.trim());
}

/**
 * The `X-API-KEY` value (base64 of `key:secret`) from the environment, or
 * null to start in bootstrap mode: a variable missing, empty or still the
 * snippet's placeholder.
 */
export function resolveApiKeyHeader(env: Env, log: Log): string | null {
  const key = nonEmpty(env.ISMALICIOUS_API_KEY);
  const secret = nonEmpty(env.ISMALICIOUS_API_SECRET);
  const how =
    "Ask your agent to call bootstrap_key with your email for a free key, " +
    `or sign up at ${SIGNUP_URL_STDIO} and copy the pair from ${ACCOUNT_URL}.`;
  if (!key || !secret) {
    log(
      "no ISMALICIOUS_API_KEY / ISMALICIOUS_API_SECRET; starting in bootstrap mode: " +
        "only the tools that need no key, bootstrap_key among them, are listed until a key is set. " +
        how,
    );
    return null;
  }
  if (isPlaceholderCredential(key) || isPlaceholderCredential(secret)) {
    log(
      "ISMALICIOUS_API_KEY / ISMALICIOUS_API_SECRET still hold the placeholder of the config snippet; " +
        "starting in bootstrap mode as if no key were set. " +
        how,
    );
    return null;
  }
  return Buffer.from(`${key}:${secret}`).toString("base64");
}
