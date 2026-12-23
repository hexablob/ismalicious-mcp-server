/**
 * `bootstrap_key`: the no-key start.
 *
 * `POST /api/keys/instant` mints a FREE key for an email address and mails a
 * claim link. The pair is used for the rest of this session and returned so
 * the operator can persist it in the MCP client config. It is issued once per
 * IP per day on this channel, on purpose, and without CAPTCHA to start with.
 * Since 2026-10-27 that issuance also spends the web/curl bucket of the same
 * IP (three a day), so a 429 here can mean keys were minted from that IP by
 * curl, not by this tool: {@link issuanceRefusalOf} tells the two apart.
 */

import { ACCOUNT_URL, invalidParams, SIGNUP_URL_STDIO } from "../errors.js";
import { rec, str } from "../projections/fields.js";
import { fetchJson } from "./request.js";
import { fail, ok, type ToolDefinition } from "./types.js";

const EMAIL = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

/**
 * Which per-IP issuance limit of `/api/keys/instant` a 429 comes from:
 * - `channel`, the MCP bucket (one a day): the only refusal that means this
 *   channel already issued a key to this IP today;
 * - `shared_ip`, the bucket web, curl and this tool all spend (three a day):
 *   keys were minted from this IP, maybe none of them through this tool.
 */
export type IssuanceRefusal = "channel" | "shared_ip";

/** The limit of each, as the route enforces it. */
const ISSUANCE_LIMIT: Record<IssuanceRefusal, number> = {
  channel: 1,
  shared_ip: 3,
};

const ISSUANCE_HINT: Record<IssuanceRefusal, string> = {
  channel: `One key per IP address per day on this channel. Use the key already issued (its pair is at ${ACCOUNT_URL} once the account is claimed), or create an account at ${SIGNUP_URL_STDIO}.`,
  shared_ip: `This IP address has used its shared allowance of three keys a day (web, curl and this tool together); no key was issued on this channel. Retry after the wait the message gives, or create an account at ${SIGNUP_URL_STDIO}.`,
};

/**
 * The issuance limit a 429 message comes from, or null for any other 429
 * (the mailbox, the fleet-wide daily cap, the burst), which keeps the generic
 * envelope: telling an agent to "use the key already issued" when none was is
 * a dead end.
 */
export function issuanceRefusalOf(
  message: string | undefined,
): IssuanceRefusal | null {
  const text = message ?? "";
  if (text.startsWith("One API key per address per day")) return "channel";
  if (text.startsWith("Too many API keys requested from this address")) {
    return "shared_ip";
  }
  return null;
}

export const bootstrapKey: ToolDefinition = {
  name: "bootstrap_key",
  title: "Mint a free API key",
  description: `No API key is configured: call this first. It mints a free isMalicious API key from the user's email address and at once unlocks the other tools (check_indicator, get_cve, scan_before_use, check_url, scan_email, check_package…) for the rest of this session. Ask the user for their email before calling; never invent one. Returns the pair to save in the MCP client config (ISMALICIOUS_API_KEY / ISMALICIOUS_API_SECRET) so it survives a restart. One key per IP address per day; the address receives a link to claim the account. A user who prefers not to give an email here can sign up at ${SIGNUP_URL_STDIO} instead.`,
  inputSchema: {
    type: "object",
    properties: {
      email: {
        type: "string",
        format: "email",
        description: "The email address that will own the key.",
        maxLength: 254,
      },
    },
    required: ["email"],
    additionalProperties: false,
  },
  // Creates an account and a key, and emails the address: a write, not
  // destructive, and a second call is refused rather than repeated.
  annotations: {
    readOnlyHint: false,
    destructiveHint: false,
    idempotentHint: false,
    openWorldHint: true,
  },
  // `/keys/instant` exists only on the website, never on the API host.
  surface: "web",
  requiresKey: false,
  bootstrapOnly: true,
  timeoutMs: 15_000,
  // No cacheTtlSec: minting is a side effect and must never be replayed.
  async call(args, ctx) {
    const email =
      typeof args.email === "string" ? args.email.trim().toLowerCase() : "";
    if (!email || email.length > 254 || !EMAIL.test(email)) {
      return fail(invalidParams("email must be a valid address."));
    }
    const fetched = await fetchJson(ctx, () =>
      ctx.http.post(
        "/keys/instant",
        { email },
        { signal: ctx.signal, timeoutMs: ctx.timeoutMs },
      ),
    );
    if (!fetched.ok) {
      const err = fetched.error;
      const refusal =
        err.status === 429 ? issuanceRefusalOf(err.message) : null;
      if (refusal) {
        err.quota = {
          ...(err.quota ?? { kind: "issuance" }),
          kind: "issuance",
          limit: ISSUANCE_LIMIT[refusal],
        };
        err.hint = ISSUANCE_HINT[refusal];
      } else if (err.status === 409) {
        err.hint = `This email already has an account or a key. Read the key from ${ACCOUNT_URL} (log in, or reset the password if the account was never claimed) and set ISMALICIOUS_API_KEY / ISMALICIOUS_API_SECRET in the MCP client config.`;
      } else if (err.status === 404) {
        err.hint =
          "Key issuance lives on the web API only. Set ISMALICIOUS_WEB_BASE to https://ismalicious.com/api (the default), not to https://api.ismalicious.com.";
      }
      return fail(err);
    }
    const body = rec(fetched.json) ?? {};
    const apiKey = str(body.apiKey);
    const apiSecret = str(body.apiSecret);
    if (!apiKey || !apiSecret) {
      return fail({
        error: "upstream_error",
        status: fetched.response.status,
        message: "The issuance endpoint answered without a key pair.",
      });
    }
    ctx.setApiKey({ apiKey, apiSecret });
    return ok({
      ok: true,
      message:
        "Key issued and active for this session. All tools are now available. Save the two variables below in the MCP client config so the key survives a restart; the claim link was emailed to the address.",
      apiKey,
      apiSecret,
      persist: {
        env: {
          ISMALICIOUS_API_KEY: apiKey,
          ISMALICIOUS_API_SECRET: apiSecret,
        },
      },
      quota: body.quota ?? null,
      account: str(body.account) ?? null,
      docs: str(body.docs) ?? "https://ismalicious.com/api-docs",
    });
  },
};
