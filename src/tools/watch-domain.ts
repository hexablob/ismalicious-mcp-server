import { invalidParams, type ToolErrorEnvelope } from "../errors.js";
import { projectCreatedSource } from "../projections/surveillance.js";
import { fetchJson } from "./request.js";
import {
  fail,
  ok,
  type ToolDefinition,
  type ToolAnnotations,
} from "./types.js";

/** Hostname only: letters, digits, dots and hyphens, at least one dot. */
const HOSTNAME =
  /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]$/;

/**
 * Starts watching something on the customer's account: a write, nothing
 * destroyed, and adding the same domain or project again returns the source
 * already there (the API's idempotent re-add) rather than a second one.
 */
export const WATCH_TOOL: ToolAnnotations = {
  readOnlyHint: false,
  destructiveHint: false,
  idempotentHint: true,
  openWorldHint: true,
};

/** `https://www.Example.com/path` → `www.example.com`; `null` when no hostname. */
export function normalizeDomain(input: unknown): string | null {
  if (typeof input !== "string") return null;
  let value = input.trim().toLowerCase();
  value = value.replace(/^[a-z][a-z0-9+.-]*:\/\//, "");
  value = value.split(/[/?#]/, 1)[0] ?? "";
  value = value.replace(/:\d+$/, "").replace(/\.$/, "");
  return HOSTNAME.test(value) ? value : null;
}

/**
 * The refusals worth explaining in the tool's own words: the source quota
 * (402, the unit sold is the watched source) and a source that already
 * exists (409).
 */
export function watchRefusal(
  error: ToolErrorEnvelope,
): ToolErrorEnvelope | null {
  if (error.status === 402) {
    return {
      ...error,
      hint: "The plan's watched-source quota is used up: remove a source at https://ismalicious.com/app/surveillance/stack or upgrade at https://ismalicious.com/pricing.",
    };
  }
  return null;
}

/**
 * `watch_domain` (0.8.0): watch a public website's stack for vulnerabilities
 * (`POST /surveillance/sources`, kind `DOMAIN`). The API reads the site's
 * public headers, page and ports now and every day after, and matches each
 * versioned component against the CVE catalogue.
 */
export const watchDomain: ToolDefinition = {
  name: "watch_domain",
  title: "Watch a domain's stack for vulnerabilities",
  description:
    "Start vulnerability monitoring of one public website: the API reads what the site exposes (Server and X-Powered-By headers, generator meta tag, versioned script paths, open ports) now and every day, matches each versioned component against CVEs, and alerts on what is exploited (P1 at once, P2/P3 in digests, per the organization's alert rules). Returns the source, the components read and the findings already open, with priority and fix. Uses one watched source of the plan (re-adding a watched domain returns the existing one and costs nothing). Only the public site is read; no scan beyond one page.",
  inputSchema: {
    type: "object",
    properties: {
      domain: {
        type: "string",
        description:
          "Hostname to watch, e.g. shop.example.com (a URL is reduced to its host).",
        maxLength: 2048,
      },
      name: {
        type: "string",
        description: "Optional display name for the source.",
        maxLength: 120,
      },
    },
    required: ["domain"],
    additionalProperties: false,
  },
  annotations: WATCH_TOOL,
  requiresKey: true,
  timeoutMs: 30_000,
  maxResultBytes: 8_192,
  async call(args, ctx) {
    const domain = normalizeDomain(args.domain);
    if (!domain) {
      return fail(
        invalidParams(
          "domain must be a public hostname, e.g. shop.example.com.",
        ),
      );
    }
    if (args.name !== undefined && typeof args.name !== "string") {
      return fail(invalidParams("name must be a string."));
    }
    const name =
      typeof args.name === "string"
        ? args.name.trim().slice(0, 120)
        : undefined;
    const fetched = await fetchJson(ctx, () =>
      ctx.http.post(
        "/surveillance/sources",
        { kind: "DOMAIN", domain, ...(name ? { name } : {}) },
        { signal: ctx.signal, timeoutMs: ctx.timeoutMs },
      ),
    );
    if (!fetched.ok) {
      if (fetched.error.status === 409) {
        // Already watched: the source exists, nothing was charged.
        return ok({
          existing: true,
          domain,
          stackUrl: "https://ismalicious.com/app/surveillance/stack",
        });
      }
      return fail(watchRefusal(fetched.error) ?? fetched.error);
    }
    return ok(projectCreatedSource(fetched.json));
  },
};
