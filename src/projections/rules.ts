/**
 * Projections of the detection-rule answers (`GET /rules/{kind}` and
 * `GET /rules/{kind}/{id}`), added in 0.9.0 for `detection_rules`.
 *
 * The rule fields (`name`, `description`, `author`, `content`) are
 * third-party text, so every answer says `untrusted: true` beside the
 * description's warning. Field names are REST's and STIX's (`license`, never
 * `licence`). A value the API does not send stays absent, never invented.
 *
 * A rule's text is never clipped: a cut rule cannot be loaded. Past
 * `RULE_CONTENT_MAX_BYTES`, or when the answer would not fit the tool's result
 * limit, it is left out and the answer names the REST URL that returns it
 * whole.
 */

import { ACCOUNT_URL } from "../errors.js";
import { arr, clip, compact, num, rec, str, type Rec } from "./fields.js";

export const RULE_KINDS = ["yara", "sigma"] as const;
export type RuleKind = (typeof RULE_KINDS)[number];

/** Sigma levels, lowest first, as `GET /rules/sigma?minLevel=` reads them. */
export const SIGMA_LEVELS = [
  "informational",
  "low",
  "medium",
  "high",
  "critical",
] as const;

/** Rule text above this many UTF-8 bytes is omitted, never cut. */
export const RULE_CONTENT_MAX_BYTES = 12_000;

/** The tool's result limit (`maxResultBytes`), shared by both answers. */
export const RULES_RESULT_MAX_BYTES = 16_384;

/**
 * What a single-rule answer may weigh with its text: the result limit, less
 * room for what the server adds after the projection (`_cache` on a replay).
 * Past it the text is omitted rather than letting `capResult` clip it.
 */
const RULE_ANSWER_BUDGET_BYTES = RULES_RESULT_MAX_BYTES - 512;

/** `description` of one rule, in characters. */
export const RULE_DESCRIPTION_MAX_CHARS = 500;

/**
 * The `notice` of `GET /rules/{kind}` (`RULES_LIST_NOTICE` in
 * `apps/rust-api/src/api/rules.rs`; owner-held, docs/detection-rule-feeds.md
 * §12). The single-rule route sends none, so its answer carries this text.
 * A copy: `detection-rules.test.ts` and the Rust test
 * `rules_notice_matches_the_mcp_copy` hold the two together.
 */
export const RULES_NOTICE =
  "Third-party rules, each under its own licence (see license and source). isMalicious grants no licence to them and gives no warranty that any use is permitted. The download carries NOTICE.md.";

/**
 * Where `?format=raw` and the zip are named when the tool context carries no
 * API base: on the remote transport (its base is internal) and in a
 * hand-built context. Over stdio the server passes the base its requests go
 * to (`ISMALICIOUS_API_BASE`), so a self-hosted or staging server never sends
 * its callers to production.
 */
export const DEFAULT_RULES_API_BASE = "https://api.ismalicious.com";

/** One row of a search answer. */
export interface RuleRowProjection {
  id?: string;
  name?: string;
  /** The source's registry id (the `source` filter takes it). */
  source?: string;
  author?: string;
  license?: string;
  /** Sigma only. */
  level?: string;
  /** YARA only, 0–100. */
  score?: number;
  attack: string[];
  cves: string[];
  modified?: string;
}

export interface RulePageProjection {
  kind: RuleKind;
  /**
   * The rows the API sent on this page. When the result limit drops tail
   * rows, it stays the API's count, beside `returned` and `omitted` (the
   * convention of every list cap, `projections/cap.ts`).
   */
  count: number;
  rules: RuleRowProjection[];
  nextCursor?: string;
  /** The kind's latest zip; `null` until its first bundle exists. */
  ruleset: { version?: string; builtAt?: string } | null;
  notice: string;
  untrusted: true;
}

export interface RuleProjection {
  id?: string;
  kind: RuleKind;
  name?: string;
  description?: string;
  source?: {
    id?: string;
    name?: string;
    path?: string;
    ref?: string;
    url?: string;
  };
  author?: string;
  license?: string;
  level?: string;
  score?: number;
  attack: string[];
  cves: string[];
  modified?: string;
  version?: number;
  content?: string;
  contentOmitted?: true;
  contentBytes?: number;
  hint?: string;
  notice: string;
  untrusted: true;
}

/** Every string of a JSON array, in order; anything else is skipped. */
function strings(v: unknown): string[] {
  return arr(v).filter((x): x is string => typeof x === "string");
}

/** `level` for Sigma, `score` for YARA: the one the kind is ranked by. */
function rank(kind: RuleKind, raw: Rec): { level?: string; score?: number } {
  return kind === "sigma"
    ? { level: str(raw.level) }
    : { score: num(raw.score) };
}

function projectRow(kind: RuleKind, raw: Rec): RuleRowProjection {
  const source = rec(raw.source);
  return compact({
    id: str(raw.id),
    name: str(raw.name),
    source: str(source?.id) ?? str(raw.source),
    author: str(raw.author),
    license: str(raw.license),
    ...rank(kind, raw),
    attack: strings(raw.attack),
    cves: strings(raw.cves),
    modified: str(raw.modified),
  }) as RuleRowProjection;
}

/** One page of `GET /rules/{kind}`: never with `content`, never `syncFrom`. */
export function projectRulePage(
  json: unknown,
  kind: RuleKind,
): RulePageProjection {
  const raw = rec(json) ?? {};
  const rules = arr(raw.rules)
    .map((r) => rec(r))
    .filter((r): r is Rec => r !== undefined)
    .map((r) => projectRow(kind, r));
  const ruleset = rec(raw.ruleset);
  const nextCursor = str(raw.nextCursor);
  return {
    kind,
    count: num(raw.count) ?? rules.length,
    rules,
    ...(nextCursor ? { nextCursor } : {}),
    ruleset: ruleset
      ? (compact({
          version: str(ruleset.version),
          builtAt: str(ruleset.builtAt),
        }) as { version?: string; builtAt?: string })
      : null,
    notice: str(raw.notice) ?? RULES_NOTICE,
    untrusted: true,
  };
}

function byteLength(value: unknown): number {
  return Buffer.byteLength(JSON.stringify(value), "utf8");
}

/** `apiBase` without its trailing slashes, or the production host. */
function baseOf(apiBase: string | undefined): string {
  const trimmed = apiBase?.trim().replace(/\/+$/, "");
  return trimmed ? trimmed : DEFAULT_RULES_API_BASE;
}

/** Where the whole text of a rule the answer left out can be read. */
export function rawRuleUrl(
  kind: RuleKind,
  id: string,
  apiBase?: string,
): string {
  return `${baseOf(apiBase)}/rules/${kind}/${encodeURIComponent(id)}?format=raw`;
}

/** The kind's zip, every rule of it. */
export function ruleDownloadUrl(kind: RuleKind, apiBase?: string): string {
  return `${baseOf(apiBase)}/rules/${kind}/download`;
}

/**
 * One rule of `GET /rules/{kind}/{id}`, its text included when it fits. The
 * text is omitted, never cut, above `RULE_CONTENT_MAX_BYTES` or when the
 * answer with it would pass the tool's result limit (a text full of escaped
 * characters can double in JSON). The hint names the URLs on `apiBase`, the
 * base the tool's request went to.
 */
export function projectRule(
  json: unknown,
  kind: RuleKind,
  requestedId: string,
  apiBase?: string,
): RuleProjection {
  const raw = rec(json) ?? {};
  const source = rec(raw.source);
  const id = str(raw.id) ?? requestedId;
  const base = compact({
    id,
    kind,
    name: str(raw.name),
    description: clip(str(raw.description), RULE_DESCRIPTION_MAX_CHARS),
    source: source
      ? {
          id: str(source.id),
          name: str(source.name),
          path: str(source.path),
          ref: str(source.ref),
          url: str(source.url),
        }
      : undefined,
    author: str(raw.author),
    license: str(raw.license),
    ...rank(kind, raw),
    attack: strings(raw.attack),
    cves: strings(raw.cves),
    modified: str(raw.modified),
    version: num(raw.version),
  }) as Omit<RuleProjection, "notice" | "untrusted">;
  const tail = { notice: RULES_NOTICE, untrusted: true as const };

  const content = typeof raw.content === "string" ? raw.content : undefined;
  if (content === undefined) return { ...base, ...tail };
  const contentBytes = Buffer.byteLength(content, "utf8");
  if (contentBytes <= RULE_CONTENT_MAX_BYTES) {
    const whole: RuleProjection = { ...base, content, ...tail };
    if (byteLength(whole) <= RULE_ANSWER_BUDGET_BYTES) return whole;
  }
  return {
    ...base,
    contentOmitted: true,
    contentBytes,
    hint: `The rule text is ${contentBytes} bytes, more than this tool returns; it is never cut. GET ${rawRuleUrl(kind, id, apiBase)} with the API key returns it whole, and GET ${ruleDownloadUrl(kind, apiBase)} returns every ${kind === "yara" ? "YARA" : "Sigma"} rule in one zip.`,
    ...tail,
  };
}

/**
 * The 403 of a caller without the rules, as a hint, from the offer the body
 * carries (`plan_refusal` in `apps/rust-api/src/api/rules.rs`): settle a
 * payment on hold, start the feed trial, or upgrade. /pricing only when the
 * body names no link.
 */
export function planRefusalHint(json: unknown): string {
  const raw = rec(json) ?? {};
  const cta = rec(raw.cta);
  const ctaUrl = str(cta?.url);
  if (raw.billingIssue === true || str(cta?.primary) === "billing") {
    return `The paid subscription is on hold, so the rules are not served: settle the payment at ${ctaUrl ?? ACCOUNT_URL} to restore the plan.`;
  }
  const upgrade = ctaUrl ?? str(raw.upgradeUrl);
  const trialUrl = str(raw.trialUrl);
  if (trialUrl) {
    return `A running feed trial serves the rules: start one at ${trialUrl}.${upgrade ? ` Or upgrade to Pro: ${upgrade}.` : ""}`;
  }
  if (raw.trialEnded === true) {
    const when = str(raw.trialEndedAt);
    return `The feed trial ended${when ? ` on ${when}` : ""}, so the rules need Pro or Enterprise${upgrade ? `: ${upgrade}` : ""}.`;
  }
  return upgrade
    ? `Upgrade to Pro: ${upgrade}.`
    : "Plan limits are at https://ismalicious.com/pricing.";
}

/**
 * The 503 `not_ready` of a kind whose rules were never loaded (before its
 * first ingestion), as a hint: a set not built yet, not an outage.
 */
export function notReadyHint(
  kind: RuleKind,
  retryAfterSec: number | undefined,
): string {
  const label = kind === "yara" ? "YARA" : "Sigma";
  const when =
    retryAfterSec !== undefined ? `in ${retryAfterSec}s or later` : "later";
  return `The ${label} rule set has not been built yet (its first ingestion has not run); this is not an outage. Retry ${when}, not in a loop.`;
}

/** The 410 of a withdrawn rule, as a hint: when, why, and what replaced it. */
export function withdrawnHint(json: unknown): string {
  const raw = rec(json) ?? {};
  const when = str(raw.withdrawnAt);
  const reason = str(raw.reason);
  const replacedBy = str(raw.replacedBy);
  const what = [
    when ? `on ${when}` : undefined,
    reason ? `(reason: ${reason})` : undefined,
  ]
    .filter(Boolean)
    .join(" ");
  const head = `Its source withdrew this rule${what ? ` ${what}` : ""}.`;
  return replacedBy
    ? `${head} The rule served in its place is ${replacedBy}: call detection_rules with that id.`
    : `${head} No rule is served in its place.`;
}
