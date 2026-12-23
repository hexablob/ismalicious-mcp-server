/**
 * The advised action, as the API decides it. Owner decision D-9
 * (2026-12-18): every tool that answers a reputation verdict relays the
 * API's own `recommendedAction` — `evidence.recommendedAction` on `/check`,
 * the row's `recommendedAction` on `/bulk/check`, both decided by
 * the API — and
 * never computes one of its own. Until 0.12.0 `check_indicator` ran a ladder
 * of its own and answered `block` for an IP the API sent to `escalate`
 * (a high risk level with no explicit malicious flag), while `check_indicators`,
 * the site and the SOC connectors (#539) relayed `escalate`.
 *
 * Two readings stay, shared by both tools and by the site:
 * - the ladder's last rung, `allow`, reads `unverified`. It is where a
 *   not-listed indicator lands, and the site writes no advised action there
 *   (`shownActionOf`, DESIGN §3.14): owner decision D-03, 2026-11-20.
 * - a body without an action reads `review`, the default `/bulk/check` applies to
 *   a row without evidence. Every `/check` body the API writes carries one;
 *   only a server that predates
 *   Data Trust, or a body that is not a check document, has none.
 */

import { rec, str, type Rec } from "./fields.js";

/** Every value `recommendedAction` takes in a tool answer. */
export const RECOMMENDED_ACTIONS = [
  "block",
  "escalate",
  "review",
  "monitor",
  "unverified",
] as const;
export type RecommendedAction = (typeof RECOMMENDED_ACTIONS)[number];

const RELAYED: ReadonlySet<string> = new Set(RECOMMENDED_ACTIONS);

/** The API's action as a tool relays it: `allow` reads `unverified`, none reads `review`. */
export function relayedAction(value: unknown): RecommendedAction {
  if (value === "allow") return "unverified";
  return typeof value === "string" && RELAYED.has(value)
    ? (value as RecommendedAction)
    : "review";
}

/** `evidence.recommendedAction` of a `/check` body, as sent (`allow` included). */
export function apiAction(raw: Rec): string | undefined {
  return str(rec(raw.evidence)?.recommendedAction);
}

/**
 * The tool's verdict word for the API's action. The verdict is a reading of
 * the action, never a second decision: `block` is malicious; `escalate` and
 * `review` send the indicator to an analyst, which is what suspicious means
 * here; `monitor` is suspicious when a threat source lists the indicator and
 * not listed otherwise (a cloud range, a low score); `allow` is not listed.
 * No action at all is unknown: the API decided nothing this tool can relay.
 */
export function verdictForAction(
  action: string | undefined,
  threatListed: boolean,
): "malicious" | "suspicious" | "not_listed" | "unknown" {
  switch (action) {
    case "block":
      return "malicious";
    case "escalate":
    case "review":
      return "suspicious";
    case "monitor":
      return threatListed ? "suspicious" : "not_listed";
    case "allow":
    case "unverified":
      return "not_listed";
    default:
      return "unknown";
  }
}

/** Whether the body carries anything that reads as a check document. */
export function isCheckDocument(raw: Rec): boolean {
  return (
    rec(raw.reputation) !== undefined ||
    Array.isArray(raw.sources) ||
    typeof raw.malicious === "boolean" ||
    rec(raw.evidence) !== undefined
  );
}
