import { invalidParams } from "../errors.js";
import { projectAckedFinding } from "../projections/surveillance.js";
import { fetchJson } from "./request.js";
import { fail, ok, type ToolDefinition } from "./types.js";

/** What an agent may set; `FIXED` is the system's (a read of the fixed version). */
export const ACK_STATUSES = [
  "ACKNOWLEDGED",
  "PATCHED",
  "NOT_AFFECTED",
  "SNOOZED",
] as const;

/** How far ahead a snooze may go (build spec, `UpdateFindingRequest`). */
const MAX_SNOOZE_DAYS = 90;

/**
 * `ack_finding` (0.8.0): set the status of one vulnerability finding
 * (`POST /surveillance/findings/bulk-status` with one id; an id of another
 * organization changes nothing and reads as not found).
 */
export const ackFinding: ToolDefinition = {
  name: "ack_finding",
  title: "Acknowledge a vulnerability finding",
  description:
    "Set the status of one vulnerability-monitoring finding (an id like xfnd_…, from watch_domain, watch_dependencies or the Exposure page): ACKNOWLEDGED (seen, being handled), PATCHED (upgraded; the next read confirms it), NOT_AFFECTED (e.g. a distro backport fixed it), or SNOOZED until a date (at most 90 days; it reopens then). A finding reopens by itself when it enters CISA KEV or exploitation is reported. Changes nothing outside the caller's organization.",
  inputSchema: {
    type: "object",
    properties: {
      findingId: {
        type: "string",
        description: "The finding's id (xfnd_…).",
        maxLength: 64,
      },
      status: {
        type: "string",
        enum: [...ACK_STATUSES],
        description: "The new status.",
      },
      snoozedUntil: {
        type: "string",
        format: "date-time",
        description:
          "Required with SNOOZED: when it reopens (ISO 8601, at most 90 days ahead).",
      },
    },
    required: ["findingId", "status"],
    additionalProperties: false,
  },
  // A status change on the caller's data: reversible (any status can be set
  // again), and setting the same status twice is the same state.
  annotations: {
    readOnlyHint: false,
    destructiveHint: false,
    idempotentHint: true,
    openWorldHint: false,
  },
  requiresKey: true,
  timeoutMs: 10_000,
  async call(args, ctx) {
    const findingId =
      typeof args.findingId === "string" ? args.findingId.trim() : "";
    if (!/^[A-Za-z0-9_-]{4,64}$/.test(findingId)) {
      return fail(
        invalidParams("findingId must be a finding id such as xfnd_…"),
      );
    }
    const status = args.status;
    if (!(ACK_STATUSES as readonly unknown[]).includes(status)) {
      return fail(
        invalidParams(`status must be one of ${ACK_STATUSES.join(", ")}.`),
      );
    }
    let snoozedUntil: string | undefined;
    if (status === "SNOOZED") {
      const raw =
        typeof args.snoozedUntil === "string" ? args.snoozedUntil : "";
      const at = Date.parse(raw);
      const now = ctx.now().getTime();
      if (
        !raw ||
        Number.isNaN(at) ||
        at <= now ||
        at > now + MAX_SNOOZE_DAYS * 86_400_000
      ) {
        return fail(
          invalidParams(
            "SNOOZED needs snoozedUntil: a future ISO 8601 date at most 90 days ahead.",
          ),
        );
      }
      snoozedUntil = new Date(at).toISOString();
    } else if (args.snoozedUntil !== undefined) {
      return fail(invalidParams("snoozedUntil applies to SNOOZED only."));
    }
    const fetched = await fetchJson(ctx, () =>
      ctx.http.post(
        "/surveillance/findings/bulk-status",
        { ids: [findingId], status, ...(snoozedUntil ? { snoozedUntil } : {}) },
        { signal: ctx.signal, timeoutMs: ctx.timeoutMs },
      ),
    );
    if (!fetched.ok) return fail(fetched.error);
    const projected = projectAckedFinding(fetched.json);
    if (!projected.updated) {
      return fail({
        error: "not_found",
        status: 404,
        message: `No finding ${findingId} in this organization.`,
        hint: "Finding ids are listed on https://ismalicious.com/app/surveillance and returned by watch_domain and watch_dependencies.",
      });
    }
    return ok(projected);
  },
};
