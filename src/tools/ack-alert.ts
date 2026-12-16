import { invalidParams } from "../errors.js";
import { projectAckedAlert } from "../projections/alerts.js";
import { fetchJson } from "./request.js";
import { fail, ok, type ToolDefinition } from "./types.js";

/** What `PATCH /alerts/{id}` accepts (`update_status` in `api/alerts.rs`). */
export const ACK_ALERT_STATUSES = ["ACKNOWLEDGED", "RESOLVED", "OPEN"] as const;

/** A CUID2 or a UUID: no `/`, `.` or `?` can reach the path. */
const ALERT_ID = /^[A-Za-z0-9_-]{4,64}$/;

/**
 * `ack_alert`: set the status of one alert of the inbox (`PATCH
 * /alerts/{id}`). An id outside the caller's inbox changes nothing and reads
 * as not found.
 */
export const ackAlert: ToolDefinition = {
  name: "ack_alert",
  title: "Acknowledge an alert",
  description:
    "Set the status of one alert of the isMalicious inbox (an id from list_alerts): ACKNOWLEDGED (seen; still listed by default), RESOLVED (handled; no longer listed by default) or OPEN (new again). Reversible: any status can be set again. A CVE alert (cve.finding) follows its vulnerability finding, for the whole organization: ACKNOWLEDGED acknowledges an open finding, RESOLVED marks a finding not yet closed as patched, OPEN reopens it, and every member's copy of the alert follows; the answer names the finding under `finding`, and the alert's status is the one the API returns (ack_finding sets NOT_AFFECTED or SNOOZED). Scope: the inbox of the user the key belongs to, which for an organization API key is the organization owner's; an alert of another inbox reads as not found. Costs no request of the monthly quota.",
  inputSchema: {
    type: "object",
    properties: {
      alertId: {
        type: "string",
        description: "The alert's id, from list_alerts.",
        minLength: 4,
        maxLength: 64,
        pattern: "^[A-Za-z0-9_-]{4,64}$",
      },
      status: {
        type: "string",
        enum: [...ACK_ALERT_STATUSES],
        description: "The new status.",
      },
    },
    required: ["alertId", "status"],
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
  // Next's `/api/alerts` takes a browser session only; the Rust host takes
  // the key (`ToolSurface`).
  surface: "rust",
  requiresKey: true,
  timeoutMs: 10_000,
  async call(args, ctx) {
    const alertId = typeof args.alertId === "string" ? args.alertId.trim() : "";
    if (!ALERT_ID.test(alertId)) {
      return fail(
        invalidParams("alertId must be an alert id from list_alerts."),
      );
    }
    const status = args.status;
    if (!(ACK_ALERT_STATUSES as readonly unknown[]).includes(status)) {
      return fail(
        invalidParams(
          `status must be one of ${ACK_ALERT_STATUSES.join(", ")}.`,
        ),
      );
    }
    const fetched = await fetchJson(ctx, () =>
      ctx.http.patch(
        `/alerts/${encodeURIComponent(alertId)}`,
        { status },
        { signal: ctx.signal, timeoutMs: ctx.timeoutMs },
      ),
    );
    if (!fetched.ok) {
      if (fetched.error.status === 404) {
        return fail({
          error: "not_found",
          status: 404,
          message: `No alert ${alertId} in this inbox.`,
          hint: "Alert ids come from list_alerts. With an organization API key the inbox is the organization owner's: an alert in another member's inbox reads as not found.",
        });
      }
      return fail(fetched.error);
    }
    return ok(projectAckedAlert(fetched.json, status as string));
  },
};
