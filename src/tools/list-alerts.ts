import { invalidParams } from "../errors.js";
import { projectAlertPage } from "../projections/alerts.js";
import { fetchJson } from "./request.js";
import { fail, ok, type ToolDefinition } from "./types.js";

/** `AlertStatus`, in the inbox's order. */
export const ALERT_STATUSES = ["OPEN", "ACKNOWLEDGED", "RESOLVED"] as const;
/** What `GET /alerts` holds when no status is sent. */
export const DEFAULT_ALERT_STATUSES = ["OPEN", "ACKNOWLEDGED"] as const;
/** `AlertSeverity`. */
export const ALERT_SEVERITIES = ["critical", "high", "medium", "low"] as const;
/**
 * `AlertEventType` (`packages/database/src/schema.ts`). The API (Rust and its
 * Next twin) answers 400 `Invalid eventType filter` for an unknown one, not an
 * empty page: refused here first, as `invalid_params`.
 */
export const ALERT_EVENT_TYPES = [
  "monitor.alert",
  "threat.detected",
  "usage.warning",
  "system.notice",
  "reputation.changed",
  "reputation.cleared",
  "certificate.expiring",
  "certificate.expired",
  "certificate.changed",
  "whois.changed",
  "geo.changed",
  "sources.added",
  "category.changed",
  "infra.changed",
  "cve.finding",
  "typosquat.detected",
] as const;
/** `AlertEntityType`. */
export const ALERT_ENTITY_TYPES = [
  "domain",
  "ip",
  "account",
  "system",
  "email",
  "phone",
  "crypto",
] as const;

export const LIST_ALERTS_MAX = 50;
const DEFAULT_LIMIT = 20;
/** The API's own bound on `offset` (`alert_pagination` in `api/alerts.rs`). */
const MAX_OFFSET = 100_000;
const MAX_SEARCH = 200;

interface Filters {
  status?: string[];
  severity?: string[];
  eventType?: string[];
  entityType?: string[];
  search?: string;
  limit: number;
  offset: number;
}

type Parsed = ({ ok: true } & Filters) | { ok: false; message: string };

/**
 * A subset of `allowed`, in its order and without repeats. An array, or one
 * string (several values comma-separated), which is what a model sends when
 * it reads « status » as one value.
 */
function subset(
  value: unknown,
  allowed: readonly string[],
  label: string,
): { ok: true; values?: string[] } | { ok: false; message: string } {
  if (value === undefined) return { ok: true };
  const raw =
    typeof value === "string"
      ? value.split(",")
      : Array.isArray(value)
        ? value
        : null;
  const items = raw?.map((v) => (typeof v === "string" ? v.trim() : v));
  if (
    !items ||
    items.length === 0 ||
    !items.every((v) => typeof v === "string" && allowed.includes(v))
  ) {
    return {
      ok: false,
      message: `${label} must be a non-empty list of ${allowed.join(", ")}.`,
    };
  }
  return { ok: true, values: allowed.filter((v) => items.includes(v)) };
}

/** The arguments as sent: one parse for the call and its validation. */
function parse(args: Record<string, unknown>): Parsed {
  const status = subset(args.status, ALERT_STATUSES, "status");
  if (!status.ok) return status;
  const severity = subset(args.severity, ALERT_SEVERITIES, "severity");
  if (!severity.ok) return severity;
  const eventType = subset(args.eventType, ALERT_EVENT_TYPES, "eventType");
  if (!eventType.ok) return eventType;
  const entityType = subset(args.entityType, ALERT_ENTITY_TYPES, "entityType");
  if (!entityType.ok) return entityType;

  let search: string | undefined;
  if (args.search !== undefined) {
    search = typeof args.search === "string" ? args.search.trim() : "";
    if (search.length === 0 || search.length > MAX_SEARCH) {
      return {
        ok: false,
        message: `search must be between 1 and ${MAX_SEARCH} characters.`,
      };
    }
  }

  const int = (
    value: unknown,
    fallback: number,
    min: number,
    max: number,
    label: string,
  ) => {
    if (value === undefined) return { ok: true as const, value: fallback };
    if (
      typeof value !== "number" ||
      !Number.isInteger(value) ||
      value < min ||
      value > max
    ) {
      return {
        ok: false as const,
        message: `${label} must be an integer between ${min} and ${max}.`,
      };
    }
    return { ok: true as const, value };
  };
  const limit = int(args.limit, DEFAULT_LIMIT, 1, LIST_ALERTS_MAX, "limit");
  if (!limit.ok) return limit;
  const offset = int(args.offset, 0, 0, MAX_OFFSET, "offset");
  if (!offset.ok) return offset;

  return {
    ok: true,
    status: status.values,
    severity: severity.values,
    eventType: eventType.values,
    entityType: entityType.values,
    search,
    limit: limit.value,
    offset: offset.value,
  };
}

/** `GET /alerts?…`: only the filters set, comma-joined as the API reads them. */
function alertsPath(f: Filters): string {
  const params = new URLSearchParams();
  if (f.status) params.set("status", f.status.join(","));
  if (f.severity) params.set("severity", f.severity.join(","));
  if (f.eventType) params.set("eventType", f.eventType.join(","));
  if (f.entityType) params.set("entityType", f.entityType.join(","));
  if (f.search) params.set("search", f.search);
  params.set("limit", String(f.limit));
  params.set("offset", String(f.offset));
  return `/alerts?${params.toString()}`;
}

/**
 * `list_alerts`: one page of the alert inbox (`GET /alerts`). Never cached:
 * `ack_alert` changes what the next call must show.
 */
export const listAlerts: ToolDefinition = {
  name: "list_alerts",
  title: "List alerts",
  description:
    "One page of the isMalicious alert inbox (GET /alerts): the alerts raised on what the account watches, such as a watched domain or IP turning malicious or named on a ransomware leak site, certificate, WHOIS, location and infrastructure changes, lookalike domains, and vulnerability findings (cve.finding). Open and acknowledged alerts by default (set status to change that), most recent activity first; filters by severity, eventType, entityType and a search over title, description and value. Each alert: id (for ack_alert), type, severity, status, entity, title, description (300 characters at most), source, confidence and dates; a CVE alert also names its findingId, cveId and priority (for ack_finding). When hasMore is true, call again with offset + returned. Scope: the inbox of the user the key belongs to, which for an organization API key is the organization owner's; alerts on items another member watches are in that member's inbox. Read-only. Costs no request of the monthly quota (the key's per-minute burst limit applies).",
  inputSchema: {
    type: "object",
    properties: {
      status: {
        type: "array",
        items: { type: "string", enum: [...ALERT_STATUSES] },
        minItems: 1,
        uniqueItems: true,
        description: "Statuses to list (default OPEN and ACKNOWLEDGED).",
      },
      severity: {
        type: "array",
        items: { type: "string", enum: [...ALERT_SEVERITIES] },
        minItems: 1,
        uniqueItems: true,
        description:
          'Severities to list, e.g. ["critical", "high"] (default all).',
      },
      eventType: {
        type: "array",
        items: { type: "string", enum: [...ALERT_EVENT_TYPES] },
        minItems: 1,
        uniqueItems: true,
        description: "Alert types to list (default all).",
      },
      entityType: {
        type: "array",
        items: { type: "string", enum: [...ALERT_ENTITY_TYPES] },
        minItems: 1,
        uniqueItems: true,
        description:
          "What the alert is about (default all); a CVE alert is `system`.",
      },
      search: {
        type: "string",
        minLength: 1,
        maxLength: MAX_SEARCH,
        description:
          "Text matched in the title, the description or the value (e.g. a domain or a CVE id).",
      },
      limit: {
        type: "integer",
        minimum: 1,
        maximum: LIST_ALERTS_MAX,
        description: `Alerts per page (default ${DEFAULT_LIMIT}, max ${LIST_ALERTS_MAX}).`,
      },
      offset: {
        type: "integer",
        minimum: 0,
        maximum: MAX_OFFSET,
        description:
          "Alerts to skip (default 0): the previous page's offset + returned.",
      },
    },
    additionalProperties: false,
  },
  // Reads the caller's own inbox: nothing outside the account.
  annotations: {
    readOnlyHint: true,
    idempotentHint: true,
    openWorldHint: false,
  },
  // Next's `/api/alerts` takes a browser session only; the Rust host takes
  // the key (`ToolSurface`).
  surface: "rust",
  requiresKey: true,
  timeoutMs: 10_000,
  // 50 alerts with a 300-character description each. Past it, tail alerts
  // are dropped and the page says another follows from offset + returned.
  maxResultBytes: 40_960,
  listCap: {
    field: "alerts",
    describe: (_kept, omitted) => (omitted.length > 0 ? { hasMore: true } : {}),
  },
  async call(args, ctx) {
    const parsed = parse(args);
    if (!parsed.ok) return fail(invalidParams(parsed.message));
    const fetched = await fetchJson(ctx, () =>
      ctx.http.get(alertsPath(parsed), {
        signal: ctx.signal,
        timeoutMs: ctx.timeoutMs,
      }),
    );
    if (!fetched.ok) return fail(fetched.error);
    return ok(
      projectAlertPage(fetched.json, {
        statuses: parsed.status ?? [...DEFAULT_ALERT_STATUSES],
        limit: parsed.limit,
        offset: parsed.offset,
      }),
    );
  },
};
