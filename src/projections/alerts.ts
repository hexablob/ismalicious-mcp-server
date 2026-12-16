/**
 * Projections of the alert inbox (`GET /alerts`, `PATCH /alerts/{id}`),
 * added for `list_alerts` and `ack_alert`. Every field is optional: the
 * server keeps working against an API that answers less, and a value the API
 * does not send stays absent, never 0 or an empty string.
 *
 * A CVE alert (`cve.finding`) is one member's copy of a vulnerability
 * finding: its line names the finding (`findingId`, `cveId`, `priority`) so
 * `ack_finding` can act on it, and passes on the notices its payload carries
 * (VulnCheck's Service Terms §12 want one « in its outputs »; the alert's
 * description ends with it, and the 300-character cut could drop it).
 */

import {
  arr,
  clip,
  compact,
  isRec,
  num,
  rec,
  str,
  type Rec,
} from "./fields.js";

const SITE = "https://ismalicious.com";

/** The inbox, where every alert is also listed. */
export const ALERTS_PAGE = `${SITE}/app/alerts`;

/** Longest description handed to the model: a line, not the whole text. */
export const ALERT_DESCRIPTION_MAX = 300;
const ALERT_TITLE_MAX = 200;

/** The event type of a CVE alert, the one whose status follows a finding. */
export const CVE_ALERT_EVENT_TYPE = "cve.finding";

/** The notice texts of `notices` (`SourceNotice[]` or plain strings), once each. */
function noticeTexts(...lists: unknown[]): string[] {
  const out: string[] = [];
  for (const list of lists) {
    for (const notice of arr(list)) {
      const text = isRec(notice) ? str(notice.text) : str(notice);
      if (text && !out.includes(text)) out.push(text);
    }
  }
  return out;
}

/** `undefined` for no notice, so `compact` leaves the key out. */
function noticesField(texts: string[]): string[] | undefined {
  return texts.length > 0 ? texts : undefined;
}

/** One alert of `GET /alerts`, as `list_alerts` hands it back. */
export function alertLine(a: Rec): Rec {
  const eventType = str(a.eventType);
  const payload = rec(a.payload) ?? {};
  const cve = eventType === CVE_ALERT_EVENT_TYPE;
  const findingId = cve ? str(payload.findingId) : undefined;
  return compact({
    id: str(a.id),
    eventType,
    severity: str(a.severity),
    status: str(a.status),
    entity: compact({ type: str(a.entityType), value: str(a.entityValue) }),
    title: clip(str(a.title), ALERT_TITLE_MAX),
    description: clip(str(a.description), ALERT_DESCRIPTION_MAX),
    source: str(a.source),
    confidence: num(a.confidence),
    createdAt: str(a.createdAt),
    lastSeenAt: str(a.lastSeenAt),
    findingId,
    cveId: cve ? str(payload.cveId) : undefined,
    priority: cve ? str(payload.priority) : undefined,
    findingUrl: findingId
      ? `${SITE}/app/surveillance?finding=${encodeURIComponent(findingId)}`
      : undefined,
    notices: cve ? noticesField(noticeTexts(payload.notices)) : undefined,
  });
}

export interface AlertPageProjection {
  /** The statuses the page holds: the filter sent, or the API's default. */
  statuses: string[];
  /** Alerts on this page; the next page starts at `offset + returned`. */
  returned: number;
  offset: number;
  hasMore: boolean;
  alerts: Rec[];
  /** Notices owed by the CVE alerts listed, once for the page. */
  notices?: string[];
  /** The API's alert storage is not ready (`degraded` answer). */
  degraded?: true;
  message?: string;
  inbox: string;
}

/** `GET /alerts`: the page, at most `limit` alerts, and whether more follow. */
export function projectAlertPage(
  json: unknown,
  request: { statuses: string[]; limit: number; offset: number },
): AlertPageProjection {
  const body = rec(json) ?? {};
  const rows = arr(body.alerts).filter(isRec);
  const pagination = rec(body.pagination) ?? {};
  const alerts = rows.slice(0, request.limit).map(alertLine);
  // More rows than asked for also means another page, whatever the flag.
  const hasMore = pagination.hasMore === true || rows.length > request.limit;
  return compact({
    statuses: request.statuses,
    returned: alerts.length,
    offset: num(pagination.offset) ?? request.offset,
    hasMore,
    alerts,
    notices: noticesField(
      noticeTexts(
        ...rows
          .slice(0, request.limit)
          .filter((a) => a.eventType === CVE_ALERT_EVENT_TYPE)
          .map((a) => rec(a.payload)?.notices),
      ),
    ),
    degraded: body.degraded === true ? (true as const) : undefined,
    message: body.degraded === true ? str(body.message) : undefined,
    inbox: ALERTS_PAGE,
  }) as AlertPageProjection;
}

/**
 * `PATCH /alerts/{id}`. The API answers the alert's status and dates after
 * the change; for a CVE alert (`cve.finding`) it also returns the finding it
 * moved, `finding: { id, status }`, which the answer passes on with a
 * sentence saying what moved. The status is the API's, not the one asked
 * for: a CVE alert takes its finding's (a closed finding keeps its alert
 * resolved).
 */
export function projectAckedAlert(json: unknown, requested: string): Rec {
  const body = rec(json) ?? {};
  const alert = rec(body.alert) ?? body;
  const finding = rec(body.finding);
  const eventType = str(alert.eventType);
  const status = str(alert.status) ?? requested;
  const findingId = finding ? str(finding.id) : undefined;
  const findingStatus = finding ? str(finding.status) : undefined;
  return compact({
    alert: compact({
      id: str(alert.id),
      status,
      eventType,
      severity: str(alert.severity),
      entity: compact({
        type: str(alert.entityType),
        value: str(alert.entityValue),
      }),
      title: clip(str(alert.title), ALERT_TITLE_MAX),
      acknowledgedAt: str(alert.acknowledgedAt),
      resolvedAt: str(alert.resolvedAt),
      updatedAt: str(alert.updatedAt),
    }),
    finding:
      findingId || findingStatus
        ? compact({
            id: findingId,
            status: findingStatus,
            url: findingId
              ? `${SITE}/app/surveillance?finding=${encodeURIComponent(findingId)}`
              : undefined,
          })
        : undefined,
    // Said only when the API reports the finding it moved: an API that does
    // not keep the two in step returns no `finding`, and then nothing moved.
    note: finding
      ? `A CVE alert follows its vulnerability finding, for the whole organization: the finding${findingStatus ? ` is now ${findingStatus}` : " was set to match"}, and every member's copy of this alert follows it. ack_finding sets NOT_AFFECTED or SNOOZED instead.`
      : undefined,
  });
}
