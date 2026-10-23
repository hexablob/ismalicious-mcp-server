import { describe, expect, it } from "vitest";
import {
  envelopeFromResponse,
  nextMonthStart,
  quotaFrom429,
} from "../errors.js";
import { response } from "./helpers.js";

const NOW = new Date("2026-09-04T12:00:00Z");

describe("quotaFrom429", () => {
  it("reads a monthly quota exhaustion from the body and resets next month", () => {
    const q = quotaFrom429(
      {
        error: "Monthly quota exceeded",
        usage: { current: 1000, limit: 1000 },
        upgradeRequired: true,
      },
      { plan: "FREE" },
      NOW,
    );
    expect(q).toMatchObject({
      kind: "monthly",
      used: 1000,
      limit: 1000,
      remaining: 0,
      plan: "FREE",
      retry_after: null,
    });
    expect(q.resets_at).toBe("2026-10-01T00:00:00.000Z");
  });

  it("reads the scan meter exhaustion", () => {
    const q = quotaFrom429(
      { error: "Scan quota exceeded", usage: 50, limit: 50 },
      {},
      NOW,
    );
    expect(q).toMatchObject({ kind: "scans", used: 50, limit: 50 });
  });

  it("reads a burst limit with the reset derived from Retry-After", () => {
    const q = quotaFrom429(
      { error: "Rate limit exceeded" },
      { retryAfterSec: 12, rateLimit: { limit: 60, remaining: 0 } },
      NOW,
    );
    expect(q).toMatchObject({
      kind: "burst",
      limit: 60,
      remaining: 0,
      retry_after: 12,
    });
    expect(q.resets_at).toBe("2026-09-04T12:00:12.000Z");
  });
});

describe("envelopeFromResponse", () => {
  it("is null for a 2xx JSON body", () => {
    expect(
      envelopeFromResponse(response(200, { a: 1 }), { keyConfigured: true }),
    ).toBeNull();
  });
  it("maps 403 and 5xx", () => {
    expect(
      envelopeFromResponse(response(403, { error: "Plan required" }), {
        keyConfigured: true,
      })?.error,
    ).toBe("forbidden");
    expect(
      envelopeFromResponse(response(502, null), { keyConfigured: true })?.error,
    ).toBe("upstream_error");
  });
  it("tells a missing key from a refused one on 401", () => {
    expect(
      envelopeFromResponse(response(401, {}), { keyConfigured: false })?.hint,
    ).toContain("No API key is configured");
    expect(
      envelopeFromResponse(response(401, {}), { keyConfigured: true })?.hint,
    ).toContain("refused");
  });
});

describe("the next step of a quota refusal", () => {
  const ctx = { keyConfigured: true };

  it("lists the plans a Free account's wall offers, Basic included", () => {
    const env = envelopeFromResponse(
      response(
        429,
        {
          error: "Monthly quota exceeded",
          message: "You've used all 50 requests this month. …",
          usage: { current: 51, limit: 50, percentage: 100 },
          resetsAt: "2026-10-01T00:00:00Z",
          upgradeRequired: true,
          promoCode: "QUOTA10",
          cta: {
            primary: "upgrade",
            url: "https://ismalicious.com/subscribe/pro-monthly?promo=QUOTA10",
            options: [
              {
                plan: "BASIC_MONTHLY",
                name: "Basic",
                requestsPerMonth: 2000,
                priceMonthlyEur: 49,
                url: "https://ismalicious.com/subscribe/basic-monthly?promo=QUOTA10",
              },
              {
                plan: "PRO_MONTHLY",
                name: "Pro",
                requestsPerMonth: 10000,
                priceMonthlyEur: 99,
                url: "https://ismalicious.com/subscribe/pro-monthly?promo=QUOTA10",
              },
            ],
          },
        },
        { plan: "FREE" },
      ),
      ctx,
      NOW,
    );
    expect(env?.upgrade?.options?.map((o) => o.plan)).toEqual([
      "BASIC_MONTHLY",
      "PRO_MONTHLY",
    ]);
    expect(env?.hint).toContain("Basic (2,000 requests/month, €49/month)");
    expect(env?.hint).toContain("subscribe/basic-monthly");
    expect(env?.hint).toContain("QUOTA10");
    expect(env?.hint).not.toContain("/pricing");
  });

  it("sends Pro and Enterprise to a quote, never to a plan change", () => {
    const env = envelopeFromResponse(
      response(429, {
        error: "Monthly quota exceeded",
        usage: { current: 10001, limit: 10000 },
        upgradeRequired: false,
        cta: {
          primary: "contact",
          url: "https://ismalicious.com/resources/contact?usage=enterprise&source=quota_wall",
        },
      }),
      ctx,
      NOW,
    );
    expect(env?.hint).toContain("request a quote");
    expect(env?.hint).toContain("usage=enterprise");
    expect(env?.hint).not.toContain("/pricing");
  });

  it("asks a payer on hold to settle the payment, not to buy", () => {
    const env = envelopeFromResponse(
      response(429, {
        error: "Monthly quota exceeded",
        usage: { current: 51, limit: 50 },
        upgradeRequired: false,
        billingIssue: true,
        cta: { primary: "billing", url: "https://ismalicious.com/app/account" },
      }),
      ctx,
      NOW,
    );
    expect(env?.upgrade?.billing_issue).toBe(true);
    expect(env?.hint).toContain("settle the payment");
    expect(env?.hint).not.toMatch(/pricing|Plans on offer/);
  });

  it("follows cta.url when the wall offers one plan", () => {
    const env = envelopeFromResponse(
      response(429, {
        error: "Monthly quota exceeded",
        usage: { current: 2001, limit: 2000 },
        upgradeRequired: true,
        cta: { primary: "upgrade", url: "https://ismalicious.com/app/account" },
      }),
      ctx,
      NOW,
    );
    expect(env?.hint).toContain("https://ismalicious.com/app/account");
  });

  it("falls back to /pricing only when the body offers nothing", () => {
    const env = envelopeFromResponse(
      response(429, {
        error: "Monthly quota exceeded",
        usage: { current: 51, limit: 50 },
      }),
      ctx,
      NOW,
    );
    expect(env?.upgrade).toBeUndefined();
    expect(env?.hint).toContain("https://ismalicious.com/pricing");
  });

  it("reads the keyless monthly cap as monthly, not as a 27-day burst", () => {
    const q = quotaFrom429(
      { error: "Rate limit exceeded", resetsAt: "2026-10-01T00:00:00Z" },
      {
        reason: "monthly",
        retryAfterSec: 2_329_200,
        rateLimit: { limit: 50, remaining: 0 },
      },
      NOW,
    );
    expect(q).toMatchObject({ kind: "monthly", limit: 50, retry_after: null });
    expect(q.resets_at).toBe("2026-10-01T00:00:00.000Z");
  });
});

describe("nextMonthStart", () => {
  it("rolls over the year", () => {
    expect(nextMonthStart(new Date("2026-12-31T23:59:59Z"))).toBe(
      "2027-01-01T00:00:00.000Z",
    );
  });
});
