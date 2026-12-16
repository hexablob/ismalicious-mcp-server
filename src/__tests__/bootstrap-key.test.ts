/** Tests for `bootstrap_key`'s reading of a 429 from the issuance route */
import { describe, expect, it, vi } from "vitest";

import { bootstrapKey, issuanceRefusalOf } from "../tools/bootstrap-key.js";
import type { ToolContext } from "../tools/types.js";
import { response, stubHttp } from "./helpers.js";

function ctxAnswering(status: number, json: unknown): ToolContext {
  return {
    http: stubHttp({ post: vi.fn(async () => response(status, json)) }),
    signal: new AbortController().signal,
    keyConfigured: false,
    remote: false,
    setApiKey: vi.fn(),
    now: () => new Date("2026-10-04T12:00:00Z"),
    timeoutMs: 1_000,
  };
}

/** The shared per-IP bucket's 429, as `/api/keys/instant` words it. */
const SHARED_IP_REFUSAL =
  "Too many API keys requested from this address. Try again in 11h, or create an account at https://ismalicious.com/auth/register.";

describe("issuanceRefusalOf", () => {
  it("tells this channel's bucket from the shared per-IP one", () => {
    expect(
      issuanceRefusalOf(
        "One API key per address per day on this channel. Use the key already issued.",
      ),
    ).toBe("channel");
    expect(issuanceRefusalOf(SHARED_IP_REFUSAL)).toBe("shared_ip");
  });

  it("does not read another 429 as one", () => {
    for (const message of [
      "Anonymous callers get 10 requests per hour. Register or sign in.",
      "Too many requests for this email address today. Try again in 5h.",
      "Instant API keys are paused until 00:00 UTC (in 3h): today's issuance limit is reached.",
      undefined,
    ]) {
      expect(issuanceRefusalOf(message)).toBeNull();
    }
  });
});

describe("bootstrap_key on a 429", () => {
  it("says a key was issued already only on the issuance refusal", async () => {
    const result = await bootstrapKey.call(
      { email: "a@b.co" },
      ctxAnswering(429, {
        error: "Rate limit exceeded",
        message:
          "One API key per address per day on this channel. Use the key already issued, or read it from https://ismalicious.com/app/account.",
      }),
    );
    expect(result.ok).toBe(false);
    if (result.ok) return;
    expect(result.error.quota?.kind).toBe("issuance");
    expect(result.error.hint).toContain("Use the key already issued");
  });

  it("says the shared allowance is spent, not that a key was issued, on the shared per-IP refusal", async () => {
    const result = await bootstrapKey.call(
      { email: "a@b.co" },
      ctxAnswering(429, {
        error: "Rate limit exceeded",
        message: SHARED_IP_REFUSAL,
      }),
    );
    expect(result.ok).toBe(false);
    if (result.ok) return;
    expect(result.error.message).toBe(SHARED_IP_REFUSAL);
    expect(result.error.quota).toMatchObject({ kind: "issuance", limit: 3 });
    expect(result.error.hint).toContain("shared allowance");
    expect(result.error.hint).toContain("/auth/register");
    expect(result.error.hint).not.toContain("already issued");
  });

  it("keeps the generic envelope on any other 429", async () => {
    const result = await bootstrapKey.call(
      { email: "a@b.co" },
      ctxAnswering(429, {
        error: "Rate limit exceeded",
        message:
          "Anonymous callers get 10 requests per hour. Register or sign in.",
      }),
    );
    expect(result.ok).toBe(false);
    if (result.ok) return;
    expect(result.error.quota?.kind).not.toBe("issuance");
    expect(result.error.hint ?? "").not.toContain("already issued");
  });
});
