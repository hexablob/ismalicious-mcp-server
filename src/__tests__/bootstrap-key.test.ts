/** Tests for `bootstrap_key`'s reading of a 429 from the issuance route */
import { describe, expect, it, vi } from "vitest";

import { bootstrapKey, isIssuanceRefusal } from "../tools/bootstrap-key.js";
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

describe("isIssuanceRefusal", () => {
  it("recognises both issuance buckets' messages", () => {
    expect(
      isIssuanceRefusal(
        "One API key per address per day on this channel. Use the key already issued.",
      ),
    ).toBe(true);
    expect(
      isIssuanceRefusal("Too many API keys requested from this address."),
    ).toBe(true);
  });

  it("does not read another 429 as one", () => {
    expect(
      isIssuanceRefusal(
        "Anonymous callers get 10 requests per hour. Register or sign in.",
      ),
    ).toBe(false);
    expect(isIssuanceRefusal(undefined)).toBe(false);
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
