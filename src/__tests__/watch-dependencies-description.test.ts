/**
 * The `watch_dependencies` description must not promise that a re-send
 * replaces a project's file: Rust creates a new LOCKFILE source on every call,
 * so an agent following such a promise would duplicate sources and spend the
 * plan's source quota.
 */
import { describe, expect, it } from "vitest";
import { watchDependencies } from "../tools/watch-dependencies.js";

describe("watch_dependencies description", () => {
  it("says each call creates a source and points updates to the stack page", () => {
    const text = watchDependencies.description;
    expect(text).not.toMatch(/replaces its file/i);
    expect(text).toMatch(/each call creates a new watched source/i);
    expect(text).toContain("https://ismalicious.com/app/surveillance/stack");
    expect(watchDependencies.annotations?.idempotentHint).toBe(false);
  });
});
