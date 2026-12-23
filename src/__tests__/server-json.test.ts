/**
 * The registry entry's links.
 *
 * `websiteUrl` is the page the MCP registry sends a reader to. Until
 * 2026-11-04 it was `/prompt-injection-scanner`, a page about one of the
 * fourteen tools whose demo needs a session, while `package.json` already
 * named `/mcp`, the page that lists every tool and the install (audit of
 * 2026-11-03, integrations-3). The registry reads `server.json` on the next
 * publish only, so the two are held together here rather than by memory.
 *
 * Its links to the site carry the registry's campaign tag since 2026-11-27,
 * so a signup it brings is attributed; the page is still npm's homepage.
 */
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";

const pkgDir = join(dirname(fileURLToPath(import.meta.url)), "..", "..");
const read = (file: string) =>
  JSON.parse(readFileSync(join(pkgDir, file), "utf8")) as Record<
    string,
    unknown
  >;

/** The registry's campaign tag (growth funnel report of 2026-11-26, C7). */
const REGISTRY_UTM =
  "utm_source=mcp-registry&utm_medium=registry&utm_campaign=mcp-server";

describe("server.json", () => {
  it("sends the registry's reader to the MCP page, as npm does", () => {
    const server = read("server.json");
    const pkg = read("package.json");
    const website = new URL(String(server.websiteUrl));
    expect(`${website.origin}${website.pathname}`).toBe(
      "https://ismalicious.com/mcp",
    );
    expect(`${website.origin}${website.pathname}`).toBe(pkg.homepage);
  });

  it("tags every link to the site a registry reader follows", () => {
    // The API hosts and the API base URL are configuration values, not
    // links; the registry page and where a key is made are.
    const text = readFileSync(join(pkgDir, "server.json"), "utf8");
    const links = [
      ...text.matchAll(
        /https:\/\/ismalicious\.com\/(?:mcp|app\/account|auth\/register)[^"\s]*/g,
      ),
    ].map((match) => match[0].replace(/\.$/, ""));
    expect(links.length).toBe(5);
    for (const link of links) {
      expect(new URL(link).search, link).toBe(`?${REGISTRY_UTM}`);
    }
  });
});
