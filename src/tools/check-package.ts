import { invalidParams } from "../errors.js";
import {
  projectPackage,
  projectPackages,
  type PackageEntry,
} from "../projections/package.js";
import { fetchJson } from "./request.js";
import { fail, ok, READ_ONLY_TOOL, type ToolDefinition } from "./types.js";

/** The API's ceiling on one batch (`POST /check/packages`). */
export const CHECK_PACKAGES_MAX = 1_000;
/** npm allows 214 characters; a Go module path or a Maven id may run longer. */
const MAX_NAME_CHARS = 253;
const MAX_VERSION_CHARS = 128;

/**
 * The registries the package lists cover, as the API names them. It
 * also reads the usual spellings (`PyPI`, `crates.io`, `golang`).
 */
export const PACKAGE_REGISTRIES = [
  "npm",
  "pypi",
  "go",
  "maven",
  "crates",
  "rubygems",
  "nuget",
  "packagist",
  "hex",
  "github-actions",
  "vscode-extension",
  "browser-extension",
] as const;

type Entry = string | PackageEntry;

type Parsed =
  | { ok: true; kind: "one"; query: URLSearchParams }
  | { ok: true; kind: "batch"; packages: Entry[] }
  | { ok: false; message: string };

function text(value: unknown): string | undefined {
  return typeof value === "string" && value.trim() !== ""
    ? value.trim()
    : undefined;
}

/** One entry of `packages`, checked as far as the schema says. */
function entryOf(
  value: unknown,
): { ok: true; entry: Entry } | { ok: false; message: string } {
  if (typeof value === "string") {
    const name = value.trim();
    if (!name) return { ok: false, message: "a package is an empty string." };
    if (name.length > MAX_NAME_CHARS + MAX_VERSION_CHARS + 1)
      return {
        ok: false,
        message: "a package is longer than a name and a release.",
      };
    return { ok: true, entry: name };
  }
  if (!value || typeof value !== "object" || Array.isArray(value))
    return {
      ok: false,
      message: "each package is { name, version?, registry? } or a string.",
    };
  const record = value as Record<string, unknown>;
  const name = text(record.name);
  if (!name) return { ok: false, message: "each package needs a name." };
  if (name.length > MAX_NAME_CHARS)
    return {
      ok: false,
      message: `a package name is longer than ${MAX_NAME_CHARS} characters.`,
    };
  const version = text(record.version);
  if (version && version.length > MAX_VERSION_CHARS)
    return {
      ok: false,
      message: `a version is longer than ${MAX_VERSION_CHARS} characters.`,
    };
  const registry = text(record.registry);
  return {
    ok: true,
    entry: {
      name,
      ...(version ? { version } : {}),
      ...(registry ? { registry } : {}),
    },
  };
}

/**
 * The call as sent, shared by the call and the cache key. Refused here, at
 * no cost: no name and no packages, both, an empty or oversized batch, an
 * entry with no name. The API checks the rest (a name it cannot read, an
 * unknown registry), at no cost either.
 */
function parse(args: Record<string, unknown>): Parsed {
  const name = text(args.name);
  if (args.packages !== undefined) {
    if (name) return { ok: false, message: "give name or packages, not both." };
    if (!Array.isArray(args.packages) || args.packages.length === 0)
      return { ok: false, message: "packages must be a non-empty array." };
    if (args.packages.length > CHECK_PACKAGES_MAX)
      return {
        ok: false,
        message: `packages holds ${args.packages.length} entries; the ceiling is ${CHECK_PACKAGES_MAX} per call (each distinct package costs one request).`,
      };
    const packages: Entry[] = [];
    for (const value of args.packages) {
      const checked = entryOf(value);
      if (!checked.ok) return checked;
      packages.push(checked.entry);
    }
    return { ok: true, kind: "batch", packages };
  }
  if (!name)
    return {
      ok: false,
      message: "name is required (or packages, for up to 1,000 at once).",
    };
  if (name.length > MAX_NAME_CHARS + MAX_VERSION_CHARS + 1)
    return {
      ok: false,
      message: `name is longer than ${MAX_NAME_CHARS} characters.`,
    };
  const query = new URLSearchParams({ name });
  const version = text(args.version);
  if (version) {
    if (version.length > MAX_VERSION_CHARS)
      return {
        ok: false,
        message: `version is longer than ${MAX_VERSION_CHARS} characters.`,
      };
    query.set("version", version);
  }
  const registry = text(args.registry);
  if (registry) query.set("registry", registry);
  return { ok: true, kind: "one", query };
}

export const checkPackage: ToolDefinition = {
  name: "check_package",
  title: "Check a package or a lockfile's dependencies",
  description: `Use before installing a dependency, or to audit a lockfile or an SBOM for malicious packages and compromised releases. Whether a package dependency is listed as malicious, or the release installed as a compromised release of a legitimate package (the supply-chain worm waves): npm, PyPI, Go, Maven, crates.io, RubyGems, NuGet, Packagist, Hex, GitHub Actions, VS Code and browser extensions. Give \`name\` (with \`version\` for the release your lockfile pins, and \`registry\` to keep that registry's listings only: the npm package and the PyPI project of one name are told apart), or \`packages\` with up to ${CHECK_PACKAGES_MAX} of them to check a lockfile in one call. verdict: malicious (every release), compromised-release (the release asked is listed; without version, the package has listed releases), compromised-other-release (it has listed compromised releases, not this one), not-listed, or no-verdict with reason held (a widely used name, an extension its lists do not accuse, or compromised releases that explain the listing), stale (no list carries it any more) or reviewed (cleared after a review). not-listed and no-verdict are not safety verdicts. The answer is the one the package's page on ismalicious.com gives, and links it. A batch lists every package that is not not-listed, worst first, and counts the rest. Costs one request of the monthly quota per distinct package.`,
  inputSchema: {
    type: "object",
    properties: {
      name: {
        type: "string",
        description:
          "The package name as its registry spells it: @scope/name, group:artifact, a Go module path, an extension id. name@version asks about that release.",
        minLength: 1,
        maxLength: MAX_NAME_CHARS,
      },
      version: {
        type: "string",
        description: "The release, as the lockfile pins it (5.6.1).",
        maxLength: MAX_VERSION_CHARS,
      },
      registry: {
        type: "string",
        enum: [...PACKAGE_REGISTRIES],
        description:
          "Keep this registry's listings only. Listings that state no registry are kept.",
      },
      packages: {
        type: "array",
        minItems: 1,
        maxItems: CHECK_PACKAGES_MAX,
        description:
          "Instead of name: up to 1,000 packages, each { name, version?, registry? } or a string (name or name@version), e.g. every dependency of a lockfile.",
        items: {
          anyOf: [
            { type: "string", minLength: 1 },
            {
              type: "object",
              properties: {
                name: { type: "string", minLength: 1 },
                version: { type: "string" },
                registry: { type: "string", enum: [...PACKAGE_REGISTRIES] },
              },
              required: ["name"],
              additionalProperties: false,
            },
          ],
        },
      },
    },
    additionalProperties: false,
  },
  annotations: READ_ONLY_TOOL,
  // The website serves it (`/api/check/package`), not the API host.
  surface: "web",
  requiresKey: true,
  timeoutMs: 30_000,
  maxResultBytes: 49_152,
  listCap: {
    field: "findings",
    describe: (_kept, omitted) => ({
      findingsOmitted: omitted.length,
    }),
  },
  cacheTtlSec: 60,
  cacheArgs: (args) => {
    const parsed = parse(args);
    if (!parsed.ok) return args;
    return parsed.kind === "one"
      ? { one: parsed.query.toString() }
      : { batch: parsed.packages };
  },
  async call(args, ctx) {
    const parsed = parse(args);
    if (!parsed.ok) return fail(invalidParams(parsed.message));
    if (parsed.kind === "one") {
      const fetched = await fetchJson(ctx, () =>
        ctx.http.get(`/check/package?${parsed.query.toString()}`, {
          signal: ctx.signal,
          timeoutMs: ctx.timeoutMs,
        }),
      );
      if (!fetched.ok) return fail(fetched.error);
      const row = projectPackage(fetched.json);
      if (!row)
        return fail({
          error: "upstream_error",
          message:
            "The API answered with something that is not a package verdict.",
        });
      return ok(row);
    }
    const fetched = await fetchJson(ctx, () =>
      ctx.http.post(
        "/check/packages",
        { packages: parsed.packages },
        { signal: ctx.signal, timeoutMs: ctx.timeoutMs },
      ),
    );
    if (!fetched.ok) return fail(fetched.error);
    return ok(projectPackages(fetched.json, parsed.packages));
  },
};
