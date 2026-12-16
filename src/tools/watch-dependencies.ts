import { invalidParams } from "../errors.js";
import { projectCreatedSource } from "../projections/surveillance.js";
import { fetchJson } from "./request.js";
import { fail, ok, type ToolDefinition } from "./types.js";
import { WATCH_TOOL, watchRefusal } from "./watch-domain.js";

/** The API refuses a larger file (build spec §2.3.2). */
export const MAX_LOCKFILE_CHARS = 5 * 1024 * 1024;

/** `LockfileFormat` (`contexts::surveillance::domain`). */
export const LOCKFILE_FORMATS = [
  "package-lock.json",
  "composer.lock",
  "requirements.txt",
  "Gemfile.lock",
  "Cargo.lock",
  "cyclonedx.json",
] as const;

/**
 * `watch_dependencies` (0.8.0): watch a project's dependencies for
 * vulnerabilities (`POST /surveillance/sources`, kind `LOCKFILE`). The file's
 * text is sent, never a path: the remote server has no disk of the caller's,
 * and the stdio server reads nothing on its own.
 */
export const watchDependencies: ToolDefinition = {
  name: "watch_dependencies",
  title: "Watch a project's dependencies for vulnerabilities",
  description:
    "Start vulnerability monitoring of a project from the text of its lockfile or SBOM: package-lock.json, composer.lock, requirements.txt, Gemfile.lock, Cargo.lock or a CycloneDX JSON SBOM (format detected when omitted). Each dependency is matched by version against OSV and NVD ranges; development dependencies are left out unless includeDev is true. Returns the source, the dependencies read (direct and transitive) and the findings already open, with priority and the version that fixes each. Each call creates a new watched source and uses one unit of the plan's source quota, even under a project name already watched: do not call it again to update a project; its file is re-uploaded at https://ismalicious.com/app/surveillance/stack. Pass the file's content, not a path (at most 5 MiB).",
  inputSchema: {
    type: "object",
    properties: {
      content: {
        type: "string",
        description: "The lockfile or SBOM text.",
        maxLength: MAX_LOCKFILE_CHARS,
      },
      name: {
        type: "string",
        description: "Project name shown in the stack, e.g. shop-frontend.",
        maxLength: 120,
      },
      format: {
        type: "string",
        enum: [...LOCKFILE_FORMATS],
        description:
          "The file's format; detected from the content when omitted.",
      },
      includeDev: {
        type: "boolean",
        description: "Also watch development dependencies (default false).",
      },
    },
    required: ["content", "name"],
    additionalProperties: false,
  },
  // A repeated lockfile upload creates another source, unlike a domain re-add:
  // Rust looks up an existing source on the DOMAIN arm only, and nothing is
  // unique on a lockfile's name. The description says so, because an agent
  // told that a re-send replaces the file would pile up duplicates, each one
  // a quota unit, with the old versions still alerting.
  annotations: { ...WATCH_TOOL, idempotentHint: false },
  requiresKey: true,
  timeoutMs: 45_000,
  maxResultBytes: 8_192,
  async call(args, ctx) {
    const content = typeof args.content === "string" ? args.content : "";
    if (!content.trim()) {
      return fail(
        invalidParams("content is required: the lockfile's text, not a path."),
      );
    }
    if (content.length > MAX_LOCKFILE_CHARS) {
      return fail(
        invalidParams("content is larger than 5 MiB; the API refuses it."),
      );
    }
    const name = typeof args.name === "string" ? args.name.trim() : "";
    if (!name || name.length > 120) {
      return fail(invalidParams("name is required (1 to 120 characters)."));
    }
    if (
      args.format !== undefined &&
      !(LOCKFILE_FORMATS as readonly unknown[]).includes(args.format)
    ) {
      return fail(
        invalidParams(`format must be one of ${LOCKFILE_FORMATS.join(", ")}.`),
      );
    }
    if (args.includeDev !== undefined && typeof args.includeDev !== "boolean") {
      return fail(invalidParams("includeDev must be a boolean."));
    }
    const body: Record<string, unknown> = {
      kind: "LOCKFILE",
      name,
      content,
      excludeDev: args.includeDev !== true,
    };
    if (args.format !== undefined) body.format = args.format;
    const fetched = await fetchJson(ctx, () =>
      ctx.http.post("/surveillance/sources", body, {
        signal: ctx.signal,
        timeoutMs: ctx.timeoutMs,
      }),
    );
    if (!fetched.ok) return fail(watchRefusal(fetched.error) ?? fetched.error);
    return ok(projectCreatedSource(fetched.json));
  },
};
