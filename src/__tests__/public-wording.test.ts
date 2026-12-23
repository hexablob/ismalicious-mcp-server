import { readdirSync, readFileSync, statSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";

/**
 * The package is public: its sources and README name no file, store or
 * framework of the service behind the API. Tests may (they compare the
 * copies the monorepo holds).
 */
const ROOT = join(dirname(fileURLToPath(import.meta.url)), "../..");
const INTERNAL =
  /\bRust\b|\bNext\.js\b|\bRedis\b|\bPostgres|\bapps\/|\.rs\b|\bdocker\//;

function sources(dir: string): string[] {
  return readdirSync(dir).flatMap((name) => {
    const path = join(dir, name);
    if (statSync(path).isDirectory())
      return name === "__tests__" ? [] : sources(path);
    return path.endsWith(".ts") && !path.endsWith(".test.ts") ? [path] : [];
  });
}

describe("what the package says of the service", () => {
  it("names nothing internal", () => {
    const files = [
      ...sources(join(ROOT, "src")),
      join(ROOT, "README.md"),
      join(ROOT, "CHANGELOG.md"),
    ];
    const found = files.flatMap((file) =>
      readFileSync(file, "utf8")
        .split("\n")
        .flatMap((line, i) =>
          INTERNAL.test(line)
            ? [`${file.slice(ROOT.length + 1)}:${i + 1} ${line.trim()}`]
            : [],
        ),
    );
    expect(found).toEqual([]);
  });
});
