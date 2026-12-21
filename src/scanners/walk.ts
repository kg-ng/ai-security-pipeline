import type { Dirent } from "node:fs";
import { readFile, readdir, stat } from "node:fs/promises";
import { join, relative, sep } from "node:path";

export const IGNORED_DIRS = new Set([
  "node_modules",
  ".git",
  "dist",
  "build",
  "coverage",
  ".next",
  ".ai-security-pipeline",
]);

export const MAX_FILE_BYTES = 1024 * 1024;

/** Relative path with forward slashes, so predicates behave the same on every OS. */
export function relPosix(cwd: string, file: string): string {
  return relative(cwd, file).split(sep).join("/");
}

/**
 * Returns absolute paths of files whose cwd-relative posix path satisfies
 * `match`. Ignored directories are skipped; unreadable directories are skipped.
 */
export async function walkMatching(cwd: string, match: (rel: string) => boolean): Promise<string[]> {
  const acc: string[] = [];
  async function visit(dir: string): Promise<void> {
    let entries: Dirent[];
    try {
      entries = await readdir(dir, { withFileTypes: true });
    } catch {
      return;
    }
    for (const entry of entries) {
      if (IGNORED_DIRS.has(entry.name)) continue;
      const fullPath = join(dir, entry.name);
      if (entry.isDirectory()) {
        await visit(fullPath);
      } else if (entry.isFile() && match(relPosix(cwd, fullPath))) {
        acc.push(fullPath);
      }
    }
  }
  await visit(cwd);
  return acc;
}

/** Reads a file as UTF-8; returns null when it is unreadable or over 1 MB. */
export async function readSmallFile(file: string): Promise<string | null> {
  try {
    const info = await stat(file);
    if (info.size > MAX_FILE_BYTES) return null;
    return await readFile(file, "utf8");
  } catch {
    return null;
  }
}
