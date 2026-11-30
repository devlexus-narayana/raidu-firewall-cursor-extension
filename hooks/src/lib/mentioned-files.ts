/**
 * Files a prompt names in plain text (RAI-5021).
 *
 * "Read customer_data.txt and list the credentials" carries no attachment: the
 * agent finds the file and reads it on its own. Finding the named file before
 * the prompt is sent lets the firewall decide on its content up front, with a
 * clear message, instead of after the model has it.
 *
 * Bounded: at most MAX_CANDIDATES names per prompt, and a bare name not found
 * at a workspace root is searched for with a capped directory walk.
 */

import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';

const MAX_CANDIDATES = 10;
const MAX_FILES = 3;
/** Directory walk budget per prompt, for a bare file name. */
const WALK_MAX_ENTRIES = 20_000;
const WALK_MAX_DEPTH = 8;
const WALK_MAX_MS = 150;
const SKIP_DIRS = new Set([
  'node_modules',
  '.git',
  'dist',
  'build',
  'out',
  '.next',
  '.nuxt',
  'vendor',
  'target',
  '__pycache__',
  '.venv',
  'venv',
  'coverage',
  '.cache',
  '.idea',
  '.vscode',
]);

/**
 * Words with an extension: `customer_data.txt`, `@config/app.yaml`,
 * `"./data/users.csv"`. A trailing sentence period is not part of the name.
 */
const FILE_TOKEN =
  /(?:^|[\s"'`(@[])((?:[A-Za-z]:)?[\w.~/\\-]*[\w-]\.[A-Za-z0-9]{1,10})(?=$|[\s"'`),:;!?\]]|\.(?:\s|$))/g;

/** Extensions read as data or documents: scanned in full (PII and secrets). */
const DATA_EXTENSIONS = new Set([
  '.txt',
  '.text',
  '.csv',
  '.tsv',
  '.json',
  '.jsonl',
  '.ndjson',
  '.md',
  '.markdown',
  '.log',
  '.xml',
  '.yaml',
  '.yml',
  '.ini',
  '.cfg',
  '.conf',
  '.properties',
  '.toml',
  '.sql',
  '.rtf',
  '.dat',
]);

/**
 * Data and documents get the full scan; anything else (source code above all)
 * gets the secrets-only scan, because PII detection misfires on code (RAI-1893).
 */
export function isDataFile(filePath: string): boolean {
  return DATA_EXTENSIONS.has(path.extname(filePath).toLowerCase());
}

function isFile(p: string): boolean {
  try {
    return fs.statSync(p).isFile();
  } catch {
    return false;
  }
}

/** One capped walk for every bare name not found at a root; first match per name. */
function findByNames(roots: string[], names: Set<string>): Map<string, string> {
  const hits = new Map<string, string>();
  if (names.size === 0) return hits;
  const deadline = Date.now() + WALK_MAX_MS;
  let entries = 0;
  const queue: Array<{ dir: string; depth: number }> = roots.map((dir) => ({ dir, depth: 0 }));
  while (queue.length > 0 && hits.size < names.size) {
    const { dir, depth } = queue.shift() as { dir: string; depth: number };
    let list: fs.Dirent[];
    try {
      list = fs.readdirSync(dir, { withFileTypes: true });
    } catch {
      continue;
    }
    for (const d of list) {
      if (++entries > WALK_MAX_ENTRIES || Date.now() > deadline) return hits;
      if (d.isFile() && names.has(d.name) && !hits.has(d.name)) hits.set(d.name, path.join(dir, d.name));
      else if (d.isDirectory() && depth < WALK_MAX_DEPTH && !SKIP_DIRS.has(d.name)) {
        queue.push({ dir: path.join(dir, d.name), depth: depth + 1 });
      }
    }
  }
  return hits;
}

/** The file a token names, relative to a root or absolute; null if not found there. */
function resolveDirect(token: string, roots: string[]): string | null {
  const name = token.replace(/^~(?=[/\\])/, os.homedir());
  if (path.isAbsolute(name)) return isFile(name) ? name : null;
  for (const root of roots) {
    const p = path.resolve(root, name);
    if (isFile(p)) return p;
  }
  return null;
}

/**
 * Absolute paths of existing files the prompt names, at most MAX_FILES.
 * @param exclude absolute paths already handled (attachments)
 */
export function findMentionedFiles(
  prompt: string,
  roots: string[],
  exclude: ReadonlySet<string> = new Set(),
): string[] {
  const usableRoots = [...new Set(roots.filter(Boolean))];
  if (!prompt || usableRoots.length === 0) return [];
  const tokens = new Set<string>();
  for (const m of prompt.matchAll(FILE_TOKEN)) {
    if (tokens.size >= MAX_CANDIDATES) break;
    tokens.add(m[1]);
  }
  const found: string[] = [];
  const add = (p: string | null | undefined) => {
    if (p && !exclude.has(p) && !found.includes(p) && found.length < MAX_FILES) found.push(p);
  };
  // A bare name may live anywhere in the workspace: look for those in one walk.
  const bare = new Set<string>();
  for (const t of tokens) {
    const p = resolveDirect(t, usableRoots);
    if (p) add(p);
    else if (!/[/\\]/.test(t)) bare.add(t);
  }
  if (found.length < MAX_FILES) for (const p of findByNames(usableRoots, bare).values()) add(p);
  return found;
}
