/**
 * Secrets-only scan for files whose name says nothing about them (RAI-5021).
 *
 * A file named `customer_data.txt` matches no policy pattern, so it used to be
 * read without a look at its content: the agent read AWS keys, an OpenAI key
 * and a database password from it and repeated them in its reply. The reply
 * hook cannot block anything, so the only place to stop it is the read.
 *
 * Scanning every file read for PII is what RAI-1893 removed: names, phones and
 * emails fire on ordinary source code. This scan looks for SECRETS only, whose
 * shapes (AKIA..., sk-..., a PEM body, user:password@host) do not occur in code
 * by accident, and drops placeholders (AKIA...EXAMPLE, sk-xxxx, ${DB_PASS},
 * localhost passwords). It runs locally: no Tower call, a few milliseconds.
 */

import { findBlockedValues } from './blocked-values';
import { isScannableText, readTextForScan } from './content';
import { PIIScanner } from './scanner';
import type { EntityMatch } from './types';

/** Scanner types that are secrets by shape. PRIVATE_KEY is matched below, with its body. */
const SECRET_TYPES: ReadonlySet<string> = new Set([
  'API_KEY_ANTHROPIC',
  'API_KEY_OPENAI',
  'API_KEY_GITHUB',
  'API_KEY_SLACK',
  'API_KEY_GOOGLE',
  'AWS_ACCESS_KEY',
  'CONNECTION_STRING',
  'JWT_TOKEN',
  'BEARER_TOKEN',
]);

/** Read at most this much of a file; secrets sit near the top of anything bigger. */
const MAX_SCAN_BYTES = 1_000_000;
const CHUNK = 100_000;
/** Chunks overlap so a key split across a boundary is still seen whole. */
const OVERLAP = 2_000;
/** Previously blocked values are looked for in this much of the file. */
const MAX_REUSE_BYTES = 200_000;

/** Generated files: hashes and bundles, never a hand-written secret. */
const SKIP_FILE =
  /(?:^|[/\\])(?:package-lock\.json|npm-shrinkwrap\.json|yarn\.lock|pnpm-lock\.yaml|bun\.lockb?|composer\.lock|Gemfile\.lock|Cargo\.lock|poetry\.lock|Pipfile\.lock|go\.sum)$|\.(?:min\.js|min\.css|map|lock|svg)$/i;

/** Values written as a stand-in for a real one, including keyboard-run fakes (ghp_1234567890..., sk-abc123...). */
const PLACEHOLDER =
  /example|sample|dummy|placeholder|your[_-]|changeme|change[_-]me|replace[_-]?me|redacted|fake|x{4,}|\*{3,}|\.{3}|<[^>]*>|\$\{|\{\{|%[sd]\b|0123456789|1234567890|abcdefghij|abc123/i;

/**
 * Test code and documentation (READMEs, .d.ts API docs) are full of realistic
 * fake secrets. Only secrets by shape count there, not NAME = value.
 */
const DOC_PATH = /\.(?:md|markdown|mdx|rst|adoc|d\.ts)$/i;
const TEST_PATH =
  /(?:^|[/\\])(?:__tests__|__mocks__|tests?|spec|fixtures?|mocks?|testdata|e2e)(?:[/\\])|\.(?:spec|test|e2e)\.[A-Za-z0-9]+$|_test\.(?:go|py)$|(?:^|[/\\])test_[^/\\]+\.py$/i;

/** A hard-coded secret is one token: no code (parens, regex syntax, commas), not a UUID. */
const TOKEN_VALUE = /^[A-Za-z0-9_\-+/=.~!@#%&]+$/;
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/** Passwords in connection strings that are local defaults, not secrets. */
const DEFAULT_PASSWORDS = new Set([
  'password',
  'pass',
  'passwd',
  'pwd',
  'secret',
  'postgres',
  'postgresql',
  'mysql',
  'mongo',
  'mongodb',
  'redis',
  'root',
  'admin',
  'guest',
  'test',
  'user',
  'example',
  'somepassword',
  'mypassword',
  'yourpassword',
  'secretpassword',
  'password123',
  'pass123',
]);
const LOCAL_HOSTS = /^(?:localhost|127\.0\.0\.1|0\.0\.0\.0|\[?::1\]?|host\.docker\.internal)$/i;

const PRIVATE_KEY =
  /-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY(?: BLOCK)?-----(?:\s|\\n|\\r)*([A-Za-z0-9+/=]{64,})/g;

/** An AWS secret key has no prefix: only trusted under its own variable name. */
const AWS_SECRET_KEY =
  /\b(?:aws_?secret_?(?:access_?)?key|secret_?access_?key)\b["']?\s*[:=]\s*["']?([A-Za-z0-9/+]{40})(?![A-Za-z0-9/+=])/gi;

/**
 * A secret assigned to a variable named for it: `JWT_SECRET=...`,
 * `"client_secret": "..."`. Strict on the value (long, random-looking), so
 * `password = req.body.password` and `secret: config.secret` never match.
 */
const NAMED_SECRET =
  /\b([A-Za-z0-9_.-]*(?:secret|passw(?:or)?d|api_?key|access_?key|private_?key|(?:auth|access|refresh|bearer|api)_?token)[A-Za-z0-9_.-]*)["']?\s*[:=]\s*(["'`]?)([^\s"'`]{20,200})\2/gi;

const scanner = new PIIScanner();

function distinctChars(s: string): number {
  return new Set(s).size;
}

function looksRandom(value: string, minDistinct: number): boolean {
  return /[0-9]/.test(value) && /[A-Za-z]/.test(value) && distinctChars(value) >= minDistinct;
}

function decodeJsonSegment(seg: string): Record<string, unknown> | null {
  try {
    const parsed = JSON.parse(Buffer.from(seg, 'base64url').toString('utf-8'));
    return parsed && typeof parsed === 'object' ? (parsed as Record<string, unknown>) : null;
  } catch {
    return null;
  }
}

/** Is a match a real secret rather than a placeholder or a documentation sample? */
function isRealSecret(e: EntityMatch): boolean {
  const v = e.value;
  if (PLACEHOLDER.test(v)) return false;
  switch (e.type) {
    case 'CONNECTION_STRING': {
      // Only a password makes it a secret: postgres://db:5432/app carries none.
      const afterScheme = v.slice(v.indexOf('://') + 3);
      const authority = afterScheme.split(/[/?#]/)[0];
      const at = authority.lastIndexOf('@');
      if (at < 0) return false;
      const userinfo = authority.slice(0, at);
      const host = authority.slice(at + 1).replace(/:\d+$/, '');
      const colon = userinfo.indexOf(':');
      if (colon < 0) return false;
      const user = userinfo.slice(0, colon);
      const password = decodeURIComponentSafe(userinfo.slice(colon + 1));
      if (password.length < 6 || /^[$%]/.test(password)) return false;
      if (password === user || DEFAULT_PASSWORDS.has(password.toLowerCase())) return false;
      if (LOCAL_HOSTS.test(host)) return false;
      return true;
    }
    case 'JWT_TOKEN': {
      const [header, payload] = v.split('.');
      const h = decodeJsonSegment(header);
      if (!h || typeof h.alg !== 'string') return false;
      // The jwt.io sample token, pasted into docs and tests everywhere.
      const p = decodeJsonSegment(payload);
      if (p?.sub === '1234567890' && p?.name === 'John Doe') return false;
      return true;
    }
    case 'API_KEY_OPENAI':
      // Real keys carry a long random run (sk-<48>, sk-proj-<156>); sk-key-with-dashes_12345 is a test string.
      return looksRandom(v, 10) && Math.max(...v.split(/[-_]/).map((seg) => seg.length)) >= 16;
    case 'AWS_ACCESS_KEY':
      return looksRandom(v.slice(4), 8);
    default:
      // API keys and bearer tokens: random-looking, not `sk-aaaaaaaaaaaaaaaaaaaa`.
      return looksRandom(v, 10);
  }
}

function decodeURIComponentSafe(s: string): string {
  try {
    return decodeURIComponent(s);
  } catch {
    return s;
  }
}

function pushMatches(out: EntityMatch[], text: string, offset: number, re: RegExp, type: string, valueGroup: number) {
  re.lastIndex = 0;
  for (const m of text.matchAll(re)) {
    const value = m[valueGroup];
    if (!value) continue;
    const start = (m.index ?? 0) + offset;
    out.push({ type, value, start, end: start + m[0].length, score: 0.95 });
  }
}

function scanChunk(text: string, offset: number, inTest: boolean): EntityMatch[] {
  const found: EntityMatch[] = scanner
    .scan(text, SECRET_TYPES)
    .entities.map((e) => ({ ...e, start: e.start + offset, end: e.end + offset }))
    .filter(isRealSecret);

  const extra: EntityMatch[] = [];
  pushMatches(extra, text, offset, PRIVATE_KEY, 'PRIVATE_KEY', 1);
  pushMatches(extra, text, offset, AWS_SECRET_KEY, 'AWS_SECRET_KEY', 1);
  for (const e of extra) {
    if (e.type === 'AWS_SECRET_KEY' && (PLACEHOLDER.test(e.value) || !looksRandom(e.value, 12))) continue;
    found.push(e);
  }

  if (inTest) return found;
  for (const m of text.matchAll(NAMED_SECRET)) {
    const value = m[3];
    if (PLACEHOLDER.test(value) || /\btest\b|mock|fixture/i.test(value)) continue;
    if (!TOKEN_VALUE.test(value) || UUID.test(value) || value.startsWith('/')) continue;
    // A variable or a lookup, not a literal: config.secret, process.env.X, os.environ[...]
    if (/^[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*|\[)/.test(value) || /^[$%]/.test(value)) continue;
    if (!looksRandom(value, 12)) continue;
    const start = (m.index ?? 0) + offset;
    found.push({ type: 'HARDCODED_SECRET', value, start, end: start + m[0].length, score: 0.9 });
  }
  return found;
}

/**
 * Real secrets in `text`, deduplicated by value.
 * @param filePath used to recognise test code, where only secrets by shape count
 */
export function scanSecrets(text: string, filePath = ''): EntityMatch[] {
  const inTest = TEST_PATH.test(filePath) || DOC_PATH.test(filePath);
  const all: EntityMatch[] = [];
  const limit = Math.min(text.length, MAX_SCAN_BYTES);
  for (let i = 0; i < limit; i += CHUNK) {
    all.push(...scanChunk(text.slice(i, Math.min(limit, i + CHUNK + OVERLAP)), i, inTest));
  }
  // Overlapping chunks and overlapping patterns find a value twice; a value
  // inside another match (a key inside a NAMED_SECRET) is the same secret.
  const seen = new Set<string>();
  const out: EntityMatch[] = [];
  // Longest first; on a tie the named type wins over the generic HARDCODED_SECRET.
  const generic = (e: EntityMatch) => (e.type === 'HARDCODED_SECRET' ? 1 : 0);
  for (const e of all.sort((a, b) => b.value.length - a.value.length || generic(a) - generic(b))) {
    if ([...seen].some((s) => s.includes(e.value))) continue;
    seen.add(e.value);
    out.push(e);
  }
  return out.sort((a, b) => a.start - b.start);
}

export type SecretCheck =
  | { block: false; outcome: 'clean' | 'skipped' | 'unscanned' }
  | { block: true; entities: EntityMatch[]; reused: string[] };

/**
 * Should reading this file be blocked for the secrets in it?
 *
 * Also blocks a file holding a value the firewall blocked earlier (a prompt
 * that named this file and was blocked for its content, RAI-5021), so the
 * agent cannot read it in a later turn.
 *
 * @param content the file content when the editor handed it to the hook;
 *                otherwise `absPath` is read from disk.
 */
export function checkFileForSecrets(absPath: string, content?: string): SecretCheck {
  if (SKIP_FILE.test(absPath)) return { block: false, outcome: 'skipped' };
  let text: string | undefined;
  if (typeof content === 'string') {
    if (isScannableText(content)) text = content;
  } else {
    const read = readTextForScan(absPath, MAX_SCAN_BYTES);
    if (read.ok) text = read.text;
  }
  if (text === undefined) return { block: false, outcome: 'unscanned' };
  if (!text.trim()) return { block: false, outcome: 'clean' };

  const entities = scanSecrets(text, absPath);
  const reused = findBlockedValues(text.slice(0, MAX_REUSE_BYTES));
  if (entities.length === 0 && reused.length === 0) return { block: false, outcome: 'clean' };
  return { block: true, entities, reused };
}

/** Commands that print or search a file's content (its output reaches the model). */
const READING_COMMANDS = new Set([
  'cat',
  'bat',
  'batcat',
  'head',
  'tail',
  'less',
  'more',
  'grep',
  'egrep',
  'fgrep',
  'rg',
  'ag',
  'ack',
  'awk',
  'gawk',
  'sed',
  'cut',
  'sort',
  'uniq',
  'strings',
  'xxd',
  'hexdump',
  'od',
  'base64',
  'jq',
  'yq',
  'nl',
  'tac',
  'diff',
  'column',
  'iconv',
  'type',
  'get-content',
  'gc',
]);

/**
 * Does the command read file content? Only then do the files it names need a
 * look: `git add customer_data.txt` or `rm notes.txt` print nothing of them.
 */
export function commandReadsFiles(command: string): boolean {
  for (const segment of command.split(/\|\||&&|[|;\n]/)) {
    const words = segment.trim().split(/\s+/);
    // Skip `sudo`, env assignments (`LC_ALL=C grep ...`).
    let i = 0;
    while (i < words.length && (words[i] === 'sudo' || /^[A-Za-z_][A-Za-z0-9_]*=/.test(words[i]))) i++;
    const verb = (words[i] || '').split(/[/\\]/).pop()?.toLowerCase() || '';
    if (READING_COMMANDS.has(verb)) return true;
  }
  return /<\s*[^\s<]/.test(command);
}
