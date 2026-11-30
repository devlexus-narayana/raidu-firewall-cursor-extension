/**
 * Handler: preToolUse
 *
 * - Blocks access to files that are sensitive by NAME (.env, keys, ...).
 * - Files whose name only suggests sensitivity (`secrets*`) are decided by
 *   their content (RAI-4807 #9). Files a shell command prints are scanned for
 *   secrets only (RAI-5021); a full PII scan misfires on code (RAI-1893).
 * - Blocks any tool input (a Write, an Edit, a command, MCP arguments) that
 *   carries a value the firewall blocked earlier (RAI-4807 #7).
 * - Scans shell commands for secrets and exfiltration patterns.
 */

import * as fs from 'node:fs';
import * as path from 'node:path';
import { audit, incStat } from '../lib/audit';
import { findBlockedValues, rememberBlockedValues } from '../lib/blocked-values';
import { isImagePath } from '../lib/content';
import { allow, deny, ids } from '../lib/helpers';
import { blockImageRead, resolveToolPath } from '../lib/image-scan';
import { inspectFile } from '../lib/inspect';
import { classifySensitiveFile, commandPathTokens, type FileToInspect, findSensitiveToolAccess } from '../lib/policy';
import { entitySummary, formatEntities, scanText } from '../lib/redaction';
import { reportBlock, reportScanBlockIfUnrecorded } from '../lib/report';
import { checkFileForSecrets, commandReadsFiles } from '../lib/secret-scan';
import type { HookEvent, HookResponse } from '../lib/types';

const EXFIL_PATTERNS: RegExp[] = [/curl\s+.*(-d|--data)/i, /wget\s+.*--post/i, /scp\s+.*@/, /rsync\s+.*@/, /nc\s+-/];

export function handlePreToolUse(event: HookEvent): HookResponse {
  const tool = event.tool_name || '';
  const input = event.tool_input || {};

  // A value blocked earlier must not be written, run or sent by the agent.
  const reused = findBlockedValues(JSON.stringify(input));
  if (reused.length > 0) {
    incStat('commandsBlocked');
    audit({
      event: 'preToolUse',
      action: 'blocked',
      tool,
      reason: 'previously_blocked_value',
      entities: reused.map((type) => ({ type, score: 1 })),
      ...ids(event),
    });
    reportBlock(event, {
      event: 'preToolUse',
      kind: 'sensitive_data',
      detector: 'local',
      tool,
      entityTypes: reused,
      rule: 'previously_blocked_value',
    });
    return deny(
      `Blocked ${tool}: it uses a value Raidu Firewall blocked earlier (${reused.join(', ')}). Ask the user to provide it through an approved workflow instead.`,
    );
  }

  // Block access to files that are sensitive by name; collect the ones to inspect.
  const toInspect: FileToInspect[] = [];
  const hit = findSensitiveToolAccess(input, toInspect);
  if (hit) {
    incStat('commandsBlocked');
    audit({ event: 'preToolUse', action: 'blocked', tool, reason: hit.message, ...ids(event) });
    reportBlock(event, {
      event: 'preToolUse',
      kind: hit.kind,
      detector: 'local',
      tool,
      rule: hit.rule,
      fileName: hit.fileName,
    });
    return deny(hit.message);
  }

  // An image the agent is about to open (Cursor saves chat images to the
  // workspace and the agent reads them with the Read tool).
  // Only tools that READ the file (Read): a Write of the image is Cursor saving it.
  if (/^read/i.test(tool) && typeof input.file_path === 'string' && isImagePath(input.file_path)) {
    const blocked = blockImageRead(
      event,
      'preToolUse',
      resolveToolPath(input.file_path, event.cwd, event.workspace_roots),
    );
    if (blocked) return blocked;
  }

  for (const f of toInspect.slice(0, 5)) {
    incStat('totalScans');
    const r = inspectFile(f.filePath, f.rule, undefined, event.cwd);
    if (r.block) {
      incStat('commandsBlocked');
      audit({
        event: 'preToolUse',
        action: 'blocked',
        tool,
        reason: `content (${f.rule})`,
        entities: entitySummary(r.scan.entities),
        ...ids(event),
      });
      reportScanBlockIfUnrecorded(event, r.scan, { event: 'preToolUse', tool });
      return deny(`Blocked access to ${r.fileName}: it contains ${formatEntities(r.scan.entities)}.`);
    }
  }

  // A command that prints a file reads it as surely as the Read tool (RAI-5021).
  if ((tool === 'Shell' || tool === 'Bash') && typeof input.command === 'string') {
    const blocked = blockShellReadOfSecrets(event, 'preToolUse', input.command, tool);
    if (blocked) return blocked;
  }

  // Scan Shell/Bash commands for secrets + exfiltration
  if ((tool === 'Shell' || tool === 'Bash') && input.command) {
    incStat('totalScans');
    const scan = scanText(input.command as string, 'command');
    const { entities } = scan;
    if (entities.length > 0) {
      incStat('piiFound', entities.length);
      incStat('commandsBlocked');
      audit({
        event: 'preToolUse',
        action: 'blocked',
        tool,
        command: (input.command as string).slice(0, 500),
        entities: entitySummary(entities),
        ...ids(event),
      });
      rememberBlockedValues(entities);
      reportScanBlockIfUnrecorded(event, scan, { event: 'preToolUse', tool });
      return deny(`Blocked command. Contains ${formatEntities(entities)}.`);
    }
    if (EXFIL_PATTERNS.some((p) => p.test(input.command as string))) {
      incStat('commandsBlocked');
      audit({
        event: 'preToolUse',
        action: 'blocked',
        tool,
        command: (input.command as string).slice(0, 500),
        reason: 'data exfiltration',
        ...ids(event),
      });
      reportBlock(event, { event: 'preToolUse', kind: 'exfiltration', detector: 'local', tool });
      return deny('Blocked command. Data exfiltration pattern detected.');
    }
  }

  audit({ event: 'preToolUse', action: 'allowed', tool, ...ids(event) });
  return allow();
}

/** Files a command reads, at most this many per command. */
const MAX_COMMAND_FILES = 5;

/**
 * Block a shell command that prints a file holding secrets (`cat
 * customer_data.txt`). Files protected by name are handled before this; here
 * the files with ordinary names get the secrets-only scan. Only commands that
 * read content count: `git add` or `rm` of the file prints nothing of it.
 */
export function blockShellReadOfSecrets(
  event: HookEvent,
  hookEvent: 'preToolUse' | 'beforeShellExecution',
  command: string,
  tool = 'Shell',
): HookResponse | null {
  if (!commandReadsFiles(command)) return null;
  let checked = 0;
  for (const token of commandPathTokens(command)) {
    if (checked >= MAX_COMMAND_FILES) break;
    const filePath = resolveToolPath(token, event.cwd, event.workspace_roots);
    if (!isRegularFile(filePath) || classifySensitiveFile(filePath)) continue;
    checked++;
    const r = checkFileForSecrets(filePath);
    if (!r.block) continue;
    const fileName = path.basename(filePath);
    const types = [...r.entities.map((e) => e.type), ...r.reused];
    const rule = r.entities.length > 0 ? 'secrets_in_file' : 'previously_blocked_value';
    incStat('commandsBlocked');
    rememberBlockedValues(r.entities);
    audit({
      event: hookEvent,
      action: 'blocked',
      tool,
      command: command.slice(0, 500),
      filePath,
      reason: rule,
      entities: r.entities.length > 0 ? entitySummary(r.entities) : types.map((type) => ({ type, score: 1 })),
      ...ids(event),
    });
    reportBlock(event, {
      event: hookEvent,
      kind: 'sensitive_data',
      detector: 'local',
      tool,
      entityTypes: types,
      rule,
      fileName,
    });
    return deny(
      r.entities.length > 0
        ? `Blocked command: ${fileName} contains ${formatEntities(r.entities)}.`
        : `Blocked command: ${fileName} contains a value Raidu Firewall blocked earlier (${r.reused.join(', ')}).`,
    );
  }
  return null;
}

function isRegularFile(p: string): boolean {
  try {
    return fs.statSync(p).isFile();
  } catch {
    return false;
  }
}
