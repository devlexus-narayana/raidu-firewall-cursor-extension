/**
 * Handlers: beforeShellExecution, afterShellExecution
 */

import { audit, incStat } from '../lib/audit';
import { findBlockedValues, rememberBlockedValues } from '../lib/blocked-values';
import { allow, deny, ids } from '../lib/helpers';
import { entitySummary, formatEntities, scanText, scanTextLocal } from '../lib/redaction';
import { reportBlock, reportScanBlockIfUnrecorded } from '../lib/report';
import type { HookEvent, HookResponse } from '../lib/types';
import { blockShellReadOfSecrets } from './tool-use';

// ---------------------------------------------------------------------------
// Exfiltration patterns (same as tool-use, needed for shell handler)
// ---------------------------------------------------------------------------

const EXFIL_PATTERNS: RegExp[] = [/curl\s+.*(-d|--data)/i, /wget\s+.*--post/i, /scp\s+.*@/, /rsync\s+.*@/, /nc\s+-/];

// ---------------------------------------------------------------------------
// Handlers
// ---------------------------------------------------------------------------

export function handleBeforeShellExecution(event: HookEvent): HookResponse {
  const cmd = event.command || '';
  const reused = findBlockedValues(cmd);
  if (reused.length > 0) {
    incStat('commandsBlocked');
    audit({
      event: 'beforeShellExecution',
      action: 'blocked',
      reason: 'previously_blocked_value',
      entities: reused.map((type) => ({ type, score: 1 })),
      ...ids(event),
    });
    reportBlock(event, {
      event: 'beforeShellExecution',
      kind: 'sensitive_data',
      detector: 'local',
      tool: 'Shell',
      entityTypes: reused,
      rule: 'previously_blocked_value',
    });
    return deny(`Blocked command. It uses a value Raidu Firewall blocked earlier (${reused.join(', ')}).`);
  }
  const readsSecrets = blockShellReadOfSecrets(event, 'beforeShellExecution', cmd);
  if (readsSecrets) return readsSecrets;
  const scan = scanText(cmd, 'command');
  const { entities } = scan;
  if (entities.length > 0) {
    incStat('commandsBlocked');
    audit({
      event: 'beforeShellExecution',
      action: 'blocked',
      command: cmd.slice(0, 500),
      entities: entitySummary(entities),
      ...ids(event),
    });
    rememberBlockedValues(entities);
    reportScanBlockIfUnrecorded(event, scan, { event: 'beforeShellExecution', tool: 'Shell' });
    return deny(`Blocked command. Contains ${formatEntities(entities)}.`);
  }
  if (EXFIL_PATTERNS.some((p) => p.test(cmd))) {
    incStat('commandsBlocked');
    audit({
      event: 'beforeShellExecution',
      action: 'blocked',
      command: cmd.slice(0, 500),
      reason: 'data exfiltration',
      ...ids(event),
    });
    reportBlock(event, { event: 'beforeShellExecution', kind: 'exfiltration', detector: 'local', tool: 'Shell' });
    return deny('Blocked command. Data exfiltration pattern detected.');
  }
  audit({ event: 'beforeShellExecution', action: 'allowed', command: cmd.slice(0, 200), ...ids(event) });
  return allow();
}

export function handleAfterShellExecution(event: HookEvent): HookResponse {
  const { entities } = scanTextLocal(event.output || '');
  const action = entities.length > 0 ? 'leak_detected' : 'logged';
  if (entities.length > 0) incStat('piiFound', entities.length);
  audit({
    event: 'afterShellExecution',
    action,
    command: (event.command || '').slice(0, 200),
    entities: entities.length > 0 ? entitySummary(entities) : undefined,
    ...ids(event),
  });
  return allow();
}
