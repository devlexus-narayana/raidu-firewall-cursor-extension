/**
 * Handlers: beforeReadFile, beforeTabFileRead
 *
 * Files that are sensitive by nature (.env, keys, certificates, cloud
 * credentials) are blocked by NAME. Files whose name only suggests sensitivity
 * (`secrets*`, `credentials*`) are decided by their CONTENT (RAI-4807 #9).
 * Every other file is scanned for SECRETS only (RAI-5021): a full PII scan
 * misfires on source code (RAI-1893), secrets by shape do not.
 */

import * as path from 'node:path';
import { audit, incStat } from '../lib/audit';
import { rememberBlockedValues } from '../lib/blocked-values';
import { isImagePath } from '../lib/content';
import { allow, deny, ids } from '../lib/helpers';
import { blockImageRead } from '../lib/image-scan';
import { inspectFile } from '../lib/inspect';
import { classifySensitiveFile } from '../lib/policy';
import { entitySummary, formatEntities } from '../lib/redaction';
import { reportBlock, reportScanBlockIfUnrecorded } from '../lib/report';
import { checkFileForSecrets } from '../lib/secret-scan';
import type { HookEvent, HookResponse } from '../lib/types';

export function handleBeforeReadFile(event: HookEvent): HookResponse {
  const filePath = event.file_path || '';
  const hit = classifySensitiveFile(filePath);

  if (hit?.mode === 'block') {
    incStat('commandsBlocked');
    audit({ event: 'beforeReadFile', action: 'blocked', filePath, reason: hit.rule, ...ids(event) });
    reportBlock(event, {
      event: 'beforeReadFile',
      kind: 'sensitive_file',
      detector: 'local',
      rule: hit.rule,
      fileName: path.basename(filePath),
    });
    return deny(`Blocked reading ${path.basename(filePath)} (policy: ${hit.rule}).`);
  }

  if (isImagePath(filePath)) {
    const blocked = blockImageRead(event, 'beforeReadFile', filePath);
    if (blocked) return blocked;
  }

  if (hit?.mode === 'inspect') {
    incStat('totalScans');
    const r = inspectFile(filePath, hit.rule, event.content);
    if (r.block) {
      incStat('commandsBlocked');
      audit({
        event: 'beforeReadFile',
        action: 'blocked',
        filePath,
        reason: `content (${hit.rule})`,
        entities: entitySummary(r.scan.entities),
        ...ids(event),
      });
      reportScanBlockIfUnrecorded(event, r.scan, { event: 'beforeReadFile' });
      return deny(`Blocked reading ${r.fileName}: it contains ${formatEntities(r.scan.entities)}.`);
    }
    audit({
      event: 'beforeReadFile',
      action: 'allowed',
      filePath,
      inspected: r.outcome,
      rule: hit.rule,
      ...ids(event),
    });
    return allow();
  }

  // A name that says nothing can still hold credentials (RAI-5021): look for
  // secrets only, locally, so source code does not trip the PII scanners.
  incStat('totalScans');
  const secrets = checkFileForSecrets(filePath, event.content);
  if (secrets.block) {
    const fileName = path.basename(filePath);
    const types = [...secrets.entities.map((e) => e.type), ...secrets.reused];
    incStat('commandsBlocked');
    rememberBlockedValues(secrets.entities);
    audit({
      event: 'beforeReadFile',
      action: 'blocked',
      filePath,
      reason: secrets.entities.length > 0 ? 'secrets_in_file' : 'previously_blocked_value',
      entities:
        secrets.entities.length > 0 ? entitySummary(secrets.entities) : types.map((type) => ({ type, score: 1 })),
      ...ids(event),
    });
    reportBlock(event, {
      event: 'beforeReadFile',
      kind: 'sensitive_data',
      detector: 'local',
      entityTypes: types,
      rule: secrets.entities.length > 0 ? 'secrets_in_file' : 'previously_blocked_value',
      fileName,
    });
    return deny(
      secrets.entities.length > 0
        ? `Blocked reading ${fileName}: it contains ${formatEntities(secrets.entities)}. Keep secrets in .env or a secret manager, not in files the agent reads.`
        : `Blocked reading ${fileName}: it contains a value Raidu Firewall blocked earlier (${secrets.reused.join(', ')}).`,
    );
  }

  audit({ event: 'beforeReadFile', action: 'allowed', filePath, inspected: secrets.outcome, ...ids(event) });
  return allow();
}

export function handleBeforeTabFileRead(event: HookEvent): HookResponse {
  const filePath = event.file_path || '';
  // Name-only here: Tab fires on every keystroke, too often to scan content.
  // An inspect-mode file is kept out of Tab context; the agent can still read it.
  const hit = classifySensitiveFile(filePath);
  if (hit) {
    // Only log blocked Tab reads, not allowed ones (too noisy, RAI-1900)
    audit({ event: 'beforeTabFileRead', action: 'blocked', filePath, reason: hit.rule, ...ids(event) });
    return { permission: 'deny' };
  }
  // Don't log allowed Tab reads - fires on every keystroke, floods logs
  return allow();
}
