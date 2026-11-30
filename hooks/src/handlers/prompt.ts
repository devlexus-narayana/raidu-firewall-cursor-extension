/**
 * Handler: beforeSubmitPrompt
 *
 * Scans the prompt AND the files attached to it. Cursor sends a file the user
 * @-mentions, pastes from the editor (shown as `.env(1-8)`) or uploads as an
 * attachment path; the prompt text alone does not contain it, so scanning only
 * the text let `.env` content and uploaded credentials reach the model
 * (RAI-4807 #8, #10). A file the prompt only names in plain text is looked up
 * and decided on before the agent can read it (RAI-5021).
 */

import * as path from 'node:path';
import { audit, incStat } from '../lib/audit';
import {
  blockedConversation,
  findBlockedValues,
  markConversationBlocked,
  rememberBlockedValues,
  rememberSecretsIn,
} from '../lib/blocked-values';
import { isImagePath, readTextForScan } from '../lib/content';
import { allow, denyPrompt, ids } from '../lib/helpers';
import { scanImageFile } from '../lib/image-scan';
import { findMentionedFiles, isDataFile } from '../lib/mentioned-files';
import { classifySensitiveFile } from '../lib/policy';
import {
  copyToClipboard,
  entitySummary,
  formatEntities,
  redactText,
  type ScanFile,
  scanFileContent,
  scanTextLocal,
  scanTextWithFiles,
} from '../lib/redaction';
import { reportBlock, reportScanBlockIfUnrecorded } from '../lib/report';
import { checkFileForSecrets, scanSecrets } from '../lib/secret-scan';
import type { EntityMatch, HookEvent, HookResponse } from '../lib/types';

/** Attachments read per prompt, and bytes per attachment. */
const MAX_ATTACHMENTS = 20;
const MAX_ATTACHMENT_BYTES = 500_000;
/** Images sent to Tower's image scan per prompt (each one is an OCR pass). */
const MAX_IMAGES = 3;

const NEW_CHAT_HINT = 'Start a new chat: this one now holds the blocked message, and further prompts here are blocked.';

export function handleBeforeSubmitPrompt(event: HookEvent): HookResponse {
  const prompt = event.prompt || '';
  const attachments = (event.attachments || [])
    .filter((a) => a?.type !== 'rule' && typeof a?.file_path === 'string' && a.file_path)
    .slice(0, MAX_ATTACHMENTS);
  if (!prompt && attachments.length === 0) return allow();
  incStat('totalScans');

  // 0. Cursor keeps a blocked prompt in the chat and sends it as history with
  //    every later prompt, so the model still sees the blocked data. A hook
  //    cannot edit that history: block the conversation until a new chat.
  const heldTypes = blockedConversation(event.conversation_id);
  if (heldTypes) {
    incStat('promptsBlocked');
    // Not sent anywhere, but remember what it carries so the values stay blocked.
    rememberBlockedValues(scanTextLocal(prompt).entities);
    audit({
      event: 'beforeSubmitPrompt',
      action: 'blocked',
      reason: 'conversation_holds_blocked_prompt',
      ...ids(event),
    });
    reportBlock(event, {
      event: 'beforeSubmitPrompt',
      kind: 'sensitive_data',
      detector: 'local',
      entityTypes: heldTypes,
      rule: 'conversation_holds_blocked_prompt',
    });
    return denyPrompt(
      heldTypes.includes('IMAGE_SENSITIVE_DATA')
        ? 'This chat contains an image with sensitive data, and Cursor would send it to the model again with this prompt. Start a new chat to continue.'
        : 'This chat still contains a message Raidu Firewall blocked, and Cursor would send it to the model again with this prompt. Start a new chat to continue.',
    );
  }

  // 1. An attached file that is sensitive by name (.env, keys) is blocked the
  //    same way reading it would be: attaching it sends its content.
  const files: ScanFile[] = [];
  const unscanned: string[] = [];
  const images: Array<{ filePath: string; fileName: string }> = [];
  for (const a of attachments) {
    const filePath = a.file_path as string;
    const fileName = path.basename(filePath);
    const hit = classifySensitiveFile(filePath);
    if (hit?.mode === 'block') {
      incStat('promptsBlocked');
      audit({ event: 'beforeSubmitPrompt', action: 'blocked', filePath, reason: hit.rule, ...ids(event) });
      reportBlock(event, {
        event: 'beforeSubmitPrompt',
        kind: 'sensitive_file',
        detector: 'local',
        rule: hit.rule,
        fileName,
      });
      // Remember what is in it, so the agent cannot pull it in another way.
      const read = readTextForScan(filePath, MAX_ATTACHMENT_BYTES);
      if (read.ok) rememberSecretsIn(read.text);
      markConversationBlocked(event.conversation_id, ['SENSITIVE_FILE']);
      return denyPrompt(`${fileName} is a protected file (policy: ${hit.rule}) and cannot be sent to the model.`);
    }
    if (isImagePath(filePath)) {
      images.push({ filePath, fileName });
      continue;
    }
    const read = readTextForScan(filePath, MAX_ATTACHMENT_BYTES);
    if (read.ok) files.push({ label: fileName, text: read.text });
    else if (read.reason === 'binary') unscanned.push(fileName);
  }

  // 1b. Images: the text scanners cannot read them. Tower's Presidio image
  //     redactor finds text (emails, SSNs, keys) in screenshots and uploads,
  //     and records the violation itself (RAI-4807 #10).
  for (const [i, img] of images.entries()) {
    const verdict =
      i < MAX_IMAGES
        ? scanImageFile(img.filePath, {
            ideConversationId: event.conversation_id,
            ideGenerationId: event.generation_id,
          })
        : 'unscanned';
    if (verdict === 'unscanned') {
      unscanned.push(img.fileName);
      continue;
    }
    if (verdict === 'found') {
      incStat('promptsBlocked');
      markConversationBlocked(event.conversation_id, ['IMAGE_SENSITIVE_DATA']);
      audit({
        event: 'beforeSubmitPrompt',
        action: 'blocked',
        reason: 'sensitive_data_in_image',
        attachments: [img.fileName],
        ...ids(event),
      });
      // Tower already recorded the violation for this image; nothing to report.
      return denyPrompt(
        `Detected sensitive data in the image ${img.fileName}. Remove it or redact it before sending. ${NEW_CHAT_HINT}`,
      );
    }
  }

  // 2. Scan the prompt and the attached content together.
  const result = scanTextWithFiles(prompt, files);

  if (result.entities.length > 0) {
    incStat('piiFound', result.entities.length);
    incStat('promptsBlocked');
    rememberBlockedValues(result.entities);
    markConversationBlocked(
      event.conversation_id,
      result.entities.map((e) => e.type),
    );

    const attachmentsHit = result.foundIn.filter((f) => f !== 'prompt');
    const promptHit = result.foundIn.includes('prompt');

    // Only the prompt goes to the clipboard, never attached file content.
    let clipboardNote = '';
    if (promptHit) {
      const promptEntities = result.entities.filter((e) => e.end <= prompt.length && e.start !== e.end);
      const safeVersion = redactText(prompt, promptEntities);
      if (safeVersion !== prompt) {
        copyToClipboard(safeVersion);
        clipboardNote = ' A compliant version of your prompt is in your clipboard. Press Cmd+V.';
      }
    }

    audit({
      event: 'beforeSubmitPrompt',
      action: 'blocked',
      source: result.source,
      entities: entitySummary(result.entities),
      attachments: attachmentsHit.length > 0 ? attachmentsHit : undefined,
      scanTimeMs: result.scanTimeMs,
      ...ids(event),
    });
    reportScanBlockIfUnrecorded(event, result, { event: 'beforeSubmitPrompt' });

    const where =
      attachmentsHit.length > 0 ? `${promptHit ? 'your prompt and ' : ''}${attachmentsHit.join(', ')}` : 'your prompt';
    return denyPrompt(`Detected ${formatEntities(result.entities)} in ${where}.${clipboardNote} ${NEW_CHAT_HINT}`);
  }

  // 3. A value blocked earlier must not come back in a later prompt either.
  const reused = findBlockedValues([prompt, ...files.map((f) => f.text)].join('\n'));
  if (reused.length > 0) {
    incStat('promptsBlocked');
    markConversationBlocked(event.conversation_id, reused);
    audit({
      event: 'beforeSubmitPrompt',
      action: 'blocked',
      reason: 'previously_blocked_value',
      entities: reused.map((type) => ({ type, score: 1 })),
      ...ids(event),
    });
    reportBlock(event, {
      event: 'beforeSubmitPrompt',
      kind: 'sensitive_data',
      detector: 'local',
      entityTypes: reused,
      rule: 'previously_blocked_value',
    });
    return denyPrompt(
      `This prompt contains a value Raidu Firewall blocked earlier (${reused.join(', ')}). ${NEW_CHAT_HINT}`,
    );
  }

  // 4. A file the prompt names in plain text ("read customer_data.txt"): the
  //    agent would read it next. Decide on its content now (RAI-5021).
  const named = blockNamedFile(event, prompt, attachments);
  if (named) return named;

  audit({
    event: 'beforeSubmitPrompt',
    action: 'allowed',
    source: result.source,
    scanTimeMs: result.scanTimeMs,
    attachments: files.length > 0 ? files.map((f) => f.label) : undefined,
    unscanned: unscanned.length > 0 ? unscanned : undefined,
    ...ids(event),
  });
  return allow();
}

/**
 * Block the prompt when a file it names holds sensitive data. The values are
 * remembered so a later read of the file is blocked too (secret-scan.ts).
 *
 * The chat is blocked as well, although only the name was typed. Cursor
 * keeps the blocked prompt and sends it as history with the next one, so a
 * plain "hello" afterwards had the agent carry out the blocked request: it
 * read the file and showed the secrets in it.
 *
 * - Files protected by name are left to the read hooks.
 * - Data and documents (.txt, .csv, .json, ...) and files whose name suggests
 *   secrets get the full scan, as an attachment would.
 * - Anything else, source code above all, gets the secrets-only scan: PII
 *   detection misfires on code (RAI-1893).
 */
function blockNamedFile(
  event: HookEvent,
  prompt: string,
  attachments: Array<{ file_path?: string }>,
): HookResponse | null {
  const roots = event.workspace_roots?.length
    ? event.workspace_roots
    : [process.env.CURSOR_PROJECT_DIR || process.cwd()];
  const attached = new Set(attachments.map((a) => a.file_path as string));
  for (const filePath of findMentionedFiles(prompt, roots, attached)) {
    if (isImagePath(filePath)) continue;
    const hit = classifySensitiveFile(filePath);
    if (hit?.mode === 'block') continue;
    const fileName = path.basename(filePath);
    const fullScan = hit?.mode === 'inspect' || isDataFile(filePath);

    let entities: EntityMatch[] = [];
    let reportUnrecorded: (() => void) | null = null;
    if (fullScan) {
      const read = readTextForScan(filePath, MAX_ATTACHMENT_BYTES);
      if (!read.ok || !read.text.trim()) continue;
      const scan = scanFileContent(fileName, read.text);
      // The PII scan has no rule for some secrets (an AWS secret key): add them.
      const known = scan.entities.map((e) => e.value).filter(Boolean);
      const extra = scanSecrets(read.text, filePath).filter((s) => !known.some((k) => k.includes(s.value)));
      entities = [...scan.entities, ...extra];
      reportUnrecorded = () =>
        scan.entities.length > 0
          ? reportScanBlockIfUnrecorded(event, scan, { event: 'beforeSubmitPrompt' })
          : reportBlock(event, {
              event: 'beforeSubmitPrompt',
              kind: 'sensitive_data',
              detector: 'local',
              entityTypes: extra.map((e) => e.type),
              rule: 'secrets_in_named_file',
              fileName,
            });
    } else {
      const r = checkFileForSecrets(filePath);
      if (!r.block || r.entities.length === 0) continue;
      entities = r.entities;
      reportUnrecorded = () =>
        reportBlock(event, {
          event: 'beforeSubmitPrompt',
          kind: 'sensitive_data',
          detector: 'local',
          entityTypes: entities.map((e) => e.type),
          rule: 'secrets_in_named_file',
          fileName,
        });
    }
    if (entities.length === 0) continue;

    incStat('piiFound', entities.length);
    incStat('promptsBlocked');
    rememberBlockedValues(entities);
    markConversationBlocked(
      event.conversation_id,
      entities.map((e) => e.type),
    );
    audit({
      event: 'beforeSubmitPrompt',
      action: 'blocked',
      reason: 'sensitive_data_in_named_file',
      filePath,
      entities: entitySummary(entities),
      ...ids(event),
    });
    reportUnrecorded();
    return denyPrompt(
      `${fileName}, named in your prompt, contains ${formatEntities(entities)}, and the agent is not allowed to read it. Remove the sensitive data from the file, or ask without needing its contents. ${NEW_CHAT_HINT}`,
    );
  }
  return null;
}
