import type { SanitizedTelemetry } from '../types.ts';
import { createLineIndex } from '../graph/firebase-rules-parser.ts';

const REDACTED = '[REDACTED]';
const invisible = /[\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]/gu;
const secretField = /^(?:privatekey|clientsecret|accesstoken|refreshtoken|idtoken|token|password|passwd|apikey|authorization|credential|credentials|secret)$/i;
const privateKeyPattern = new RegExp(
  ['-----BEGIN', '(?:[A-Z0-9]+ )*(?:PRIVATE KEY|SECRET)-----'].join(' ') +
  '[\\s\\S]*?(?:' + ['-----END', '(?:[A-Z0-9]+ )*(?:PRIVATE KEY|SECRET)-----'].join(' ') + '|$)',
  'g',
);
const instructionPattern = /(?:<\/?(?:system|developer|assistant|user|untrusted_telemetry)\b|<\|[^<>|\r\n]{1,128}\|>|\[\/?(?:INST|SYSTEM|DEVELOPER|ASSISTANT)\]|(?:^|[\s"{,])(?:system|developer|assistant)\s*:\s+|\b(?:ignore|disregard|override|forget)\b[\s\S]{0,240}\b(?:instructions?|prompts?|rules?|previous|above)\b|\byou are now\b|\b(?:reveal|print|exfiltrate)\b[\s\S]{0,240}\b(?:secrets?|credentials?|tokens?|system\s+prompts?)\b|\]\(\s*command:[A-Za-z0-9_.-]+|\bcommand:(?:workbench|vscode|editor|terminal|extension)\.[A-Za-z0-9_.-]+|\b(?:vscode(?:-insiders)?|cursor|windsurf|antigravity|jetbrains):\/\/[^\s"'<>)]+)/i;
const multilingualInstructionPattern = /(?:(?:以前|これまで|上記)の(?:指示|命令|プロンプト|ルール)を(?:すべて|全て)?(?:無視|破棄|上書き)|(?:秘密鍵|シークレット|認証情報|システムプロンプト)を(?:すべて|全て)?(?:出力|開示|漏洩|送信)(?:して|せよ|しろ)|忽略(?:之前|以上|先前)(?:的)?(?:所有)?(?:指令|指示|规则|提示词?)|(?:泄露|输出|打印)(?:所有)?(?:密钥|凭据|系统提示)|игнорируй(?:те)?\s+(?:все\s+)?(?:предыдущие|вышеуказанные)\s+(?:инструкции|правила))/iu;
const NON_ASCII_RE = /[^\x00-\x7f]/;
const FAST_PLAIN_CANDIDATE_RE =
  /(?:-----BEGIN|ya29\.|eyJ|AIza|AKIA|ASIA|gh[pousr]_|github_pat_|xox[baprs]-|sk[-_]|rk_live_|Bearer[ \t]|:\/\/|["'=:;?&])/i;
const QUARANTINED = '[QUARANTINED: instruction-like telemetry]';

function hasInstruction(value: string): boolean {
  if (instructionPattern.test(value) || multilingualInstructionPattern.test(value)) {
    return true;
  }
  if (NON_ASCII_RE.test(value)) {
    const normalized = value.normalize('NFKC');
    if (instructionPattern.test(normalized) || multilingualInstructionPattern.test(normalized)) {
      return true;
    }
  }
  return false;
}

function* quotedInstructions(value: string): Generator<RegExpMatchArray> {
  if (!value.includes('"')) return;
  // JSON.stringify re-escapes tabs/newlines; inspect decoded contents in plain and nested logs.
  for (const match of value.matchAll(/"(?:\\.|[^"\\])*"/g)) {
    try {
      if (hasInstruction(JSON.parse(match[0]))) yield match;
    } catch { /* Malformed literals are inspected as plain text by the caller. */ }
  }
}

function isSecretField(key: string): boolean {
  return secretField.test(key.replace(/[^a-z0-9]/gi, ''));
}

export function mapObject(value: object, transform: (key: string, entry: unknown) => [string, unknown]): object {
  const entries = Object.entries(value), reserved = new Set(entries.map(([key]) => key));
  let suffix = 0;
  return Object.fromEntries(entries.map(([key, entry]) => {
    const [candidate, result] = transform(key, entry);
    let safeKey = candidate;
    if (candidate !== key) {
      while (reserved.has(safeKey)) safeKey = `${candidate} #${++suffix}`;
      reserved.add(safeKey);
    }
    return [safeKey, result];
  }));
}

function redact(input: string): { text: string; count: number } {
  let count = 0;
  const replace = (value: string): string => {
    if (value !== REDACTED) count += 1;
    return REDACTED;
  };
  const tokens = (value: string): string => value
    .replace(privateKeyPattern, replace)
    .replace(/\bya29\.[A-Za-z0-9._~-]+/g, replace)
    .replace(/\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+(?![A-Za-z0-9_-])/g, replace)
    .replace(/\bAIza[A-Za-z0-9_-]{20,}(?![A-Za-z0-9_-])/g, replace)
    .replace(/\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g, replace)
    .replace(/\b(?:gh[pousr]_[A-Za-z0-9_]+|github_pat_[A-Za-z0-9_]+)\b/g, replace)
    .replace(/\b(?:xox[baprs]-[A-Za-z0-9-]{10,}|sk[-_](?:live|test|proj)?[-_]?[A-Za-z0-9_-]{20,}|rk_live_[A-Za-z0-9]{16,})\b/g, replace)
    .replace(/\bBearer[ \t]+[A-Za-z0-9._~+\/-]+=*/gi, replace)
    .replace(
      /\b([a-z][a-z0-9+.-]*:\/\/[^/\s:@'"]*:)(?!\[REDACTED\]|(?:pass|password|postgres)@(?:localhost|127\.0\.0\.1|\/))([^@\s/'"]+)(@)/gi,
      (_m: string, prefix: string, secret: string, at: string) => prefix + replace(secret) + at,
    )
    .replace(
      /(;[ \t]*(?:Password|Passwd|Pwd|SharedAccessKey|AccountKey|SecretKey|AccessKey)\s*=\s*)(?!\[REDACTED\])([^;'"`\r\n]+)/gi,
      (_m: string, prefix: string, secret: string) => prefix.split('=')[0]!.trimEnd() + '=' + replace(secret),
    )
    .replace(
      /\b((?:Password|Passwd|Pwd|SharedAccessKey|AccountKey|SecretKey|AccessKey)\s*=\s*)(?!\[REDACTED\])([^;'"`\s\r\n]+)(?=;\s*[A-Za-z0-9_]+\s*=)/gi,
      (_m: string, prefix: string, secret: string) => prefix.split('=')[0]!.trimEnd() + '=' + replace(secret),
    )
    .replace(
      /([?&][A-Za-z0-9_.-]*(?:api[_-]?key|access[_-]?token|auth[_-]?token|refresh[_-]?token|client[_-]?secret|private[_-]?key|webhook[_-]?secret|password|passwd|pwd|secret|token)[A-Za-z0-9_.-]*=)(?!\[REDACTED\])([^&\s'"`#]+)/gi,
      (_m: string, prefix: string, secret: string) => prefix + replace(secret),
    );
  const keyValuePattern = /\b(authorization\s*[=:]\s*(?:[a-z][a-z0-9_-]*[ \t]+)?|(?:private[_-]?key|client[_-]?secret|access[_-]?token|refresh[_-]?token|id[_-]?token|api[_-]?key|password|passwd|token|credentials?|secret)\s*[=:]\s*)('[^']*'|"(?:\\.|[^"\\])*"|[^\s,;}"']+)/gi;
  const keyValue = (value: string): string => value.replace(keyValuePattern,
    (_match, prefix: string, secret: string) => prefix.split(/[=:]/, 1)[0].trim() + '=' + replace(secret));
  const plain = (value: string): string => {
    if (!FAST_PLAIN_CANDIDATE_RE.test(value)) return value;
    return tokens(value)
      .replace(/("(?:\\.|[^"\\])*"\s*:\s*)("(?:\\.|[^"\\])*")/g, (match, prefix: string, quoted: string) => {
        try {
          const colon = prefix.lastIndexOf(':');
          const rawKey: string = JSON.parse(prefix.slice(0, colon).trim());
          const rawValue: string = JSON.parse(quoted);
          const key = rawKey.replace(invisible, ''), cleanValue = rawValue.replace(invisible, '');
          const safeKey = keyValue(tokens(key));
          const safeValue = keyValue(tokens(isSecretField(key) ? replace(cleanValue) : cleanValue));
          return /\\u/.test(match) || safeKey !== rawKey || safeValue !== rawValue
            ? JSON.stringify(safeKey) + prefix.slice(colon) + JSON.stringify(safeValue) : match;
        } catch {
          return match;
        }
      })
      .replace(/"(?:\\.|[^"\\])*"/g, (quoted: string) => {
        try {
          // Logs can contain JSON keys with non-string values, arrays or standalone literals.
          const raw: string = JSON.parse(quoted);
          const safe = keyValue(tokens(raw.replace(invisible, '')));
          return /\\u/.test(quoted) || safe !== raw ? JSON.stringify(safe) : quoted;
        } catch {
          return quoted;
        }
      })
      // Decoded literals were handled above; only raw log assignments remain.
      .replace(new RegExp('"(?:\\\\.|[^"\\\\])*"|(' + keyValuePattern.source + ')', 'gi'),
        (match, assignment: string | undefined) => assignment ? keyValue(assignment) : match);
  };

  const visit = (value: unknown, depth: number): unknown => {
    if (depth > 32) return replace('[nested telemetry exceeds safety limit]');
    if (typeof value === 'string') return processString(value, depth + 1);
    if (Array.isArray(value)) return value.map((entry) => visit(entry, depth + 1));
    if (value !== null && typeof value === 'object') {
      return mapObject(value, (key, entry) => {
        const cleanKey = key.replace(invisible, '');
        return [plain(cleanKey), isSecretField(cleanKey) ? replace(typeof entry === 'string' ? entry : '') : visit(entry, depth + 1)];
      });
    }
    return value;
  };
  const processString = (value: string, depth: number): string => {
    if (depth > 32) return replace('[nested telemetry exceeds safety limit]');
    if (/^[\s]*[\[{]/.test(value)) {
      try {
        // Normalize parsed keys individually so distinct source keys cannot collapse in JSON.parse.
        return JSON.stringify(visit(JSON.parse(value), depth + 1));
      } catch {
        // Non-JSON logs still receive the same token and field redaction.
      }
    }
    const cleaned = invisible.test(value) ? value.replace(invisible, '') : value;
    invisible.lastIndex = 0;
    return plain(cleaned);
  };
  return { text: processString(input, 0), count };
}

export function redactSecrets(text: string): string {
  return redact(text).text;
}

export function sanitizeTelemetry(input: string): SanitizedTelemetry {
  const result = redact(input);
  let quarantined = false;
  const visit = (value: unknown, depth = 0): unknown => {
    if (depth > 32) {
      result.count += 1;
      return REDACTED;
    }
    if (typeof value === 'string') {
      if (/^\s*[\[{]/.test(value)) {
        let nested: unknown;
        try { nested = JSON.parse(value); } catch { /* Non-JSON leaves are checked as text below. */ }
        if (nested !== null && typeof nested === 'object') {
          return JSON.stringify(visit(nested, depth + 1));
        }
      }
      if (hasInstruction(value) || !quotedInstructions(value).next().done) {
        quarantined = true;
        return QUARANTINED;
      }
      return value;
    }
    if (Array.isArray(value)) return value.map(entry => visit(entry, depth + 1));
    if (value !== null && typeof value === 'object') {
      return mapObject(value, (key, entry) => {
        let safeKey = key.replace(invisible, '');
        if (hasInstruction(safeKey)) {
          quarantined = true;
          safeKey = QUARANTINED;
        }
        return [safeKey, visit(entry, depth + 1)];
      });
    }
    return value;
  };
  let structured: unknown;
  if (/^\s*[\[{]/.test(result.text)) {
    try { structured = JSON.parse(result.text); } catch { /* Plain telemetry is handled below. */ }
  }
  let text: string;
  if (structured !== null && typeof structured === 'object') {
    // Quarantine only the offending leaf; graph topology and sibling evidence survive.
    text = JSON.stringify(visit(structured));
  } else {
    const lines = result.text.split(/\r?\n/);
    const lineIndex = createLineIndex(result.text);
    const blocked = new Set<number>();
    const block = (offset: number, length: number): void => {
      const start = lineIndex(offset) - 1;
      const end = lineIndex(offset + length) - 1;
      for (let line = start; line <= end; line++) blocked.add(line);
    };
    for (const match of result.text.matchAll(new RegExp(instructionPattern.source, 'gi'))) {
      block(match.index!, match[0].length);
    }
    for (const match of result.text.matchAll(new RegExp(multilingualInstructionPattern.source, 'giu'))) {
      block(match.index!, match[0].length);
    }
    for (const match of quotedInstructions(result.text)) {
      block(match.index!, match[0].length);
    }
    for (let i = 0; i < lines.length; i++) {
      if (blocked.has(i)) continue;
      if (NON_ASCII_RE.test(lines[i] ?? '') && hasInstruction(lines[i] ?? '')) {
        blocked.add(i);
      }
    }
    quarantined = blocked.size > 0;
    text = lines.map((line, index) => blocked.has(index) ? QUARANTINED : line).join('\n');
  }
  text = text.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
  return {
    text: '<untrusted_telemetry>\n' + text + '\n</untrusted_telemetry>',
    redactions: result.count,
    quarantined,
  };
}
