export const REDACTED_CREDENTIAL = '[Credential redacted]';

export const SECRET_PATTERNS = [
  { label: 'AWS Access Key', regex: /\bAKIA[0-9A-Z]{16}\b/ },
  { label: 'GitHub Token', regex: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{36,}\b/ },
  { label: 'OpenAI/Anthropic API Key', regex: /\bsk-(?:proj-|ant-)?[A-Za-z0-9_-]{24,}\b/ },
  { label: 'Google API Key', regex: /\bAIza[0-9A-Za-z_-]{35}\b/ },
  { label: 'Private Key Header', regex: /-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----/ },
  {
    label: 'Hardcoded Secret Assignment',
    regex: /\b(?:api_?key|secret|password|passwd|auth_?token|access_?token)\s*[:=]\s*['"`][A-Za-z0-9_\-+/=]{12,}['"`]/i,
  },
];


const PRIVATE_KEY_START = /-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----/i;
const PRIVATE_KEY_END = /-----END (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----/i;
const CREDENTIAL_FIELD = /\b(?:[\w.-]+[_-])?(?:api[_-]?key|secret|password|passwd|token|authorization|credential|private[_-]?key)['"\x60]?\s*[:=]\s*/i;
const CREDENTIAL_URL = /:\/\/[^/\s:@]+:[^/\s@]+@|[?&](?:api[_-]?key|access[_-]?token|token|password|client[_-]?secret)=[^\s&#]+/i;
const BEARER_VALUE = /\bBearer\s+[A-Za-z0-9._~+/=-]{8,}/i;
const OPAQUE_DIFF_LINE = /^[A-Za-z0-9+/]{40,}={0,2}$/;
type Side = 'old' | 'new';

export function redactSecrets(text: string, credentials: readonly string[] = [], diff = false): string {
  const privateKeys = new Set<Side>();
  const pendingValues = new Set<Side>();
  return text.split('\n').map((line) => {
    const marker = diff && /^[+ -]/.test(line) ? line[0] : '';
    const sides: Side[] = marker === '+' ? ['new'] : marker === '-' ? ['old'] : ['old', 'new'];
    const content = line.slice(marker.length);
    const begin = PRIVATE_KEY_START.test(content);
    const end = PRIVATE_KEY_END.test(content);
    if (begin) for (const side of sides) privateKeys.add(side);
    const inKey = sides.some((side) => privateKeys.has(side));
    if (end) for (const side of sides) privateKeys.delete(side);
    const field = CREDENTIAL_FIELD.exec(content);
    const followsField = content.trim() !== '' && sides.some((side) => pendingValues.has(side));
    if (followsField) for (const side of sides) pendingValues.delete(side);
    if (field && content.trimEnd().length <= field.index + field[0].length) {
      for (const side of sides) pendingValues.add(side);
    }
    if (inKey || end || field || followsField || sensitiveLine(content, credentials, diff)) {
      return marker + REDACTED_CREDENTIAL;
    }
    return line;
  }).join('\n');
}

function sensitiveLine(content: string, credentials: readonly string[], diff: boolean): boolean {
  return credentials.some((value) => value && content.includes(value)) ||
    SECRET_PATTERNS.some((pattern) => pattern.regex.test(content)) ||
    CREDENTIAL_URL.test(content) ||
    BEARER_VALUE.test(content) ||
    (diff && OPAQUE_DIFF_LINE.test(content.trim()));
}

export function redactDiff(filePaths: string[], patch: string, credentials: readonly string[]): string {
  const protectedFile = /(?:^|\/)(?:\.env(?:\.[^/]*)?|\.netrc|id_(?:rsa|dsa|ecdsa|ed25519)(?!\.pub))$|\.(?:pem|key|p12|pfx|jks)$/i;
  if (filePaths.some((file) => protectedFile.test(file))) return '[Credential file omitted]';
  return redactSecrets(patch, credentials, true);
}
