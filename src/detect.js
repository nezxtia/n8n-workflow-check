import {
  EMAIL, KNOWN_KEYS, PHONES, SPANISH_ID, findIbans, isExampleEmail, isExampleHost, isFakeKey,
  isFakePhone, isPlaceholder, isSpanishId, isWhatsAppId,
} from './patterns.js';

// When two detections overlap, the first rule in this list names the finding.
const PRIORITY = [
  'known-key', 'webhook-url', 'auth-header', 'url-secret', 'hardcoded-secret',
  'iban', 'spanish-id', 'email', 'phone',
];

/**
 * What a field name says about its value: 'password', 'token', 'header' or null.
 * `place` is 'header' or 'query' when the field sits in that part of an HTTP request.
 */
export function classifyName(name, place) {
  const n = name.slice(0, 200).normalize('NFD').replace(/[^A-Za-z0-9]/g, '').toLowerCase();
  if (/(?:page|sync|continuation|cancel|idempotency)(?:token|key)$/.test(n)) return null;
  if (/authorization$/.test(n)) return 'header';
  if (/(?:password|passwd|pwd|passphrase|contrasena)$/.test(n)) return 'password';
  if (place === 'header' && /(?:key|token|secret|auth|cookie)$/.test(n)) return 'header';
  if (/(?:secret|apikey|accesskey|secretkey|privatekey|signingkey|encryptionkey|token)$/.test(n)) return 'token';
  if (place === 'query' && /^(?:key|sig|signature|auth|code|pass)$/.test(n)) return 'token';
  return null;
}

function looksSecret(value, kind) {
  if (isPlaceholder(value)) return false;
  if (kind === 'password') return value.length >= 4;
  if (kind === 'header') return value.length >= 6;
  if (/\s|^https?:\/\//i.test(value)) return false;
  return value.length >= 8 && (/\d/.test(value) || value.length >= 20);
}

/** Splits off {{ expressions }} and ${templates}: only the literal text around them can leak. */
function literalSegments(value) {
  const segments = [];
  const templates = [{ open: '{{', close: '}}', at: -1 }, { open: '${', close: '}', at: -1 }];
  let from = value.startsWith('=') ? 1 : 0;
  while (from < value.length) {
    // Search again only once a hit is behind, or a long text is read in full for every template.
    for (const template of templates) {
      if (template.at >= from) continue;
      const found = value.indexOf(template.open, from);
      template.at = found === -1 ? value.length : found;
    }
    const { at, close } = templates[0].at <= templates[1].at ? templates[0] : templates[1];
    if (at > from) segments.push([from, at]);
    const end = value.indexOf(close, at);
    if (end === -1) break;
    from = end + close.length;
  }
  return segments;
}

/** Spans of `value` that are a literal secret, without "Bearer " and the like. */
function secretSpans(value, kind) {
  const spans = [];
  for (const [from, to] of literalSegments(value)) {
    const raw = value.slice(from, to);
    const lead = raw.match(/^\s*(?:(?:Bearer|Basic|Token|ApiKey|Digest)(?:\s+|$))?/i)[0].length;
    const secret = raw.slice(lead).trimEnd();
    if (looksSecret(secret, kind)) spans.push([from + lead, from + lead + secret.length]);
  }
  return spans;
}

/** Finds `name: "value"`, `name=value` and the escaped variants inside code, JSON or notes. */
function* assignments(text, place) {
  for (const m of text.matchAll(/(?<![\wñ-])([\wñ-]{2,64})\\{0,3}["'`]?\s{0,4}[:=]{1,3}\s{0,4}/g)) {
    const kind = classifyName(m[1], place);
    if (!kind) continue;
    const start = m.index + m[0].length;
    const rest = text.slice(start, start + 4096);
    const quote = rest.match(/^\\{0,3}["'`]/)?.[0];
    if (quote) {
      const end = rest.indexOf(quote, quote.length);
      if (end === -1) continue;
      for (const [a, b] of secretSpans(rest.slice(quote.length, end), kind)) {
        yield [start + quote.length + a, start + quote.length + b, m[1]];
      }
      continue;
    }
    // Unquoted text may be a variable, so ask for something that reads like a value.
    const bare = rest.match(kind === 'password' ? /^[^\s"'`,;&|<>()[\]{}$.\\]{6,}/ : /^[\w+/=-]{16,}(?![\w.([])/)?.[0];
    if (bare && /\d/.test(bare) && /[A-Za-z]/.test(bare) && !isPlaceholder(bare)) {
      yield [start, start + bare.length, m[1]];
    }
  }
}

function webhookLabel(raw) {
  let url;
  try {
    url = new URL(raw);
  } catch {
    return null;
  }
  const { hostname: host, pathname: path } = url;
  if (/^(?:localhost|127\.0\.0\.1|\[::1\])$/.test(host) || isExampleHost(host)) return null;
  if (host === 'hooks.slack.com' && path.length > 12) return 'Slack webhook URL';
  if (/^(?:\w+\.)?discord(?:app)?\.com$/.test(host) && /^\/api\/(?:v\d+\/)?webhooks\/\d+\/./.test(path)) return 'Discord webhook URL';
  if (host.endsWith('.webhook.office.com')) return 'Microsoft Teams webhook URL';
  if (host.endsWith('.logic.azure.com') && url.searchParams.has('sig')) return 'Azure Logic Apps webhook URL';
  if (host === 'chat.googleapis.com' && url.searchParams.has('token')) return 'Google Chat webhook URL';
  if (host === 'hooks.zapier.com' && path.startsWith('/hooks/')) return 'Zapier webhook URL';
  if (/^hook(?:\.\w+)?\.(?:make|integromat)\.com$/.test(host) && path.length > 1) return 'Make webhook URL';
  if (/^(?:\/[\w-]+)?\/webhook(?:-test)?\/[^/]/.test(path)) return 'Webhook URL';
  return null;
}

/**
 * Finds everything sensitive in one string.
 * context: { name, place } describe the field the text came from, if any.
 * known: secret values already found under a telling name elsewhere in the file.
 * Returns non-overlapping, sorted spans: { start, end, rule, label }.
 */
export function detect(text, context = {}, known = [], ignore = new Set()) {
  const spans = [];
  const add = (start, end, rule, label) => {
    if (end > start && !ignore.has(rule)) spans.push({ start, end, rule, label });
  };

  // The shortest known key has 15 characters; most strings in a workflow are shorter.
  for (const { label, regex } of text.length < 15 ? [] : KNOWN_KEYS) {
    for (const m of text.matchAll(regex)) {
      if (!isFakeKey(m[0])) add(m.index, m.index + m[0].length, 'known-key', label);
    }
  }
  for (let at = text.indexOf('-----BEGIN '); at !== -1;) {
    let next = at + 11;
    if (/^-----BEGIN [A-Z ]{0,30}PRIVATE KEY/.test(text.slice(at, at + 64))) {
      const footer = /-----END [A-Z ]{0,30}KEY-----/g;
      footer.lastIndex = next;
      next = footer.exec(text) ? footer.lastIndex : text.length;
      add(at, next, 'known-key', 'Private key');
    }
    at = text.indexOf('-----BEGIN ', next);
  }

  for (const m of text.matchAll(/https?:\/\/[^\s"'`<>\\{}|)]+/gi)) {
    const label = webhookLabel(m[0]);
    if (label) add(m.index, m.index + m[0].length, 'webhook-url', label);
  }
  for (const m of text.matchAll(/(?<![A-Za-z0-9+.-])[A-Za-z][A-Za-z0-9+.-]{1,20}:\/\/([^\s/:@"'`<>{}]{0,256}):([^\s/@"'`<>{}]{1,256})@/g)) {
    const end = m.index + m[0].length - 1;
    if (!isPlaceholder(m[2])) add(end - m[2].length - 1 - m[1].length, end, 'url-secret', 'User and password in a URL');
  }
  for (const m of text.matchAll(/[?&]([\w.-]{1,64})=([^&#\s"'`<>{}\\]{1,2048})/g)) {
    const kind = classifyName(m[1], 'query');
    const end = m.index + m[0].length;
    if (kind && looksSecret(m[2], kind)) add(end - m[2].length, end, 'url-secret', 'Token in a URL parameter');
  }

  const { name, place } = context;
  const kind = name ? classifyName(name, place) : null;
  if (kind) {
    const rule = kind === 'header' ? 'auth-header' : 'hardcoded-secret';
    const label = kind === 'header' ? 'Literal credential in an HTTP header' : 'Literal value in a secret field';
    for (const [start, end] of secretSpans(text, kind)) add(start, end, rule, label);
  }
  for (const [start, end, field] of assignments(text, place)) {
    const header = classifyName(field, place) === 'header';
    add(start, end, header ? 'auth-header' : 'hardcoded-secret', header ? 'Literal credential in an HTTP header' : 'Literal value assigned to a secret name');
  }
  for (const m of text.matchAll(/(?<!\w)(?:Bearer|Basic)\s{1,4}([\w.~+/=-]{16,})/gi)) {
    const end = m.index + m[0].length;
    if (/\d/.test(m[1]) && !isPlaceholder(m[1])) add(end - m[1].length, end, 'auth-header', 'Literal credential in an HTTP header');
  }
  for (const value of known) {
    for (let at = text.indexOf(value); at !== -1; at = text.indexOf(value, at + value.length)) {
      add(at, at + value.length, 'hardcoded-secret', 'Copy of a secret found elsewhere in the file');
    }
  }

  for (const [start, end] of findIbans(text)) add(start, end, 'iban', 'IBAN');
  for (const m of text.matchAll(SPANISH_ID)) {
    if (isSpanishId(m[1], m[2])) add(m.index, m.index + m[0].length, 'spanish-id', 'Spanish DNI/NIE');
  }
  for (const m of text.matchAll(EMAIL)) {
    if (isExampleEmail(m[1], m[2])) continue;
    const phone = isWhatsAppId(m[2]);
    add(m.index, m.index + m[0].length, phone ? 'phone' : 'email', phone ? 'WhatsApp number' : 'Email address');
  }
  for (const regex of PHONES) {
    for (const m of text.matchAll(regex)) {
      if (!isFakePhone(m[0])) add(m.index, m.index + m[0].length, 'phone', 'Phone number');
    }
  }
  if (name && /(?:phone|phonenumber|telephone|telefono|tel|mobile|movil|whatsapp)$/.test(name.slice(0, 200).normalize('NFD').replace(/[^A-Za-z]/g, '').toLowerCase())) {
    const m = text.match(/^=?(\+?\d[\d ().-]{7,20}\d)$/);
    const digits = m?.[1].replace(/\D/g, '').length;
    if (digits >= 9 && digits <= 15 && !isFakePhone(m[1])) add(text.length - m[1].length, text.length, 'phone', 'Phone number');
  }

  return merge(spans);
}

function merge(spans) {
  spans.sort((a, b) => a.start - b.start || b.end - a.end);
  const merged = [];
  for (const span of spans) {
    const last = merged[merged.length - 1];
    if (!last || span.start >= last.end) {
      merged.push({ ...span });
      continue;
    }
    last.end = Math.max(last.end, span.end);
    if (PRIORITY.indexOf(span.rule) < PRIORITY.indexOf(last.rule)) {
      last.rule = span.rule;
      last.label = span.label;
    }
  }
  return merged;
}
