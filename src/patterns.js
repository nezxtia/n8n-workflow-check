// Every pattern here runs on untrusted text. Keep them linear: start on a
// boundary, bound the repetitions, and never chain two open-ended quantifiers.

// A match starts after a character outside `before`. Workflows often hold JSON as
// text, so it may also start after an escaped "\n", but never on its letter.
const start = (before) => `(?:(?<=\\\\[nrt])|(?<![${before}])(?!(?<=\\\\)[nrt]))`;
const pattern = (before, source) => new RegExp(start(before) + source, 'g');

const key = (label, source) => ({ label, regex: pattern('A-Za-z0-9_-', source) });

export const KNOWN_KEYS = [
  key('Anthropic API key', 'sk-ant-[A-Za-z0-9_-]{20,}'),
  key('OpenRouter API key', 'sk-or-[A-Za-z0-9_-]{20,}'),
  key('OpenAI-style API key', 'sk-[A-Za-z0-9_-]{20,}'),
  key('Stripe key', '(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}'),
  key('Stripe webhook secret', 'whsec_[A-Za-z0-9+/=]{20,}'),
  key('AWS access key', '(?:AKIA|ASIA)[A-Z0-9]{16}(?![A-Za-z0-9])'),
  key('GitHub token', 'gh[pousr]_[A-Za-z0-9]{36,}'),
  key('GitHub token', 'github_pat_[A-Za-z0-9_]{22,}'),
  key('GitLab token', 'glpat-[A-Za-z0-9_-]{20,}'),
  key('Google API key', 'AIza[A-Za-z0-9_-]{35}'),
  key('Google OAuth client secret', 'GOCSPX-[A-Za-z0-9_-]{20,}'),
  key('Google OAuth access token', 'ya29\\.[A-Za-z0-9_-]{20,}'),
  key('Slack token', 'xox[abeoprs]-[A-Za-z0-9-]{10,}'),
  key('Slack app token', 'xapp-[A-Za-z0-9-]{20,}'),
  { label: 'Telegram bot token', regex: /(?:(?<=\/bot)|(?<![A-Za-z0-9_-]))\d{8,10}:[A-Za-z0-9_-]{35}(?![A-Za-z0-9_-])/g },
  key('SendGrid API key', 'SG\\.[A-Za-z0-9_-]{16,}\\.[A-Za-z0-9_-]{16,}'),
  key('Twilio API key', 'SK[0-9a-f]{32}(?![A-Za-z0-9])'),
  key('Notion token', '(?:ntn|secret)_[A-Za-z0-9]{40,}'),
  key('Airtable token', 'pat[A-Za-z0-9]{14}\\.[0-9a-f]{64}'),
  key('HubSpot token', 'pat-(?:na|eu|ap)\\d-[0-9a-f-]{36}'),
  key('Hugging Face token', 'hf_[A-Za-z0-9]{30,}'),
  key('Groq API key', 'gsk_[A-Za-z0-9]{40,}'),
  key('Replicate token', 'r8_[A-Za-z0-9]{36,}'),
  key('npm token', 'npm_[A-Za-z0-9]{36}'),
  key('Supabase token', '(?:sbp_[0-9a-f]{40}|sb_secret_[A-Za-z0-9_-]{20,})'),
  key('DigitalOcean token', 'do[opr]_v1_[0-9a-f]{64}'),
  key('Shopify token', 'shp(?:at|ca|pa|ss)_[0-9a-fA-F]{32}'),
  key('Meta access token', 'EAA[A-Za-z0-9]{60,}'),
  key('Mailchimp API key', '[0-9a-f]{32}-us\\d{1,2}(?![A-Za-z0-9])'),
  key('Brevo API key', 'x(?:keysib|smtpsib)-[A-Za-z0-9-]{40,}'),
  key('Resend API key', 're_[A-Za-z0-9]{8,}_[A-Za-z0-9]{16,}'),
  key('JSON Web Token', 'eyJ[A-Za-z0-9_-]{10,}\\.eyJ[A-Za-z0-9_-]{10,}\\.[A-Za-z0-9_-]{10,}'),
];

const PLACEHOLDER_WORDS = new Set([
  'password', 'passwd', 'secret', 'token', 'apikey', 'api_key', 'api-key', 'access_token',
  'changeme', 'change_me', 'example', 'placeholder', 'redacted', 'string', 'text', 'number',
  'none', 'null', 'undefined', 'true', 'false', 'bearer', 'basic',
]);

/** True for values people write on purpose in templates: YOUR_API_KEY, <token>, xxxx... */
export function isPlaceholder(value) {
  const v = value.trim().replace(/^["'`]|["'`]$/g, '');
  if (v === '' || PLACEHOLDER_WORDS.has(v.toLowerCase())) return true;
  if (/^REDACTED_[A-Z]+_\d+$/.test(v)) return true;
  if (/^<[^<>]*>$|^\[[^[\]]*\]$|^%\w+%$|^\$\w+$/.test(v)) return true;
  if (/^(?:your|insert|enter|replace|change|paste|add|put)[ _-][a-z _-]*\d?$/i.test(v)) return true;
  if (/^[A-Z]+(?:_[A-Z]+)+(?:_?\d)?$/.test(v)) return true;
  return new Set(v).size <= 2;
}

/** Recognisable keys that are visibly fake: sk-xxxxxxxxxx, sk-your-key-here, AKIA...EXAMPLE. */
export function isFakeKey(value) {
  return /(.)\1{9}/.test(value) || value.endsWith('EXAMPLE') || (value.startsWith('sk-') && !/\d/.test(value));
}

// ---- personal data ---------------------------------------------------------

export const EMAIL = pattern(
  'A-Za-z0-9._%+-',
  '([A-Za-z0-9._%+-]{1,64})(?:@|%40)((?:[A-Za-z0-9-]{1,63}\\.){1,8}[A-Za-z]{2,24})(?![A-Za-z0-9])',
);

const EXAMPLE_DOMAIN = new RegExp(
  '(?:^|\\.)(?:' + [
    'example|test|(?:example|ejemplo)\\.(?:[a-z]{2,24}|com?\\.[a-z]{2})',
    '(?:yourdomain|your-domain|yourcompany|company|domain)\\.com',
    'tu-?(?:dominio|empresa|negocio|web)\\.[a-z]{2,24}',
  ].join('|') + ')$',
  'i',
);
const EXAMPLE_LOCAL = /^(?:git$|your|REDACTED_|tu[._-]?(?:correo|e?-?mail)$)/i;
const FILE_EXTENSION = /\.(?:png|jpe?g|gif|svg|webp|js|css)$/i;

export const isExampleHost = (host) => EXAMPLE_DOMAIN.test(host);

export function isExampleEmail(local, domain) {
  return isExampleHost(domain) || FILE_EXTENSION.test(domain) || EXAMPLE_LOCAL.test(local);
}

/** WhatsApp ids look like emails but carry a phone number. */
export const isWhatsAppId = (domain) => /^(?:s\.whatsapp\.net|c\.us)$/i.test(domain);

export const PHONES = [
  // International, with a leading +
  pattern('\\w+', '\\+[1-9](?:[ ().-]{0,2}\\d){7,14}(?!\\d)'),
  // Spain, dialled as 0034
  pattern('\\w', '0034[ .-]?[6-9](?:[ .-]?\\d){8}(?!\\d)'),
  // Spain, national format. Separators are required: nine bare digits are usually an id.
  pattern('\\w.+,-', '(?<!\\d[ ,])[6-9]\\d{2}([ -])(?:\\d{3}\\1\\d{3}|\\d{2}\\1\\d{2}\\1\\d{2})(?!\\w|[ ,.-]\\d)'),
  // Spain, landlines with a two-digit area code: 91, 93...
  pattern('\\w.+,-', '(?<!\\d[ ,])9[1-8]([ -])\\d{3}\\1\\d{2}\\1\\d{2}(?!\\w|[ ,.-]\\d)'),
  // North America, national format
  pattern('\\w.+,-', '(?<!\\d[ ,])(?:\\(\\d{3}\\) ?|\\d{3}-)\\d{3}-\\d{4}(?!\\w|[ ,.-]\\d)'),
  // WhatsApp links
  /(?<=wa\.me\/|whatsapp\.com\/send\/?\?phone=)\+?\d{9,15}(?!\d)/g,
];

export function isFakePhone(value) {
  const digits = value.replace(/\D/g, '');
  return /(\d)\1{5}|123456789/.test(digits);
}

const IBAN_LENGTH = {
  AD: 24, AE: 23, AL: 28, AT: 20, AZ: 28, BA: 20, BE: 16, BG: 22, BH: 22, BR: 29, BY: 28, CH: 21,
  CR: 22, CY: 28, CZ: 24, DE: 22, DK: 18, DO: 28, EE: 20, EG: 29, ES: 24, FI: 18, FO: 18, FR: 27,
  GB: 22, GE: 22, GI: 23, GL: 18, GR: 27, GT: 28, HR: 21, HU: 28, IE: 22, IL: 23, IQ: 23, IS: 26,
  IT: 27, JO: 30, KW: 30, KZ: 20, LB: 28, LC: 32, LI: 21, LT: 20, LU: 20, LV: 21, MC: 27, MD: 24,
  ME: 22, MK: 19, MR: 27, MT: 31, MU: 30, NL: 18, NO: 15, PK: 24, PL: 28, PS: 29, PT: 25, QA: 29,
  RO: 24, RS: 22, SA: 24, SC: 31, SE: 24, SI: 19, SK: 24, SM: 27, ST: 25, SV: 28, TN: 24, TR: 26,
  UA: 29, VA: 22, VG: 24, XK: 20,
};

const IBAN_HEAD = pattern('A-Za-z0-9', '([A-Za-z]{2})\\d{2}');

/** Returns [start, end] for each IBAN whose country length and checksum are right. */
export function findIbans(text) {
  const found = [];
  for (const head of text.matchAll(IBAN_HEAD)) {
    const length = IBAN_LENGTH[head[1].toUpperCase()];
    if (!length) continue;
    let compact = '';
    let end = head.index;
    while (compact.length < length && end < text.length) {
      const char = text[end];
      if (/[A-Za-z0-9]/.test(char)) compact += char.toUpperCase();
      else if (!/[ -]/.test(char) || /[ -]/.test(text[end - 1])) break;
      end++;
    }
    if (compact.length < length || /[A-Za-z0-9]/.test(text[end] ?? '')) continue;
    let remainder = 0;
    for (const char of compact.slice(4) + compact.slice(0, 4)) {
      const n = parseInt(char, 36);
      remainder = (remainder * (n > 9 ? 100 : 10) + n) % 97;
    }
    if (remainder === 1) found.push([head.index, end]);
  }
  return found;
}

export const SPANISH_ID = pattern('A-Za-z0-9', '([XYZxyz]\\d{7}|\\d{8})-?([A-Za-z])(?![A-Za-z0-9])');

export function isSpanishId(number, letter) {
  const n = number.replace(/^[xyz]/i, (c) => 'XYZ'.indexOf(c.toUpperCase()));
  return 'TRWAGMYFPDXBNJZSQVHLCKE'[Number(n) % 23] === letter.toUpperCase();
}
