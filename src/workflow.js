import { createHash } from 'node:crypto';
import { detect } from './detect.js';
import { isPlaceholder } from './patterns.js';

/** rule -> severity. Errors are leaks; warnings are metadata and robustness. */
export const RULES = {
  'known-key': 'error',
  'auth-header': 'error',
  'hardcoded-secret': 'error',
  'url-secret': 'error',
  'webhook-url': 'error',
  email: 'error',
  phone: 'error',
  iban: 'error',
  'spanish-id': 'error',
  'pinned-data': 'error',
  'static-data': 'warning',
  'credential-ref': 'warning',
  'resource-ref': 'warning',
  'instance-metadata': 'warning',
  'webhook-no-auth': 'warning',
  'http-no-retry': 'warning',
  'http-no-error-handling': 'warning',
};

const ADVICE = {
  'known-key': 'Revoke it if this file was ever shared, then use an n8n credential.',
  'auth-header': 'Move it to an n8n credential.',
  'hardcoded-secret': 'Move it to an n8n credential or variable.',
  'url-secret': 'Move it to an n8n credential.',
  'webhook-url': 'Anyone with this URL can call it.',
};

// Instance fields added by the n8n API and CLI exports, useless to whoever imports the file.
const INSTANCE_FIELDS = ['shared', 'homeProject', 'sharedWithProjects', 'activeVersion'];

const WEBHOOK_TYPES = new Set([
  'n8n-nodes-base.webhook',
  '@n8n/n8n-nodes-langchain.chatTrigger',
  '@n8n/n8n-nodes-langchain.mcpTrigger',
]);

// Clean copies keep a valid but recognisable webhook id, derived so it is stable and unique.
const CLEAN_WEBHOOK_ID = /^00000000-0000-4000-8000-[0-9a-f]{12}$/;
const cleanWebhookId = (id) =>
  `00000000-0000-4000-8000-${createHash('sha256').update(id).digest('hex').slice(0, 12)}`;

const isObject = (v) => v !== null && typeof v === 'object' && !Array.isArray(v);
const isEmpty = (v) => v === null || v === undefined || (typeof v === 'object' && Object.keys(v).length === 0);
const isWorkflow = (v) => isObject(v) && Array.isArray(v.nodes) && isObject(v.connections);

/** True for a literal id of a document, a tab or a Telegram chat. `mode` comes from n8n's resource picker. */
function isResourceId(key, value, mode, type) {
  const text = String(value ?? '').replace(/^=/, '');
  if (typeof value === 'object' || text.includes('{{') || isPlaceholder(text)) return false;
  if (key === 'documentId') return true;
  // Tab names, and gid=0, say nothing about the document and the workflow needs them.
  if (key === 'sheetName') return mode !== undefined && mode !== 'name' && /^(?:gid=)?[1-9]\d+$|^https?:/.test(text);
  return /^chatIds?$/.test(key) && /^n8n-nodes-base\.telegram/.test(type);
}

/** Copies node parameters without ids or cached names of documents and chats, calling found(path) for each. */
function withoutResources(value, type, found, path = '', key = '') {
  if (Array.isArray(value)) return value.map((item, i) => withoutResources(item, type, found, childPath(path, i), key));
  if (!isObject(value)) {
    if (!isResourceId(key, value, undefined, type)) return value;
    found(path);
    return '';
  }
  const { cachedResultName, cachedResultUrl, ...rest } = value;
  const hasId = isResourceId(key, rest.value, rest.mode, type);
  if (hasId) rest.value = '';
  if (hasId || cachedResultName || cachedResultUrl) found(path);
  return Object.fromEntries(Object.entries(rest).map(([name, child]) => [name, withoutResources(child, type, found, childPath(path, name), name)]));
}

export function countWorkflows(root) {
  if (isWorkflow(root)) return 1;
  if (root === null || typeof root !== 'object') return 0;
  return Object.values(root).reduce((n, child) => n + countWorkflows(child), 0);
}

/** Names the field a value belongs to, following n8n's { name, value } parameter lists. */
function fieldContext(parent, key, place) {
  if (key === 'value' || key === 'fieldValue') {
    const name = [parent.name, parent.key, parent.fieldName].find((n) => typeof n === 'string');
    if (name) return { name, place };
  }
  return { name: key, place };
}

function placeOf(key, inherited) {
  if (/header/i.test(key)) return 'header';
  if (/query/i.test(key)) return 'query';
  if (/^(?:body|json)/i.test(key)) return undefined;
  return inherited;
}

const childPath = (path, key) => {
  if (typeof key === 'number') return `${path}[${key}]`;
  if (!/^[\w$]+$/.test(key)) return `${path}[${JSON.stringify(key)}]`;
  return path ? `${path}.${key}` : key;
};

/** Calls visit(text, context, location) for every string and number, and for every object key. */
function walk(value, visit, context = {}, location = { path: '', node: null }) {
  if (typeof value === 'string' || typeof value === 'number') {
    visit(String(value), context, location);
  } else if (Array.isArray(value)) {
    value.forEach((item, i) => walk(item, visit, context, { ...location, path: childPath(location.path, i) }));
  } else if (isObject(value)) {
    const workflow = isWorkflow(value);
    for (const [key, child] of Object.entries(value)) {
      const at = { ...location, path: childPath(location.path, key) };
      visit(key, {}, at);
      if (workflow && key === 'nodes') {
        child.forEach((node, i) => walk(node, visit, {}, { path: childPath(at.path, i), node: node?.name ?? null }));
      } else if (workflow && key === 'pinData' && isObject(child)) {
        for (const [name, items] of Object.entries(child)) {
          const pinned = { path: childPath(at.path, name), node: name };
          visit(name, {}, pinned);
          walk(items, visit, {}, pinned);
        }
      } else {
        walk(child, visit, fieldContext(value, key, placeOf(key, context.place)), at);
      }
    }
  }
}

/** Finds secrets by field name first, so later passes can also catch bare copies of them. */
function createDetector(root, ignore) {
  const known = new Set();
  walk(root, (text, context) => {
    for (const span of detect(text, context, [], ignore)) {
      const value = text.slice(span.start, span.end);
      const byName = span.rule === 'hardcoded-secret' || span.rule === 'auth-header' || span.rule === 'url-secret';
      // Short or plain words would match unrelated text.
      if (byName && value.length >= 8 && /\d/.test(value) && /[A-Za-z]/.test(value)) known.add(value);
    }
  });
  const values = [...known];
  return (text, context) => detect(text, context, values, ignore);
}

/** Replaces each distinct value with its own numbered placeholder, so references stay consistent. */
function createRedactor(find) {
  const placeholders = new Map();
  const counters = {};
  const placeholder = (rule, value) => {
    if (!placeholders.has(value)) {
      const kind = { iban: 'IBAN', 'spanish-id': 'ID', email: 'EMAIL', phone: 'PHONE', 'webhook-url': 'WEBHOOK' }[rule] ?? 'SECRET';
      const n = (counters[kind] = (counters[kind] ?? 0) + 1);
      placeholders.set(value, {
        EMAIL: `user${n}@example.com`,
        WEBHOOK: `https://example.com/REDACTED_WEBHOOK_${n}`,
      }[kind] ?? `REDACTED_${kind}_${n}`);
    }
    return placeholders.get(value);
  };
  return (text, context) => {
    let out = '';
    let from = 0;
    for (const { start, end, rule } of find(text, context)) {
      out += text.slice(from, start) + placeholder(rule, text.slice(start, end));
      from = end;
    }
    return out + text.slice(from);
  };
}

function structuralFindings(root, report) {
  const visit = (value, path, nested) => {
    if (value === null || typeof value !== 'object') return;
    const workflow = isWorkflow(value);
    if (workflow) checkWorkflow(value, path, nested, report);
    for (const [key, child] of Object.entries(value)) {
      visit(child, childPath(path, Array.isArray(value) ? Number(key) : key), nested || workflow);
    }
  };
  visit(root, '', false);
}

function checkWorkflow(workflow, path, nested, report) {
  const at = (key) => childPath(path, key);
  for (const [name, items] of Object.entries(workflow.pinData ?? {})) {
    if (isEmpty(items)) continue;
    const count = Array.isArray(items) ? items.length : 1;
    report('pinned-data', childPath(at('pinData'), name), name, `Pinned test data (${count} item${count === 1 ? '' : 's'}) travels with the file.`);
  }
  if (!isEmpty(workflow.staticData)) report('static-data', at('staticData'), null, 'Saved execution state travels with the file.');
  if (workflow.meta?.instanceId) report('instance-metadata', childPath(at('meta'), 'instanceId'), null, 'Identifies the n8n instance the file came from.');
  for (const field of INSTANCE_FIELDS) {
    if (!isEmpty(workflow[field])) report('instance-metadata', at(field), null, 'Instance data added by the n8n API or CLI export.');
  }

  workflow.nodes.forEach((node, i) => {
    if (!isObject(node)) return;
    const nodePath = childPath(at('nodes'), i);
    if (!isEmpty(node.credentials)) report('credential-ref', childPath(nodePath, 'credentials'), node.name, 'Credential name and id from your instance.');
    withoutResources(node.parameters, node.type, (at) => report('resource-ref', at, node.name, 'Id or name of a document, chat or other item in your accounts.'), childPath(nodePath, 'parameters'));
    if (node.webhookId && !CLEAN_WEBHOOK_ID.test(node.webhookId)) report('instance-metadata', childPath(nodePath, 'webhookId'), node.name, 'Webhook id from your instance.');
    // Old copies embedded in API exports never run, and disabled nodes neither.
    if (nested || node.disabled) return;

    const parameters = node.parameters ?? {};
    if (WEBHOOK_TYPES.has(node.type) && (parameters.authentication ?? 'none') === 'none'
      && (!node.type.endsWith('.chatTrigger') || parameters.public === true)) {
      report('webhook-no-auth', childPath(nodePath, 'parameters'), node.name, 'Anyone who finds the URL can trigger this workflow. Set Authentication on the node.');
    }
    if (node.type === 'n8n-nodes-base.httpRequest') {
      if (node.retryOnFail !== true) report('http-no-retry', nodePath, node.name, 'One network hiccup fails the call. Turn on Retry On Fail if repeating it is safe.');
      const errorWorkflow = workflow.settings?.errorWorkflow;
      const handled = (node.onError && node.onError !== 'stopWorkflow') || node.continueOnFail === true
        || parameters.options?.response?.response?.neverError === true || (errorWorkflow && errorWorkflow !== 'DEFAULT');
      if (!handled) report('http-no-error-handling', nodePath, node.name, 'A failed call stops the workflow silently. Set On Error or an error workflow.');
    }
  });
}

/** Keeps text taken from a file from moving the cursor or forging log lines. */
export const stripControl = (text) => text.replace(/[\u0000-\u001f\u007f-\u009f\u2028-\u202e\u2066-\u2069]+/g, ' ');

/** Returns findings without any sensitive value: node names and paths are redacted too. */
export function scan(root, ignore = new Set()) {
  const find = createDetector(root, ignore);
  // Labels always hide everything, including what the user chose to ignore.
  const redact = createRedactor(ignore.size ? createDetector(root, new Set()) : find);
  const findings = [];
  const report = (rule, path, node, message) => {
    if (ignore.has(rule)) return;
    findings.push({
      rule,
      severity: RULES[rule],
      node: node === null || node === undefined ? null : stripControl(redact(String(node), {})),
      path: stripControl(redact(path, {})),
      message,
    });
  };
  walk(root, (text, context, { path, node }) => {
    for (const { rule, label } of find(text, context)) {
      report(rule, path, node, ADVICE[rule] ? `${label}. ${ADVICE[rule]}` : `${label}.`);
    }
  });
  structuralFindings(root, report);
  return findings;
}

/** Returns a copy without secrets, personal data or instance metadata. Only the choice of account, document and chat is lost. */
export function clean(root, ignore = new Set()) {
  const redact = createRedactor(createDetector(root, ignore));

  const prune = (value) => {
    const copy = { ...value };
    if (!ignore.has('pinned-data')) delete copy.pinData;
    if (!ignore.has('static-data')) delete copy.staticData;
    if (!ignore.has('instance-metadata')) {
      for (const field of INSTANCE_FIELDS) delete copy[field];
      if (isObject(copy.meta)) {
        copy.meta = { ...copy.meta };
        delete copy.meta.instanceId;
      }
    }
    copy.nodes = copy.nodes.map((original) => {
      if (!isObject(original)) return original;
      const node = { ...original };
      if (!ignore.has('credential-ref')) delete node.credentials;
      if (!ignore.has('resource-ref') && node.parameters) node.parameters = withoutResources(node.parameters, node.type, () => {});
      if (!ignore.has('instance-metadata') && node.webhookId && !CLEAN_WEBHOOK_ID.test(node.webhookId)) {
        node.webhookId = cleanWebhookId(String(original.webhookId));
        // By default n8n uses the same id as the public path.
        if (node.parameters?.path === original.webhookId) node.parameters = { ...node.parameters, path: node.webhookId };
      }
      return node;
    });
    return copy;
  };

  const copy = (value, context) => {
    if (typeof value === 'string') return redact(value, context);
    if (typeof value === 'number') {
      const text = redact(String(value), context);
      return text === String(value) ? value : text;
    }
    if (Array.isArray(value)) return value.map((item) => copy(item, context));
    if (!isObject(value)) return value;
    const source = isWorkflow(value) ? prune(value) : value;
    // fromEntries defines own properties, so a "__proto__" key cannot change the prototype.
    return Object.fromEntries(Object.entries(source).map(([key, child]) => {
      const reset = isWorkflow(value) && (key === 'nodes' || key === 'pinData');
      return [redact(key, {}), copy(child, reset ? {} : fieldContext(value, key, placeOf(key, context.place)))];
    }));
  };
  return copy(root, {});
}
