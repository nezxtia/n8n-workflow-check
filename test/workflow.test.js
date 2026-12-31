import assert from 'node:assert/strict';
import { test } from 'node:test';
import { clean, countWorkflows, scan } from '../src/workflow.js';

const http = (extra = {}) => ({
  id: '1', name: 'Call API', type: 'n8n-nodes-base.httpRequest', typeVersion: 4.2, position: [0, 0],
  retryOnFail: true, onError: 'continueErrorOutput', parameters: { url: 'https://api.acme.invalid' }, ...extra,
});
const workflow = (nodes, extra = {}) => ({ name: 'Demo', nodes, connections: {}, ...extra });
const rules = (root, ignore) => scan(root, ignore && new Set(ignore)).map((f) => f.rule);

test('a tidy workflow has no findings', () => {
  assert.deepEqual(scan(workflow([http()], { pinData: {}, staticData: null, settings: {} })), []);
});

test('reads header, query and body parameter lists', () => {
  const list = (name, value) => ({ parameters: [{ name, value }] });
  const node = http({
    parameters: {
      headerParameters: list('X-Api-Key', 'fake-0001'),
      queryParameters: list('key', 'fake-0002'),
      bodyParameters: list('client_secret', 'fake-0003'),
      jsonHeaders: '{"Cookie": "session=fake-0004"}',
    },
  });
  const findings = scan(workflow([node]));
  assert.deepEqual(findings.map((f) => f.rule), ['auth-header', 'hardcoded-secret', 'hardcoded-secret', 'auth-header']);
  assert.equal(findings[0].node, 'Call API');
  assert.equal(findings[0].path, 'nodes[0].parameters.headerParameters.parameters[0].value');
});

test('finds a bare copy of a secret known by name elsewhere', () => {
  const nodes = [
    http({ parameters: { headerParameters: { parameters: [{ name: 'X-Api-Key', value: 'fake-0001' }] } } }),
    { name: 'Note', type: 'n8n-nodes-base.stickyNote', parameters: { content: 'we use fake-0001 here' } },
  ];
  assert.deepEqual(rules(workflow(nodes)), ['auth-header', 'hardcoded-secret']);
  assert.ok(!JSON.stringify(clean(workflow(nodes))).includes('fake-0001'));
});

test('flags pinned data, static data, credentials and instance ids', () => {
  const root = workflow(
    [http({ webhookId: 'abc', credentials: { httpHeaderAuth: { id: 'x1', name: 'Acme prod' } } })],
    { pinData: { 'Call API': [{ json: { a: 1 } }] }, staticData: { last: 1 }, meta: { instanceId: 'f00' }, shared: [{ role: 'owner' }] },
  );
  assert.deepEqual(rules(root).sort(), [
    'credential-ref', 'instance-metadata', 'instance-metadata', 'instance-metadata', 'pinned-data', 'static-data',
  ]);
});

const locator = (value, extra) => ({ __rl: true, value, mode: 'list', ...extra });
const sheets = (parameters) => ({ name: 'Save', type: 'n8n-nodes-base.googleSheets', parameters });
const telegram = (parameters, type = 'telegram') => ({ name: 'Tell', type: `n8n-nodes-base.${type}`, parameters });

test('finds and clears document ids and the names n8n caches next to them', () => {
  const root = workflow([
    sheets({
      operation: 'append',
      documentId: locator('1fakeDocumentId0001', { cachedResultName: 'Acme clients', cachedResultUrl: 'https://docs.google.com/spreadsheets/d/1fakeDocumentId0001/edit' }),
      sheetName: locator(1234567, { cachedResultName: 'Debtors' }),
    }),
    { name: 'Sub', type: 'n8n-nodes-base.executeWorkflow', parameters: { workflowId: locator('w1', { cachedResultName: 'Acme billing' }) } },
    sheets({ documentId: '1fakeDocumentId0002', sheetName: 'Sheet1' }),
  ]);
  const findings = scan(root);
  assert.deepEqual(findings.map((f) => [f.rule, f.severity, f.path]), [
    ['resource-ref', 'warning', 'nodes[0].parameters.documentId'],
    ['resource-ref', 'warning', 'nodes[0].parameters.sheetName'],
    ['resource-ref', 'warning', 'nodes[1].parameters.workflowId'],
    ['resource-ref', 'warning', 'nodes[2].parameters.documentId'],
  ]);
  const cleaned = clean(root);
  assert.deepEqual(cleaned.nodes.map((node) => node.parameters), [
    { operation: 'append', documentId: locator(''), sheetName: locator('') },
    // Only the cached name goes: the value can be a model or an operation the workflow needs.
    { workflowId: locator('w1') },
    { documentId: '', sheetName: 'Sheet1' },
  ]);
  assert.deepEqual(scan(cleaned), []);
  assert.deepEqual(clean(root, new Set(['resource-ref'])), root);
});

test('expressions, placeholders, tab names and the first tab are not document ids', () => {
  const root = workflow([
    sheets({ documentId: locator('={{ $json.sheet }}', { mode: 'id' }), sheetName: locator('gid=0') }),
    sheets({ documentId: locator('YOUR_SHEET_ID', { mode: 'id' }), sheetName: locator('Clients', { mode: 'name' }) }),
    sheets({ documentId: locator(''), sheetName: '' }),
  ]);
  assert.deepEqual(scan(root), []);
  assert.deepEqual(clean(root), root);
});

test('finds and clears Telegram chat ids', () => {
  const root = workflow([
    telegram({ chatId: '-1002030405', text: 'Hi' }),
    telegram({ chatId: 2030405061 }),
    telegram({ chatId: '=2030405061' }),
    telegram({ additionalFields: { chatIds: '2030405061,2030405062' } }, 'telegramTrigger'),
    telegram({ chatIds: ['@acme_clients'] }),
  ]);
  assert.deepEqual(rules(root), Array(5).fill('resource-ref'));
  assert.deepEqual(clean(root).nodes.map((node) => node.parameters), [
    { chatId: '', text: 'Hi' }, { chatId: '' }, { chatId: '' }, { additionalFields: { chatIds: '' } }, { chatIds: [''] },
  ]);
  const fine = workflow([telegram({ chatId: '={{ $json.message.chat.id }}' }), telegram({ chatId: 'YOUR_CHAT_ID' }), sheets({ chatId: '2030405061' }), { name: 'No parameters' }]);
  assert.deepEqual(rules(fine), []);
  assert.deepEqual(clean(fine), fine);
});

test('checks retries and error handling on HTTP nodes', () => {
  const bare = http({ retryOnFail: undefined, onError: undefined });
  assert.deepEqual(rules(workflow([bare])), ['http-no-retry', 'http-no-error-handling']);
  assert.deepEqual(rules(workflow([bare], { settings: { errorWorkflow: 'w1' } })), ['http-no-retry']);
  assert.deepEqual(rules(workflow([{ ...bare, onError: 'stopWorkflow' }])), ['http-no-retry', 'http-no-error-handling']);
  assert.deepEqual(rules(workflow([{ ...bare, continueOnFail: true, retryOnFail: true }])), []);
  assert.deepEqual(rules(workflow([{ ...bare, disabled: true }])), []);
});

test('checks authentication on triggers reachable from outside', () => {
  const trigger = (type, parameters = {}) => workflow([{ name: 'In', type, parameters }]);
  assert.deepEqual(rules(trigger('n8n-nodes-base.webhook')), ['webhook-no-auth']);
  assert.deepEqual(rules(trigger('n8n-nodes-base.webhook', { authentication: 'none' })), ['webhook-no-auth']);
  assert.deepEqual(rules(trigger('n8n-nodes-base.webhook', { authentication: 'headerAuth' })), []);
  assert.deepEqual(rules(trigger('@n8n/n8n-nodes-langchain.mcpTrigger')), ['webhook-no-auth']);
  assert.deepEqual(rules(trigger('@n8n/n8n-nodes-langchain.chatTrigger')), []);
  assert.deepEqual(rules(trigger('@n8n/n8n-nodes-langchain.chatTrigger', { public: true })), ['webhook-no-auth']);
});

test('accepts single exports, lists and API responses', () => {
  const one = workflow([http()]);
  assert.equal(countWorkflows(one), 1);
  assert.equal(countWorkflows([one, one]), 2);
  assert.equal(countWorkflows({ data: [one] }), 1);
  assert.equal(countWorkflows({ name: 'package' }), 0);
});

test('never puts a sensitive value in a finding, even when it is a node name', () => {
  const root = workflow([http({ name: 'Mail ana@acme.invalid\u001b[31m', retryOnFail: false })], {
    pinData: { 'Mail ana@acme.invalid': [{ json: {} }] },
  });
  for (const ignore of [new Set(), new Set(['email'])]) {
    const text = JSON.stringify(scan(root, ignore));
    assert.ok(!text.includes('ana@'));
    assert.ok(!text.includes('\\u001b'));
  }
});

test('clean removes every leak and leaves the original untouched', () => {
  const root = workflow(
    [http({
      webhookId: 'abc',
      credentials: { httpHeaderAuth: { id: 'x1', name: 'Acme prod' } },
      parameters: {
        path: 'abc',
        phone: 12025550143,
        url: 'https://admin:fakepass1@api.acme.invalid/v1?token=fake0001',
        jsCode: 'const password = "fake-0002";\nreturn "ES9121000418450200051332";',
        headerParameters: { parameters: [{ name: 'Authorization', value: '=Bearer fake-0003{{ $json.x }}' }] },
      },
    })],
    { pinData: { 'Call API': [{ json: { a: 1 } }] }, staticData: { a: 1 }, meta: { instanceId: 'f00', other: 1 } },
  );
  const before = JSON.stringify(root);
  const cleaned = clean(root);
  assert.equal(JSON.stringify(root), before);
  assert.deepEqual(scan(cleaned), []);
  assert.deepEqual(clean(cleaned), cleaned);

  const [node] = cleaned.nodes;
  assert.equal(node.parameters.headerParameters.parameters[0].value.endsWith('{{ $json.x }}'), true);
  assert.equal(node.parameters.path, node.webhookId);
  assert.equal(node.retryOnFail, true);
  assert.deepEqual(cleaned.meta, { other: 1 });
  assert.equal('pinData' in cleaned || 'staticData' in cleaned || 'credentials' in node, false);
});

test('clean keeps node references consistent and distinct', () => {
  const root = {
    nodes: [
      { name: 'Mail ana@acme.invalid', type: 'x', parameters: {} },
      { name: 'Mail leo@acme.invalid', type: 'x', parameters: { v: "={{ $('Mail ana@acme.invalid').item }}" } },
    ],
    connections: { 'Mail ana@acme.invalid': { main: [[{ node: 'Mail leo@acme.invalid', type: 'main', index: 0 }]] } },
  };
  const { nodes, connections } = clean(root);
  assert.notEqual(nodes[0].name, nodes[1].name);
  assert.equal(connections[nodes[0].name].main[0][0].node, nodes[1].name);
  assert.ok(nodes[1].parameters.v.includes(`$('${nodes[0].name}')`));
});

test('ignored rules are neither reported nor cleaned', () => {
  const root = workflow([http({ parameters: { to: 'ana@acme.invalid' } })]);
  assert.deepEqual(rules(root, ['email']), []);
  assert.deepEqual(clean(root, new Set(['email'])), root);
});

test('clean keeps a "__proto__" key as plain data', () => {
  const root = JSON.parse('{"nodes":[],"connections":{},"x":{"__proto__":{"a":1}}}');
  assert.equal(JSON.stringify(clean(root)), JSON.stringify(root));
});
