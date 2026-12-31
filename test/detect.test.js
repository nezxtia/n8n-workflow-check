import assert from 'node:assert/strict';
import { test } from 'node:test';
import { classifyName, detect } from '../src/detect.js';

// Fake keys are assembled at run time so secret scanners do not flag this repository.
const body = (n) => 'a1B2c3D4'.repeat(20).slice(0, n);
const hex = (n) => '0a1b2c3d'.repeat(20).slice(0, n);

const found = (text, context) => detect(text, context).map((s) => [s.rule, text.slice(s.start, s.end)]);
const rules = (text, context) => found(text, context).map(([rule]) => rule);

test('recognises well-known key formats', () => {
  const keys = [
    'sk-' + body(40),
    'sk-' + 'proj-' + body(40),
    'sk-' + 'ant-' + body(40),
    'sk_' + 'live_' + body(24),
    'AK' + 'IA' + 'A1B2C3D4E5F6G7H8',
    'gh' + 'p_' + body(36),
    'github_' + 'pat_' + body(40),
    'gl' + 'pat-' + body(20),
    'AI' + 'za' + body(35),
    'xo' + 'xb-' + '1234-' + body(20),
    'S' + 'G.' + body(22) + '.' + body(43),
    '123456780' + ':' + body(35),
    'n' + 'tn_' + body(46),
    'pat' + body(14) + '.' + hex(64),
    're' + '_' + body(8) + '_' + body(24),
    'eyJ' + body(20) + '.eyJ' + body(20) + '.' + body(20),
  ];
  for (const key of keys) {
    assert.deepEqual(found(`before ${key} after`), [['known-key', key]], key.slice(0, 6));
  }
});

test('finds a Telegram token inside an API URL and keeps the rest of the URL', () => {
  const token = '123456780' + ':' + body(35);
  assert.deepEqual(found(`https://api.telegram.org/bot${token}/sendMessage`), [['known-key', token]]);
});

test('finds private keys, even when truncated', () => {
  const begin = '-----BEGIN ' + 'PRIVATE KEY-----';
  const pem = `${begin}\n${body(64)}\n-----END PRIVATE KEY-----`;
  assert.deepEqual(found(`x ${pem} y`), [['known-key', pem]]);
  assert.deepEqual(rules(`${begin}\n${body(64)}`), ['known-key']);
  assert.deepEqual(rules('-----BEGIN PUBLIC KEY-----\nabc\n-----END PUBLIC KEY-----'), []);
});

test('ignores keys that are visibly placeholders', () => {
  for (const text of ['sk-your-openai-api-key-goes-here', 'sk-' + 'x'.repeat(40), 'AK' + 'IAIOSFODNN7EXAMPLE']) {
    assert.deepEqual(rules(text), [], text);
  }
});

test('finds literal credentials in header fields', () => {
  const header = (name) => ({ name, place: 'header' });
  assert.deepEqual(found('Bearer fake-token-0001', header('Authorization')), [['auth-header', 'fake-token-0001']]);
  assert.deepEqual(found('fake-0001', header('X-Api-Key')), [['auth-header', 'fake-0001']]);
  assert.deepEqual(found('=Bearer {{ $json.token }}', header('Authorization')), []);
  assert.deepEqual(found('=fake-0001{{ $json.suffix }}', header('X-Api-Key')), [['auth-header', 'fake-0001']]);
  assert.deepEqual(found('Bearer YOUR_API_KEY', header('Authorization')), []);
  assert.deepEqual(found('"your_api_key"', header('X-Api-Key')), []);
  assert.deepEqual(found('Bearer ', header('Authorization')), []);
  assert.deepEqual(found('application/json', header('Content-Type')), []);
});

test('finds secrets assigned in code, JSON text and notes', () => {
  assert.deepEqual(found("const apiKey = 'fake-value-0001';"), [['hardcoded-secret', 'fake-value-0001']]);
  assert.deepEqual(found('{"password": "hunter\'2"}'), [['hardcoded-secret', "hunter'2"]]);
  assert.deepEqual(found('{\\"client_secret\\":\\"fake-value-0001\\"}'), [['hardcoded-secret', 'fake-value-0001']]);
  assert.deepEqual(found('Login: demo / Password: Fake2024!'), [['hardcoded-secret', 'Fake2024!']]);
  assert.deepEqual(found('Contraseña: Fake2024!'), [['hardcoded-secret', 'Fake2024!']]);
  assert.deepEqual(found("curl -H 'Authorization: Bearer fake-token-0000001'"), [['auth-header', 'fake-token-0000001']]);
});

test('does not mistake code for secrets', () => {
  for (const text of [
    'const token = $json.body.token1;',
    'const token = response.data.accessToken2024value;',
    'headers.authorization = `Bearer ${token}`;',
    'if (token === "undefined") return;',
    'const maxTokens = "1000000000";',
    'const nextPageToken = "a1b2c3d4e5f6";',
    'The token: a short-lived value',
  ]) assert.deepEqual(rules(text), [], text);
});

test('finds secrets in URLs', () => {
  assert.deepEqual(found('https://api.acme.invalid/v1?token=fake0001&x=1'), [['url-secret', 'fake0001']]);
  assert.deepEqual(found('postgres://admin:fakepass@db.acme.invalid/app')[0][0], 'url-secret');
  assert.deepEqual(found('https://api.acme.invalid/v1?page=10000001'), []);
});

test('finds webhook URLs, not local or example ones', () => {
  for (const url of [
    'https://hooks.slack.com/' + 'services/T000/B000/' + body(24),
    'https://discord.com/' + 'api/webhooks/1234/' + body(30),
    'https://hook.eu1.make.com/' + body(30),
    'https://hooks.zapier.com/' + 'hooks/catch/1/abc/',
    'https://n8n.acme.invalid/webhook/new-lead',
  ]) assert.deepEqual(found(`post to ${url} now`), [['webhook-url', url]]);
  assert.deepEqual(rules('http://localhost:5678/webhook/test'), []);
  assert.deepEqual(rules('https://n8n.example.com/webhook/test'), []);
});

test('finds emails, not example addresses or file names', () => {
  assert.deepEqual(found('Write to ana.fake@acme.invalid.'), [['email', 'ana.fake@acme.invalid']]);
  assert.deepEqual(found('?to=ana%40acme.invalid'), [['email', 'ana%40acme.invalid']]);
  for (const text of ['user@example.com', 'you@company.com', 'logo@2x.png', 'pkg@1.2.3', 'git@github.com', '@handle']) {
    assert.deepEqual(rules(text), [], text);
  }
});

test('ignores placeholder emails, but not addresses that only resemble them', () => {
  for (const text of [
    'citas@ejemplo.com', 'tu-calendario@ejemplo.com', 'hola@mail.ejemplo.es', 'user@example.es', 'user@example.co.uk',
    'info@tudominio.com', 'hola@tu-empresa.es', 'tucorreo@gmail.com', 'tu.email@gmail.com', 'TU_CORREO@gmail.com',
  ]) assert.deepEqual(rules(text), [], text);
  for (const text of [
    'ana@miejemplo.com', 'ana@ejemplo.acme.invalid', 'ana@example.acme.invalid', 'ana@counterexample.com',
    'tucorreos@acme.invalid', 'arturo@acme.invalid',
  ]) assert.deepEqual(rules(text), ['email'], text);
});

test('finds phone numbers, not ids', () => {
  for (const phone of ['+1 202-555-0143', '+34 612 34 56 70', '612 345 670', '93 123 45 67', '93-123-45-67', '0034612345670', '(202) 555-0143']) {
    assert.deepEqual(found(`call ${phone} today`), [['phone', phone]]);
  }
  assert.deepEqual(rules('12025550143@s.whatsapp.net'), ['phone']);
  assert.deepEqual(rules('12025550143', { name: 'phoneNumber' }), ['phone']);
  for (const text of ['612345670', '1 612 345 670 20', '2024-10-01', '+34 600 000 000', '1712345678901', '12025550143']) {
    assert.deepEqual(rules(text), [], text);
  }
  // Tables of numbers, versions, IP addresses and longer codes that contain the shape of a landline.
  for (const text of ['12 93 123 45 67', '93 123 45 67 10', '93.118.27.65', 'v93-123-45-67', '93 123-45 67', '93-123-45-67-1']) {
    assert.deepEqual(rules(text), [], text);
  }
  assert.deepEqual(rules('102030405060708', { name: 'phoneNumberId' }), []);
});

test('validates IBAN and DNI/NIE checksums', () => {
  // Published documentation examples, not real accounts or people.
  assert.deepEqual(found('Pay ES91 2100 0418 4502 0005 1332 please'), [['iban', 'ES91 2100 0418 4502 0005 1332']]);
  assert.deepEqual(rules('GB82WEST12345698765432'), ['iban']);
  assert.deepEqual(rules('ES91 2100 0418 4502 0005 1333'), []);
  assert.deepEqual(found('DNI 12345678Z'), [['spanish-id', '12345678Z']]);
  assert.deepEqual(rules('x1234567l'), ['spanish-id']);
  assert.deepEqual(rules('12345678A'), []);
});

test('finds values right after an escaped line break in JSON text', () => {
  for (const value of ['gh' + 'p_' + body(36), 'ana@acme.invalid', '+1 202-555-0143', '612 345 670', '12345678Z', 'ES9121000418450200051332']) {
    // The escape itself must survive, or the clean copy would hold broken JSON.
    assert.deepEqual(found(`{"text":"hi\\n${value}"}`).map(([, text]) => text), [value]);
  }
});

test('classifies field names', () => {
  assert.equal(classifyName('clientSecret'), 'token');
  assert.equal(classifyName('db_password'), 'password');
  assert.equal(classifyName('X-RapidAPI-Key', 'header'), 'header');
  assert.equal(classifyName('Idempotency-Key', 'header'), null);
  assert.equal(classifyName('key'), null);
  assert.equal(classifyName('key', 'query'), 'token');
  assert.equal(classifyName('tokenUrl'), null);
});

test('stays fast on hostile input', () => {
  const pieces = [
    'a', '1', ' ', '\n', '=', '{{', '${', '${a}', '{{a}}', '{{a}}${', '93 ', '93 123 45 ', 'http://', 'a@', 'a.', '%40', '+1', '+1 ', '612 ', 'ES91', 'ES91 ',
    'eyJ', 'eyJaaaaaaaaaa.', 'sk-', 'SG.', 'pwd="', "pwd='a", 'pwd=\\"', 'token:', 'token = ', '?token=', 'a://b:',
    '-----BEGIN PRIVATE KEY-----', '-----BEGIN ', 'Bearer ', '123456780:', '<', 'A_', 'your-',
  ];
  for (const piece of pieces) {
    const text = piece.repeat(Math.ceil(1_000_000 / piece.length));
    for (const context of [{}, { name: 'token', place: 'header' }]) {
      const start = performance.now();
      detect(text, context);
      const ms = performance.now() - start;
      assert.ok(ms < 5000, `${JSON.stringify(piece)} took ${Math.round(ms)} ms`);
    }
  }
});
