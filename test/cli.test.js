import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';

const bin = fileURLToPath(new URL('../bin/n8n-workflow-check.js', import.meta.url));
const example = fileURLToPath(new URL('../examples/leaky-workflow.json', import.meta.url));

const run = (...args) => {
  const { status, stdout, stderr } = spawnSync(process.execPath, [bin, ...args], { encoding: 'utf8' });
  return { status, stdout, stderr };
};
const folder = (t, files = {}) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'n8n-workflow-check-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  for (const [name, content] of Object.entries(files)) {
    fs.mkdirSync(path.dirname(path.join(dir, name)), { recursive: true });
    fs.writeFileSync(path.join(dir, name), typeof content === 'string' ? content : JSON.stringify(content));
  }
  return dir;
};
const flow = (parameters = {}) => ({ nodes: [{ name: 'Set', type: 'n8n-nodes-base.set', parameters }], connections: {} });

test('the example fails, covers every kind of problem and prints no value', () => {
  const plain = run(example);
  const json = run(example, '--json');
  assert.equal(plain.status, 1);
  assert.equal(json.status, 1);

  const report = JSON.parse(json.stdout);
  const rules = new Set(report.files[0].findings.map((f) => f.rule));
  for (const rule of ['auth-header', 'hardcoded-secret', 'url-secret', 'webhook-url', 'email', 'phone', 'iban', 'spanish-id',
    'pinned-data', 'static-data', 'credential-ref', 'resource-ref', 'instance-metadata', 'webhook-no-auth', 'http-no-retry', 'http-no-error-handling']) {
    assert.ok(rules.has(rule), rule);
  }
  const source = fs.readFileSync(example, 'utf8');
  for (const value of ['not-a-real-token-0001', 'NotReal2024!', 'fake0000demo1111', 'marta.fake@clinic.invalid', '+1 202-555-0143', 'ES91 2100 0418 4502 0005 1332', '12345678Z', 'Clinic CRM (demo)', 'Clinic leads (demo)', '1inventedDocumentId0001']) {
    assert.ok(source.includes(value), `${value} is no longer in the example`);
    assert.ok(!plain.stdout.includes(value) && !json.stdout.includes(value), `${value} was printed`);
  }
});

test('exit codes follow --fail-on and --ignore', (t) => {
  const dir = folder(t, { 'ok.json': flow(), 'warn.json': { ...flow(), staticData: { a: 1 } }, 'bad.json': flow({ to: 'ana@acme.invalid' }) });
  const file = (name) => path.join(dir, name);
  assert.equal(run(file('ok.json')).status, 0);
  assert.equal(run(file('warn.json')).status, 0);
  assert.equal(run(file('warn.json'), '--fail-on', 'warning').status, 1);
  assert.equal(run(file('bad.json')).status, 1);
  assert.equal(run(file('bad.json'), '--ignore', 'email').status, 0);
  assert.equal(run(dir).status, 1);
});

test('exits 2 when something could not be checked', (t) => {
  const secret = 'fake-secret-value';
  const dir = folder(t, { 'broken.json': secret, 'ok.json': flow(), 'empty/package.json': { name: 'x' } });
  const broken = run(dir);
  assert.equal(broken.status, 2);
  assert.match(broken.stderr, /broken\.json: not valid JSON/);
  assert.ok(!(broken.stdout + broken.stderr).includes(secret));

  assert.equal(run(path.join(dir, 'empty')).status, 2);
  assert.equal(run(path.join(dir, 'empty/package.json')).status, 2);
  assert.equal(run(path.join(dir, 'missing.json')).status, 2);
  assert.equal(run().status, 2);
  assert.equal(run(dir, '--nope').status, 2);
  assert.equal(run(dir, '--ignore', 'nope').status, 2);
  assert.equal(run(dir, '--fail-on', 'nope').status, 2);
  assert.equal(run(dir, '--force').status, 2);
});

test('--fix writes a clean copy and never touches the original or an existing copy', (t) => {
  const dir = folder(t, { 'a.json': flow({ to: 'ana@acme.invalid' }) });
  const original = fs.readFileSync(path.join(dir, 'a.json'), 'utf8');
  assert.equal(run(dir, '--fix').status, 0);
  assert.equal(fs.readFileSync(path.join(dir, 'a.json'), 'utf8'), original);
  assert.equal(run(path.join(dir, 'a.clean.json')).status, 0);

  const again = run(dir, '--fix');
  assert.equal(again.status, 2);
  assert.match(again.stderr, /already exists, use --force/);
  assert.equal(run(dir, '--fix', '--force').status, 0);
  assert.deepEqual(fs.readdirSync(dir).sort(), ['a.clean.json', 'a.json']);
});

test('--force replaces a symlink instead of writing through it', (t) => {
  const dir = folder(t, { 'a.json': flow({ to: 'ana@acme.invalid' }) });
  fs.symlinkSync('a.json', path.join(dir, 'a.clean.json'));
  assert.equal(run(path.join(dir, 'a.json'), '--fix', '--force').status, 0);
  assert.match(fs.readFileSync(path.join(dir, 'a.json'), 'utf8'), /ana@acme/);
});

test('--out keeps the folder structure', (t) => {
  const dir = folder(t, { 'in/a.json': flow(), 'in/sub/b.json': flow() });
  const out = path.join(dir, 'out');
  assert.equal(run(path.join(dir, 'in'), '--fix', '--out', out).status, 0);
  assert.ok(fs.existsSync(path.join(out, 'a.clean.json')));
  assert.ok(fs.existsSync(path.join(out, 'sub/b.clean.json')));
});

test('two files never end up in the same clean copy', (t) => {
  const dir = folder(t, { 'a/x.json': flow({ v: 'first' }), 'b/x.json': flow({ v: 'second' }) });
  const out = path.join(dir, 'out');
  const result = run(path.join(dir, 'a/x.json'), path.join(dir, 'b/x.json'), '--fix', '--force', '--out', out);
  assert.equal(result.status, 2);
  assert.match(result.stderr, /same clean copy/);
  assert.match(fs.readFileSync(path.join(out, 'x.clean.json'), 'utf8'), /first/);
});

test('findings are still reported when the clean copy cannot be written', (t) => {
  const dir = folder(t, { 'a.json': flow({ to: 'ana@acme.invalid' }), 'a.clean.json': '{}' });
  const result = run(path.join(dir, 'a.json'), '--fix');
  assert.equal(result.status, 2);
  assert.match(result.stdout, /Email address/);
});

test('file names cannot forge log lines', { skip: process.platform === 'win32' }, (t) => {
  const dir = folder(t, { 'a\n::error::forged.json': flow(), 'b\n::error::forged.json': '{' });
  const { stdout, stderr } = run(dir);
  assert.doesNotMatch(stdout + stderr, /^::error/m);
});

test('--help and --version', () => {
  assert.match(run('--help').stdout, /Exit codes/);
  assert.match(run('--version').stdout, /^\d+\.\d+\.\d+\n$/);
});
