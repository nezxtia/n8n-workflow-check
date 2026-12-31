import fs from 'node:fs';
import path from 'node:path';
import { parseArgs } from 'node:util';
import { RULES, clean, countWorkflows, scan, stripControl } from './workflow.js';

const HELP = `n8n-workflow-check - check exported n8n workflows before you share them

Usage
  n8n-workflow-check <file or folder>... [options]

Options
  --fix               Write a clean copy next to each file (name.clean.json).
                      The original is never modified.
  --out <folder>      With --fix, write the clean copies to this folder.
  --force             With --fix, replace clean copies that already exist.
  --ignore <rules>    Comma-separated rules to skip. Can be repeated.
  --fail-on <level>   error (default) or warning.
  --json              Print a JSON report.
  --help, --version

Exit codes
  0  nothing found at the --fail-on level (with --fix: in the clean copies)
  1  problems found
  2  could not check everything: bad option, unreadable file, no workflows

Rules
${Object.entries(RULES).map(([rule, severity]) => `  ${severity.padEnd(8)} ${rule}`).join('\n')}
`;

class UsageError extends Error {}

function readOptions(argv) {
  let parsed;
  try {
    parsed = parseArgs({
      args: argv,
      allowPositionals: true,
      options: {
        fix: { type: 'boolean' },
        out: { type: 'string' },
        force: { type: 'boolean' },
        ignore: { type: 'string', multiple: true },
        'fail-on': { type: 'string' },
        json: { type: 'boolean' },
        help: { type: 'boolean', short: 'h' },
        version: { type: 'boolean' },
      },
    });
  } catch (error) {
    throw new UsageError(error.message);
  }
  const { values, positionals } = parsed;
  const ignore = new Set((values.ignore ?? []).flatMap((list) => list.split(',')).map((r) => r.trim()).filter(Boolean));
  for (const rule of ignore) if (!Object.hasOwn(RULES, rule)) throw new UsageError(`Unknown rule: ${rule}`);
  // Not a parseArgs default: Node 18 ignores those before 18.11.
  const failOn = values['fail-on'] ?? 'error';
  if (!['error', 'warning'].includes(failOn)) throw new UsageError('--fail-on must be error or warning');
  if ((values.out !== undefined || values.force) && !values.fix) throw new UsageError('--out and --force only work with --fix');
  return { ...values, failOn, ignore, targets: positionals };
}

/** Lists .json files. `base` is what --out keeps the relative path from. */
function listFiles(target) {
  if (!fs.statSync(target).isDirectory()) return [{ file: target, base: path.dirname(target), explicit: true }];
  const files = [];
  const visit = (folder) => {
    const entries = fs.readdirSync(folder, { withFileTypes: true }).sort((a, b) => (a.name < b.name ? -1 : 1));
    for (const entry of entries) {
      const full = path.join(folder, entry.name);
      if (entry.isDirectory()) {
        if (entry.name !== 'node_modules' && entry.name !== '.git') visit(full);
      } else if (/\.json$/i.test(entry.name)) {
        files.push({ file: full, base: target, explicit: false });
      }
    }
  };
  visit(target);
  return files;
}

function readJson(file) {
  const text = fs.readFileSync(file, 'utf8').replace(/^\uFEFF/, '');
  try {
    return JSON.parse(text);
  } catch {
    // The native message quotes the file, which may be the secret itself.
    throw new Error('not valid JSON');
  }
}

function writeClean(root, { file, base }, options, written) {
  const name = path.relative(base, file).replace(/\.json$/i, '') + '.clean.json';
  const output = path.join(options.out ?? base, name);
  if (written.has(output)) throw new Error(`would end up in the same clean copy as another file: ${output}`);
  fs.mkdirSync(path.dirname(output), { recursive: true });
  if (options.force) fs.rmSync(output, { force: true });
  try {
    fs.writeFileSync(output, JSON.stringify(root, null, 2) + '\n', { flag: 'wx' });
  } catch (error) {
    if (error.code === 'EEXIST') throw new Error(`${output} already exists, use --force to replace it`);
    throw error;
  }
  written.add(output);
  return output;
}

function run(options) {
  const report = { summary: { workflows: 0, errors: 0, warnings: 0, skipped: 0 }, files: [], failures: [] };
  const attempt = (file, action) => {
    try {
      return action();
    } catch (error) {
      report.failures.push({ file, message: error.code === 'ENOENT' ? 'not found' : error.message });
      return undefined;
    }
  };

  const seen = new Set();
  const written = new Set();
  for (const target of options.targets) {
    for (const entry of attempt(target, () => listFiles(target)) ?? []) {
      const { file, explicit } = entry;
      if (seen.has(path.resolve(file))) continue;
      seen.add(path.resolve(file));
      // Our own output from a previous --fix run.
      if (options.fix && !explicit && file.endsWith('.clean.json')) continue;
      attempt(file, () => {
        const root = readJson(file);
        const workflows = countWorkflows(root);
        if (workflows === 0) {
          if (explicit) throw new Error('not an n8n workflow export');
          report.summary.skipped++;
          return;
        }
        const result = { file, workflows, findings: scan(root, options.ignore) };
        report.files.push(result);
        report.summary.workflows += workflows;
        for (const { severity } of result.findings) report.summary[`${severity}s`]++;
        if (options.fix) {
          const cleaned = clean(root, options.ignore);
          result.fix = { output: writeClean(cleaned, entry, options, written), remaining: scan(cleaned, options.ignore) };
        }
      });
    }
  }
  if (report.files.length === 0 && report.failures.length === 0) {
    report.failures.push({ file: options.targets.join(', '), message: 'no n8n workflows found' });
  }
  return report;
}

function exitCode(report, failOn) {
  if (report.failures.length > 0) return 2;
  const pending = report.files.flatMap(({ findings, fix }) => (fix ? fix.remaining : findings));
  return pending.some(({ severity }) => severity === 'error' || failOn === 'warning') ? 1 : 0;
}

const plural = (n, word) => `${n} ${word}${n === 1 ? '' : 's'}`;

function format(report) {
  const lines = [];
  for (const { file, findings, fix } of report.files) {
    lines.push(file);
    // One line per problem and node: a pinned customer list would otherwise fill the screen.
    const groups = new Map();
    for (const finding of findings) {
      const id = JSON.stringify([finding.rule, finding.node, finding.message]);
      if (!groups.has(id)) groups.set(id, { ...finding, count: 0 });
      groups.get(id).count++;
    }
    const sorted = [...groups.values()].sort((a, b) => (a.severity === b.severity ? 0 : a.severity === 'error' ? -1 : 1));
    for (const { severity, rule, node, path: where, message, count } of sorted) {
      const more = count > 1 ? ` (and ${count - 1} more)` : '';
      lines.push(`  ${severity.padEnd(8)} ${rule.padEnd(23)} ${node === null ? 'workflow' : `"${node}"`}: ${message}`);
      lines.push(`  ${' '.repeat(32)} at ${where}${more}`);
    }
    if (findings.length === 0) lines.push('  ok');
    if (fix) {
      lines.push(`  clean copy: ${fix.output}`);
      if (fix.remaining.length > 0) lines.push(`  left for you: ${[...new Set(fix.remaining.map((f) => f.rule))].join(', ')}`);
    }
    lines.push('');
  }
  const { workflows, errors, warnings, skipped } = report.summary;
  lines.push(`${plural(workflows, 'workflow')} checked: ${plural(errors, 'error')}, ${plural(warnings, 'warning')}. Values are never printed.`);
  if (skipped > 0) lines.push(`${plural(skipped, 'JSON file')} skipped: not an n8n workflow.`);
  return lines.map(stripControl).join('\n');
}

/** Runs the CLI and returns the exit code. */
export function main(argv, stdout = (t) => process.stdout.write(t), stderr = (t) => process.stderr.write(t)) {
  let options;
  try {
    options = readOptions(argv);
  } catch (error) {
    if (!(error instanceof UsageError)) throw error;
    stderr(`${error.message}\nRun with --help to see the options.\n`);
    return 2;
  }
  if (options.version) {
    const { version } = JSON.parse(fs.readFileSync(new URL('../package.json', import.meta.url), 'utf8'));
    stdout(`${version}\n`);
    return 0;
  }
  if (options.help) {
    stdout(HELP);
    return 0;
  }
  if (options.targets.length === 0) {
    stderr(HELP);
    return 2;
  }

  const report = run(options);
  stdout(options.json ? `${JSON.stringify(report, null, 2)}\n` : `${format(report)}\n`);
  if (!options.json) for (const { file, message } of report.failures) stderr(`${stripControl(`could not check ${file}: ${message}`)}\n`);
  return exitCode(report, options.failOn);
}
