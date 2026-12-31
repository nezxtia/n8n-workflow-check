# Contributing

Thanks for helping. Bug reports, missed secret formats and false alarms are all useful.

## Never share real data

Do not put a working key, a real person's data or a client workflow in an issue, a test or a commit.
Keep the shape and invent the rest. If the tool **printed a secret** or **left one in a clean copy**,
[report it privately](https://github.com/nezxtia/n8n-workflow-check/security/advisories/new).

## Set up

You need Node 18.3 or later. There is nothing to install.

```bash
git clone https://github.com/nezxtia/n8n-workflow-check.git
cd n8n-workflow-check
npm test
node bin/n8n-workflow-check.js examples/leaky-workflow.json
```

## Where things live

| File | What it does |
|---|---|
| `src/patterns.js` | Key formats, personal data formats and placeholder rules |
| `src/detect.js` | Finds sensitive spans in one string |
| `src/workflow.js` | Walks a workflow, reports findings and builds the clean copy |
| `src/cli.js` | Options, files, output and exit codes |

## Adding a key format

1. Add one line to `KNOWN_KEYS` in `src/patterns.js`. Prefer formats with a fixed prefix.
2. Add a fake key to `test/detect.test.js`. Build it from pieces (`'gh' + 'p_' + body(36)`) so secret
   scanners do not flag the repository.
3. Run `npm test`. One test feeds a million hostile characters to every pattern, so avoid
   open-ended repetitions next to each other.

## Ground rules

- No runtime dependencies.
- A finding never contains the value it found, not even part of it.
- `--fix` never modifies the original file and never changes how a workflow behaves.
- Every fix comes with a test that failed before it.
