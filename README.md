# n8n-workflow-check

Check exported [n8n](https://n8n.io) workflows for secrets and personal data **before** you share them.

n8n keeps credentials out of its exports, but not the token you pasted into an HTTP header, the
customer record you pinned while testing, or the webhook URL in a Code node. This tool finds them,
tells you where they are without printing them, and can write a clean copy.

- No dependencies, no network calls, nothing to configure.
- Works on one file, a whole folder, or in CI as a GitHub Action.

[En español](#en-español)

## Quick start

You need Node 18.3 or later.

```bash
# Check a file or a folder
npx github:nezxtia/n8n-workflow-check my-workflow.json
npx github:nezxtia/n8n-workflow-check workflows/

# Write a clean copy to my-workflow.clean.json
npx github:nezxtia/n8n-workflow-check my-workflow.json --fix
```

## What it looks like

This is the real output for [`examples/leaky-workflow.json`](examples/leaky-workflow.json), where all the data is invented:

```text
$ npx github:nezxtia/n8n-workflow-check examples/leaky-workflow.json

examples/leaky-workflow.json
  error    url-secret              "Create contact": Token in a URL parameter. Move it to an n8n credential.
                                   at nodes[1].parameters.url
  error    auth-header             "Create contact": Literal credential in an HTTP header. Move it to an n8n credential.
                                   at nodes[1].parameters.headerParameters.parameters[0].value
  error    hardcoded-secret        "Build invoice": Literal value assigned to a secret name. Move it to an n8n credential or variable.
                                   at nodes[2].parameters.jsCode
  error    iban                    "Build invoice": IBAN.
                                   at nodes[2].parameters.jsCode
  error    webhook-url             "Notify the team": Webhook URL. Anyone with this URL can call it.
                                   at nodes[3].parameters.url
  error    email                   "New lead": Email address.
                                   at pinData["New lead"][0].json.body.email
  error    phone                   "New lead": Phone number.
                                   at pinData["New lead"][0].json.body.phone
  error    spanish-id              "New lead": Spanish DNI/NIE.
                                   at pinData["New lead"][0].json.body.dni
  error    pinned-data             "New lead": Pinned test data (1 item) travels with the file.
                                   at pinData["New lead"]
  warning  static-data             workflow: Saved execution state travels with the file.
                                   at staticData
  warning  instance-metadata       workflow: Identifies the n8n instance the file came from.
                                   at meta.instanceId
  warning  instance-metadata       "New lead": Webhook id from your instance.
                                   at nodes[0].webhookId
  warning  webhook-no-auth         "New lead": Anyone who finds the URL can trigger this workflow. Set Authentication on the node.
                                   at nodes[0].parameters
  warning  http-no-retry           "Create contact": One network hiccup fails the call. Turn on Retry On Fail if repeating it is safe.
                                   at nodes[1]
  warning  http-no-error-handling  "Create contact": A failed call stops the workflow silently. Set On Error or an error workflow.
                                   at nodes[1]
  warning  credential-ref          "Notify the team": Credential name and id from your instance.
                                   at nodes[3].credentials
  warning  resource-ref            "Save lead": Id or name of a document, chat or other item in your accounts.
                                   at nodes[4].parameters.documentId

1 workflow checked: 9 errors, 8 warnings. Values are never printed.
```

## What it checks

**Errors** are leaks. They make the command fail.

| Rule | Finds |
|---|---|
| `known-key` | Keys with a recognisable format: OpenAI, Anthropic, AWS, GitHub, Google, Slack, Stripe, Telegram, JWTs, private keys and more |
| `auth-header` | Literal credentials in `Authorization`, `X-Api-Key`, `Cookie` and similar headers |
| `hardcoded-secret` | Literal values in fields or variables called password, secret, token, API key... |
| `url-secret` | `user:password@` and `?token=` inside URLs |
| `webhook-url` | Slack, Discord, Teams, Google Chat, Zapier, Make and n8n webhook URLs |
| `email`, `phone` | Email addresses, phone numbers and WhatsApp ids |
| `iban`, `spanish-id` | IBANs and Spanish DNI/NIE numbers, with their checksum verified |
| `pinned-data` | Test data pinned to a node |

**Warnings** are metadata and fragile nodes. They only fail the command with `--fail-on warning`.

| Rule | Finds |
|---|---|
| `credential-ref` | Credential names and ids |
| `resource-ref` | Google Sheets document and tab ids, Telegram chat ids, and the names and links n8n caches next to whatever you pick from a list |
| `instance-metadata` | Instance id, webhook ids, and owner or project data |
| `static-data` | Saved execution state |
| `webhook-no-auth` | Webhook, MCP and public chat triggers without authentication |
| `http-no-retry` | HTTP Request nodes without Retry On Fail |
| `http-no-error-handling` | HTTP Request nodes that stop the workflow on failure, with no error workflow set |

Expressions such as `{{ $json.token }}`, placeholders such as `YOUR_API_KEY`, and example addresses such as `user@example.com`, `hola@ejemplo.com` or `tucorreo@...` are not reported.

## Clean copies

`--fix` writes `name.clean.json` next to the original, which is never modified.

| In the original | In the clean copy |
|---|---|
| Secrets and personal data | Numbered placeholders, such as `REDACTED_SECRET_1` or `user1@example.com`. The same value always gets the same placeholder |
| Pinned data, static data, credential references, instance id, owner data | Removed |
| Document, tab and chat ids, cached names and links | Emptied |
| Webhook ids | Replaced with neutral ones |

Warnings about retries, error handling and authentication are left for you, because fixing them changes how the workflow behaves.
Whoever imports the copy has to select their own credentials, documents and chats.

## Options

| Option | Effect |
|---|---|
| `--fix` | Write a clean copy of each workflow |
| `--out <folder>` | Write the clean copies to this folder |
| `--force` | Replace clean copies that already exist |
| `--ignore <rules>` | Skip rules, for example `--ignore email,phone`. `--fix` leaves them alone too |
| `--fail-on <level>` | `error` (default) or `warning` |
| `--json` | Print a JSON report |

| Exit code | Meaning |
|---|---|
| `0` | Nothing found at the `--fail-on` level. With `--fix`, nothing left in the clean copies |
| `1` | Problems found |
| `2` | Something could not be checked: bad option, unreadable file or no workflows |

## GitHub Action

```yaml
name: Check workflows
on: [push, pull_request]

permissions:
  contents: read

jobs:
  check:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
      - uses: nezxtia/n8n-workflow-check@main
        with:
          path: workflows/      # files or folders, one per line
          fail-on: error        # optional
          ignore: email         # optional
```

Pin the action to a commit SHA if you want full control over updates. By the time CI runs, a secret
has already been pushed, so check locally first and treat the action as a safety net.

## Limits

- It recognises patterns. It cannot find a person's name, a postal address or a secret in a field with
  an ordinary name. Read the clean copy before you publish it.
- A password has no format of its own. It is only found in a field or variable whose name gives it away, not in
  loose text such as a sticky note.
- A phone number written as nine digits in a row looks like any other id. It is only found with a `+` or `0034` prefix,
  in a WhatsApp link, or in a field called phone, mobile, WhatsApp or similar.
- Among the ids of documents and chats, only those of Google Sheets and Telegram are found. For other services, such as a calendar
  or a database, the cached name goes but the id stays.
- Secrets inside encoded data, such as base64, are not found.
- Form Trigger nodes are not reported for missing authentication, because forms are usually public on purpose.
- If you already shared a file with a key in it, cleaning the file is not enough. Revoke the key.

## How is this different from n8nlint?

[n8nlint](https://github.com/jan-nikolov/n8nlint) looks for bugs that appear when a workflow runs, such as broken loops,
unreachable nodes and race conditions. This tool looks for what a workflow reveals when you share it.
The only real overlap is HTTP error handling and leftover export fields. They work well together.

## En español

Revisa los workflows exportados de n8n **antes** de compartirlos. Busca claves y tokens incrustados, datos
personales (correos, teléfonos, IBAN, DNI/NIE), datos de prueba fijados, identificadores de tu instancia, documentos y chats, nodos HTTP
sin reintentos ni gestión de errores y webhooks sin autenticación. Nunca muestra el valor encontrado.

```bash
# Revisar un archivo o una carpeta
npx github:nezxtia/n8n-workflow-check mi-workflow.json

# Crear una copia limpia (mi-workflow.clean.json) sin tocar el original
npx github:nezxtia/n8n-workflow-check mi-workflow.json --fix
```

Termina con código `0` si no hay fugas, `1` si las hay y `2` si no pudo revisar algo. No detecta nombres de
personas ni direcciones postales: lee la copia antes de publicarla. Y si ya compartiste una clave, revócala.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Never paste real workflows or keys in an issue.

## License

[MIT](LICENSE) © Claumy. This is an independent project, not affiliated with n8n GmbH.
