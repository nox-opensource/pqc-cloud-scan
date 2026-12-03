# Contributing

Thanks for helping more clouds and services get checked. The bar is simple: read-only, standard library only, and every positive claim backed by an official source.

## Ground rules

- **Read-only.** Collectors may only call describe, list or get operations, and never ones that return secret values, data contents, startup scripts, app settings or tokens. When a read call returns secret fields you don't need, project them away inside the CLI (`--query` for AWS, `--filter`/`--format` for gcloud) so they never reach the scanner.
- **Standard library only**, Python 3.9 or later, `from __future__ import annotations` in every module.
- **Verification policy.** An algorithm entry may say `hybrid` or `safe`, and a rule may give a fix status other than `unconfirmed`, only with an official provider docs URL and the date you verified it. Without one, the code downgrades the claim. Calling something vulnerable can rest on its identifier alone.
- **No real identifiers in fixtures.** Use 111122223333, example-project, 00000000-0000-0000-0000-000000000000, example.com and 203.0.113.0/24.

## Adding a check

1. Pick the cloud module: `skills/pqc-cloud-scan/scripts/pqcscan/clouds/<cloud>.py`.
2. Register a collector with `@registry.collector(...)`: its name, service, whether it's regional, every CLI operation it calls (the runner refuses anything undeclared), the permissions it needs, and one cheap probe call for the access check.
3. Return `Asset` objects with one `CryptoUse` per cryptographic use: the function (key_exchange, encryption, signature), a `kind` namespace, the raw identifier and the field path it came from.
4. Add `algorithms` entries for the new `kind` and a `rules` entry with fix steps, a command template (`{native_id}`, `{name}`, `{region}`, `{scope}`, `{attr:<key>}`), difficulty, time, outage risk with a reason, and sources, in `skills/pqc-cloud-scan/rules/<cloud>.json`.
5. Add the permissions to `references/setup-<cloud>.md` (a test checks they match the registry).
6. Add fixtures shaped like real CLI output and tests in `tests/test_<cloud>.py`.

Run the tests on the oldest and a current Python:

```
python3 -m unittest discover -s tests -t .
```

The skill drafts "Suggested new checks" after a verbose scan. Those make good issues: use the "Suggest a new check" template.

## Pull requests

Keep them focused: one service or one fix. Describe how you verified the cloud's output shape, and link the docs behind any rule.
