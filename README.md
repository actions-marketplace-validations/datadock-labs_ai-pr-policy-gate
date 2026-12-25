# AI-PR & Shift-Left Policy Gate

**Deterministic 10-rule policy gate for AI-generated pull requests and shift-left CI security.**

- **Zero dependencies** (pure Node.js ESM, `>= 18` for CLI, `node20` for GitHub Actions — no build step, no bundler)
- **Zero API keys** (no LLM calls, no cloud tokens, no rate limits)
- **Zero egress** (runs 100% locally or inside your own GitHub Actions runner; your source code never leaves your environment)
- **Three standard outputs:** SARIF 2.1.0 (GitHub Code Scanning & Rulesets), Markdown (Step Summary), and deterministic JSON

> **Status:** `v1.0.0` implementation ready in repository. Not yet published to GitHub Marketplace or npm.

---

## Quick Start (GitHub Actions)

Add `.github/workflows/ai-pr-gate.yml` to your repository (once the action repository is published under `datadock-labs/ai-pr-policy-gate`):

```yaml
name: AI-PR Policy Gate

on:
  pull_request:
  push:
    branches: [main]

permissions:
  contents: read
  security-events: write

jobs:
  policy-gate:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0

      - name: Run AI-PR & Shift-Left Policy Gate
        id: gate
        uses: datadock-labs/ai-pr-policy-gate@v1
        with:
          fail-on: error
          sarif-file: results.sarif
          write-summary: "true"
          max-files: "30"
          max-lines: "1200"

      - name: Upload SARIF to GitHub Code Scanning
        if: always() && hashFiles('results.sarif') != ''
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: results.sarif
          category: ai-pr-policy-gate
```

### Action Inputs

| Input | Default | Description |
| --- | --- | --- |
| `path` | `.` | Directory to scan relative to workspace root (or absolute path) |
| `base-ref` | `""` | Base git ref/SHA for diff mode (auto-detected on `pull_request` / `push` events) |
| `head-ref` | `""` | Head git ref/SHA for diff mode (defaults to `HEAD`) |
| `fail-on` | `error` | Failure threshold: `error`, `warning`, or `none` |
| `config` | `""` | Optional path to a `.pr-policy.json` configuration file |
| `disable-rules` | `""` | Comma-separated list of rule IDs to disable |
| `max-files` | `30` | Maximum changed files before `PR_BLAST_RADIUS` warns |
| `max-lines` | `1200` | Maximum added lines before `PR_BLAST_RADIUS` warns |
| `sarif-file` | `""` | Optional output path for a SARIF 2.1.0 report |
| `write-summary` | `"true"` | Append Markdown summary table to `GITHUB_STEP_SUMMARY` |
| `strict` | `"false"` | Fail on warnings as well as errors |

### Action Outputs

| Output | Description |
| --- | --- |
| `status` | `pass` or `fail` |
| `errors` | Total count of `error`-level findings |
| `warnings` | Total count of `warning`-level findings |
| `total-findings` | Total count of all findings |
| `sarif-file` | Relative path to generated SARIF file (if written) |

---

## CLI Usage

Run directly with Node.js (zero install needed inside the package):

```bash
# Scan a directory
node bin/pr-policy-gate.mjs scan .

# Scan only changed files in a git diff / PR
node bin/pr-policy-gate.mjs diff --base origin/main --head HEAD

# Generate SARIF 2.1.0 + JSON output
node bin/pr-policy-gate.mjs scan . --json --sarif results.sarif

# Generate Markdown summary and fail on warnings too
node bin/pr-policy-gate.mjs diff --base HEAD~1 --markdown --strict

# List all 10 built-in rules
node bin/pr-policy-gate.mjs rules
```

### Exit Codes

| Code | Meaning |
| --- | --- |
| `0` | Policy gate passed |
| `1` | Policy violations exceeded the configured threshold |
| `2` | Usage, configuration, or git error |

---

## The 10 Deterministic Rules

| # | Rule ID | Default Severity | Scope | What It Catches |
| --- | --- | --- | --- | --- |
| 1 | `NO_HARDCODED_SECRETS` | `error` | File content | AWS (`AKIA`/`ASIA`), GitHub (`ghp_`/`github_pat_`), Stripe (`sk_live_`/`rk_live_`), Slack (`xox[baprs]-`), Google API (`AIza`), private key headers, and high-confidence generic secret assignments (skips obvious placeholders) |
| 2 | `NO_FORBIDDEN_FILES` | `error` | File path | `.env`, `.env.local`, `.env.production`, `*.pem`, `*.key`, `*.jks`, `*.keystore`, `*.p12`, `*.pfx`, `id_rsa`, `credentials.json`, `service-account*.json` (allows `.env.example` and `*.pub`) |
| 3 | `WORKFLOW_SECURITY` | `error` / `warning` | `.github/workflows/*.yml\|yaml` | Unpinned 3rd-party `@main`/`@master` actions (`warning`), `permissions: write-all` (`error`), dangerous `pull_request_target` + PR head checkout (`error`), and `curl`/`wget` piped to shell (`error`) |
| 4 | `NO_DANGEROUS_CODE` | `error` / `warning` | JS/TS/HTML/Python | `eval(` (`error`), `new Function(` (`error`), `.innerHTML =` (`warning`), `dangerouslySetInnerHTML` (`warning`), dynamic `child_process.exec(` (`error`), Python `shell=True` and `pickle.loads(` (`error`) |
| 5 | `MERGE_CONFLICT_AND_SYNTAX` | `error` | Text / JSON / YAML / manifests | Leftover `<<<<<<<`, `=======`, `>>>>>>>` merge markers, invalid `.json` syntax (excludes JSONC `tsconfig*.json` / `.vscode/*`), and UTF-8 BOM (`\uFEFF`) in YAML/JSON/manifests |
| 6 | `LOCKFILE_DRIFT` | `warning` | Diff mode only | `package.json` modified without updating `package-lock.json`, `pnpm-lock.yaml`, `yarn.lock`, `bun.lockb`, or `bun.lock` |
| 7 | `MISSING_TEST_CHANGES` | `warning` | Diff mode only | Code changed under `src/`, `lib/`, or `app/` without any accompanying test file changes |
| 8 | `PR_BLAST_RADIUS` | `warning` | Diff mode only | Changed files `> maxFiles` (default `30`) or added lines `> maxLines` (default `1200`) |
| 9 | `NO_DEBUG_LEFTOVERS` | `warning` | Code files | `debugger;`, `@ts-ignore`, `@ts-nocheck`, blanket `eslint-disable` (without rule name), `TODO(AI)`, and `FIXME: temp` |
| 10 | `BROKEN_LOCAL_IMPORTS` | `error` | JS/MJS/CJS/TS | Relative `import`/`export`/`require` paths (`./...`, `../...`) that do not exist on disk (including TS `.js` -> `.ts` resolution) |

All findings redact matched secret values before emitting reports or annotations.

---

## Configuration (`.pr-policy.json`)

Place an optional `.pr-policy.json` file in your repository root:

```json
{
  "failOn": "error",
  "strict": false,
  "maxFiles": 30,
  "maxLines": 1200,
  "ignorePaths": ["vendor", "generated"],
  "disableRules": ["MISSING_TEST_CHANGES"],
  "ruleSeverities": {
    "PR_BLAST_RADIUS": "error",
    "NO_DEBUG_LEFTOVERS": "warning"
  }
}
```

For targeted line-level exceptions, use an inline pragma comment:

```js
// policy-gate-ignore: NO_DEBUG_LEFTOVERS
debugger;
```

---

## Security & Privacy

- Runs entirely inside your runner or local machine.
- Makes **zero outbound network requests**.
- Stores **zero code or personally identifiable information**.
- Never passes git refs through a shell (`execFileSync` with strict ref validation).

## License

MIT — [DataDock Labs](./LICENSE)

## Companion IDE Tools (DataDock Labs)

- **VS Code & `stdio` MCP (Free, Offline):** [AI-Agent Safety Rail & Policy Workbench on VS Code Marketplace](https://marketplace.visualstudio.com/items?itemName=datadock-labs.ai-agent-safety-rail)
- **JetBrains IDEs (Free, Offline):** [Cert & Config Inspector](https://plugins.jetbrains.com/plugin/37715-cert--config-inspector) · [SQL & Migration Safety Guard](https://plugins.jetbrains.com/plugin/37716-sql--migration-safety-guard) · [EU CRA SBOM & License Auditor](https://plugins.jetbrains.com/plugin/37727-eu-cra-sbom--license-auditor) · [API Contract & OWASP Guard](https://plugins.jetbrains.com/plugin/37728-api-contract--owasp-guard) ([All JetBrains plugins](https://plugins.jetbrains.com/vendor/datadock-labs))
