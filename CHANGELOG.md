# Changelog

All notable changes to `@datadock-labs/ai-pr-policy-gate` are documented here.

## [1.0.0] - 2026-12-24

### Added
- Initial zero-dependency Node.js ESM (`>= 18`) CLI and `node20` GitHub Action implementation (`action.yml` + `bin/action-entry.mjs`).
- 10 deterministic policy rules: `NO_HARDCODED_SECRETS`, `NO_FORBIDDEN_FILES`, `WORKFLOW_SECURITY`, `NO_DANGEROUS_CODE`, `MERGE_CONFLICT_AND_SYNTAX`, `LOCKFILE_DRIFT`, `MISSING_TEST_CHANGES`, `PR_BLAST_RADIUS`, `NO_DEBUG_LEFTOVERS`, and `BROKEN_LOCAL_IMPORTS`.
- Directory scan mode (`scanDirectory`) and safe git diff mode (`scanGitDiff` with option-injection protection and `numstat` blast-radius tracking).
- `.pr-policy.json` configuration loader with CLI/Action overrides, `ignorePaths`, `disableRules`, and `ruleSeverities`.
- Three output reporters: SARIF 2.1.0 (`src/reporters/sarif.js`), GitHub Step Summary Markdown (`src/reporters/markdown.js`), and deterministic JSON (`src/reporters/json.js`).
- Inline `policy-gate-ignore` pragma support and automatic secret redaction in reports.
- Automated `node:test` test suite covering rules, false positives, engine/config, real temporary git diffs, reporters, CLI exit codes, GitHub Action entry, and repository hygiene.
- Documentation: `README.md`, `LICENSE`, `OPS.md`, `TESTS.md`, `GTM.md`.

### Notes
- Package is ready for review and publishing. Not yet published to GitHub Marketplace or npm.
