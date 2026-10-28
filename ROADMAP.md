# 🗺️ Roadmap: Secaudit

## 💡 Idea Incubator
- monitor-deps.py --sbom mode: feed a CycloneDX or SPDX SBOM into the OSV query
- Optional independent second reader for Critical and High findings via another model CLI
- Secrets-at-commit template: gitleaks on the staged diff with a baseline file so old findings do not block new commits
- Add a one-line Not-for clause to skill descriptions, only after the plan 78 trigger evals measure over- and under-triggering
- Emit one Semgrep rule per confirmed root cause with positive and negative fixtures
- Fix-verification loop in dynamic-verification: re-run the same probe after a fix, add a regression test, sweep sibling handlers
- Optional scanner-seed phase: run Semgrep, gitleaks, osv-scanner or CodeQL if installed; hits are leads, never findings; always report tools that did not run
- Example PR-diff workflow for secaudit: SHA-keyed dedupe, fork-safe pull_request trigger, inline comments for Confirmed findings only
- Findings JSON schema with unaudited_domains and a Confirmed/Needs-verification tag, plus a stdlib SARIF converter for GitHub code scanning
- deployment: CSP reporting hygiene, Local Network Access and Connection-Allowlist (emerging Chrome)
- auth: passkey rpId on IP/public suffix, client-generated challenge, AAGUID in authz
- python-web-security: torch.load without weights_only and trust_remote_code=True
- Normalized finding JSON with SARIF 2.1.0 export for CI and tracker handoff
- CI injection scan of our own skill pack (hidden Unicode, exfil hosts, curl|sh) and release checksums (OWASP AST01/AST02)
- Least-privilege allowed-tools frontmatter on read-only audit skills plus a frontmatter schema check
- Per-check vulnerable/benign fixtures as regression tests for grep heuristics (UnitOne tests/fixtures, Google expectations.md pattern)
<!-- Free-form. Drop loose ideas here; scripts never touch this region. -->
<!-- roadmap:auto:start -->
**Current version: v3.15.0**

## 📊 Versions

### [x] v3.0.0 — 100% · 1 item · shipped 2026-06-27 ([history](CHANGELOG.internal.md))

### [x] v3.1.0 — 100% · 1 item · shipped 2026-06-28 ([history](CHANGELOG.internal.md))

### [x] v3.2.0 — 100% · 4 items · shipped 2026-07-17 ([history](CHANGELOG.internal.md))

### [x] v3.3.0 — 100% · 4 items · shipped 2026-07-19 ([history](CHANGELOG.internal.md))

### [x] v3.3.1 — 100% · 1 item · shipped 2026-07-20 ([history](CHANGELOG.internal.md))

### [x] v3.4.0 — 100% · 6 items · shipped 2026-08-21 ([history](CHANGELOG.internal.md))

### [x] v3.5.0 — 100% · 7 items · shipped 2026-08-24 ([history](CHANGELOG.internal.md))

### [x] v3.6.0 — 100% · 4 items · shipped 2026-08-24 ([history](CHANGELOG.internal.md))

### [x] v3.7.0 — 100% · 5 items · shipped 2026-08-25 ([history](CHANGELOG.internal.md))

### [x] v3.8.0 — 100% · 2 items · shipped 2026-08-25 ([history](CHANGELOG.internal.md))

### [x] v3.9.0 — 100% · 10 items · shipped 2026-09-16 ([history](CHANGELOG.internal.md))

### [x] v3.10.0 — 100% · 10 items · shipped 2026-10-16 ([history](CHANGELOG.internal.md))

### [x] v3.11.0 — 100% · 3 items · shipped 2026-10-16 ([history](CHANGELOG.internal.md))

### [x] v3.12.0 — 100% · 11 items · shipped 2026-10-19 ([history](CHANGELOG.internal.md))

### [x] v3.12.1 — 100% · 1 item · shipped 2026-10-20 ([history](CHANGELOG.internal.md))

### [x] v3.13.0 — 100% · 1 item · shipped 2026-10-20 ([history](CHANGELOG.internal.md))

### [x] v3.14.0 — 100% · 5 items · shipped 2026-10-23 ([history](CHANGELOG.internal.md))

### [ ] v3.15.0 — 77%
- [x] **#78 Add an eval suite with graders, decoys and trigger tests for the skills** `feature` — 100% ([plan](.roadmap/plans/078-add-an-eval-suite-with-graders-decoys-and-trigger-tests-for-the-skills.md))
- [x] **#79 Tighten audit finding quality: dismissal tests, severity rubric and dismissed table** `feature` — 100% ([plan](.roadmap/plans/079-tighten-audit-finding-quality-dismissal-tests-severity-rubric-and-dismissed-table.md))
- [x] **#80 Make PR-diff audits history-aware and recon an entry-point inventory** `feature` — 100% ([plan](.roadmap/plans/080-make-pr-diff-audits-history-aware-and-recon-an-entry-point-inventory.md))
- [x] **#81 Add a .secaudit/model.md convention for exposure, invariants and accepted risks** `feature` — 100% ([plan](.roadmap/plans/081-add-a-secaudit-model-md-convention-for-exposure-invariants-and-accepted-risks.md))
- [ ] **#77 Add a data-integrity skill for concurrency, retry and idempotency abuse** `feature` — 0% ([plan](.roadmap/plans/077-add-a-data-integrity-skill-for-concurrency-retry-and-idempotency-abuse.md))

### [ ] v3.16.0 — 0%
- [ ] **#82 Add an iac-security skill for Terraform, CloudFormation and cloud IAM** `feature` — 0% ([plan](.roadmap/plans/082-add-an-iac-security-skill-for-terraform-cloudformation-and-cloud-iam.md))
- [ ] **#83 Add a package-health script, rubric and optional pre-install and secret-write hooks** `feature` — 0% ([plan](.roadmap/plans/083-add-a-package-health-script-rubric-and-optional-pre-install-and-secret-write-hooks.md))
- [ ] **#84 Add small gap-fillers: AI component inventory, Angular sinks, lifecycle-script patterns** `feature` — 0% ([plan](.roadmap/plans/084-add-small-gap-fillers-ai-component-inventory-angular-sinks-lifecycle-script-patterns.md))
<!-- roadmap:auto:end -->
