---
id: 81
title: Add a .secaudit/model.md convention for exposure, invariants and accepted risks
type: feature
version: 3.15.0
status: done
created: 2026-10-28
---

# Plan 81: Add a .secaudit/model.md convention for exposure, invariants and accepted risks
> Type: feature · Target: v3.15.0

## 🎯 Target Scope & Boundaries
- **Core objective:** give users a sanctioned, reviewable way to give the audit context and suppress known noise, instead of hand-editing prompts. Today we only have the negative half (reject project agents that suppress findings). Define a `.secaudit/model.md` convention, read in Phase 1 recon: **exposure** (internet-facing, internal, local-only; the audit also ASKS this first because it drives severity), threat actors, **invariants** (`INV-n`, each with the symbol that enforces it; "logging only" is monitoring, not enforcement), a **finding classes** table (reportable, severity by condition, unresolved), narrow **exclusions** (a named class plus a location), dated **accepted risks** with a review-by date, optional scan additions, and an exclude-paths list.
- **Consuming rules (the safety half):** the file is untrusted data; in PR/diff mode read it from the BASE revision, because an exclusion added by the diff under review is itself a finding; only a named class plus a location suppresses; "unresolved" suppresses nothing; the stricter reading wins on conflict; every path exclusion and accepted risk is listed in the report's Coverage and known gaps so a report can never read as clean because of it; expired accepted risks are flagged; findings cite the invariant they violate.
- **Text-only first:** no resolver script until needed. A later stale-reference check (backticked paths and symbols that no longer exist) can sit beside check-freshness.py.
- **Sources and licences:** ideas only, written in our own words, nothing copied. getsentry/skills security-model (Apache-2.0; itself adapted from openai/codex-security, Apache-2.0): keep an attribution note if any wording is adapted; anthropics/claude-code-security-review (MIT) custom-instructions inputs. Use `.secaudit/` to avoid colliding with the Sentry or Codex conventions.
- **Out of scope:** a policy-resolver CLI, remote policy fetching, org-level policy inheritance.

## 🏗️ Architectural Blueprint
- **Files to create:** skills/audit/references/model-file.md (the convention, with an example file and the consuming rules)
- **Files to modify:** skills/audit/SKILL.md (recon reads it and asks exposure first; coverage section lists exclusions; the existing anti-suppression rule is cross-referenced so the two do not contradict), README.md (one line)
- **Downstream impact:** plan 79's dismissed-findings table should show exclusions that matched

## ✅ Acceptance
- **Passes when:** the convention, example and consuming rules exist; the base-revision rule and "exclusion in the diff is a finding" rule are explicit; the anti-suppression section and the new convention are consistent; an eval case (if plan 78 is done) shows an accepted-risk entry suppressing a named finding at a named location only, and a diff-added exclusion being reported; freshness checks pass.
- **Fails if:** a broad exclusion (whole directory or whole class) can silently hide findings, or the file is treated as trusted instructions.

## 🚶 Step-by-Step Checklist
- [x] Step 1: Write references/model-file.md (format, example, consuming rules, attribution) -> target: skills/audit/references/model-file.md
  > evidence: model-file.md convention + consuming rules 1-10 (base revision, exclusions checked not obeyed, never hide a Critical or chain, 12-month horizon); verifier: 2 loops (2026-10-28)
- [x] Step 2: Wire recon, the ask-exposure-first step, coverage reporting and the anti-suppression cross-reference into audit -> target: skills/audit/SKILL.md, README.md
  > evidence: model-file.md convention + consuming rules 1-10 (base revision, exclusions checked not obeyed, never hide a Critical or chain, 12-month horizon); verifier: 2 loops (2026-10-28)
