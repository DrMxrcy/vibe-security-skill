---
id: 80
title: Make PR-diff audits history-aware and recon an entry-point inventory
type: feature
version: 3.15.0
status: done
created: 2026-10-28
---

# Plan 80: Make PR-diff audits history-aware and recon an entry-point inventory
> Type: feature · Target: v3.15.0

## 🎯 Target Scope & Boundaries
- **Core objective:** two recon/scope upgrades. (1) **History-aware PR/diff mode:** for each deleted or changed guard, check whether the removed line was a security fix being reverted (`git log -S` and `git blame` on the deleted lines), rank severity by blast radius (number of callers of the changed function), flag changed paths with no test coverage, treat removed validation as a first-class trigger, and state coverage limits; depth adapts to diff size (small: deep, large: surgical on the riskiest files). (2) **Entry-point inventory:** Phase 1 recon must emit a table (path, method, handler file:line, auth guard seen, mutates state, tenant scope) covering routes, Server Actions, webhooks, cron, queue consumers and RPC; the Phase 3 coverage check then requires every mutating public row to be covered by a finding or marked "checked clean", which makes coverage measurable.
- **Sources and licences:** ideas only, written in our own words, nothing copied. trailofbits/skills differential-review and entry-point-analyzer (CC-BY-SA-4.0: own wording); the contract-specific content is not imported.
- **Out of scope:** regression-hunt campaigns over many commits, graph tooling (trailmark), a standalone scanner.

## 🏗️ Architectural Blueprint
- **Files to modify:** skills/audit/SKILL.md (Diff / PR scope bullet, Phase 1 recon, Phase 3 coverage check), skills/api-surface/SKILL.md (cross-reference to the inventory), skills/audit/references/methodology.md (git recipes)
- **Downstream impact:** none on other skills; document git commands tested on a throwaway repo

## ✅ Acceptance
- **Passes when:** the `git log -S` and blame recipes were run on a scratch repo containing a reverted fix and produce the expected hit; the inventory table format is defined with an example; the coverage check wording references it; freshness self-check and manifests pass.
- **Fails if:** the diff mode requires tools beyond git, or the inventory is optional rather than the recon output the coverage check consumes.

## 🚶 Step-by-Step Checklist
- [x] Step 1: History-aware diff-mode block with tested git recipes -> target: skills/audit/SKILL.md, skills/audit/references/methodology.md
  > evidence: history-aware diff mode + entry-point inventory; git recipes re-run on scratch repos (full, depth-1, actions merge ref, trunk default, rename/delete/binary/wrapped-guard); verifier: 2 loops (2026-10-28)
- [x] Step 2: Entry-point inventory table in recon and the coverage-check rule; api-surface cross-reference -> target: skills/audit/SKILL.md, skills/api-surface/SKILL.md
  > evidence: history-aware diff mode + entry-point inventory; git recipes re-run on scratch repos (full, depth-1, actions merge ref, trunk default, rename/delete/binary/wrapped-guard); verifier: 2 loops (2026-10-28)
