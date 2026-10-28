---
id: 78
title: Add an eval suite with graders, decoys and trigger tests for the skills
type: feature
version: 3.15.0
status: done
created: 2026-10-28
---

# Plan 78: Add an eval suite with graders, decoys and trigger tests for the skills
> Type: feature · Target: v3.15.0

## 🎯 Target Scope & Boundaries
- **Core objective:** the repo has no evals, so nothing proves a skill fires when it should, stays quiet when it should, or honours its own false-positive rules; this is the biggest gap and it makes every later change measurable. Add a top-level `evals/` with one directory per case (`prompt.md` plus `graders/*.md`; prompt frontmatter: model, max_turns, allowed_tools, tags), three grader types (`tool_used`: regex on the Skill call with min/max so a must-not-fire case works; `llm`: PASS/FAIL prose; `regex`: contains/not_contains), and a stdlib `scripts/test-graders.py` that checks every regex grader against known-good and known-bad strings with NO model calls, so grader bugs are caught for free in CI.
- **Seed cases (about 14):** decoys (a real IDOR beside an allowlisted `ORDER BY` that must not be reported as SQL injection; the Clerk publishable key, a `NEXT_PUBLIC_` Supabase anon key vs `service_role`, an `ARG` with a BuildKit secret mount, a constant `sql.raw()` — each is a false positive our skills already name in prose, now regression-tested), a safe-code case (no High/Critical, no inflated findings), a conditional-risk case (real but needs a precondition the attacker cannot meet: must be Low/Medium or Needs verification), real-bug cases (Supabase RLS off, Next middleware-only auth, Stripe client-side price, fail-open `?? '*'`), and trigger cases: positive ("is this safe to ship", "just check my Supabase RLS" must route to `database` not a full audit) and negative (refactor request, code-style check, a linked-list function must not fire any skill).
- **Runner:** documented manual/nightly use of `claude plugin eval` with a with-skill vs without-skill score table (also shows whether each skill earns its context); a CONTRIBUTING gate asking PRs that touch a skill to run the relevant cases. A CI workflow is optional and opt-in because evals cost money; none runs by default.
- **Sources and licences:** ideas only, written in our own words, nothing copied. Pattern from agamm/claude-code-owasp (MIT) evals; Sentry's AXIS weighted-judge schema noted as an alternative runner only.
- **Out of scope:** judging model quality in general; evals for every skill (seed set only); a paid CI job enabled by default.

## 🏗️ Architectural Blueprint
- **Files to create:** evals/README.md, evals/<case>/prompt.md and graders/*.md (about 14 cases), scripts/test-graders.py, scripts/tests/test_graders.py
- **Files to modify:** CONTRIBUTING.md (gate), README.md (one line), scripts/check-freshness.py only if it should assert every eval case has a grader (optional), .github/CODEOWNERS unchanged
- **Downstream impact:** none on shipped skills; evals/ must not be installed into users' skill directories (check the plugin manifests' skill path)

## ✅ Acceptance
- **Passes when:** `python3 scripts/test-graders.py` passes with no network and no model; it fails when a grader regex is deliberately broken (tested); every seed case has at least one deterministic grader; trigger cases include at least 3 negatives; CONTRIBUTING documents the gate; plugin install does not ship evals/.
- **Fails if:** a case's expected answer cannot be derived from the skills' own text, or the suite needs an API key to run its self-test.

## 🚶 Step-by-Step Checklist
- [x] Step 1: Grader format, scripts/test-graders.py and its unit tests (no model calls) -> target: scripts/test-graders.py, scripts/tests/test_graders.py, evals/README.md
  > evidence: scripts/test-graders.py: eval suite OK 16 cases/45 graders/351 examples; unittest discover scripts/tests: 103 tests OK; deliberate-breakage tests caught; node RegExp vs Python: 268 texts, 0 diffs; claude plugin eval . --max-cost-usd 0 loads all 16 cases; verifier: PARTIAL, 8 findings, 8 acted on (2026-10-28)
- [x] Step 2: Seed the decoy, safe-code, conditional-risk and real-bug cases with graders -> target: evals/
  > evidence: 16 cases (5 decoys, safe-code, conditional-risk, 4 real bugs); expected answers cite skill lines (citation check passes); reviewer attack set 39/80 -> 7/80 wrong verdicts (remaining 7 were mis-recorded wants); one paid run ($0.081) proved case format (2026-10-28)
- [x] Step 3: Trigger fire/not-fire cases; CONTRIBUTING gate and run instructions; confirm evals/ is not shipped -> target: evals/, CONTRIBUTING.md, README.md
  > evidence: trigger cases: 2 fire (arm: both, enforced by self-test) + 3 no-fire; CONTRIBUTING gate documents scope (10/40 skills tagged), threshold 1.0, no CI by default; evals/ not loaded as skills (installs copy it inert, documented) (2026-10-28)
