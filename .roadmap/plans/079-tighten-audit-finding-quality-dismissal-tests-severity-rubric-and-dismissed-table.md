---
id: 79
title: Tighten audit finding quality: dismissal tests, severity rubric and dismissed table
type: feature
version: 3.15.0
status: done
created: 2026-10-28
---

# Plan 79: Tighten audit finding quality: dismissal tests, severity rubric and dismissed table
> Type: feature · Target: v3.15.0

## 🎯 Target Scope & Boundaries
- **Core objective:** cut false positives and over-rating in the audit's finding pipeline with cheap, written gates. Today the Verification pass asks four questions (reachable, attacker-controlled, compensating control, evidenced). Add: (1) **restate the claim precisely** before tracing (many false positives collapse here); (2) a **fifth gate, "can the attacker perform every step from where they stand?"** (a race needing a planted symlink is Needs verification, never High); (3) **dismissal tests** with a recorded reason — the attacker already holds the power the bug grants (admin-only SSRF, self-XSS, owner-only IDOR), documented or standard behaviour, no real caller; (4) a **severity-inflation check** and a short table of rationalisations to reject ("similar code was vulnerable elsewhere", "LLMs overrate severity"); (5) a **severity rubric** by who and what (unauthenticated RCE = Critical; authenticated crossing a trust boundary = High; unusual preconditions or only the attacker's own data = Medium; no demonstrated path = Low) and an explicit rule to say "nothing found" without padding; (6) a **Dismissed findings** table in the report (one line each, with the test that dismissed it) and a one-line stats summary (candidates, refuted with reasons, kept); (7) a **source-provenance table** (attacker-controlled vs server-controlled) and a short **reportability precedents** list in `audit/references/methodology.md` (SSRF only when the attacker controls host or protocol, constants and server config are trusted, auto-escaping frameworks, client-only checks) — deliberately KEEPING our rate-limit/denial-of-wallet, outdated-library and secrets-on-disk domains, which other tools exclude and our severity model does not; (8) an **enforcement ladder** note: tag each fix with how it is really enforced (prose, skill, hook, permission rule, CI) and that hooks fail open.
- **Do not** add a numeric confidence cut-off that would hide Needs verification findings; the verifier may return a confidence and exclusion reason, used only for the stats line.
- **Sources and licences:** ideas only, written in our own words, nothing copied. trailofbits/skills (CC-BY-SA-4.0: triage brocards, fp-check), anthropics/claude-code-security-review (MIT), getsentry/skills (Apache-2.0; its embedded OWASP text is CC-BY-SA and must not be copied), agamm/claude-code-owasp (MIT).
- **Out of scope:** SARIF/JSON output (incubator), per-repo suppression files (plan 81).

## 🏗️ Architectural Blueprint
- **Files to modify:** skills/audit/SKILL.md (Verification pass, Phase 3 worker brief, report format, severity rubric), skills/audit/references/methodology.md (provenance table, precedents, rationalisations, enforcement ladder)
- **Downstream impact:** the evals from plan 78 (decoy, safe-code, conditional-risk) are the regression tests for this change; run them before and after if plan 78 is done

## ✅ Acceptance
- **Passes when:** each of the eight items appears once, in the right place, without duplicating existing text; the four-question list becomes a coherent five-gate list; our domains that others exclude are explicitly kept; `python3 scripts/check-freshness.py --self-check` and `--only manifests` pass; with plan 78 done, the decoy and conditional-risk cases pass and no previously passing case regresses.
- **Fails if:** the audit becomes quieter by dropping real findings (a Needs verification tier must survive), or text is copied from a CC-BY-SA source.

## 🚶 Step-by-Step Checklist
- [x] Step 1: Verification pass gates 1-4 and the severity rubric in audit/SKILL.md -> target: skills/audit/SKILL.md
  > evidence: audit skill: five-gate verification, dismissal tests, severity rubric, Dismissed table; verifier: PARTIAL then PARTIAL, 2 loops (22 findings acted on); parent read final rules 2/6/8 and made default-branch resolution fail closed; freshness --self-check OK, --only manifests current (2026-10-28)
- [x] Step 2: Dismissed-findings table and stats line in the report format, Phase 3 worker brief -> target: skills/audit/SKILL.md
  > evidence: audit skill: five-gate verification, dismissal tests, severity rubric, Dismissed table; verifier: PARTIAL then PARTIAL, 2 loops (22 findings acted on); parent read final rules 2/6/8 and made default-branch resolution fail closed; freshness --self-check OK, --only manifests current (2026-10-28)
- [x] Step 3: Provenance table, reportability precedents, rationalisations and enforcement ladder in methodology.md -> target: skills/audit/references/methodology.md
  > evidence: audit skill: five-gate verification, dismissal tests, severity rubric, Dismissed table; verifier: PARTIAL then PARTIAL, 2 loops (22 findings acted on); parent read final rules 2/6/8 and made default-branch resolution fail closed; freshness --self-check OK, --only manifests current (2026-10-28)
