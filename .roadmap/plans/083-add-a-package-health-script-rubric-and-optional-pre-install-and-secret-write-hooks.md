---
id: 83
title: Add a package-health script, rubric and optional pre-install and secret-write hooks
type: feature
version: 3.16.0
status: done
created: 2026-10-28
---

# Plan 83: Add a package-health script, rubric and optional pre-install and secret-write hooks
> Type: feature · Target: v3.16.0

## 🎯 Target Scope & Boundaries
- **Core objective:** our supply-chain advice is prose; nothing measures a package or stops a bad install while an agent works. (1) **`scripts/pkg-health.py`** (stdlib) measures per-dependency health from free APIs only (npm registry and PyPI JSON for maintainers, deprecated flag, last publish, install scripts, attestations, dependency count; deps.dev and OpenSSF Scorecard) and prints each criterion as **assessed-clean, flagged or unassessable-with-reason** — an absent measurement is never a clean verdict; (2) **`skills/supply-chain/references/package-health.md`**, the rubric (staleness, single maintainer, publisher concentration, install scripts, abandoned or archived upstream, tree size) with thresholds we can defend and cite; (3) an **optional hook pack** under `scripts/hooks/` with a README and a settings snippet the USER copies in (we never edit settings ourselves): a PreToolUse pre-install gate that intercepts `npm|pnpm|yarn|pip|uv add/install <pkg>`, runs the free checks (registry existence, age, a slopsquat/typosquat flag) and returns ask or deny, failing closed when the check could not complete; and a Write/Edit guard that asks before secret-shaped content is written (use `grep -e` for patterns beginning with `-` so BSD grep on macOS works); plus an advisory-only note that hooks are not a security boundary and fail open.
- **Sources and licences:** ideas only, written in our own words, nothing copied. snyk/studio-recipes (Apache-2.0: package-evaluation-criteria thresholds and the package_enforcement hook idea); dralgorhythm/claude-agentic-framework has NO licence, so ideas only and none of its text or scripts; trailofbits supply-chain-risk-auditor (CC-BY-SA-4.0, ideas only).
- **Out of scope:** a Snyk dependency, a paid service, SBOM mode (incubator), live cloud checks. The hooks stay opt-in and documented, never installed by default.

## 🏗️ Architectural Blueprint
- **Files to create:** scripts/pkg-health.py, scripts/tests/test_pkg_health.py, skills/supply-chain/references/package-health.md, scripts/hooks/pkg-gate.py, scripts/hooks/secret-write-guard.py, scripts/hooks/README.md
- **Files to modify:** skills/supply-chain/SKILL.md (link the rubric and the tri-state rule), skills/secrets/SKILL.md (hook pointer), docs/monitoring.md or README.md (one section), SOURCES.md, CODEOWNERS already covers scripts/
- **Downstream impact:** network calls only to the named public APIs, with timeouts, retries and a descriptive User-Agent; no calls when run with --offline

## ✅ Acceptance
- **Passes when:** unit tests with mocked responses cover flagged, clean and unassessable outcomes and prove an API failure is reported as unassessable, never clean; the hook returns ask or deny for a typosquat fixture and fails closed when offline; the secret guard flags AKIA, ghp_, PEM and JWT shapes and not placeholders; both hooks are tested with the Claude Code PreToolUse JSON shape; docs say plainly that hooks are best-effort; freshness checks pass.
- **Fails if:** any script writes outside its own temp state, edits user settings, or reports a package healthy from data it could not fetch.

## 🚶 Step-by-Step Checklist
- [x] Step 1: pkg-health.py with tri-state output, mocked tests and the rubric document -> target: scripts/pkg-health.py, scripts/tests/test_pkg_health.py, skills/supply-chain/references/package-health.md
  > evidence: pkg-health.py: tri-state, API failure/missing/mismatched/empty/NaN/future -> UNASSESSABLE; non-registry deps UNASSESSABLE; unittest discover scripts/tests: 206 OK (153 for plan 83); live pkg-health on left-pad + git dep; verifier: 3 loops (opus then sonnet x2), final round verified by parent (2026-10-28)
- [x] Step 2: Pre-install gate hook and secret-write guard with tests and README -> target: scripts/hooks/
  > evidence: pkg-gate.py: newline/redirect/wrapper/heredoc-aware parser with 2.5s parse budget; fails closed to ask; prints NO decision (not allow) on clean installs so allow cannot approve the whole command line; hook tests 67 OK on Python 3.9/3.10/3.11/3.14/3.15; reviewer harness ~390 commands (2026-10-28)
- [x] Step 3: Link from supply-chain and secrets skills; SOURCES; docs -> target: skills/supply-chain/SKILL.md, skills/secrets/SKILL.md, SOURCES.md, README.md
  > evidence: supply-chain rubric + hooks README + wiring (README, SOURCES, supply-chain, secrets, docs/monitoring); secret-write-guard on Python 3.8+, 2 MB adversarial inputs <0.25s, redaction 4 chars max; freshness --self-check OK, --only manifests/fixclaims current (2026-10-28)
