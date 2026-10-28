---
id: 77
title: Add a data-integrity skill for concurrency, retry and idempotency abuse
type: feature
version: 3.15.0
status: done
created: 2026-10-25
---

# Plan 77: Add a data-integrity skill for concurrency, retry and idempotency abuse
> Type: feature · Target: v3.15.0

## 🎯 Target Scope & Boundaries
- **Core objective:** a new `skills/data-integrity/SKILL.md` that covers the security-relevant slice of system-design topics, framed as abuse an attacker can perform, not as architecture review. Today the repo has the Drizzle check-then-act section (`data-access`, "Transactions and races"), webhook replay/idempotency (`webhook-security`), `rate-limiting` and `payments` idempotency — but nothing stack-neutral that says how to audit a handler for races, wrong isolation, lost updates, duplicate side effects on retry, or unbounded retries.
- **Sections (each: threat, bad/good snippet, grep or detection recipe, verified-by-running claims):**
  1. Check-then-act and lost updates on money, stock, coupons, invites, limits — Postgres/MySQL/SQLite and an ORM-neutral fix: atomic `UPDATE ... SET x = x - $n WHERE x >= $n`, `SELECT ... FOR UPDATE`, unique constraint as the guard; double-spend / coupon reuse / seat oversell, shown by running parallel requests against a real database.
  2. Isolation levels: what READ COMMITTED does and does not prevent, when SERIALIZABLE or a lock is needed, and the retry-on-serialization-failure requirement (SQLSTATE 40001/40P01); optimistic locking with a version column and its failure mode (client ignores the conflict).
  3. Idempotency: keys stored with a unique constraint and created BEFORE the side effect, same-key-different-body rejection, key scope per user, TTL; retries that duplicate emails, charges, webhooks; cross-reference `payments` and `webhook-security`, do not duplicate them.
  4. Retries, backoff, jitter, circuit breakers as denial-of-service and amplification: unbounded retry loops against your own or a third party's API, retry storms after an outage, retrying non-idempotent calls, queue poison messages and dead-letter handling (a poison job that blocks or loops forever).
  5. Queues, workers and the outbox pattern: handler succeeds but publish fails (or the reverse), at-least-once delivery with non-idempotent consumers, job payloads trusted for authorization (cross-reference `multi-tenant-isolation`).
  6. Cache stampede and unbounded recomputation as cheap denial-of-service; cross-reference `rate-limiting`.
  7. Read replicas and replication lag used for authorization or balance checks (a revoked permission still visible on a lagging replica; read-your-writes).
  8. Graceful shutdown and in-flight work only where it creates an integrity gap (half-applied multi-step writes).
- **Facts policy:** claims about database behaviour are verified by running them (real Postgres via Docker, plus SQLite) and cite vendor docs (PostgreSQL docs for isolation levels, SQLSTATE codes, `SELECT FOR UPDATE`/`SKIP LOCKED`); no invented versions or CVEs.
- **Out of scope:** performance and scaling advice (indexes, N+1, EXPLAIN, sharding, partitioning, CQRS, event sourcing, load balancing, tracing, health checks) — an audit tool that flags missing indexes buries the security findings; a new section duplicating `data-access` Drizzle detail.

## 🏗️ Architectural Blueprint
- **Files to create:** skills/data-integrity/SKILL.md
- **Files to modify:** skills/audit/SKILL.md (dispatch trigger for concurrency-sensitive handlers: balances, stock, coupons, queues, retries; add to the OWASP A06 Insecure Design / A01 rows as fits), README.md (skills table, domain-skill count), SOURCES.md, .claude-plugin/plugin.json, .codex-plugin/plugin.json and .claude-plugin/marketplace.json (keywords kept identical), skills/data-access/SKILL.md and skills/webhook-security/SKILL.md (one-line cross-references only)
- **Downstream impact:** scripts/check-freshness.py must stay green (README skill count, manifest keyword match, audit dispatch coverage, frontmatter)

## ✅ Acceptance
- **Passes when:** the skill exists with frontmatter matching siblings; audit routes to it; every database behaviour claim was run (Postgres + SQLite) and the report of what was run is in the PR/commit evidence; each section has a detection recipe whose greps were tested on sample files; `python3 scripts/check-freshness.py --self-check` and `--only manifests` pass; the README count is correct; sections do not duplicate `data-access`, `payments`, `webhook-security` or `rate-limiting` (they cross-reference).
- **Fails if:** it gives performance-tuning advice, restates the Drizzle section instead of linking it, or states an isolation-level behaviour that was not demonstrated or cited.

## 🚶 Step-by-Step Checklist
- [x] Step 1: Write skills/data-integrity/SKILL.md sections 1-3 (races, isolation, idempotency) with parallel-request demos run against real databases -> target: skills/data-integrity/SKILL.md
  > evidence: data-integrity skill: every DB claim run on PostgreSQL 17.11 (+replica), SQLite 3.54.1, Django, SQLAlchemy, Redis 7.4/ioredis; idempotency lease with claim token fencing demonstrated (unfenced 2 concurrent executions vs fenced 1); recipes recall 62/101 -> 85/101 and no hangs (2.8 MB single line 150 s -> 0.12 s); verifier: spec + 2 adversarial loops (F1-F13 fixed), parent merged (2026-10-28)
- [x] Step 2: Sections 4-8 (retries and poison messages, queues and outbox, stampede, replicas, shutdown gaps) with detection recipes -> target: skills/data-integrity/SKILL.md
  > evidence: data-integrity skill: every DB claim run on PostgreSQL 17.11 (+replica), SQLite 3.54.1, Django, SQLAlchemy, Redis 7.4/ioredis; idempotency lease with claim token fencing demonstrated (unfenced 2 concurrent executions vs fenced 1); recipes recall 62/101 -> 85/101 and no hangs (2.8 MB single line 150 s -> 0.12 s); verifier: spec + 2 adversarial loops (F1-F13 fixed), parent merged (2026-10-28)
- [x] Step 3: Wire it in: audit dispatch + OWASP rows, README count, SOURCES, manifests, cross-references from data-access and webhook-security; freshness green -> target: skills/audit/SKILL.md, README.md, SOURCES.md, manifests
  > evidence: wired: audit dispatch sub-bullet under item 13 (no renumbering), OWASP A01/A06/A08 rows, README row + count 41, SOURCES section, 8 manifest keywords x3, cross-refs and the inbound-dedupe clarification in data-access/webhook-security/payments/rate-limiting, data-integrity added to 15 eval grader lists; test-graders OK, 206 unit tests OK, freshness self-check/manifests/fixclaims/links current (2026-10-28)
