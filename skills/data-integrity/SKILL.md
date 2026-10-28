---
name: data-integrity
description: Audits integrity bugs an attacker triggers with parallel or repeated requests — check-then-act double spend, coupon or invite reuse and oversell (conditional UPDATE, SELECT ... FOR UPDATE, unique constraints), write skew and the 40001/40P01 retry, ignored optimistic-lock conflicts, SQLite deferred transactions, Idempotency-Key handling that charges or grants twice, attacker-aimed retry loops and poison messages, events lost or invented by dual writes, duplicate side effects from at-least-once consumers, and authorization or balance checks read from a lagging replica. Use when a request handler, Server Action or worker moves money, credits, stock or quotas, redeems a code or invite, enforces "only once" or a limit, reads an Idempotency-Key, or makes an authorization decision from a replica.
license: MIT
---

# Data Integrity: Races, Retries and Idempotency

The handler looks right when one request runs it. The attacker sends twenty at once, or replays
one twenty times, and the database ends up in a state no single request could produce: a coupon
redeemed twenty times, a balance of `-100`, a charge per retry, a revoked admin still admin on the
replica. These are business-logic bugs (CWE-362, CWE-367; OWASP A06:2025 Insecure Design), and
neither code review of one request nor a test suite that runs requests serially finds them.

Every database behaviour marked *verified* below was run with 20 parallel requests (Python
threads, one connection each) against PostgreSQL 17.11 (official `postgres:17` image) and SQLite
3.54.1 (Python 3.15.1 `sqlite3`), with psycopg 3.3.6, SQLAlchemy 2.1.6 and Django 6.1.2. Each race
reproduced both with a 50 ms pause between the read and the write and with no pause at all. Quoted
PostgreSQL text is from the current (18) manual; the behaviours shown have the same documented
semantics there.

**Datastores.** The SQL shapes were run on PostgreSQL and SQLite only. **MySQL/InnoDB was not
run** and differs: its default is REPEATABLE READ, where plain `SELECT`s read the transaction's
first snapshot and only locking reads (`FOR UPDATE`/`FOR SHARE`) see current rows (MySQL manual
17.7.2.1, 17.7.2.4); re-test §1-§2 there before quoting these tables. **Convex** mutations *"run
transactionally"* with optimistic concurrency and *"true serializability"* (Convex docs): a
read-check-write inside one mutation is not a §1 race, but one split across mutations, or an action
calling `ctx.runMutation` twice, is. **Firestore** `runTransaction` re-runs the whole function on a
concurrent edit (so no side effects inside); `get()` then `update()` outside one is §1. **MongoDB**
writes are *"atomic on the single-document level"*: guard in the filter (`updateOne({ _id,
balance: { $gte: n } }, { $inc: { balance: -n } })`, check `modifiedCount`); `findOne` then
`save()` is §1.

> **Scope.** The stack-neutral audit of races, isolation, idempotency and retries. It links instead
> of restating: Drizzle `.for('update')`, `tx` vs `db`, Drizzle greps → `secaudit:data-access`
> ("Transactions and races"); Stripe event-id dedupe → `secaudit:payments`; webhook delivery-id
> dedupe → `secaudit:webhook-security` §1; job payloads trusted for tenant, actor or recipient,
> BullMQ `jobId` collisions → `secaudit:multi-tenant-isolation` §4; tenant-less cache keys → its §3;
> throttling and spend caps → `secaudit:rate-limiting`; advisory locks, PgBouncer →
> `secaudit:postgres-security` §6; Convex specifics → `secaudit:convex-security`; severity → the
> `secaudit:audit` rubric. **Out of scope:** performance and scaling (indexes, N+1, sharding).

## When to Use

- A handler reads, decides, then writes: balance, credits, stock, seats, quota, coupon, gift card,
  invite, referral bonus, vote, "first N users", "at least one admin".
- `SERIALIZABLE` / `REPEATABLE READ`, a `version` column, an `Idempotency-Key`, a payment or email
  call, a retry helper (`tenacity`, `backoff`, `p-retry`, `axios-retry`, hand-written loops).
- Queue workers, an outbox relay, a `jobs` table, an expensive cached result, a read replica.

## How to Prove a Race (Only When Asked, Never on Production)

A race is confirmed by firing the same request concurrently and checking the invariant afterwards:
a mutating, concurrent probe, while `secaudit:dynamic-verification` is read-only and one request at
a time by default. Run it only when **all** hold: the user explicitly asked for a mutating test;
the target is non-production and passes that skill's authorization gate; a throwaway account and a
throwaway code or balance; no real payment method or money; small N (5-10); stop at the first proof.

```bash
# 8 concurrent redemptions of a throwaway single-use code on staging; then count rows / read the balance
seq 8 | xargs -P 8 -I{} curl -s -o /dev/null -w '%{http_code}\n' \
  -X POST https://staging.example.com/api/redeem -H "Cookie: $TEST_SESSION" -d 'code=TEST-ONLY-1' | sort | uniq -c
```

More than one `200`, or a counter that moved more than once, is the proof. When the conditions do
not hold, report the finding from the code (the read, the unguarded write, the entry point) and say
it was not run live; the verified tables below show the shape reproduces.

## Rating Findings

Rate on the `Severity rubric` in `secaudit:audit` (who, what they need, what they gain); do not
copy a band from here. In this domain:

- A race any signed-up user can drive that moves money, mints credits or redeems value (double
  spend, coupon or gift-card reuse, a second payout) is a money-moving outcome: Critical or High
  there. Oversell, seat or quota bypass are rated by what the operator loses.
- A race the attacker can widen or repeat at will is not a "narrow race": every BAD row below
  reproduced with no artificial pause. The parallel proof, or the matching verified row plus the
  reachable handler, is the evidence. Stale replica authorization is rated as the access it grants.
- Cache stampede, missing jitter, a `while (true)` retry or a missing dead-letter queue are Low
  unless you show attacker-reachable amplification (an input that fails the upstream, an uncapped
  paid upstream; `secaudit:rate-limiting`).

## Running the Detection Recipes

Every recipe below is a lead generator, not an inventory: on a review corpus of 101 bad samples
across eight languages and many ORMs they found 85 at section level (62 before the last revision),
and each section says what its recipes do not cover. Paste this once (bash or zsh) from the repo root:

```bash
src() { find . -mindepth 1 \( -name '.?*' -o -name node_modules -o -name __pycache__ -o -name __tests__ -o -name venv -o -name dist \
  -o \( \( -name build -o -name out -o -name coverage \) -exec test -f {}/../package.json \; \) \
  -o \( -name vendor \( -exec test -f {}/../go.mod \; -o -exec test -f {}/../composer.json \; -o -exec test -f {}/../Gemfile \; \) \) \) -prune \
  -o -type f \( "$@" \) -size -300k -not -name '*.min.js' -not -name '*.bundle.js' -not -name '*.chunk.js' \
  -not -name '*.test.*' -not -name '*.spec.*' -not -name 'test_*.py' -not -name '*_test.go' -print0; }
CODE=(-name '*.ts' -o -name '*.tsx' -o -name '*.mts' -o -name '*.cts' -o -name '*.js' -o -name '*.jsx' -o -name '*.mjs' -o -name '*.cjs'
      -o -name '*.py' -o -name '*.rb' -o -name '*.go' -o -name '*.java' -o -name '*.php')
```

Skipped: hidden dirs, `node_modules`, `venv`, `__pycache__`, `__tests__`, `dist`; `build`, `out`,
`coverage` beside a `package.json`; `vendor` beside `go.mod`/`composer.json`/`Gemfile`; files of
300 KB or more (bundles, generated code); minified/bundle/chunk and test files by
name; Kotlin, C#, Rust. Report these as skipped, and read them by hand when they hold your code.
`convex/` is skipped by the file-level §1 and §8 recipes; other hits there are leads only.

## 1. Check-Then-Act: Double Spend, Coupon Reuse, Oversell

**Threat.** Read a value, check it in application code, write. Two requests read the same `100`,
both pass, both write. Wrapping the pair in a transaction does not help at PostgreSQL's default
isolation, and writing `balance = balance - 10` after an app-side check makes it worse.

*Verified* (PostgreSQL, default READ COMMITTED, each request in a transaction, 20 requests spending
10 from 100, so exactly 10 may succeed):

| Handler shape | Requests that succeeded | Final balance |
|---|---|---|
| `SELECT balance`, check in code, `UPDATE ... SET balance = <computed>` | 20 | 90 (19 spends lost) |
| `SELECT balance`, check in code, `UPDATE ... SET balance = balance - 10` | 20 | -100 |
| `UPDATE ... SET balance = balance - 10 WHERE id = $1 AND balance >= 10 RETURNING` | 10 | 0 |
| `SELECT ... FOR UPDATE`, check in code, `UPDATE` | 10 | 0 |
| single-use coupon: `SELECT redeemed_by`, check, `UPDATE` | 20 "discount applied" | 20 redemption rows |
| single-use coupon: `UPDATE ... WHERE code = $1 AND redeemed_by IS NULL RETURNING` | 1 | 1 row |
| once per user: `SELECT count(*)`, check, `INSERT` | 20 | 20 rows |
| once per user: `UNIQUE (code, user_id)` + `INSERT ... ON CONFLICT DO NOTHING RETURNING` | 1 | 1 row |

```ts
// BAD — read, check in code, write; 20 parallel calls all pass the check
const { rows } = await db.query('SELECT balance FROM accounts WHERE user_id = $1', [userId]);
if (rows[0].balance < amount) throw new InsufficientFunds();
await db.query('UPDATE accounts SET balance = $1 WHERE user_id = $2', [rows[0].balance - amount, userId]);
```

```sql
-- GOOD 1 — one conditional statement; check the affected row count (0 = refuse)
UPDATE accounts SET balance = balance - $1
 WHERE user_id = $2 AND balance >= $1
RETURNING balance;

-- GOOD 2 — lock the row when the decision needs more than one statement
BEGIN;
SELECT balance FROM accounts WHERE user_id = $1 FOR UPDATE;   -- concurrent lockers wait here
-- decide in code, then:
UPDATE accounts SET balance = balance - $2 WHERE user_id = $1;
COMMIT;

-- GOOD 3 — "only once" is a constraint, not an if
ALTER TABLE redemptions ADD CONSTRAINT one_per_user UNIQUE (code, user_id);
INSERT INTO redemptions (code, user_id) VALUES ($1, $2) ON CONFLICT DO NOTHING RETURNING code;

-- BACKSTOP — a missed code path fails instead of going negative (verified: SQLSTATE 23514)
ALTER TABLE accounts ADD CONSTRAINT balance_nonneg CHECK (balance >= 0);
```

Why GOOD 1 works under READ COMMITTED: when a concurrent transaction has updated the row, *"the
second updater ... will attempt to apply its operation to the updated version of the row. The
search condition of the command (the WHERE clause) is re-evaluated"* (PostgreSQL manual, 13.2.1).
The re-check happens in the database; the app-side `if` never sees the new value. `FOR UPDATE`
blocks other `UPDATE`/`DELETE`/`SELECT FOR UPDATE` of those rows *"until the current transaction
ends"* (13.3.2). Lock multiple rows in a consistent order (sort by id), see §2.

Common stacks, each run against PostgreSQL 17 (*verified*; 20 requests, 10 may succeed):

| Stack | BAD shape (observed) | GOOD shapes (observed: 10 ok, final 0) |
|---|---|---|
| SQLAlchemy 2.x | `a = s.get(Account, 1)`, `if`, `a.balance = a.balance - n` → 20 ok, final 80-90 | `select(Account).where(...).with_for_update()` (compiles to `... FOR UPDATE`); `update(Account).where(Account.id == id, Account.balance >= n).values(balance=Account.balance - n)` and check `rowcount` |
| Django | `get()`, `if`, `a.balance -= n; a.save()` in `atomic()` → 20 ok, final 90 | `select_for_update()` inside `transaction.atomic()`; `filter(id=id, balance__gte=n).update(balance=F("balance") - n)` and check the returned count |
| Drizzle | see `secaudit:data-access` "Transactions and races" | same |
| Prisma 7 (docs, not run here) | `findUnique`, `if`, `update({ data: { balance: acct.balance - n } })` | `updateMany({ where: { id, balance: { gte: n } }, data: { balance: { decrement: n } } })` and refuse when `count === 0`; or the docs' `$transaction(async (tx) => ...)` that decrements, then throws if the returned balance is negative |

Django's `select_for_update()` outside `atomic()` raises `TransactionManagementError`
(*verified*), and the docs state it has no effect on backends without `SELECT ... FOR UPDATE`
support, *"such as SQLite"*.

**SQLite.** There are no row locks; *"SQLite implements serializable transactions by actually
serializing the writes. There can only be a single writer at a time"* (sqlite.org/isolation). The
race shows up two ways (*verified*, rollback-journal and WAL modes):

- **Python's default `sqlite3` transaction control** opens a transaction implicitly only before
  `INSERT`/`UPDATE`/`DELETE`/`REPLACE`, so the `SELECT` runs outside it: read-check-write gave 20
  successes and a final balance of 90, a plain lost update.
- **Deferred `BEGIN`** (SQLite's default, Django's default `atomic()` on SQLite, and what
  `autocommit=False` (3.12+) opens): data correct, but 19-20 of 20 requests failed with `database is
  locked` (`SQLITE_BUSY`; `SQLITE_BUSY_SNAPSHOT` in WAL) despite a 10 s busy timeout: a read
  transaction upgrading after another writer committed *"will fail with SQLITE_BUSY"*
  (sqlite.org/lang_transaction). So `autocommit=False` removes the lost update, not the failures,
  and one client can make everyone else's writes fail.
- **Fixed by** `BEGIN IMMEDIATE` (10 ok, final 0), by Django `"OPTIONS": {"transaction_mode":
  "IMMEDIATE"}` (10 ok, final 0, all three Django shapes), or by the single conditional
  `UPDATE ... WHERE balance >= ? RETURNING` (10 ok, final 0).

Detection:

```bash
# guards on a balance-like value (field, getter, row["x"], destructured local, x - n < 0), a
# used/redeemed/claimed flag, or an ORM .filter(...).exists(): each is a check-then-act candidate
src "${CODE[@]}" | xargs -0 -r perl -ne 'print "$ARGV:$.: $_" if /\b(?:if|unless|elif)\b.{0,200}?(?:(?:\bbal\b|\b\w{0,30}?(?:balance|credits?|points|stock|quantity|inventory|seats|remaining|quota|uses|usage)(?:_?(?:cents|used|left|amount|count|available))?\b)(?:\(\)|[\x27"]\])?\s*(?:[-+]\s*[\$\w.]{1,60}\s*)?(?:[<>]=?|[!=]==?|\bis\s+(?:not\s+)?None\b)|(?:\.|->)(?:is_?|has_?)?(?:redeemed|used|claimed|consumed|accepted)\w*\b|\.(?:filter|exclude)\([^\n]{0,200}?\)\.exists\(\)|\.objects\.[^\n]{0,200}?\.exists\(\))/i; close ARGV if eof'
# new value computed in app code from a value read earlier (x.stock - 1, balance - amount, row["balance"] - n)
src "${CODE[@]}" | xargs -0 -r perl -ne 'print "$ARGV:$.: $_" if /(?:\bbal\b|\b\w{0,30}?(?:balance|credits?|points|stock|quantity|inventory|seats|remaining|quota)(?:_?(?:cents|used|left|amount|count|available))?\b)(?:[\x27"]\])?\s*[-+]=|[[(,:=]\s*(?:[\$\w.]{0,60}(?:\.|->)|\w{1,40}\[[\x27"])?(?:\bbal\b|\b\w{0,30}?(?:balance|credits?|points|stock|quantity|inventory|seats|remaining|quota)(?:_?(?:cents|used|left|amount|count|available))?\b)(?:\(\)|[\x27"]\])?\s*[-+]\s*[\$\w.(]/i && !/\b(\w+)\s*=\s*\1\s*[-+]/; close ARGV if eof'
# files with such a guard, or a count()/exists() followed by an insert, and NO lock, conditional
# write or unique guard anywhere. Coarse: one FOR UPDATE elsewhere suppresses it; read the hits above too.
src "${CODE[@]}" | xargs -0 -r perl -0777ne 'next if $ARGV =~ m{/convex/}; print "$ARGV\n" if (/\b(?:if|unless)\b[^\n]{0,200}?(?:(?:\bbal\b|\b\w{0,30}?(?:balance|credits?|points|stock|quantity|inventory|seats|remaining|quota)(?:_?(?:cents|used|left|amount|count|available))?\b)|(?:\.|->)(?:is_?|has_?)?(?:redeemed|used|claimed|consumed|accepted)\w*\b)/i || (/\.count\(|\bcount\(\*\)|\.countDocuments\(|\.exists\(\)/ && /\.(?:create|insert\w*|save|add)\(|\bINSERT\s+INTO\b/i)) && !/FOR UPDATE|for\(\s*[\x27"](?:update|no key update)|select_for_update|with_for_update|with_lock|\block!|lock\(\s*true\s*\)|lockForUpdate|ON CONFLICT|onConflict|skipDuplicates|IntegrityError|23505|P2002|__gte|\bgte\(|\bgte:|\$gte|[\x27"]>=[\x27"]|WHERE[^;\x60\x27"]*>=|BEGIN IMMEDIATE/i'
```

Not covered: guard names outside the list (`limit`, `allowance`), checks and writes split across
functions, and `test_*.py` files.

Fails if: a value that gates money, credits, stock, a coupon, an invite or a seat is read, checked
in application code, and written back without a row lock, a conditional `UPDATE` whose row count
is checked, or a unique constraint; or the fix is "wrap it in a transaction" at READ COMMITTED; or
SQLite code relies on Python's default transaction handling or a deferred `BEGIN` for a
read-then-write.

## 2. Isolation Levels, Write Skew and the Mandatory Retry

**What READ COMMITTED gives you.** It is PostgreSQL's default (*verified*:
`SHOW default_transaction_isolation` → `read committed`). A plain `SELECT` *"sees only data
committed before the query began"*; a concurrent `UPDATE` re-evaluates its `WHERE` on the new row
version (§1). It does **not** stop a read-then-write lost update (§1 table), and the manual says *"It
is very difficult to enforce business rules regarding data integrity using Read Committed
transactions"* (13.4).

**Write skew: two rows, one rule.** The invariant spans rows, so no single row conflict exists.
*Verified* with an org of two admins where each admin demotes themself after checking
`count(*) WHERE role = 'admin' >= 2`, run concurrently:

| Isolation | Result | Admins left |
|---|---|---|
| READ COMMITTED | both demoted | 0 |
| REPEATABLE READ | both demoted | 0 |
| SERIALIZABLE | one demoted, the other `40001` | 1 |

The same shape is "seat limit across a `seats` table", "at most N active sessions", "one booking
per slot without a unique constraint". Fixes: a constraint that encodes the rule (a unique index on
the slot), locking the parent row both transactions must touch (`SELECT ... FROM orgs WHERE id = $1
FOR UPDATE` before counting), or SERIALIZABLE with a retry.

**SERIALIZABLE and REPEATABLE READ fail by design, and the caller must retry.** *Verified*,
read-check-write from §1 at each level:

| Level, no retry | Succeeded | Errors | Final balance |
|---|---|---|---|
| REPEATABLE READ | 1 | 19 × `40001` | 90 |
| SERIALIZABLE | 1-2 | 18-19 × `40001` | 90 / 80 |
| SERIALIZABLE, whole transaction retried on `40001`/`40P01`, up to 50 attempts | 10 (+10 correctly denied) | 0 | 0 (92-145 retries) |
| same, 5 attempts, jitter `random * 20 * 2^n` ms (the snippet below) | up to 10 | 0-11 × `40001` after 5 attempts, varying by run | never below 0 |

The data stayed correct in every run; what varies is how many callers run out of attempts. On one
hot row (a balance, a counter) use §1's GOOD 1 or GOOD 2: they queue on the row lock and never
fail. SERIALIZABLE is for invariants that span rows (write skew, above). When retries run out,
answer `409` or `503` with `Retry-After`, not `500`.

Without the retry the bug turns from "double spend" into "most requests fail"; returning success on
the error, or retrying only the failing statement, is still wrong. The manual: applications *"must
be prepared to retry transactions due to serialization failures"* and should *"retry the whole
transaction from the beginning"* (13.2.2); serialization failures *"always return with an SQLSTATE
value of '40001'"* (13.2.3). Deadlocks are `40P01`; *verified*: transfers locking 1→2 and 2→1
aborted one with `40P01`; locking in sorted id order completed both. Match on SQLSTATE, not text.

```ts
// BAD — SERIALIZABLE with no retry: 19 of 20 users get a 500, and nobody notices the design is wrong
await db.query('BEGIN ISOLATION LEVEL SERIALIZABLE'); /* read, check, write */ await db.query('COMMIT');

// GOOD — retry the whole unit on 40001/40P01, bounded, with jitter; side effects only after commit
async function withSerializable<T>(fn: (tx: Tx) => Promise<T>, attempts = 5): Promise<T> {
  for (let i = 1; ; i++) {
    try { return await inTransaction('SERIALIZABLE', fn); }
    catch (e: any) {
      if (!['40001', '40P01'].includes(e.code)) throw e;
      if (i >= attempts) throw new RetryLater(e);        // map to 409/503 + Retry-After, not 500
      await sleep(Math.random() * 20 * 2 ** i);
    }
  }
}
```

Prisma 7: `$transaction(fn, { isolationLevel: 'Serializable' })`, and retry `P2034` (write conflict
or deadlock) as its docs show; Prisma 8's `db.transaction` has no isolation option and surfaces
`sqlState` `40001`/`40P01` with no automatic retry (Prisma docs; not run here). Never send email,
charge or enqueue inside the retried function: do it after commit, keyed (§3), or via an outbox (§5).

**Optimistic locking: the conflict is the whole point.** `UPDATE ... SET ..., version = version + 1
WHERE id = $1 AND version = $2` only protects anything if a zero row count is treated as a
conflict. *Verified*: two clients loaded `version = 1`; A's update affected 1 row, B's stale update
affected **0 rows**, and the stored body stayed A's. A handler that ignores the count tells B "saved"
while B's write is gone; one that then performs a follow-up action (billing, notifying, granting)
does it on a write that never happened. Also wrong: re-reading `version` from the database just
before the update instead of using the version the client loaded, which checks nothing.

Detection:

```bash
# SERIALIZABLE / REPEATABLE READ (incl. Sequelize REPEATABLE_READ, Prisma 'RepeatableRead') with no
# 40001/40P01 or Prisma P2034 handling in the file
src "${CODE[@]}" | xargs -0 -r perl -0777ne 'print "$ARGV\n" if /\b(?:SERIALIZABLE|REPEATABLE[ _]?READ)\b|\bLevel(?:Serializable|RepeatableRead)\b|isolation_?level\W+\s*[\x27"]?(?:serializable|repeatable)/i && !/40001|40P01|P2034|serialization_?failure|SerializationFailure|DeadlockDetected|deadlock_detected|could not serialize/i'
# version-checked writes whose result is discarded (the call starts the statement, multi-line aware)
src "${CODE[@]}" | xargs -0 -r perl -0777ne 'while (/^[ \t]*(?:await\s+)?[\w.\$]+\.(?:query|execute|update|updateMany|updateOne|filter)\s*(\((?:[^()]++|(?1))*\))/mg) { $m=$&; next unless $m =~ /\b(?:WHERE|AND)\b[^;]*\bversion\s*=|where:\s*\{[^}]*\bversion\b|\.filter\([^)]*\bversion\s*=/i; $m =~ s/\s+/ /g; print "$ARGV: $m\n" }'
```

Not covered: Knex `.where({ id, version }).update()` chains, Mongoose `__v`, TypeORM
`@VersionColumn` saves, and ActiveRecord `lock_version` (it raises `StaleObjectError`; check nothing
rescues and ignores it).

Fails if: a rule spanning several rows is enforced by a count at READ COMMITTED or REPEATABLE READ
with no constraint or parent-row lock; SERIALIZABLE/REPEATABLE READ is used without retrying the
whole transaction on `40001` and `40P01`; side effects run inside the retried block; or a
version-checked update's row count is ignored.

## 3. Idempotency Keys: Claim First, Then Act

**Threat.** Clients, proxies, mobile SDKs and impatient users retry; attackers replay on purpose.
Without idempotency each retry is another charge, email, credit grant, invite or webhook. The usual
AI-generated version looks the key up, acts, then stores it, which is check-then-act again.

*Verified* (PostgreSQL, 20 parallel requests with the same key):

| Shape | Charges created |
|---|---|
| `SELECT` key → if absent, charge → `INSERT` key | 20 |
| `INSERT` key `ON CONFLICT DO NOTHING RETURNING` → charge only if a row came back | 1 (19 got `409 in progress`) |

Then, sequentially: the same key and body returned the stored response; the same key with a
different body was rejected (`422`); a plain duplicate `INSERT` failed with `23505`
`unique_violation`; the same key string from a different user was claimed independently.

```sql
CREATE TABLE idempotency_keys (
  user_id      bigint      NOT NULL,          -- scope: the authenticated principal, never global
  key          text        NOT NULL,
  request_hash text        NOT NULL,          -- fingerprint of method + path + canonical body
  status       text        NOT NULL,          -- 'started' | 'done'
  response_status int, response jsonb,        -- stored result, success or deterministic error
  created_at   timestamptz NOT NULL DEFAULT now(),  -- retention: delete keys older than you publish
  locked_at    timestamptz NOT NULL DEFAULT now(),  -- lease: a 'started' claim older than this is stale
  claim_token  uuid        NOT NULL,          -- fencing token: only the current holder may finish or release
  PRIMARY KEY (user_id, key)
);
```

```ts
// GOOD — claim the key BEFORE the side effect, in autocommit (its own transaction: now() is the
// transaction start time); a stale claim can be re-claimed after the lease, by the same request only.
// LEASE must exceed the side effect's whole retry budget (§4: 2 x 25 s budget, so 60 s).
const token = crypto.randomUUID();
const claimed = await db.query(
  `INSERT INTO idempotency_keys (user_id, key, request_hash, status, claim_token) VALUES ($1, $2, $3, 'started', $4)
   ON CONFLICT (user_id, key) DO UPDATE SET locked_at = now(), claim_token = EXCLUDED.claim_token
    WHERE idempotency_keys.status = 'started' AND idempotency_keys.locked_at < now() - interval '60 seconds'
      AND idempotency_keys.request_hash = EXCLUDED.request_hash
   RETURNING key`, [uid, key, hash, token]);
if (claimed.rowCount === 0) {
  const prev = await loadKey(uid, key);
  if (!prev) return problem(409, 'Request with this key is in progress; retry');   // released meanwhile
  if (prev.request_hash !== hash) return problem(422, 'Idempotency-Key reused with a different request');
  if (prev.status === 'started') return problem(409, 'Request with this key is in progress');
  return Response.json(prev.response, { status: prev.response_status });   // replay, do not re-run
}
// saveResult: UPDATE ... SET status = 'done', response_status = $s, response = $r
//             WHERE user_id = $1 AND key = $2 AND claim_token = $token
try {
  const pi = await stripe.paymentIntents.create(params, { idempotencyKey: `pi-${uid}-${key}` });
  await saveResult(uid, key, token, 200, pi);
  return Response.json(pi);
} catch (e) {
  if (isDeterministic4xx(e)) {                          // card declined, invalid request: same input, same answer
    await saveResult(uid, key, token, 402, errorBody(e)); // stored and replayed like a success
    return problem(402, errorBody(e));
  }
  await db.query(`DELETE FROM idempotency_keys WHERE user_id = $1 AND key = $2 AND status = 'started'
                  AND claim_token = $3`, [uid, key, token]);   // never another holder's live claim
  throw e;                                              // network error, timeout, 429, 5xx: released, client may retry
}
```

*Verified* (PostgreSQL 17, provider simulated): a bare `DO NOTHING` claim with no error path left
a timed-out or declined row `started`, `409` forever. The snippet: after a timeout, 20 parallel
retries gave one `200`; a decline replayed `402` without a provider call; a row left by a killed
process was re-claimed once after the lease. Without `claim_token`, a holder that outlived its
lease and then failed deleted the re-claimer's live row and a third client ran the provider
concurrently; with it the third got `409`, and with lease > budget only 1 execution ever ran.

The delivery guarantee, stated plainly: claim-first gives at-most-once locally and at-least-once
at the provider; the derived provider key plus the TTL is what makes it effectively once, and only
inside the provider's retention window (Stripe: 24 hours).

Rules:

- **Insert before acting, and check the affected row count.** Only the request that created the
  row performs the side effect.
- **Fingerprint the request.** Same key, different body is an error, not a replay. The IETF
  `Idempotency-Key` Internet-Draft (-08, not an RFC): 400 when a required header is missing, 422
  for a key reused with a different payload, 409 while the first request is still processing.
  Stripe compares parameters to the original request and errors if they differ.
- **Scope keys to the principal.** With a global namespace, user B's colliding key replays user A's
  stored response body to B.
- **Decide what a failure does to the claim.** Release it when nothing is known to have happened or
  the provider says retry (connection error, timeout, `429`, `5xx`); store the error when the same
  request would fail the same way (a decline, a validation `4xx`). Stripe v1 replays a key's saved
  response *"including 500 errors"* once execution began.
- **Expire keys.** Publish a retention period (the draft says SHOULD; Stripe v1 prunes keys at least
  24 hours old and then treats the key as new). A crash leaves `started` behind; the lease frees it.
- **Pass a key downstream**, derived from yours so it is stable across your retries (stripe-node
  `idempotencyKey` request option, stripe-python `idempotency_key=`; checked in the packages' types).
- **Claim-first is for outbound calls that cannot join your transaction.** An inbound webhook or
  queue handler whose effect is a write to your own database inserts its dedupe row (event or
  delivery id) *inside the effect's transaction* (§5 inbox). Recording the id first and committing it
  alone, as `secaudit:payments` and `secaudit:webhook-security` §1 show, loses the event if the
  process dies before the effect: the redelivery finds the id, answers `200`, and the effect never
  happens. Use that shape only with a status the effect completes (or a lease), or for an outbound effect.

Detection:

```bash
# an Idempotency-Key read or looked up, with no insert-first claim (ON CONFLICT, P2002, SETNX ...) in the file
src "${CODE[@]}" | xargs -0 -r perl -0777ne 'print "$ARGV\n" if /idempotency[-_ ]?key/i && /findUnique|findFirst|findOne|find_by|\.get\(|\.exists\(|\.filter\(|(?:\.|::|->)where\(|SELECT[^;]{0,200}idempotency/i && !/ON CONFLICT|onConflict|skipDuplicates|IntegrityError|23505|P2002|\bsetnx\(|[\x27"]NX[\x27"]|SET\s+NX|nx:\s*true|nx\s*=\s*True/i'
# Stripe create/confirm/capture calls with no idempotency key (any client name: stripe, stripeClient, this.stripe)
src "${CODE[@]}" | xargs -0 -r perl -0777ne 'while (/(?:\b\w*stripe\w*(?:\.|::|->|\\)[\w.:>\\-]*?|\b(?:PaymentIntent|Refund|Charge|Payout|Transfer)\.)(?:create|confirm|capture)\s*(\((?:[^()]++|(?1))*\))/gi) { $m=$&; next if $m =~ /idempotency_?key/i; $m =~ s/\s+/ /g; print "$ARGV: $m\n" }'
```

Not covered: Stripe clients under another name (`const s = new Stripe(...)`; grep for `new Stripe(`
and follow the variable) and other providers' idempotency options.

Fails if: the key is stored after the side effect; a failed side effect leaves the claim `started`
with no release and no lease; a key match replays without comparing the request; keys are not
scoped to the authenticated principal; keys never expire; or a retried provider call carries no
provider idempotency key.

## 4. Retries, Backoff and Poison Messages as Denial of Service

**Threat.** A retry loop is an amplifier the attacker can aim. Input that makes an upstream fail
(a slow query, a 500, a timeout) turns one request into N upstream calls; stacked retry layers
multiply. AWS's Builders' Library on a five-layer stack: *"If each layer retries independently, the
load on the database will increase 243x, making it unlikely to ever recover"*, and *"APIs with side
effects aren't safe to retry unless they provide idempotency."* Retries without jitter re-fire in
lockstep after an outage.

- **Unbounded by default.** *Verified*: a bare tenacity `@retry` (`stop_never`) and a bare
  `@backoff.on_exception(backoff.constant, Exception)` called a failing function 500 and 300 times.
- **Retrying non-idempotent calls** (a POST with no idempotency key, email, charge) duplicates the
  effect whenever the first attempt succeeded but its response was lost. Retry a POST only with an
  idempotency key.
- **Retrying non-retryable errors** (400/401/403/404/422) burns quota and a third party's rate
  limit. Retry timeouts, connection errors, 5xx and 429 (honouring `Retry-After`).

```ts
// BAD — forever, no jitter, any error, a POST with no idempotency key
while (true) {
  try { return await fetch(url, { method: 'POST', body }); } catch { await sleep(100); }
}

// GOOD — retry a POST only with an idempotency key. Bounded by attempts AND a wall-clock budget
// (keep the §3 lease above 2 x budgetMs); per-attempt timeout; retries connection errors, timeouts,
// 408/429/5xx only; honours Retry-After in delta-seconds form (an HTTP-date is treated as absent)
const retryable = (s: number) => s === 408 || s === 429 || s >= 500;
async function postWithRetry(url: string, body: string, key: string, attempts = 4, budgetMs = 25_000) {
  const deadline = Date.now() + budgetMs;               // the whole call: all attempts and waits
  for (let i = 0; ; i++) {
    let r: Response | undefined;
    try {
      r = await fetch(url, { method: 'POST', body, headers: { 'Idempotency-Key': key },
        signal: AbortSignal.timeout(Math.max(1, Math.min(5_000, deadline - Date.now()))) });
      if (!retryable(r.status)) return r;                 // 2xx, or a 4xx that will not change
      await r.body?.cancel();
    } catch { /* connection refused/reset or timeout: retryable */ }
    const ra = Number(r?.headers.get('retry-after'));
    const wait = ra > 0 ? ra * 1000 : Math.random() * Math.min(10_000, 100 * 2 ** i);
    if (i + 1 >= attempts || Date.now() + wait >= deadline) throw new UpstreamUnavailable();
    await sleep(wait);
  }
}
```

*Verified* (Node 22, local server failing on cue): reset, hang, `503` + `Retry-After: 1`, `200` →
`200` after 4 requests in 6.2 s; `422` → 1 request; 4 hangs with an 8 s budget → gave up at 8.0 s;
`Retry-After: 60` → gave up at once. Without the `try` and timeout it threw on the first reset.

```python
# BAD — tenacity's default stop is never; backoff's max_tries and max_time default to None
@retry
def call_partner(payload): ...

# GOOD — the HTTP client's own exception classes: requests' ConnectionError and Timeout do not
# subclass the builtin ConnectionError/TimeoutError, and neither do httpx's
@retry(stop=stop_after_attempt(4), wait=wait_random_exponential(max=10),
       retry=retry_if_exception_type((requests.ConnectionError, requests.Timeout)))  # httpx: httpx.TransportError
def call_partner(payload): ...
```

*Verified* (tenacity 9.2.1, requests 2.34.2, httpx 0.28.1, backoff 2.2.1): with the builtin classes
a refused connection and a read timeout were tried once; with the client classes, up to the stop
limit. Retry at one layer only (the Builders' Library: *"retry at a single point in the stack"*),
and cap the retry rate with a budget or token bucket.

**Circuit breakers are shared state an attacker can trip.** A breaker that opens on any upstream
error lets one user's payload (one that makes the upstream `500`) cut the feature off for every
tenant. Count only upstream-health failures (timeouts, connection errors, `5xx` on inputs that
normally pass), never `4xx`; key breakers per upstream and, where one tenant can trip one, per
tenant (a bulkhead); make sure it half-opens. A breaker that never closes is the attacker's outage.

**Poison messages.** A message that always fails loops until something stops it, holds a worker,
and on an ordered queue or partition blocks everything behind it: one malformed payload owns the
queue's throughput. Give every consumer an attempt limit and an alerting dead-letter queue (SQS
`maxReceiveCount` *"is the number of times a consumer can receive a message from a source queue
before it is moved to a dead-letter queue"*). A visibility timeout shorter than the handler's run
time hands the message to a second consumer mid-run (*"the message becomes visible again in the
queue and can be retrieved by another consumer"*). Catch-all-and-re-enqueue with no attempt counter
is a hand-built infinite loop.

Detection:

```bash
# unbounded loops: read each body for a retry with no exit
src "${CODE[@]}" | xargs -0 -r perl -ne 'print "$ARGV:$.: $_" if /while\s*\(\s*true\s*\)|for\s*\(\s*;\s*;\s*\)|while True:|^\s*for\s*\{|\bloop do\b/; close ARGV if eof'
# tenacity @retry with no stop=, backoff decorators with no max_tries/max_time (multi-line included)
src -name '*.py' | xargs -0 -r perl -0777ne 'while (/^[ \t]*\@(?:tenacity\.)?retry\b(\((?:[^()]++|(?1))*\))?|^[ \t]*\@(?:backoff\.)?on_(?:exception|predicate)\s*(\((?:[^()]++|(?2))*\))|\b(?:Async)?Retrying\s*(\((?:[^()]++|(?3))*\))/mg) { $m=$&; $m =~ s/\s+/ /g; print "$ARGV: $m\n" if ($m =~ /\bon_(?:exception|predicate)/ ? $m !~ /\bmax_(?:tries|time)\s*=/ : $m !~ /\bstop\s*=/) }'
# retry limits set to infinity, None or absurd values
src "${CODE[@]}" | xargs -0 -r perl -ne 'print "$ARGV:$.: $_" if /(?:retries|max_?retries|max_?attempts|attempts|retry_?limit|max_?tries)\s*[:=]\s*(?:Infinity|-1|Number\.MAX|float\(.inf.\)|None\b|[0-9]{3,})/i; close ARGV if eof'
# then, for each consumer (new Worker(, boss.work(, ReceiveMessage, @app.task): is there an attempt
# cap and a dead-letter destination (RedrivePolicy / maxReceiveCount / attempts / deadLetter)?
```

Not covered: `p-retry`, `axios-retry`, Polly, Spring Retry and hand-written Go/Java loops beyond the
infinite-loop and limit patterns; read those configs by hand.

Fails if: a retry has no attempt cap or no jitter; non-idempotent calls are retried without an
idempotency key; 4xx responses are retried; several layers each retry the same call; a consumer
has no attempt limit and no dead-letter destination; or a shared circuit breaker opens on errors
one user's input can cause.

## 5. Queues, Workers and the Outbox

**Dual writes lose or invent events.** Writing to the database and publishing to a broker are two
systems with no shared transaction. *Verified*: commit-then-publish with the broker down left order
1 `paid` with no event; publish-then-commit published `order.paid` for order 2, whose transaction then
rolled back. The security cost is concrete: a lost `subscription.cancelled` or `user.banned` keeps
access alive; a phantom `order.paid` ships goods nobody paid for.

**Outbox.** Write the event row in the same transaction as the state change; a relay publishes it
later. *Verified*: a rolled-back transaction removed both the order and its outbox row; a committed
one kept both. The relay is at-least-once (it can publish and crash before marking the row sent),
so consumers must still be idempotent.

**The relay must not poll by a high-water mark**: ids are assigned at insert, but commits land out
of order. *Verified*: A inserted outbox id 1 and stayed open, B inserted id 2 and committed; a relay
reading `WHERE id > $last` published 2, moved its mark to 2, and never published 1 after A committed.
Select unsent rows (`WHERE published_at IS NULL ... FOR UPDATE SKIP LOCKED`; it returned id 1). Nor
is order guaranteed: relay per aggregate or partition key if it matters, and have consumers ignore
an event older than the state they hold.

```ts
// GOOD — state change and event commit or roll back together
await db.transaction(async (tx) => {
  await tx.update(orders).set({ status: 'paid' }).where(eq(orders.id, orderId));
  await tx.insert(outbox).values({ topic: 'order.paid', payload: { orderId } });
});
```

**At-least-once means duplicates, not "rarely duplicates".** SQS standard queues *"ensure
at-least-once message delivery, but ... more than one copy of a message might be delivered"*.
*Verified*: a consumer that does `credits = credits + 100` on each delivery ended at 300 after the
same message arrived three times; with an `inbox (message_id PRIMARY KEY)` row inserted `ON CONFLICT
DO NOTHING` in the same transaction as the credit, it ended at 100 (`applied`, `duplicate ignored`,
`duplicate ignored`).

**Claiming jobs from a table.** *Verified* with 4 workers and 40 pending jobs: `SELECT id ... WHERE
status = 'pending' LIMIT 1` followed by `UPDATE ... SET status = 'running'` executed jobs **65 times
(25 duplicates)**; claiming with one statement executed each job exactly once:

```sql
UPDATE jobs SET status = 'running', claimed_at = now()
 WHERE id = (SELECT id FROM jobs WHERE status = 'pending' ORDER BY id
             FOR UPDATE SKIP LOCKED LIMIT 1)
RETURNING id;
```

`SKIP LOCKED` is *"not suitable for general purpose work, but can be used to avoid lock contention
with multiple consumers accessing a queue-like table"* (PostgreSQL, SELECT). Add a lease
(`claimed_at` + expiry) so a crashed worker's job is re-claimable (`multi-tenant-isolation` §4).

**Payloads are not authorization.** A job trusting `tenantId`, `userId`, `role` or a recipient from
its payload is `secaudit:multi-tenant-isolation` §4; apply it to every worker the greps below find.

Detection:

```bash
# a DB write and a broker publish/enqueue (BullMQ, pg-boss, Inngest, SQS/SNS v3, Celery) in one file, no outbox
src "${CODE[@]}" | xargs -0 -r perl -0777ne 'print "$ARGV\n" if /\.(?:publish|produce|enqueue|sendMessage|send_message|apply_async|delay)\s*\(|\b(?:inngest|boss)\.send\(|\w*[Qq]ueue\.add\(|\.send\(\s*new\s+(?:SendMessage|Publish|PutEvents)\w*Command/ && /\.(?:insert|update|create|save|upsert)\s*\(|\b(?:INSERT\s+INTO|UPDATE\s+\w+\s+SET)\b/i && !/outbox/i'
# jobs claimed by selecting pending rows without FOR UPDATE SKIP LOCKED (SQL literal or placeholder, Prisma find*)
src "${CODE[@]}" -o -name '*.sql' | xargs -0 -r perl -0777ne 'while (/SELECT\b[^;\x60]{0,300}?(?:status\s*=\s*[\x27"]?(?:pending|queued|new|ready)\b|FROM\s+\w*(?:job|queue|task|outbox)\w*\b[^;\x60]{0,200}?status\s*=\s*(?:\$\d|\?|%s|:\w))[^;\x60]{0,200}|\.find(?:First|Many)\w*\(\s*\{\s*where:\s*\{[^}]*status:\s*[\x27"](?:pending|queued|new|ready)[\x27"][^)]*\)/gi) { $m=$&; next if $m =~ /SKIP LOCKED|FOR UPDATE/i; $m =~ s/\s+/ /g; print "$ARGV: $m\n" }'
```

Not covered: dual writes through Kafka (`producer.send`, `KafkaTemplate`), RabbitMQ `basic_publish`,
NATS `Publish`, Sidekiq `perform_async` or ActiveJob; job claims through Sequelize `findOne`, Django
`.filter(status=...).first()` or ActiveRecord `where(status:).first`.

Fails if: a state change and its event are written to two systems without an outbox (or an
equivalent transactional handoff); the relay polls by a high-water mark; a consumer applies a
non-idempotent effect with no dedupe row committed alongside it; or jobs are claimed with a
separate `SELECT` then `UPDATE`.

## 6. Cache Stampede and Attacker-Chosen Cache Keys

**Threat.** A cache in front of an expensive computation (a report, an export, an LLM call, a
search) is a cost multiplier the attacker can switch off. Two ways:

- **Attacker-chosen keys.** A key from the raw URL or query string (`dash:${req.url}`) gives every
  request a fresh key (`?x=1`, `?x=2`, ...): each misses, recomputes, and evicts real entries.
- **Concurrent misses.** When a hot key expires or the cache is cold, every concurrent request
  recomputes.

```ts
// BAD — key from the raw request, no coordination on a miss
const key = `dash:${req.url}`; const hit = await redis.get(key); if (hit) return hit;
await redis.set(key, await buildExpensiveReport(), 'EX', 60);

// GOOD (ioredis) — key from validated params plus the tenant (multi-tenant-isolation §3); one
// recompute per key; everyone else gets stale data or a retry-later
const RELEASE = `if redis.call('get', KEYS[1]) == ARGV[1] then return redis.call('del', KEYS[1]) end return 0`;
const key = `dash:${orgId}:${range}`;              // range validated against an allowlist
const hit = await redis.get(key);
if (hit) return hit;
const token = crypto.randomUUID();
if (await redis.set(`lock:${key}`, token, 'PX', 10_000, 'NX') !== 'OK') return staleOrRetryLater(key);
try {
  const again = await redis.get(key);              // filled by the previous holder while we waited?
  if (again) return again;
  const report = await buildExpensiveReport();
  await redis.set(key, report, 'EX', 60);
  return report;
} finally {
  await redis.eval(RELEASE, 1, `lock:${key}`, token);  // delete only our own lock
}
// Upstash (@upstash/redis) takes options instead: redis.set(k, v, { nx: true, px: 10_000 }), { ex: 60 }
```

*Verified* (ioredis 5.11.1, Redis 7.4): 50 concurrent cold misses built 50 times with BAD, once
with GOOD (49 retry-later, no lock left behind); a holder whose lock expired mid-build did not
delete the next holder's lock. Redis `SET ... NX` *"Only set[s] the key if it does not already
exist"*; the Redis docs call it a simple lock, recommend a random token checked on release, and
point to Redlock for stronger guarantees. The endpoint still needs a per-user limit
(`secaudit:rate-limiting`).

Detection:

```bash
# get-then-set on a shared cache with no lock / single-flight anywhere in the file
src "${CODE[@]}" | xargs -0 -r perl -0777ne 'print "$ARGV\n" if /\b(?:redis|cache|kv|memcached?)\w*\.get\(/i && /\b(?:redis|cache|kv|memcached?)\w*\.set(?:ex)?\(/i && !/\bNX\b|nx:\s*true|nx\s*=\s*True|setnx|\block\b|lock\(|singleflight|single_flight|dogpile|Mutex|coalesc/i'
# cache keys built from the raw request (URL, query string, META["QUERY_STRING"], full path)
src "${CODE[@]}" | xargs -0 -r perl -ne 'print "$ARGV:$.: $_" if /(?:key|cacheKey|cache_key)\s*=.*(?:req\.(?:url|originalUrl|query)|request\.(?:url|args|GET|full_path)|searchParams|query_?string|get_full_path\(|JSON\.stringify\((?:req|body|params))/i; close ARGV if eof'
```

Not covered: cache clients with other names (`r`, `rdb`, Go `rdb.Get`) and caches configured as
framework decorators.

Fails if: an expensive computation's cache key includes unvalidated request input; or a hot key's
miss path has no single-flight, lock or stale-while-revalidate and no rate limit on the endpoint.

## 7. Read Replicas: Stale Authorization and Stale Balances

**Threat.** Replicas lag. *"The data on the standby takes some time to arrive from the primary
server so there will be a measurable delay ... data on the standby is eventually consistent with the
primary"* (PostgreSQL, Hot Standby). An authorization, revocation, balance or limit check routed to
a replica sees the past.

*Verified* with a streaming replica (lag made deterministic with `recovery_min_apply_delay = 4s`):
after `DELETE FROM grants WHERE user_id = 42 AND perm = 'admin'` committed on the primary, the
replica kept answering `is_admin = true` for about 4 seconds. On the replica, `SELECT ... FOR UPDATE`
and `UPDATE` failed with `25006` (*"cannot execute SELECT FOR UPDATE in a read-only transaction"*),
and `SET TRANSACTION ISOLATION LEVEL SERIALIZABLE` failed with `0A000` (*"cannot use serializable
mode in a hot standby"*). None of the §1 or §2 fixes can run on a replica, so a check-then-act whose
read goes there cannot be fixed there.

So a revoked admin, removed member, cancelled subscription or banned user passes checks for the
length of the lag (attackers time requests right after revocation); a balance read from the replica
and written on the primary is §1's double spend with a lag-sized window; and a create followed by a
replica read that 404s gets retried into a duplicate unless §3 applies.

Routing is often implicit. Drizzle's `withReplicas(primary, [replicas])` sends `select` queries to
a replica and writes to the primary; `db.$primary.select()` forces the primary (Drizzle docs). Django
routes reads through a router's `db_for_read`, and `QuerySet.using(alias)` picks a database
explicitly, taking priority over the router (Django docs, "Multiple databases").

Fix: authorization, revocation, balance, quota and read-after-write lookups go to the primary
(`db.$primary`, `.using('default')`, a separate primary client). If reads must use a synchronous
standby, `synchronous_commit = remote_apply` makes a commit wait until the standby has applied it
*"so that it has become visible to queries on the standby(s)"* (PostgreSQL docs); it applies only to
standbys listed in `synchronous_standby_names`, not to asynchronous replicas.

Detection:

```bash
# replica routing in use (any case: DATABASE_URL_REPLICA, REPLICA_URL, READ_DATABASE_URL, readerPool ...):
# list it, then check every authz / balance / quota read that goes through it
src "${CODE[@]}" | xargs -0 -r perl -ne 'print "$ARGV:$.: $_" if /withReplicas|readReplicas|\w*replica\w*(?:url|uri|dsn|host|pool|client|db)\b|(?:url|dsn)_?(?:replica|read|ro)\b|\b(?:read|ro|reader)_(?:database|db)_(?:url|uri|dsn|host)|db_for_read|\breading:\s*:\w+|using\(\s*[\x27"](?:replica|read|ro|reader)\w*[\x27"]\s*\)|reader(?:Endpoint|Pool|Db)\b/i; close ARGV if eof'
```

Not covered: read routing set outside the code (proxy or PgBouncer read endpoints in deploy config,
ORM config files in YAML).

Fails if: a permission, membership, revocation, subscription, balance or quota check reads through
a replica-routed client; or a create is followed by a replica read whose miss triggers a retry.

## 8. Shutdown Mid-Write: Half-Applied Multi-Step Changes

**Threat.** Deploys, autoscaling and crashes stop processes between statements. Kubernetes sends
`SIGTERM`, waits the grace period (*"The default terminationGracePeriodSeconds setting is 30
seconds"*), then *"The container runtime sends SIGKILL to any processes still running"*. A multi-step
change written as separate autocommit statements is left half-done, and an attacker who can make a
request slow (large input, a slow upstream) widens the window.

*Verified*: a transfer written as two autocommit statements, killed with `SIGKILL` after the debit,
left balances `(50, 100)`: 50 gone. The same two statements in one transaction, killed at the same
point, left `(100, 100)`: PostgreSQL rolled back the uncommitted transaction.

```ts
// BAD — a kill between these two lines destroys money
await db.query('UPDATE accounts SET balance = balance - $1 WHERE id = $2', [n, from]);
await db.query('UPDATE accounts SET balance = balance + $1 WHERE id = $2', [n, to]);

// GOOD — one transaction (Drizzle: pass tx everywhere, see data-access)
await db.transaction(async (tx) => { /* debit and credit via tx */ });
```

An external call cannot join a transaction: record the intent first (a `pending` row with your
idempotency key), call the provider with that key (§3), mark it done; a reconciler finishes or
reverses old `pending` rows. Work started after the response (fire-and-forget promises,
`waitUntil`, `asyncio.create_task`, `BackgroundTasks`) is lost on shutdown; if it is half of a state
change, put it in the transaction or an outbox (§5). Graceful shutdown narrows the window but
`SIGKILL`, OOM kills and crashes do not wait for a drain.

Detection:

```bash
# functions, arrow handlers, methods and Python defs with two or more writes and no transaction.
# A lead generator: read each hit (a DB write plus a provider call is expected; check it is keyed
# and recorded first). Destructured parameters are handled; convex/ is skipped (mutations are atomic).
src -name '*.ts' -o -name '*.tsx' -o -name '*.mts' -o -name '*.js' -o -name '*.jsx' -o -name '*.mjs' -o -name '*.cjs' -o -name '*.py' | xargs -0 -r perl -0777ne 'next if $ARGV =~ m{/convex/}; $W=qr/(?<!FOR )\b(?:UPDATE\s+\w+\s+SET|INSERT\s+INTO|DELETE\s+FROM)\b|\.(?:update|updateMany|updateOne|insert|insertMany|insertOne|delete|deleteMany|deleteOne|destroy|create|createMany|upsert|save|bulk_create|increment|decrement)\(/i; while (/(?:\bfunction\s*\*?\s*(\w+)\s*|\b(?:const|let|var)\s+(\w+)\s*(?::[^=\n]+)?=\s*(?:async\s+)?(?:function\b[^(]*)?|^[ \t]*(?:(?:public|private|protected|static|async)\s+)*(?!(?:if|for|while|switch|catch|return)\b)(\w+)\s*)(\((?:[^()]++|(?4))*\))\s*(?::[^{=;]+?)?\s*(?:=>\s*)?(\{(?:[^{}]++|(?5))*\})/mg) { ($n,$b)=($1||$2||$3,$5); @w=($b =~ /$W/g); print "$ARGV: $n() has ".@w." writes, no transaction\n" if @w>=2 && $b !~ /transaction|\bBEGIN\b|atomic/i } while (/^([ \t]*)(?:async\s+)?def\s+(\w+)\s*\([^)]*\)[^:\n]*:\s*\n((?:\1[ \t]+\S[^\n]*\n|[ \t]*\n)+)/mg) { ($n,$b)=($2,$3); @w=($b =~ /$W/g); print "$ARGV: $n() has ".@w." writes, no transaction\n" if @w>=2 && $b !~ /transaction|\bBEGIN\b|atomic|\.begin\(/i }'
# where shutdown is handled at all: workers should close/drain, not exit mid-job
src "${CODE[@]}" | xargs -0 -r perl -ne 'print "$ARGV:$.: $_" if /SIGTERM|SIGINT|worker\.close\(|server\.close\(|on_shutdown|lifespan/; close ARGV if eof'
```

Not covered: Ruby, Go, Java and PHP functions, and writes spread across helpers the handler calls.

Fails if: a change that must be all-or-nothing (debit and credit, order and stock, membership and
seat count) is written as separate autocommit statements; or an external side effect is performed
before any durable record of the intent exists.

## Audit Checklist

- [ ] §1 Read-check-writes on value use a conditional `UPDATE` + row count, `FOR UPDATE`, or a unique constraint.
- [ ] §1 SQLite read-then-write uses `BEGIN IMMEDIATE` / Django `transaction_mode: IMMEDIATE` or one conditional `UPDATE`.
- [ ] §2 Multi-row rules have a constraint, a parent-row lock, or SERIALIZABLE with a bounded whole-unit retry.
- [ ] §2 Optimistic-lock updates treat zero affected rows as a conflict.
- [ ] §3 Keys claimed by insert first, fingerprinted, per user, released or stored on failure, leased, expiring.
- [ ] §4 Retries bounded, jittered, one layer, retryable errors only; consumers capped with a dead-letter queue.
- [ ] §5 Outbox relayed by unsent flag; consumers dedupe in the effect's transaction; `SKIP LOCKED` claims.
- [ ] §6 Expensive cached paths: validated keys, single-flight, a rate limit.
- [ ] §7 Authorization, revocation, balance and read-after-write lookups hit the primary.
- [ ] §8 All-or-nothing changes in one transaction; external calls recorded before they are made.

Cross-references are in the Scope note at the top; `secaudit:dynamic-verification` gates any live
probe.

## Sources

- https://www.postgresql.org/docs/current/transaction-iso.html -- Read Committed is the default; SELECT sees data committed before the query began; UPDATE re-evaluates WHERE on the updated row version; Repeatable Read "could not serialize access due to concurrent update"; Serializable failures always SQLSTATE 40001; retry the whole transaction
- https://www.postgresql.org/docs/current/explicit-locking.html -- FOR UPDATE blocks UPDATE/DELETE/SELECT FOR UPDATE until the transaction ends; deadlock detection aborts one transaction; acquire locks in a consistent order
- https://www.postgresql.org/docs/current/applevel-consistency.html -- business rules are very difficult to enforce under Read Committed; Serializable or explicit locks
- https://www.postgresql.org/docs/current/errcodes-appendix.html -- 40001 serialization_failure, 40P01 deadlock_detected, 23505 unique_violation, 25006 read_only_sql_transaction; test the code, not the message
- https://www.postgresql.org/docs/current/sql-select.html -- NOWAIT and SKIP LOCKED; SKIP LOCKED suited to queue-like tables, not general-purpose work
- https://www.postgresql.org/docs/current/sql-insert.html -- ON CONFLICT DO NOTHING; RETURNING returns only inserted or updated rows
- https://www.postgresql.org/docs/current/hot-standby.html -- standby data is eventually consistent; standby connections are read-only; SELECT FOR UPDATE errors; Serializable unavailable on hot standby
- https://www.postgresql.org/docs/current/runtime-config-wal.html -- synchronous_commit remote_apply waits until the commit is visible to queries on synchronous standbys
- https://www.sqlite.org/isolation.html -- serializable by serializing writes; one writer at a time; WAL snapshot isolation; SQLITE_BUSY_SNAPSHOT on upgrade; BEGIN IMMEDIATE
- https://www.sqlite.org/lang_transaction.html -- DEFERRED is the default; a read transaction's upgrade fails with SQLITE_BUSY when another connection has modified the database; IMMEDIATE
- https://docs.python.org/3/library/sqlite3.html -- legacy transaction control opens transactions implicitly only before INSERT/UPDATE/DELETE/REPLACE; autocommit attribute (3.12+)
- https://docs.djangoproject.com/en/6.1/ref/models/querysets/ -- select_for_update locks until end of transaction; TransactionManagementError in autocommit; no effect on SQLite
- https://docs.djangoproject.com/en/6.1/ref/databases/ -- SQLite transaction_mode DEFERRED (default) / IMMEDIATE / EXCLUSIVE; "database is locked"
- https://docs.djangoproject.com/en/6.1/topics/db/multi-db/ -- routers' db_for_read; QuerySet.using(alias) selects a database and takes priority over the router
- https://orm.drizzle.team/docs/read-replicas -- withReplicas routes selects to replicas and writes to the primary; $primary forces the primary
- https://www.prisma.io/docs/orm/v7/prisma-client/queries/transactions -- Prisma 7: $transaction isolationLevel; P2034 on write conflict or deadlock, retry it; decrement-then-check interactive transaction; updateMany runs as a transaction
- https://www.prisma.io/docs/orm/fundamentals/transactions -- Prisma 8: db.transaction has no isolationLevel option; errors carry sqlState 40001/40P01; no automatic retry
- https://dev.mysql.com/doc/refman/8.4/en/innodb-transaction-isolation-levels.html -- InnoDB default is REPEATABLE READ; consistent reads use the snapshot from the first read
- https://dev.mysql.com/doc/refman/8.4/en/innodb-locking-reads.html -- SELECT ... FOR SHARE / FOR UPDATE locking reads
- https://docs.convex.dev/functions/mutation-functions -- mutations run transactionally; consistent reads; writes committed together
- https://docs.convex.dev/database/advanced/occ -- optimistic concurrency control re-runs conflicting mutations; true serializability
- https://firebase.google.com/docs/firestore/manage-data/transactions -- a concurrent edit re-runs the whole transaction function; reads before writes; no side effects in the function
- https://www.mongodb.com/docs/manual/core/write-operations-atomicity/ -- writes are atomic on the single-document level; put the expected value in the update filter
- https://github.com/redis/ioredis -- ioredis positional SET options (redis.set(key, value, "EX", 10)) and eval/defineCommand
- https://upstash.com/docs/redis/sdks/ts/commands/string/set -- @upstash/redis set options object: nx, px, ex
- https://github.com/litl/backoff/blob/master/backoff/_decorator.py -- on_exception / on_predicate: max_tries and max_time default to None (no limit)
- https://tenacity.readthedocs.io/en/latest/ -- stop, wait and retry_if_exception_type; the default is to retry forever
- https://requests.readthedocs.io/en/latest/api/#exceptions -- requests.ConnectionError and requests.Timeout (not the builtin classes)
- https://datatracker.ietf.org/doc/draft-ietf-httpapi-idempotency-key-header/ -- Idempotency-Key header Internet-Draft (-08, not an RFC): 400 missing, 422 key reused with a different payload, 409 still processing; expiry policy; fingerprints
- https://docs.stripe.com/api/idempotent_requests -- saved first response per key; parameters compared and mismatches error; v1 keys pruned after at least 24 hours; concurrent conflicts not saved
- https://builder.aws.com/content/3EumjoZascWd1oZiEgL8ORlv3qE/timeouts-retries-and-backoff-with-jitter -- AWS Builders' Library: 243x amplification from per-layer retries, retry at a single point, jitter, token-bucket retry limits, side-effecting APIs need idempotency (aws.amazon.com/builders-library URL redirects here)
- https://docs.aws.amazon.com/AWSSimpleQueueService/latest/SQSDeveloperGuide/sqs-dead-letter-queues.html -- dead-letter queues and maxReceiveCount
- https://docs.aws.amazon.com/AWSSimpleQueueService/latest/SQSDeveloperGuide/standard-queues.html -- at-least-once delivery; more than one copy of a message might be delivered
- https://docs.aws.amazon.com/AWSSimpleQueueService/latest/SQSDeveloperGuide/sqs-visibility-timeout.html -- an undeleted message becomes visible again after the visibility timeout; no guarantee against duplicate delivery
- https://redis.io/docs/latest/commands/set/ -- SET NX / PX; SET NX EX as a simple lock with a random token; Redlock for stronger guarantees
- https://kubernetes.io/docs/concepts/workloads/pods/pod-lifecycle/ -- SIGTERM, 30-second default grace period, then SIGKILL
- https://cwe.mitre.org/data/definitions/362.html -- CWE-362 race condition
- https://cwe.mitre.org/data/definitions/367.html -- CWE-367 time-of-check time-of-use
- https://top10.owasp.org/2025/A06_2025-Insecure_Design/ -- OWASP Top 10 2025 A06 Insecure Design
