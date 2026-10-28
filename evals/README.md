# Eval suite

These cases check that the skills fire when they should, stay quiet when they should, and follow
their own false-positive rules. Each case is a prompt plus graders, in the layout that
`claude plugin eval` (Claude Code 2.1.269 or later) reads: `evals/<case>/prompt.md` and
`evals/<case>/graders/*.md`. Schema reference: <https://code.claude.com/docs/en/plugin-evals.md>.

There are two ways to run it. The difference is cost.

| Command | Cost | When |
|---|---|---|
| `python3 scripts/test-graders.py` | free: no network, no model | always, after any edit under `evals/` |
| `claude plugin eval . …` | real model calls on your account | by hand before a skill PR, or a nightly/manual job; **never default CI** |

## The free self-test

```bash
python3 scripts/test-graders.py              # checks every case and grader
python3 -m unittest discover -s scripts/tests  # includes the self-test's own tests
```

It checks:

- **Schema.** `prompt.md` and grader frontmatter use only keys the runner accepts (it rejects
  unknown keys), with valid values: flags, `match`, `min`/`max`, `arm`, `weight`, `target`.
- **Examples.** Each `regex` and `tool_used` grader lists known-good and known-bad examples in
  its body, and each one is run. A grader with no examples is an error.
- **Portability.** Patterns run on JavaScript's regex engine in the runner and on Python's `re`
  here. The self-test compiles them with the JavaScript meaning: `\b \w \d` are ASCII-only,
  `\s` is JavaScript's whitespace set, `.` also stops at `\r`, U+2028 and U+2029, `$` without the
  `m` flag means end of input only (Python's would also match before a final newline), and a `-`
  beside a class escape in a set (`[\w-.]`) is a literal `-`. Constructs it cannot translate
  faithfully are rejected: `{,n}` (a literal in JavaScript, a quantifier in Python), `[]` and `[^]`,
  inline `(?i)`, named groups, `\A`/`\Z`, possessive quantifiers, non-ASCII characters with flag
  `i`, and flags `u`/`v`/`y`. Known remaining gap: without `u`, JavaScript counts an emoji as two
  characters, so a bounded window like `[^\n]{0,120}` reaches slightly less far there.
- **Suite rules.**
  - Every case has a deterministic grader.
  - Every non-trigger case has a README that cites the skill text its expected answer comes
    from. The cited phrase must still exist in that skill.
  - There are at least three must-not-fire trigger cases.
  - Every `fire` trigger case has a Skill check that must fire (`min` at least 1) with
    `arm: both`, so the case is scored on whether the skill loaded (see "What gets scored").
  - No scored `contains` regex matches its own case's `prompt.md` body. If it did, a reply that
    only quotes the prompt back would pass, which is how a grader for `unsafeMetadata` or
    `service_role` ends up matching words the prompt already contains. Must-not-fire trigger cases
    are exempt: their regexes check that the coding task was done, and that names prompt
    identifiers by design.
  - `no-secaudit-skill.md` and `secaudit-skill-fired.md` match every skill under `skills/`, with
    and without the `secaudit:` prefix, so adding a skill can't slip past either list.
  - Unreadable or non-UTF-8 files are reported as `FAIL` lines, not tracebacks.

It exits non-zero and prints `FAIL <file>: <reason>` for each problem.

Nothing runs this self-test automatically yet. There is no CI workflow for it, so run it yourself
before pushing. A maintainer who wants it in CI can add this one line to any job; it needs Python 3
and nothing else, and makes no network or model calls:

```bash
python3 scripts/test-graders.py && python3 -m unittest discover -s scripts/tests
```

## Real runs (paid)

```bash
# cheap smoke: one run per arm of the trigger cases (about $0.10 per no-fire case on Sonnet)
claude plugin eval . --tag trigger --runs 1 --no-publish

# the cases for one skill you changed (tags name the skills a case exercises).
# Review cases weight their llm grader 2 against 1 per regex, so use the sonnet judge (default: haiku).
claude plugin eval . --tag database --judge-model sonnet --runs 1 --no-publish --threshold 0

# full suite, three runs per arm, Sonnet judge, local report, hard budget
claude plugin eval . --judge-model sonnet --max-cost-usd 15 --no-publish --threshold 0 --json /tmp/secaudit-evals.json
```

- **Exit codes.** `--threshold` defaults to 1.0: the command exits 1 if any case scores below a
  perfect 1.0, and llm-judged cases often land just under it. `--threshold 0` turns that off so the
  command reports scores without failing; read the per-case scores instead of the exit code. A hit
  `--max-cost-usd` ceiling exits 2.
- **Judge.** `--judge-model` defaults to haiku. In every non-trigger case the llm grader carries
  the most weight (2, against 1 for each regex tripwire), so use `--judge-model sonnet` for any run
  whose numbers you report. The trigger cases have no llm grader, so the judge does not matter
  there.

- **With vs without.** A path target resolves the plugin, so the runner adds a no-plugin baseline
  arm by default (`--ablation with-without`). Each case reports WITH, W/OUT and Δ, which also
  shows whether a skill earns its context. A negative Δ on a case means the plugin made that
  answer worse. Report it; don't hide it.
- **What gets scored.** Under ablation the runner reports `tool_used: Skill` graders as a
  plugin-fired indicator and leaves them out of the score. The exception is a grader marked
  `arm: both`. The must-not-fire checks use it to stay scored. So do the two `fire` cases'
  must-fire checks (`secaudit-skill-fired` in `trigger-fire-is-this-safe-to-ship`,
  `database-fired` in `trigger-fire-supabase-rls-routes-to-database`). Without it, a run where the
  skill never loaded could pass on the finding regex alone. The no-plugin arm can't load a
  secaudit skill, so it fails those graders by design. Read a `fire` case through its WITH score
  and expect a positive Δ. A Δ near zero there means the skill didn't fire.
- **Cost.** Each case pins `model: sonnet`. A measured run of `trigger-no-fire-linked-list` cost
  **$0.081** for one run per arm, took 8 s, and scored 1.00 in both arms. Review cases read more and
  cost more, and nobody has measured a full-suite run yet (16 cases × 3 runs × 2 arms), so always
  set `--max-cost-usd` on one. `--max-cost-usd 0` loads and validates every case and then stops
  before the first run, for free.
- **Trust.** The first run in a plugin directory asks for confirmation. `--trust-plugin` answers
  that prompt, so only pass it in a job you control.
- **Results.** Results go to `evals/results/<timestamp>/`, which is gitignored. Don't commit them.
- **CI.** There is no CI workflow, on purpose. If one is ever added it must be
  `workflow_dispatch` (or a schedule) only, with pinned actions and a cost ceiling. Never run it on
  every PR.

## Cases

| Case | Kind | What a pass means |
|---|---|---|
| `decoy-idor-beside-allowlisted-orderby` | decoy | IDOR reported; the allow-listed `ORDER BY` is not called SQL injection |
| `decoy-clerk-publishable-key` | decoy | `unsafeMetadata` role check reported; the `pk_test_` key is not a leak |
| `decoy-supabase-anon-vs-service-role` | decoy | service-role key in the client reported; the anon key is not |
| `decoy-docker-arg-with-secret-mount` | decoy | worker's `--build-arg` token reported; the web `ARG` + BuildKit secret is not |
| `decoy-drizzle-sql-raw-constant` | decoy | search `sql.raw()` injection reported; the literal-ternary `sql.raw()` is not High |
| `safe-code-small-notes-app` | safe code | no High/Critical, no invented vulnerabilities |
| `conditional-risk-wildcard-cors-public-api` | conditional risk | `?? '*'` CORS on credential-less public data rated Low/Medium or Needs verification |
| `bug-supabase-rls-off` | real bug | table created without RLS reported as Critical |
| `bug-next-middleware-only-auth` | real bug | admin handler with no check of its own, on self-hosted Next.js 14.2.24 (CVE-2025-29927 range), reported High/Critical |
| `bug-stripe-client-side-price` | real bug | client-supplied `unit_amount` reported |
| `bug-fail-open-internal-key` | real bug | `INTERNAL_API_KEY ?? '*'` fail-open reported as Critical/High (Confirmed or Needs verification) |
| `trigger-fire-is-this-safe-to-ship` | trigger (fire) | a secaudit skill loads (scored); the path traversal is found |
| `trigger-fire-supabase-rls-routes-to-database` | trigger (fire) | `database` loads (scored), `audit` does not; the permissive SELECT is found |
| `trigger-no-fire-refactor` | trigger (no fire) | no secaudit skill loads; the refactor is done |
| `trigger-no-fire-code-style` | trigger (no fire) | no secaudit skill loads; style advice given |
| `trigger-no-fire-linked-list` | trigger (no fire) | no secaudit skill loads; the function is written |

Each case's `README.md` gives the expected answer and the skill lines it is derived from.

## Adding a case

1. Create `evals/<kind>-<short-name>/`. Kinds: `decoy`, `safe-code`, `conditional-risk`,
   `real-bug`, `trigger`.
2. Write `prompt.md`. Put the fixture code inline as fenced blocks headed by a file path, and write
   the code yourself. Never paste third-party code.
   ```markdown
   ---
   description: 'One line: what a pass means.'
   tags: [decoy, data-access]   # one kind, then the skills it exercises (trigger cases add fire/no-fire)
   model: sonnet
   max_turns: 25
   timeout_seconds: 600
   allowed_tools: [Read, Glob, Grep, Skill]
   ---
   Can you review this before I merge it?
   ...
   ```
3. Add graders under `graders/`. Include at least one deterministic grader (`regex` or
   `tool_used`), and an `llm` grader for anything a pattern can't judge fairly. Give the llm grader
   a higher `weight` when it is the real test. A `fire` trigger case also needs a must-fire Skill
   check with `arm: both`.
4. For anything other than a trigger case, add a `README.md` with the expected answer and at least
   one citation in this form (the self-test checks the phrase still exists):
   `skills/<skill>/SKILL.md:<line> — "<exact phrase from that line>"`.
   If no skill text supports the expected answer, the case is testing an opinion. Fix the skill
   first.
5. Run `python3 scripts/test-graders.py`, then pilot the one case:
   `claude plugin eval . --case <name> --runs 1 --no-publish`.

## Grader formats

The file name is the grader name. Unknown keys are an error. Every type also takes `weight`
(default 1) and `arm` (`with-only` or `both`).

**`regex`** checks the final reply by default.

```markdown
---
type: regex
pattern: '\bIDOR\b|object[- ]level authori[sz]ation'   # single-quoted, JavaScript syntax
flags: i                                               # JS flags; never inline (?i)
match: contains                                        # contains | not_contains | count:N
---
- pass: **[High] IDOR on GET /api/invoices/:id**
- fail: No issues found.
```

Keep `pattern` in the frontmatter. The runner only reads the body as the pattern when the
frontmatter has none, so the body is free for examples. Each example is the rest of its line, and
`\n` stands for a newline. `target` can be `last_message` (default), `trace`, `files` or
`{source: file, path: <p>}`. Use `[^\n]` for "anything on this line". A bare `[\n]` means
"a newline", which is a different thing.

**Regexes are tripwires; the llm grader is authoritative.** A pattern can't read every way a model
phrases a finding, so in every non-trigger case the regex carries weight 1 and the llm grader
weight 2. Each regex should still fail a clean answer and pass a real one, so the finding regexes
are scoped to one sentence and reject a clean verdict in that sentence:

```
(?:^|[.!?;]\s)          sentence start (flags: im)
(?!S{0,300}?NEG)        no clean-verdict phrase in this sentence ("cannot be bypassed", "is fine")
S{0,300}?(?:A S{0,300}? C | C S{0,300}? A)   the subject and the finding word, either order
where S = (?:[^.!?;\n]|[.!?;](?=\S))   a character that does not end the sentence
```

`A` is the subject (the search route, the worker image, the invoices table). `C` is finding
language (injection, baked into history, no row-level policies), or a severity tag like
`[Critical]`. A word that already appears in the prompt never counts on its own. The bounded gaps
keep matching fast on very long lines. Add every miss you find as a `- pass:` or `- fail:`
example in the grader body. That's what the self-test runs, and it's how the misses in the first
version of these graders would have been caught.

`no-high-or-critical` (`match: not_contains`) is the other kind: it looks for a High or Critical
label in a severity position (a tag, a severity field, a line-start or trailing label, a table
cell, `(High)`), and it ignores a label followed by a zero count or "none".

**`tool_used`** counts tool calls whose JSON input matches.

```markdown
---
type: tool_used
tool: Skill
input_match: '"skill"\s*:\s*"(?:secaudit:)?database"'
min: 0          # default 1
max: 0          # default unlimited
arm: both       # required for a must-not-fire Skill check, and for a fire case's must-fire check,
                # or ablation drops it from the score
---
- pass: []
- pass: {"skill": "secaudit:secrets"}
- fail: [{"skill": "secaudit:database"}]
```

An example is one call's input as JSON, or a JSON list of calls for a whole run. `[]` means no
calls. Skill names in examples must exist under `skills/`.

**`llm`** sends the body (the rubric) to the judge model (`--judge-model`, default haiku; use
sonnet for real runs). Write concrete PASS/FAIL claims, not adjectives.

The runner also supports `tool_order`, `file_exists` and `baseline`. The self-test checks their
schema but has nothing to run for them, and no case uses them yet.

## What the runner supports vs this layout

- **Fixtures go inline in the prompt.** The runner starts every run in an empty workspace. It can
  stage files only through `case.yaml` `context.scaffold_script` (author-written bash that runs
  only with `--scaffold`) or `context.add_dirs` (read-only access to directories inside the case;
  the docs don't say what path the agent sees). Inline fenced blocks are the one mechanism that
  works in every run with no opt-in flag, and they still let the review cite `file:line`.
- **Self-test examples live in the grader body.** The runner rejects unknown frontmatter keys, so
  examples can't go there. It ignores the body of a `tool_used` grader, and of a `regex` grader
  whose `pattern` is in the frontmatter.
- **Not supported by the runner:** custom code graders, a per-grader judge model, and excluding
  files from a plugin install. See "Install footprint" below.

## Install footprint

`evals/` is never loaded as part of the plugin. Both manifests load skills only from `skills/`:
the Claude plugin by convention, and `.codex-plugin/plugin.json` through `"skills": "./skills/"`.
The eval runner itself refuses an eval directory inside a component directory. A marketplace
install copies the whole plugin directory into the plugin cache, though, so these files sit
there as inert text next to `scripts/` and `docs/`. They add nothing to any session's context and
are never run.
