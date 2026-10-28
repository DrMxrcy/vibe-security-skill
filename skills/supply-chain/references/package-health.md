# Package health rubric

How `scripts/pkg-health.py` judges a dependency, where each threshold comes from, and how
to read what it prints. Use it when reviewing a dependency list, before adding a package an
assistant suggested, or when a `FLAGGED` line needs explaining.

A health signal is not a vulnerability. A package can be abandoned and safe, or busy and
compromised. These criteria estimate **how likely a dependency is to become a problem, and
how fast anyone would notice**. Pair them with an advisory scan (`scripts/monitor-deps.py`,
OSV, `npm audit`). Never use them instead of one.

## The tri-state rule

Every criterion ends in exactly one of three states:

| State | Meaning |
|---|---|
| `ASSESSED-CLEAN` | The value was measured and is inside the threshold. |
| `FLAGGED` (reason) | The value was measured and is outside the threshold. The reason names the threshold. `[high]` marks the strong signals, `[warn]` the weaker ones. |
| `UNASSESSABLE` (reason) | The value was **not** measured: an API failed or timed out, a field was missing, the response was malformed or did not describe the requested package and version, the package has no verified linked repository, the dependency was not installed from the public registry, or the run was `--offline`. |

**An absent measurement is never clean.** If an API fails, the result is `UNASSESSABLE`,
never `ASSESSED-CLEAN`. A field the registry did not return is `UNASSESSABLE` too. The
exception is a field whose absence is part of the registry's documented contract: npm
leaves out `deprecated` and the lifecycle `scripts` when they were never set. Absence is
also not evidence of risk, so `UNASSESSABLE` does not set the exit code. The script still
prints a loud count of every unmeasured criterion. In a report, list `UNASSESSABLE` items
as "not checked". Never fold them into "no issues found".

The same rule appears in Trail of Bits' supply-chain risk auditor: an absent measurement
is never a clean verdict, and unavailable data is never treated as evidence of risk. We
took the idea from there. The wording here is our own.

## Criteria and thresholds

The thresholds are **heuristics, not standards**. No standards body publishes a "safe
dependency count" or a "maximum age". The numbers marked *Snyk heuristic* come from Snyk's
published package-evaluation criteria (snyk/studio-recipes, Apache-2.0). We use the
numbers and attribute them, but we do not use Snyk's tooling or text. The other thresholds
come from the registry or project documentation cited on each row.

| Criterion | Measured from | `FLAGGED` when | Level | Source of the threshold |
|---|---|---|---|---|
| `exists` | npm registry version document / PyPI JSON | The installed version is not on the public registry (404) | high | A name that does not exist publicly is a slopsquat or dependency-confusion candidate (see the slopsquatting section of the supply-chain skill) |
| `last_release` | deps.dev: newest `publishedAt` across all versions | More than 2 years since any release (**abandoned**); 1 to 2 years (**stale**) | high / warn | *Snyk heuristic*: "1-2 years: Stale", "> 2 years: Abandoned" |
| `deprecated` | npm `deprecated` field; PyPI `yanked` or the `Development Status :: 7 - Inactive` classifier; deps.dev `isDeprecated` | The publisher deprecated the version or yanked the release, or marks the project inactive | high | `npm deprecate` documentation; PEP 592 (yanking); PyPI classifiers list |
| `maintainers` | npm `maintainers` (counted, never printed: it holds e-mail addresses); PyPI JSON `ownership` roles | Exactly one maintainer or owner, unless a PyPI organization owns it | warn | *Snyk heuristic*: maintainer count "2+ active" is a good sign, "single person" a warning sign. A single account is a single point of compromise. |
| `install_scripts` | npm `scripts.preinstall` / `install` / `postinstall`, or `gypfile` (an implicit `node-gyp rebuild`); PyPI: no wheel for the release | Code runs at install time | warn | npm lifecycle-scripts documentation. An sdist-only PyPI release runs its build backend (`setup.py`) when installed. |
| `provenance` | deps.dev `attestations` / `slsaProvenances`; npm `dist.attestations` | No provenance attestation is published for the version | warn | npm provenance and PyPI attestations documentation. Most packages do not publish provenance yet, so this flag is informational. |
| `direct_deps` | deps.dev resolved graph (`DIRECT` nodes); if the graph is unavailable, the registry's declared dependency list, marked lower confidence | More than 30 direct dependencies. 10 to 30 counts as clean but is labelled medium. | warn | *Snyk heuristic*: "< 10 direct deps: Low", "10-30: Medium", "> 30: High" |
| `transitive_deps` | deps.dev resolved graph (`INDIRECT` nodes) | More than 100 transitive dependencies | warn | *Snyk heuristic*: "> 100 transitive deps: High" |
| `upstream_activity` | OpenSSF Scorecard `Maintained` check for the linked GitHub repository | Score 0/10 | warn | OpenSSF Scorecard checks documentation. `Maintained` scores commit and issue activity over the last 90 days, and an archived repository scores 0. |
| `archived` | GitHub REST API `archived` flag on the linked repository | The repository is archived (read-only, so no further fixes) | high | GitHub REST API repository documentation |

How the script reads the data:

- **The version being measured** is the one in the lockfile, not the latest release.
  Staleness is the exception: it looks at the newest release of the package, because a
  package can be maintained even when your pin is old.
- **Only the public registry is measured.** The lockfile says where each dependency came
  from (`resolved` in `package-lock.json`, `source` in `uv.lock`, index options in
  `requirements.txt`). A git URL, a `file:` tarball, a private registry such as
  `npm.pkg.github.com`, another index, or no recorded source at all means the public
  package of the same name is not what is installed. Measuring it would describe an
  unrelated package: a false `exists FLAGGED [high]`, or a false clean. Such a dependency
  gets `UNASSESSABLE` ("not from the public registry") on every criterion and is listed
  at the end of the report. `registry.npmjs.org` (and its mirror `registry.yarnpkg.com`)
  and `pypi.org` count as public.
- **Every declared dependency is included.** Direct mode reads the root project and every
  npm workspace package (`packages/web`), and in `uv.lock` the project's dependencies,
  optional dependencies (extras), dependency groups and workspace members' dependencies.
  Each is marked with where it was declared. `--all` reads the whole lockfile but leaves out
  the project itself and workspace members (local code), with a note.
- **An answer must describe the package asked about.** A registry document must name the
  requested package and version (PyPI names and versions are compared normalised, so
  `python_dateutil 2.9` matches `python-dateutil 2.9.0`). An empty or unrelated
  document makes the registry criteria `UNASSESSABLE`. Every deps.dev document must name
  what it describes: the package document its `packageKey`, the version document its
  `versionKey`, and the graph exactly one `SELF` node with a matching `versionKey`. A
  missing key counts as a mismatch, so a keyless or empty answer is never a measurement
  (an empty graph is not "zero dependencies").
- **Numbers and dates must be possible.** A Scorecard score that is not a finite number
  from 0 to 10 (an API can return `NaN`) and a publish date in the future are
  `UNASSESSABLE`. `--json` output is strict JSON: it never contains `NaN` or `Infinity`.
- **The repository link** comes from deps.dev's `relatedProjects`. Only a link deps.dev has
  verified (`SLSA_ATTESTATION`, `PYPI_PUBLISH_ATTESTATION`, `GO_ORIGIN`,
  `RUBYGEMS_PUBLISH_ATTESTATION`) is measured. A link from `UNVERIFIED_METADATA` is the
  `repository` field the publisher wrote, which anyone can point at a popular project
  (starjacking), so both upstream criteria are `UNASSESSABLE` with the reason
  "(unverified link)". Without a GitHub link they are `UNASSESSABLE` too. Neither is a pass.
- **GitHub's unauthenticated API allows 60 requests an hour.** On a large `--all` run the
  `archived` criterion hits that limit and turns `UNASSESSABLE` (HTTP 403) instead of
  failing the run.
- **A missing graph.** If deps.dev cannot resolve the graph completely, or returns no
  `SELF` node, `transitive_deps` is `UNASSESSABLE`: it is never counted from a partial
  graph. `direct_deps` then falls back to the registry's own list of declared dependencies
  (npm `dependencies`, PyPI `requires_dist` without extras). The reason says so and the
  JSON carries `"confidence": "lower"`, because that list cannot show optional or
  platform-specific resolution. If the registry document is unavailable too,
  `direct_deps` is `UNASSESSABLE`.

## Reading the output

```text
npm left-pad 1.3.0
  exists             ASSESSED-CLEAN         found on registry.npmjs.org
  last_release       FLAGGED [high]         newest release 2018-..., 2900 days ago: abandoned (> 2 years, heuristic)
  deprecated         FLAGGED [high]         deprecated by its publisher: use String.prototype.padStart()
  archived           UNASSESSABLE           api.github.com/...: HTTP 403
```

- **`FLAGGED [high]`** (not on the registry, deprecated, abandoned, archived): replace the
  package, pin to a maintained fork, or record why it stays. A deprecated or archived
  dependency gets no security fixes.
- **`FLAGGED [warn]`** (stale, single maintainer, install scripts, no provenance, large
  tree): a reason to look, not to remove. Several warnings on one package that is also
  small, young or obscure add up to a stronger signal than any one of them.
- **`UNASSESSABLE`**: nobody measured it. Re-run, check by hand (registry page, repository
  page), or report it as not checked.

Exit codes: `0` ran, `1` matched `--fail-on` (`flagged` = any FLAGGED, `high` = only
`[high]`; the default `never` only reports), `2` the script failed or found no dependency
file. `UNASSESSABLE` alone never sets exit 1.

## Running it

```sh
python3 scripts/pkg-health.py --path .               # direct dependencies
python3 scripts/pkg-health.py --all --max 300        # transitive too, capped
python3 scripts/pkg-health.py --json --fail-on high  # CI: fail on strong signals only
python3 scripts/pkg-health.py --offline              # no network: everything UNASSESSABLE
```

It reads `package-lock.json` (v1/v2/v3, including workspaces), `requirements.txt` (`==`
pins only) and `uv.lock` (including extras, dependency groups and workspace members).
It skips `yarn.lock`, `pnpm-lock.yaml` and other formats with a note, never a clean result.
It calls only free public APIs (npm registry, PyPI JSON, deps.dev, OpenSSF Scorecard,
GitHub), with timeouts, retries on 429/5xx, at most four packages in flight, and a pause
between calls. It writes nothing to disk.

## Pre-install gate

`scripts/hooks/pkg-gate.py` is an optional Claude Code hook that runs a fast subset of these
checks before an agent installs a package: whether the name exists, its age, its download
count and a typosquat check. A name that does not exist is denied. A young, obscure or
lookalike name gets a prompt (a lookalike that is itself established is not flagged). A check that cannot finish also gets a prompt. The hook is
best-effort and fails open if it crashes or is disabled: it is not a security boundary.
See `scripts/hooks/README.md`.

## Sources

- https://github.com/snyk/studio-recipes/blob/main/command_directives/synchronous_remediation/skills/secure-dependency-health-check/references/package-evaluation-criteria.md — Snyk package-evaluation criteria (Apache-2.0): staleness, maintainer and dependency-count heuristics; numbers attributed, text not copied
- https://github.com/trailofbits/skills/tree/main/plugins/supply-chain-risk-auditor — Trail of Bits supply-chain risk auditor (CC-BY-SA-4.0): source of the tri-state, absent-is-never-clean idea only
- https://github.com/ossf/scorecard/blob/main/docs/checks.md — OpenSSF Scorecard checks, including `Maintained` (90-day activity; archived scores 0)
- https://api.securityscorecards.dev/ — OpenSSF Scorecard public API
- https://docs.deps.dev/api/v3/ — deps.dev API v3: versions, attestations, related projects, resolved dependency graphs
- https://github.com/npm/registry/blob/main/docs/REGISTRY-API.md — npm registry API (package and version documents)
- https://github.com/npm/registry/blob/main/docs/download-counts.md — npm download-counts API
- https://docs.npmjs.com/cli/v11/using-npm/scripts/ — npm lifecycle scripts (preinstall, install, postinstall; implicit node-gyp rebuild)
- https://docs.npmjs.com/cli/v11/commands/npm-deprecate/ — npm deprecate
- https://docs.npmjs.com/generating-provenance-statements/ — npm provenance statements
- https://docs.pypi.org/api/json/ — PyPI JSON API (releases, files, yanked, ownership)
- https://docs.pypi.org/attestations/ — PyPI attestations
- https://peps.python.org/pep-0592/ — PEP 592, yanked releases
- https://pypi.org/classifiers/ — PyPI trove classifiers (`Development Status :: 7 - Inactive`)
- https://docs.github.com/en/rest/repos/repos — GitHub REST API, get a repository (`archived`)
- https://docs.github.com/en/rest/using-the-rest-api/rate-limits-for-the-rest-api — GitHub REST API rate limits (60 an hour unauthenticated)
