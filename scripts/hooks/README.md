# Optional Claude Code hooks

Two opt-in [PreToolUse hooks](https://code.claude.com/docs/en/hooks) for when an AI agent
is working in your repo:

| Hook | Watches | Answers |
|---|---|---|
| `pkg-gate.py` | `Bash` commands that install named packages: `npm`/`pnpm`/`bun` `add\|install\|i`, `yarn add`, `pip`/`pip3`/`python -m pip install`, `uv add`, `uv pip install`, `uv tool install` | **deny** a name that does not exist on the public registry (a slopsquat candidate), unless the name is only digits or date-like (then **ask**: it is probably a flag value). **ask** when the package was first published under 14 days ago, had under 100 npm downloads last week, is a lookalike of a very popular name and not itself established, is an npm security holding package, comes from a source the hook cannot check (local path, URL, git, `-r` file, custom index, a registry override in the environment or `npm config`), sits behind a wrapper or run-time value the hook does not parse, or **any check could not complete**. Otherwise no decision. |
| `secret-write-guard.py` | `Write`, `Edit`, `MultiEdit`, `NotebookEdit`, and `Bash` | **ask** (never deny) when the text being written looks like a secret: AWS `AKIA`/`ASIA` key IDs, GitHub `ghp_`/`github_pat_` tokens, GitLab `glpat-`, npm `npm_`, SendGrid `SG.`, Twilio `SK`/`AC` and DigitalOcean `dop_v1_` tokens, Stripe `sk_live_`/`rk_live_`, Slack `xox?-`/`xapp-` tokens and webhook URLs, OpenAI keys (including the legacy `sk-` form and `sk-None-`), Anthropic keys, Google `AIza` keys, Hugging Face `hf_` tokens, private-key PEM blocks, JWTs, `Bearer` tokens, URLs with an embedded password, or a high-entropy value assigned to a `*SECRET*`/`*TOKEN*`/`*PASSWORD*`/`*API_KEY*`/`*_KEY` name. The prompt names the rule and shows only the first 4 characters of the value: never the variable name, never the length. |

## These hooks are not a security boundary

They are best-effort tripwires. Read this before you rely on them:

- **They fail open when they break.** A hook that crashes, times out or is turned off
  (`disableAllHooks`, a missing `python3`, a settings typo) blocks nothing. Claude Code
  carries on as if the hook did not exist. That is Claude Code's documented behaviour for
  hook errors other than exit code 2.
- **Only completed checks fail closed.** When `pkg-gate.py` runs but cannot finish a check
  (offline, timeout, API error), it answers **ask**, never silent approval.
- **They see only what they parse.** See [What pkg-gate.py does not gate](#what-pkg-gatepy-does-not-gate).
  A secret in an unusual format, or one split across edits, passes
  `secret-write-guard.py`. A determined agent or attacker can route around both.
- **"No decision" is not "allow".** `pkg-gate.py` never answers `allow`, because `allow`
  skips the permission prompt for the whole command line, including the parts it did not
  inspect. When every check passes it prints no decision, and your normal permission rules
  decide.

## What pkg-gate.py does not gate

It parses the `Bash` command line the way bash would for ordinary agent commands:
newlines, `;`, `&&`, `||`, `|` and `&` separate commands; a backslash-newline continues a
line; `#` starts a comment only at the start of a word; redirections such as `2>&1`,
`2> err.log`, `&>`, `>>` and `<<<` (and their targets) are not arguments; `$(...)`,
backticks and `<(...)` are parsed as commands; a heredoc body is text unless the heredoc
feeds a shell (`bash <<EOF`, `cat <<EOF | sh`), and the `$(...)` and backticks inside
an unquoted-delimiter heredoc body are parsed because they run. Scripts handed to a shell
are parsed too: `bash|sh|zsh|dash|ksh -c '...'` with any option cluster (`-lc`, `-ec`,
`-xc`, `-ic`), `su -c '...'`, `echo '...' | sh` and `printf '...' | bash`,
`bash <<< '...'`, and `bash <(echo ...)` / `source <(...)`. Function bodies
(`f() { ...; }`, `function f { ...; }`) are parsed. It unwraps `sudo [-u user]`, `doas`,
`env VAR=x` and `env -S '...'`, `nice -n N`, `timeout N`, `nohup`, `time`, `command`,
`exec`, `stdbuf`, `ionice`, `corepack`, `xargs` (always **ask**), `eval '...'`,
`python3 [-I ...] -m pip`, `py -m pip`, `uv pip [options] install`, `pnpm -F <pkg> add`,
`yarn workspace <name> add`, `yarn global add`, and `npm install-test` / `npm it`. It
answers **ask** for `uv run --with`, `uv tool run --with`, `pip download`, `npm
--userconfig` / `--globalconfig`, and a command word that is a package-manager variable
(`$PM add x`, `"$(which npm)" i x`).

It does **not** gate, and stays silent on:

- **One-shot runners that download and execute a package:** `npx`, `pnpm dlx`, `bunx`,
  `yarn dlx`, `uvx`, `pipx install` / `pipx run`, and `npm create`, `npm init <x>` and
  `npm exec`. These run code from the registry immediately; review them yourself.
- **Installs from a lockfile or manifest** (`npm ci`, `npm install` with no names, `uv sync`,
  `pip install -r` gets **ask**): the names were chosen earlier, so check them with
  `scripts/pkg-health.py` and an advisory scan.
- **The PowerShell tool and other non-`Bash` tools**: the hook matches `Bash` only.
- **Other package managers:** `poetry add`, `pdm add`, `pipenv install`, `conda` / `mamba`,
  `gem`, `cargo`, `go get` and so on.
- **Installs hidden in files or other programs:** a script (`bash setup.sh`), a Makefile,
  `package.json` scripts, a Dockerfile, CI configuration, a shell alias or a function
  defined in an earlier command, `python -c "os.system(...)"`, `ssh host 'npm i x'`, and
  project `.npmrc` / `pip.conf` files that point at another registry.
- **Scripts it cannot see:** anything piped into a shell from a command other than
  `echo`/`printf` (`curl ... | sh`, `cat file | bash`), and `bash <(curl ...)`.
- **Wrapper forms it does not recognise.** When a wrapper it knows is followed by options it
  cannot parse and the rest still looks like an install, it answers **ask**. Unknown
  wrappers are not recognised at all: `watch`, `parallel`, `find -exec`, `make`,
  `npm-run-all`, `script -c`, `flock`, `chroot`, `docker run` / `docker exec`.
- **Hook input over 1 MB** is not parsed: it gets **ask** when it looks like an install,
  otherwise no decision.

Keep lockfiles, `npm ci` / hash-pinned installs, advisory scanning
(`scripts/monitor-deps.py`) and package-health review (`scripts/pkg-health.py`) as the
real controls.

## Install

secaudit never edits your settings. To use the hooks, copy them somewhere stable (or keep
this checkout) and add this block **yourself** to `~/.claude/settings.json` (all projects),
`.claude/settings.json` (shared with the team) or `.claude/settings.local.json` (just you).
Replace `/ABSOLUTE/PATH/TO` with the real path:

```json
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Bash",
        "hooks": [
          { "type": "command", "command": "python3 /ABSOLUTE/PATH/TO/scripts/hooks/pkg-gate.py", "timeout": 10 }
        ]
      },
      {
        "matcher": "Write|Edit|MultiEdit|NotebookEdit|Bash",
        "hooks": [
          { "type": "command", "command": "python3 /ABSOLUTE/PATH/TO/scripts/hooks/secret-write-guard.py", "timeout": 5 }
        ]
      }
    ]
  }
}
```

If the hooks live inside the project, you can write `"${CLAUDE_PROJECT_DIR}/scripts/hooks/pkg-gate.py"`
instead of an absolute path.

**Python version.** Both hooks need **Python 3.8 or newer** (standard library only; tested on
3.9, 3.10, 3.11, 3.14 and 3.15). The snippet runs whatever `python3` is first on Claude
Code's `PATH`. On stock macOS that may be the system `/usr/bin/python3` (3.9), which works.
To pin an interpreter, name it in the command: `"command": "python3.11 /ABSOLUTE/PATH/TO/scripts/hooks/pkg-gate.py"`
or `"/opt/homebrew/bin/python3 /ABSOLUTE/PATH/TO/..."`. Under an interpreter older than 3.8 each
hook answers **ask** with "this hook needs python3 >= 3.8" on every call instead of
silently doing nothing. An interpreter too old to even compile the file (Python 2, 3.6)
makes the hook error, which fails open: check with `python3 --version`.

Notes:

- `pkg-gate.py` keeps parsing plus its registry checks within about 7 seconds. Parsing
  has its own 2.5 second budget (past it the answer is **ask**, "could not finish
  parsing"), commands over 128,000 characters are not parsed (**ask** when they look like an
  install), and at most 64 heredocs are read per command. The `timeout` of 10 gives it
  room. With a smaller timeout Claude Code kills the hook, which then fails open.
- To make a crashed or timed-out hook block instead of fail open, recent Claude Code
  versions accept `"onFailure": "block"` on the hook entry. See the hooks documentation for
  the version that supports it.
- Environment switches for `pkg-gate.py`: `SECAUDIT_PKG_GATE_OFFLINE=1` makes no network
  calls, so every install gets **ask**. `SECAUDIT_PKG_GATE_NO_DENY=1` turns **deny** into
  **ask**. Set it if you install from a private registry or index whose package names are
  not on the public one. Scoped npm names (`@scope/x`) that are not public already get
  **ask** instead of **deny**.
- The gate makes outbound requests to `registry.npmjs.org`, `api.npmjs.org`,
  `api.deps.dev` and `pypi.org`. The package names in the command are the only data it
  sends.
- `secret-write-guard.py` stays inside its 5 second timeout: it scans the first 2 MB of a
  write; lines are split in plain Python (no regex) and its generic `NAME=value` rule
  reads only the first and last 4 KB of any line longer than 8 KB (minified bundles,
  embedded base64), names up to 128 characters and values of 12 to 512 characters; its
  patterns are anchored on literal prefixes and cannot backtrack far; and it checks a
  3 second budget between lines and matches, answering **ask** ("could not finish
  scanning") rather than letting the timeout wave the write through. Measured on 2 MB
  adversarial inputs (lines of 4,000 to 20,000 characters, base64 blobs, `a=a=...`,
  heredocs in a Bash command): under 0.3 s on Python 3.9, 3.11 and 3.15.
- The typosquat check is a **heuristic**. It flags a name within 1 edit of a popular name
  under 10 characters (2 edits from 10 characters up). It does not flag a lookalike that
  is itself established, which on npm needs **both** signals: first published over a year
  ago **and** over 10,000 downloads last week (so an aged squat with few downloads, or a
  young package with inflated downloads, is still flagged). PyPI publishes no download
  counts, so there a lookalike must be over three years old. An npm security holding
  package (`0.0.1-security`, what npm leaves after removing a malicious package) always
  gets **ask**. Expect both misses and false prompts.
- Both hooks print nothing on stdout except the one JSON decision object Claude Code reads.

## What the hooks read and return

Both follow the documented PreToolUse contract:

- **Input.** One JSON object on stdin with `tool_name` and `tool_input`. `tool_input` holds
  `command` for Bash, `file_path` and `content` for Write, and `file_path`, `old_string`
  and `new_string` for Edit.
- **Output.** At most one JSON object on stdout, and exit code 0:

  ```json
  {"hookSpecificOutput": {"hookEventName": "PreToolUse",
    "permissionDecision": "ask",
    "permissionDecisionReason": "pkg-gate: review before installing. npm 'axois': npm security holding package: ...; name is 1 edit from the popular package 'axios' (typosquat candidate; ...)."}}
  ```

  For `ask`, Claude Code shows the reason to you in the permission prompt. For `deny`,
  Claude sees it.
- **Hook input that is not that JSON** (empty, truncated, another tool) produces no
  output, so no decision. A broken input must never block every command, and silence does
  not approve anything: the normal permission flow still runs.

## Test

From the repo root, with no network needed:

```sh
python3 -m unittest discover -s scripts/tests
```

`scripts/tests/test_hooks.py` feeds both hooks the documented input shape and mocks every
network call. It covers deny for a missing package, ask for young, obscure and lookalike
packages, ask when offline or on API errors, no output for other commands and malformed
input, the shell parsing above (newlines, continuations, heredocs, redirections, comments,
substitutions, wrappers, registry overrides), real-shaped secrets flagged with a redacted
preview, placeholders and settings ignored, and a 1 second bound on 200 KB adversarial
inputs to the secret guard. Secret-shaped test values are assembled at run time.

To try a hook by hand:

```sh
echo '{"tool_name":"Bash","tool_input":{"command":"npm install axois"}}' | python3 scripts/hooks/pkg-gate.py
K=AKIA; K="${K}Z7QW3RTY5UIO2PLK"   # assembled so this README holds no key-shaped string
echo "{\"tool_name\":\"Write\",\"tool_input\":{\"file_path\":\"a.js\",\"content\":\"k=$K\"}}" | python3 scripts/hooks/secret-write-guard.py
```

## Uninstall

Delete the two entries from the `hooks.PreToolUse` list in whichever settings file you
added them to, or run `/hooks` in Claude Code to review what is configured. To turn off all
hooks temporarily, set `"disableAllHooks": true` in your settings.
