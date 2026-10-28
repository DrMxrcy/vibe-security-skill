#!/usr/bin/env python3
"""Claude Code PreToolUse hook: check a package before an agent installs it.

Opt-in. Install it yourself from the settings snippet in scripts/hooks/README.md; nothing
in secaudit installs it for you. It is a best-effort tripwire, not a security boundary:
if the hook is disabled, crashes or is killed by its timeout, Claude Code carries on
without it (fails open).

For a Bash tool call that installs named packages —
    npm|pnpm|bun add|install|i <pkg>, yarn add <pkg>, pip|pip3|python -m pip install <pkg>,
    uv add <pkg>, uv pip install <pkg>, uv tool install <pkg>
— it runs free checks against the public registry and answers with the documented
PreToolUse JSON (hookSpecificOutput.permissionDecision):

    deny  the package does not exist on the public registry: a slopsquat candidate (an
          AI-invented name an attacker can register). The reason is shown to Claude.
          A name that is only digits or looks like a date is never denied (it is far
          more likely a flag value this hook mis-read): it gets "ask" instead.
    ask   first published under 14 days ago; under 100 downloads last week (npm); a
          lookalike of a very popular name that is not itself established (typosquat); an
          npm security holding package; a local path, URL, git source, requirements file,
          custom index or registry override (cannot be checked); an install hidden behind
          a wrapper or run-time value this hook does not parse; or ANY check that could
          not complete (offline, timeout, API error). The reason is shown to the user.
    (none) every check passed. The hook prints NO decision rather than "allow": "allow"
          would skip the permission prompt for the whole command line, including parts
          this hook never inspected. Your normal permission rules decide. Notes such as
          install scripts are passed to Claude as additionalContext.

Command parsing follows bash closely enough for agent-written commands: newlines and
`;`/`&&`/`||`/`|`/`&` separate commands, a backslash-newline continues a line, `#` starts
a comment only at the start of a word, redirections (`2>&1`, `&>`, `>>`, `<<<`, ...) and
their targets are not arguments, `$(...)`, backticks and `<(...)` are parsed as commands of
their own, and a heredoc body is text, except when the heredoc feeds a shell (`bash <<EOF`,
`cat <<EOF | sh`), where it is parsed as a script. What it does not gate is listed in
scripts/hooks/README.md.

A command that is not a package install, or hook input that is not the documented JSON,
produces no output and exit 0: no decision, so the normal permission flow applies (the
docs: "staying silent doesn't approve it"). A broken input therefore never blocks every
command, and never approves one either. Hook input over 1 MB is not parsed: it gets "ask"
if it looks like it contains an install, otherwise no decision.

Environment:
    SECAUDIT_PKG_GATE_OFFLINE=1   make no network calls (every install then gets "ask")
    SECAUDIT_PKG_GATE_NO_DENY=1   turn "deny" into "ask" (private registries / indexes)

Scripts handed to a shell are parsed as well (`bash -lc '...'`, `su -c '...'`,
`echo '...' | sh`, `bash <<< '...'`, `bash <(echo ...)`). Parsing has its own 2.5 s budget
and commands over 128,000 characters are not parsed; either way the answer is "ask" when
the command looks like an install, so a slow parse never turns into the hook timing out.

Contract: https://code.claude.com/docs/en/hooks (PreToolUse input and decision control).
Stdlib only, Python 3.8+ (an older interpreter gets one "ask" decision, not a traceback).
Total budget about 7 s including parsing; set the hook timeout to 10 in settings.
"""

from __future__ import annotations

import sys

if sys.version_info < (3, 8):     # one valid decision instead of a traceback (which would fail open)
    sys.stdout.write('{"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "ask", '
                     '"permissionDecisionReason": "%s: this hook needs python3 >= 3.8 (it is running under '
                     '%d.%d), so nothing was checked. Point the hook command at a newer interpreter, e.g. '
                     'python3.11 /path/to/%s.py."}}\n' % (("pkg-gate",) + tuple(sys.version_info[:2]) + ("pkg-gate",)))
    sys.exit(0)

import datetime
import json
import os
import re
import shlex
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

NPM_REGISTRY = "https://registry.npmjs.org"
NPM_DOWNLOADS = "https://api.npmjs.org/downloads/point/last-week"
PYPI_JSON = "https://pypi.org/pypi"
DEPSDEV = "https://api.deps.dev/v3/systems"
UA = "secaudit-pkg-gate (+https://github.com/DrMxrcy/secaudit)"
DEADLINE = 7.0            # seconds for all checks together
REQ_TIMEOUT = 4.0         # per request, never past the deadline
MAX_STDIN = 1_000_000     # larger hook input is not parsed (ask if it looks like an install)
MAX_READ = 8 * 1024 * 1024
MAX_BODY = 8 * 1024 * 1024
MAX_PKGS = 10
MAX_DEPTH = 4             # nested $(...), bash -c, heredoc scripts
MAX_PARSE = 128_000       # longer commands are not parsed (ask if they look like an install)
PARSE_BUDGET = 2.5        # seconds for parsing; past it the answer is ask, not silence
YOUNG_DAYS = 14
MIN_WEEKLY_DOWNLOADS = 100
# A lookalike name that is itself established is not reported as a typosquat. A heuristic:
# npm needs BOTH signals (old AND widely downloaded), so neither an aged squat nor a young
# package with bought downloads passes on one signal; PyPI publishes no download counts, so
# it needs a longer history instead.
ESTABLISHED_DAYS = 365
ESTABLISHED_WEEKLY_DOWNLOADS = 10_000
ESTABLISHED_DAYS_PYPI = 3 * 365

# A short list of very popular names. A requested name one edit away from one of these
# (two for names of 10+ characters), and not itself on the list or itself established, is
# a typosquat candidate. Deliberately small: it is a tripwire for the obvious cases, not a
# reputation database.
NPM_POPULAR = {
    "react", "react-dom", "next", "preact", "express", "lodash", "axios", "typescript", "webpack",
    "vite", "eslint", "prettier", "jest", "vitest", "mocha", "chalk", "commander", "debug", "dotenv",
    "moment", "dayjs", "date-fns", "uuid", "nanoid", "zod", "tailwindcss", "postcss", "esbuild",
    "rollup", "cross-env", "nodemon", "mongoose", "prisma", "jsonwebtoken", "bcrypt", "bcryptjs",
    "cors", "body-parser", "socket.io", "redux", "rxjs", "yargs", "glob", "rimraf", "semver",
    "node-fetch", "request", "colors", "color", "inquirer", "underscore", "jquery", "bootstrap",
    "svelte", "minimist", "async", "fs-extra", "classnames", "styled-components", "graphql",
    "openai", "stripe", "firebase", "drizzle-orm", "sharp", "puppeteer", "playwright", "qs",
    "chokidar", "mysql", "mysql2", "redis", "ioredis", "sequelize", "knex", "immer", "zustand",
    "swr", "three", "electron", "typeorm", "nuxt", "astro", "hono", "fastify", "koa", "passport",
    "helmet", "multer", "winston", "pino", "morgan", "cheerio", "marked", "ethers", "web3",
    "@types/node", "@types/react", "@babel/core", "@prisma/client", "@anthropic-ai/sdk",
    "@supabase/supabase-js", "@tanstack/react-query", "@angular/core", "@nestjs/core",
}
PYPI_POPULAR = {
    "requests", "numpy", "pandas", "django", "flask", "fastapi", "urllib3", "boto3", "botocore",
    "setuptools", "wheel", "certifi", "idna", "charset-normalizer", "python-dateutil", "pyyaml",
    "cryptography", "pydantic", "sqlalchemy", "jinja2", "click", "pytest", "scipy", "matplotlib",
    "pillow", "beautifulsoup4", "lxml", "selenium", "tensorflow", "torch", "scikit-learn",
    "openai", "anthropic", "httpx", "aiohttp", "uvicorn", "gunicorn", "celery", "redis",
    "psycopg", "psycopg2", "psycopg2-binary", "pymongo", "colorama", "tqdm", "rich", "typer",
    "langchain", "transformers", "pyjwt", "paramiko", "docker", "jsonschema", "attrs",
    "packaging", "virtualenv", "black", "ruff", "mypy", "opencv-python", "keras", "playwright",
    "python-dotenv", "pymysql", "websockets", "protobuf", "grpcio", "huggingface-hub",
}

NPM_NAME = re.compile(r"^(?:@[a-z0-9][a-z0-9._~-]{0,213}/)?[a-z0-9][a-z0-9._~-]{0,213}$", re.I)
PYPI_NAME = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9._-]{0,200}[A-Za-z0-9])?$")
EXACT_NPM = re.compile(r"^v?\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?$")
EXACT_PEP440 = re.compile(r"^===?\s*([0-9][0-9A-Za-z.!+_-]{0,60})$")
# Digits, or digits with date/time/version separators: almost certainly a flag value.
NUMERICISH = re.compile(r"^[0-9][0-9._:+-]*$")
SHELLS = {"sh", "bash", "zsh", "dash", "ksh"}
KEYWORDS = {"if", "then", "else", "elif", "do", "while", "until", "!", "{", "}"}
PY_RE = re.compile(r"^(?:python(?:\d+(?:\.\d+)?)?|py)$")
PIP_RE = re.compile(r"^pip(?:3(?:\.\d+)?)?$")

# Subcommands that take package names.
NPM_INSTALL = {"install", "i", "in", "ins", "inst", "insta", "instal", "isnt", "isnta", "isntal",
               "isntall", "add", "install-test", "it"}
MANAGERS = {"npm": NPM_INSTALL, "pnpm": {"add", "install", "i"}, "bun": {"add", "a", "install", "i"},
            "yarn": {"add"}}
# Long flags whose value is the next token, for npm / pnpm / yarn / bun (from each tool's
# install/add help and docs). A flag missing here makes its value look like a package; the
# NUMERICISH rule keeps that from ever turning into a deny.
NPM_VALUE_FLAGS = {
    "--prefix", "--workspace", "--tag", "--save-prefix", "--cache", "--userconfig", "--globalconfig",
    "--filter", "--filter-prod", "--dir", "--cwd", "--omit", "--include", "--loglevel", "--registry",
    "--install-strategy", "--config", "--fetch-timeout", "--fetch-retries", "--fetch-retry-factor",
    "--fetch-retry-mintimeout", "--fetch-retry-maxtimeout", "--before", "--location", "--audit-level",
    "--ca", "--cafile", "--cert", "--key", "--proxy", "--https-proxy", "--noproxy", "--maxsockets",
    "--otp", "--scope", "--script-shell", "--node-options", "--lockfile-version", "--auth-type",
    "--store-dir", "--virtual-store-dir", "--modules-dir", "--lockfile-dir", "--reporter",
    "--changed-files-ignore-pattern", "--test-pattern", "--allow-build", "--save-catalog-name",
    "--use-yarnrc", "--link-folder", "--global-folder", "--modules-folder", "--preferred-cache-folder",
    "--cache-folder", "--mutex", "--network-concurrency", "--network-timeout", "--cache-dir",
    "--env-file", "--backend", "--concurrent-scripts", "--linker", "--minimum-release-age",
    "--minimum-release-age-excludes", "--cpu", "--os", "--libc", "--catalog",
}
# Short value flags differ per tool (pnpm -w is a boolean, npm -w takes a workspace).
NPM_SHORT_VALUE = {"npm": {"-w", "-C"}, "pnpm": {"-F", "-C"}, "yarn": set(), "bun": {"-c", "-F"}}
PIP_VALUE_FLAGS = {
    "-r", "--requirement", "-c", "--constraint", "-e", "--editable", "-i", "--index-url",
    "--extra-index-url", "-f", "--find-links", "--trusted-host", "-t", "--target", "--prefix",
    "--root", "--src", "--python-version", "--platform", "--implementation", "--abi",
    "--upgrade-strategy", "--progress-bar", "--log", "--cache-dir", "--python", "--report",
    "-C", "--config-settings", "--config-setting", "--no-binary", "--only-binary", "--global-option",
    "--group", "--optional", "--extra", "--index", "--default-index", "--package", "-p",
    "--directory", "--project", "--tag", "--branch", "--rev", "-m", "--marker", "--bounds",
    "--requirements", "--constraints", "--script", "--config-file", "--with", "--from", "-w",
    "--with-requirements", "--with-editable", "--with-executables-from",
    "--timeout", "--retries", "--proxy", "--cert", "--client-cert", "--exists-action",
    "--root-user-action", "--keyring-provider", "--use-feature", "--use-deprecated",
    "--resume-retries", "--build-constraint", "--requirements-from-script", "--uploaded-prior-to",
    "--refresh-package", "--all-releases", "--only-final", "--local-log",
    "-b", "--build-constraints", "--overrides", "--excludes", "--python-platform", "--output-format",
    "--torch-backend", "--index-strategy", "-P", "--upgrade-package", "--upgrade-group",
    "--resolution", "--prerelease", "--prerelease-package", "--fork-strategy", "--exclude-newer",
    "--exclude-newer-package", "--no-sources-package", "--reinstall-package", "--link-mode",
    "--config-settings-package", "--no-build-isolation-package", "--no-build-package",
    "--no-binary-package", "--no-install-package", "--no-editable-package", "--color",
    "--allow-insecure-host", "--env-file",
}
# Flags that mean "this install is not from the public registry / reads a file": ask.
NPM_UNCHECKABLE = {"--registry": "a custom npm registry", "--userconfig": "a custom npm config file",
                   "--globalconfig": "a custom npm config file"}
NPM_REGISTRY_FLAG = re.compile(r"(?i)^--(?:config\.)?(?:@[^:=\s]+:)?registry$")
PIP_UNCHECKABLE = {"-r": "a requirements file", "--requirement": "a requirements file",
                   "--requirements": "a requirements file",
                   "--requirements-from-script": "requirements read from a script",
                   "-e": "an editable/local source", "--editable": "an editable/local source",
                   "-i": "a custom package index", "--index-url": "a custom package index",
                   "--extra-index-url": "an extra package index (dependency-confusion risk)",
                   "--index": "a custom package index", "--default-index": "a custom package index",
                   "-f": "find-links (local or URL sources)", "--find-links": "find-links (local or URL sources)",
                   "--with": "extra packages given by flag", "-w": "extra packages given by flag",
                   "--with-requirements": "a requirements file", "--with-editable": "an editable/local source",
                   "--from": "a package given by flag"}
# Short pip/uv flags that change where packages come from when their value is attached
# (-rreq.txt, -e., -ihttps://x/simple, -f./wheels, -cconstraints.txt).
PIP_ATTACHED_UNCHECKABLE = {"r": "a requirements file", "e": "an editable/local source",
                            "i": "a custom package index", "f": "find-links (local or URL sources)",
                            "c": "a constraints file given with an attached value",
                            "w": "extra packages given by flag"}
PIP_SHORT_VALUE_LETTERS = set("rceiftCpmbPw")
# Environment variables that redirect where packages come from.
REGISTRY_ENV = re.compile(r"(?i)^(?:npm_config_\w*(?:registry|userconfig|globalconfig)\w*|"
                          r"yarn_\w*registry\w*|bun_config_registry|"
                          r"pip_(?:extra_)?index_url|pip_find_links|pip_config_file|"
                          r"uv_\w*index\w*|uv_find_links|uv_config_file)$")


def safe(text, limit: int = 120) -> str:
    """Untrusted text (command words, registry fields) as one printable-ASCII line."""
    s = re.sub(r"[^\x20-\x7e]", "?", str(text)).replace("`", "'")
    s = re.sub(r"\s+", " ", s).strip()
    return s if len(s) <= limit else s[:limit - 3] + "..."


_MGR_WORD = re.compile(r"\b(?:npm|pnpm|yarn|bun|pip3?|uv)\b")
_INST_WORD = re.compile(r"\b(?:add|install|i)\b")


def looks_like_install(text: str) -> bool:
    """A package-manager word followed somewhere later by an install word. Linear time."""
    m = _MGR_WORD.search(text)
    return bool(m and _INST_WORD.search(text, m.end()))


# --- Command parsing -----------------------------------------------------------------

class Uncheckable(Exception):
    """The command installs something this hook cannot check: ask."""


class ParseTimeout(Exception):
    """Parsing ran past PARSE_BUDGET: ask rather than let the hook timeout wave it through."""


_PARSE = {"end": None}


def _tick() -> None:
    end = _PARSE["end"]
    if end is not None and time.monotonic() > end:
        raise ParseTimeout()


SUBST = "$SECAUDIT_SUBST_"    # + index: stands in for $(...), `...`, <(...): a value known only at run time
_SUBST_RE = re.compile(r"\$SECAUDIT_SUBST_(\d+)")
_OPS_RE = re.compile(r"&>>|<<<|;;&|<<-|&&|\|\||\|&|&>|>>|>&|>\||<&|<>|<<|;;|;&|[><|&;()]")
_SHELL_ON_LINE = re.compile(r"(?:^|[\s;&|(])(?:[^\s;&|()<>]*/)?(?:ba|z|da|k)?sh(?=$|[\s;&|)<>])")
_SHELL_C = re.compile(r"^-[A-Za-z]*c[A-Za-z]*$")      # -c, -lc, -ec, -xc, -ic ...
MAX_HEREDOCS = 64


class _Pre:
    """A bash-aware pass before shlex.

    shlex treats a newline as plain whitespace and knows nothing of comments-in-words,
    heredocs or command substitution. This pass removes backslash-newline continuations,
    turns unquoted newlines into ';', drops comments that start a word, cuts heredoc bodies
    out (kept aside with whether the line that opened them feeds a shell), and replaces each
    $(...), `...` and <(...) by an indexed placeholder, keeping the inner command text to be
    parsed on its own. Quoted text is copied unchanged. Runs of control operators longer
    than 3 characters (never valid bash) collapse to ';' so shlex never reads a huge token.
    """

    def __init__(self, s: str, level: int = 0):
        if level > 20:
            raise ValueError("command substitutions nested too deeply")
        self.s, self.level = s, level
        self.out: list = []
        self.subs: list = []         # bodies of $(...), `...`, <(...): they run
        self.kinds: list = []        # "cmd" for $(...)/`...`, "proc" for <(...)/>(...)
        self.bodies: list = []       # (heredoc body, opening line feeds a shell)
        self.pending: list = []      # (delimiter, strip_tabs, quoted)
        self.heredocs = 0
        self.line_start = 0

    def text(self) -> str:
        return "".join(self.out)

    def _add_sub(self, body: str, kind: str) -> None:
        self.out.append(f"{SUBST}{len(self.subs)}")
        self.subs.append(body)
        self.kinds.append(kind)

    def scan(self, i: int = 0, stop_paren: bool = False) -> int:
        s, n, depth = self.s, len(self.s), 0
        while i < n:
            _tick()
            c = s[i]
            if c == "\\":
                if s.startswith("\\\n", i):
                    i += 2                                  # line continuation
                else:
                    self.out.append(s[i:i + 2])
                    i += 2
                continue
            if c == "'":
                j = s.find("'", i + 1)
                if j < 0:
                    raise ValueError("unterminated single quote")
                self.out.append(s[i:j + 1])
                i = j + 1
                continue
            if s.startswith("$'", i):                      # ANSI-C quoting: a run-time-ish value
                j = i + 2
                while j < n and s[j] != "'":
                    j += 2 if s[j] == "\\" else 1
                if j >= n:
                    raise ValueError("unterminated $'...'")
                self.out.append("$SECAUDIT_ANSI_C")
                i = j + 1
                continue
            if c == '"':
                i = self._dquote(i + 1)
                continue
            if c == "`":
                i = self._backtick(i + 1)
                continue
            if s.startswith("$(", i) or (c in "<>" and s.startswith("(", i + 1)):
                i = self._subst(i + 2, "cmd" if c == "$" else "proc")
                continue
            if c == "#" and (i == 0 or s[i - 1] in " \t\n;&|()<>"):
                j = s.find("\n", i)                         # comment: up to the newline
                i = n if j < 0 else j
                continue
            if s.startswith("<<<", i):                     # here-string: kept for _segments
                self.out.append(" <<< ")
                i += 3
                continue
            if s.startswith("<<", i):
                i = self._heredoc_op(i)
                continue
            if c == "\n":
                line = "".join(self.out[self.line_start:])
                self.out.append(" ; ")
                i = self._bodies(i + 1, line)
                self.line_start = len(self.out)
                continue
            if c in ";&|>" or (c in "()" and not stop_paren):
                j = i
                while j < n and s[j] in ";&|>()":
                    j += 1
                if j - i > 3:                               # e.g. 900 KB of ';' or '&'
                    self.out.append(" ; ")
                    i = j
                    continue
            if stop_paren:
                if c == "(":
                    depth += 1
                elif c == ")":
                    if depth == 0:
                        return i + 1
                    depth -= 1
            self.out.append(c)
            i += 1
        if stop_paren:
            raise ValueError("unterminated $(")
        return i

    def expand_only(self) -> None:
        """Scan a heredoc body with an unquoted delimiter: quotes are literal text there, but
        $(...) and backticks still run."""
        s, n, i = self.s, len(self.s), 0
        while i < n:
            _tick()
            c = s[i]
            if c == "\\":
                i += 2
            elif c == "`":
                i = self._backtick(i + 1)
            elif s.startswith("$(", i):
                i = self._subst(i + 2, "cmd")
            else:
                i += 1

    def _dquote(self, i: int) -> int:
        s, n = self.s, len(self.s)
        buf = ['"']
        while i < n:
            _tick()
            c = s[i]
            if c == "\\" and i + 1 < n:
                if s[i + 1] != "\n":
                    buf.append(s[i:i + 2])
                i += 2
                continue
            if c == '"':
                buf.append('"')
                self.out.append("".join(buf))
                return i + 1
            if c == "`" or s.startswith("$(", i):
                self.out.append("".join(buf))
                buf = []
                i = self._backtick(i + 1) if c == "`" else self._subst(i + 2, "cmd")
                continue
            buf.append(c)
            i += 1
        raise ValueError("unterminated double quote")

    def _backtick(self, i: int) -> int:
        s, n = self.s, len(self.s)
        body, j = [], i
        while j < n and s[j] != "`":
            if s[j] == "\\" and j + 1 < n:
                body.append(s[j + 1] if s[j + 1] in "`\\$" else s[j:j + 2])
                j += 2
                continue
            body.append(s[j])
            j += 1
        if j >= n:
            raise ValueError("unterminated backtick")
        self._add_sub("".join(body), "cmd")
        return j + 1

    def _subst(self, start: int, kind: str) -> int:
        sub = _Pre(self.s, self.level + 1)
        end = sub.scan(start, stop_paren=True)
        self._add_sub(self.s[start:end - 1], kind)
        return end

    def _heredoc_op(self, i: int) -> int:
        s, n = self.s, len(self.s)
        j = i + 2
        strip = s.startswith("-", j)
        if strip:
            j += 1
        while j < n and s[j] in " \t":
            j += 1
        k, delim = j, []
        while k < n and s[k] not in " \t\n;&|()<>":
            ch = s[k]
            if ch in "'\"":
                e = s.find(ch, k + 1)
                if e < 0:
                    raise ValueError("unterminated quote in heredoc delimiter")
                delim.append(s[k + 1:e])
                k = e + 1
            elif ch == "\\" and k + 1 < n:
                delim.append(s[k + 1])
                k += 2
            else:
                delim.append(ch)
                k += 1
        word = s[j:k]
        self.out.append(f" << {word} ")
        if word:
            self.heredocs += 1
            if self.heredocs > MAX_HEREDOCS:
                raise ValueError("too many heredocs")
            quoted = any(q in word for q in "'\"\\")
            self.pending.append(("".join(delim), strip, quoted))
        return k

    def _bodies(self, i: int, line: str) -> int:
        s, n = self.s, len(self.s)
        feeds_shell = bool(self.pending) and bool(_SHELL_ON_LINE.search(line))
        for delim, strip, quoted in self.pending:
            start = i
            while True:
                _tick()
                if i >= n:                                 # no terminator: runs to the end
                    body, i = s[start:], n
                    break
                k = s.find("\n", i)
                k = n if k < 0 else k
                ln = s[i:k]
                if (ln.lstrip("\t") if strip else ln) == delim:
                    body, i = s[start:i], min(k + 1, n)
                    break
                i = k + 1
            self.bodies.append((body, feeds_shell))
            if not quoted and not feeds_shell:
                # An unquoted delimiter: the body is expanded, so its $(...) and `...` run.
                p = _Pre(body, self.level + 1)
                p.expand_only()
                for b, kind in zip(p.subs, p.kinds):
                    self.subs.append(b)
                    self.kinds.append(kind)
        self.pending = []
        return i


class _Seg(list):
    """One simple command's words, plus how it was fed: after a pipe, and here-strings."""

    def __init__(self):
        super().__init__()
        self.pipe_in = False
        self.herestrings: list = []


def _segments(text: str) -> list:
    """Simple commands, split on control operators, without redirections."""
    lex = shlex.shlex(text, posix=True, punctuation_chars=True)
    lex.whitespace_split = True
    lex.commenters = ""                       # comments were removed by _Pre (word start only)
    segs, cur, skip_next, herestr, piped = [], _Seg(), False, False, False
    for tok in lex:
        _tick()
        if tok and all(c in "();&|<>" for c in tok):
            for op in _OPS_RE.findall(tok):
                if "<" in op or ">" in op:
                    if cur and cur[-1].isdigit():
                        cur.pop()             # the fd number in 2>&1, 2> err.log
                    skip_next = True          # the target is a file, fd or heredoc word
                    herestr = op == "<<<"
                else:
                    if cur:
                        segs.append(cur)
                    cur = _Seg()
                    piped = op in ("|", "|&")
                    cur.pipe_in = piped
            continue
        if skip_next:
            skip_next = False
            if herestr:
                cur.herestrings.append(tok)
                herestr = False
            continue
        cur.append(tok)
    if cur:
        segs.append(cur)
    return segs


def _skip_opts(seg: list, i: int, value_opts: set, stop_at_positional: int = 0) -> int:
    """Skip a wrapper's options (and `stop_at_positional` positional words after them)."""
    while i < len(seg) and seg[i].startswith("-") and seg[i] != "-":
        if seg[i] == "--":
            i += 1
            break
        i += 2 if seg[i] in value_opts else 1
    return min(i + stop_at_positional, len(seg))


def _strip_wrappers(seg: list) -> tuple:
    """Drop VAR=val prefixes, shell keywords and wrappers like sudo/env/timeout.

    Returns (remaining tokens, info) where info has: dynamic (xargs), wrapped (a wrapper
    was seen), env_override (a registry/index variable set for this command), split (an
    `env -S` string to parse as its own command)."""
    info = {"dynamic": False, "wrapped": False, "env_override": None, "split": None}
    i = 0
    while i < len(seg):
        t = seg[i]
        base = os.path.basename(t)
        if re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", t):
            if REGISTRY_ENV.match(t.split("=", 1)[0]):
                info["env_override"] = t.split("=", 1)[0]
            i += 1
        elif t in KEYWORDS:
            i += 1
        elif t == "function":                          # function f { ...; }
            i += 2
        elif base in ("sudo", "doas"):
            info["wrapped"] = True
            i = _skip_opts(seg, i + 1, {"-u", "-g", "-h", "-p", "-C", "-D", "-r", "-t", "-U", "-T", "-c"})
        elif base == "env":
            info["wrapped"] = True
            i += 1
            while i < len(seg) and seg[i].startswith("-") and seg[i] != "-":
                if seg[i] in ("-S", "--split-string") and i + 1 < len(seg):
                    info["split"] = seg[i + 1]
                    i += 2
                elif seg[i].startswith("--split-string="):
                    info["split"] = seg[i].split("=", 1)[1]
                    i += 1
                else:
                    i += 2 if seg[i] in ("-u", "--unset", "-C", "--chdir") else 1
        elif base == "nice":
            info["wrapped"] = True
            i = _skip_opts(seg, i + 1, {"-n"})
        elif base == "timeout":
            info["wrapped"] = True
            i = _skip_opts(seg, i + 1, {"-s", "-k"}, stop_at_positional=1)     # DURATION
        elif base in ("nohup", "command", "exec", "time", "builtin", "stdbuf", "ionice", "chronic",
                      "caffeinate", "corepack"):
            info["wrapped"] = True
            i = _skip_opts(seg, i + 1, {"-a", "-i", "-o", "-e", "-c", "-n", "-p"})
        elif base == "xargs":
            info["dynamic"] = info["wrapped"] = True
            i = _skip_opts(seg, i + 1, {"-I", "-n", "-P", "-d", "-a", "-E", "-L", "-s"})
        else:
            break
    return seg[i:], info


def _npm_spec(spec: str) -> tuple:
    if re.match(r"^(?:\.|/|~|[A-Za-z]:\\)", spec) or "\\" in spec or re.search(r"\.(?:tgz|tar\.gz|tar)$", spec):
        raise Uncheckable(f"a local path ({safe(spec, 60)})")
    if "://" in spec or re.match(r"^(?:git\+?\w*|github|gitlab|bitbucket|gist|file|ssh|https?|link|workspace|portal|patch):", spec):
        raise Uncheckable(f"a URL / git / file source ({safe(spec, 60)})")
    m = re.match(r"^[^@/][^@]*@npm:(.+)$", spec)             # alias@npm:real@range
    if m:
        spec = m.group(1)
    if "/" in spec and not spec.startswith("@"):
        raise Uncheckable(f"a GitHub shorthand ({safe(spec, 60)})")
    at = spec.rfind("@")
    name, ver = (spec[:at], spec[at + 1:]) if at > 0 else (spec, None)
    if not NPM_NAME.match(name):
        raise Uncheckable(f"a name that is not a valid npm package name ({safe(name, 60)})")
    return name, (ver if ver and EXACT_NPM.match(ver) else None)


def _pip_spec(spec: str) -> tuple:
    if re.match(r"^(?:\.|/|~|[A-Za-z]:\\)", spec) or re.search(r"\.(?:whl|tar\.gz|zip|tar\.bz2)$", spec):
        raise Uncheckable(f"a local path or archive ({safe(spec, 60)})")
    if "://" in spec or spec.startswith("git+") or "@" in spec:
        raise Uncheckable(f"a URL / VCS reference ({safe(spec, 60)})")
    m = re.match(r"^([A-Za-z0-9][A-Za-z0-9._-]*)(\[[^\]]*\])?\s*(.*)$", spec)
    if not m or not PYPI_NAME.match(m.group(1)):
        raise Uncheckable(f"a name that is not a valid PyPI project name ({safe(spec, 60)})")
    rest = m.group(3).split(";")[0].strip()
    exact = EXACT_PEP440.match(rest)
    return m.group(1), (exact.group(1) if exact else None)


def _config_sets_registry(cmd: str, rest: list) -> bool:
    """`npm config set registry ...`, `pip config set global.index-url ...`."""
    if rest[:2] != ["config", "set"] or len(rest) < 3:
        return False
    key = rest[2].lower()
    return "registry" in key or "index" in key or "find-links" in key


def _shell_script(toks: list):
    """For `bash|sh|zsh|dash|ksh ...`: ("c", script) for -c (any cluster: -lc, -ec ...),
    ("stdin", None) when it reads its script from stdin, or (None, None) for a script file."""
    args = toks[1:]
    for k, t in enumerate(args):
        if _SHELL_C.match(t):
            rest = [a for a in args[k + 1:] if not a.startswith("-")]
            return ("c", rest[0]) if rest else (None, None)
    positional = [a for a in args if not a.startswith("-") and a != "+o"]
    if not positional or "-s" in args:
        return "stdin", None
    return None, None


def _echo_text(toks: list):
    """The text an `echo`/`printf` command prints, or None for any other command."""
    if not toks:
        return None
    cmd = os.path.basename(toks[0])
    if cmd == "echo":
        args = toks[1:]
        while args and re.match(r"^-[neE]+$", args[0]):
            args = args[1:]
        return " ".join(args).replace("\\n", "\n")
    if cmd == "printf":
        return " ".join(toks[1:]).replace("\\n", "\n")
    return None


def _proc_script(pre: _Pre, tok: str, depth: int):
    """The script produced by a <(...) process substitution token, when it is an echo/printf."""
    m = _SUBST_RE.fullmatch(tok)
    if not m or pre.kinds[int(m.group(1))] != "proc":
        return None
    inner = _Pre(pre.subs[int(m.group(1))], depth + 1)
    inner.scan()
    segs = _segments(inner.text())
    return _echo_text(_strip_wrappers(segs[-1])[0]) if segs else None


_MANAGER_VAR = re.compile(r"(?i)^\$\{?(?:\w*_)?(?:pm|npm|pnpm|yarn|bun|pip3?|uv|package_?manager|pkg_?manager|"
                          r"pkg_?mgr|installer|python3?)(?:_\w*)?\}?$")


def find_installs(command: str, depth: int = 0) -> list:
    """[(ecosystem, name, exact_version_or_None)]. Raises Uncheckable (ask), ValueError
    (unparseable) or ParseTimeout (PARSE_BUDGET exceeded)."""
    if depth == 0 and _PARSE["end"] is None:
        _PARSE["end"] = time.monotonic() + PARSE_BUDGET
        try:
            return find_installs(command, depth)
        finally:
            _PARSE["end"] = None
    if depth > MAX_DEPTH:
        if looks_like_install(command):
            raise Uncheckable("an install nested too deeply in shell commands to parse")
        return []
    pre = _Pre(command)
    pre.scan()
    out: list = []
    for body in pre.subs:                       # $(...), `...`, <(...) run as commands
        out += find_installs(body, depth + 1)
    for body, feeds_shell in pre.bodies:       # heredoc text is a script only when fed to a shell
        if feeds_shell:
            out += find_installs(body, depth + 1)
    override = None
    prev: list = []
    for seg in _segments(pre.text()):
        toks, info = _strip_wrappers(seg)
        producer, prev = prev, toks
        if info["env_override"] and not toks:    # FOO=x on its own: a shell variable from here on
            override = info["env_override"]
        if info["split"]:
            out += find_installs(info["split"], depth + 1)
        if not toks:
            continue
        cmd = re.sub(r"(?i)\.(?:cmd|exe|ps1)$", "", os.path.basename(toks[0]))
        if cmd == "export":
            for t in toks[1:]:
                if REGISTRY_ENV.match(t.split("=", 1)[0]) and "=" in t:
                    override = t.split("=", 1)[0]
            continue
        if cmd in SHELLS or cmd in ("source", "."):
            mode, script = _shell_script(toks) if cmd in SHELLS else ("stdin", None)
            scripts = []
            if mode == "c" and script is not None:
                scripts.append(script)
            if mode == "stdin":
                scripts += seg.herestrings                          # bash <<< 'npm i x'
                if seg.pipe_in:                                     # echo 'npm i x' | sh
                    text = _echo_text(producer)
                    if text is not None:
                        scripts.append(text)
            for t in toks[1:]:                                      # bash <(echo ...), source <(...)
                text = _proc_script(pre, t, depth)
                if text is not None:
                    scripts.append(text)
            for sc in scripts:
                out += find_installs(sc, depth + 1)
            continue
        if cmd == "su":
            for k, t in enumerate(toks[1:], 1):
                if (_SHELL_C.match(t) or t == "--command") and k + 1 < len(toks):
                    out += find_installs(toks[k + 1], depth + 1)
                    break
                if t.startswith("--command="):
                    out += find_installs(t.split("=", 1)[1], depth + 1)
                    break
            continue
        if cmd == "eval":
            out += find_installs(" ".join(toks[1:]), depth + 1)
            continue
        if PY_RE.match(cmd):
            j = 1
            while j < len(toks) and toks[j].startswith("-") and toks[j] not in ("-m", "-c") \
                    and not toks[j].startswith("-m"):
                j += 2 if toks[j] in ("-X", "-W") else 1
            module, after = None, j
            if j < len(toks) and toks[j] == "-m" and j + 1 < len(toks):
                module, after = toks[j + 1], j + 2
            elif j < len(toks) and toks[j].startswith("-m") and len(toks[j]) > 2:
                module, after = toks[j][2:], j + 1
            if module in ("pip", "uv"):
                toks, cmd = [module, *toks[after:]], module
        eco = None
        flags: list = []
        args: list = []
        if cmd in MANAGERS:
            rest = toks[1:]
            if _config_sets_registry(cmd, rest):
                override = f"{cmd} config set {safe(rest[2], 40)}"
                continue
            if cmd == "yarn" and rest[:1] == ["global"]:
                rest = rest[1:]
            if cmd == "yarn" and rest[:1] == ["workspace"]:
                rest = rest[2:]
            vf = NPM_VALUE_FLAGS | NPM_SHORT_VALUE[cmd]
            j = _first_positional(rest, vf)
            if j is not None and rest[j] in MANAGERS[cmd]:
                eco, args, flags = "npm", rest[j + 1:], rest[:j]
        elif PIP_RE.match(cmd):
            rest = toks[1:]
            if _config_sets_registry(cmd, rest):
                override = f"pip config set {safe(rest[2], 40)}"
                continue
            j = _first_positional(rest, PIP_VALUE_FLAGS)
            if j is not None and rest[j] == "install":
                eco, args, flags = "pypi", rest[j + 1:], rest[:j]
            elif j is not None and rest[j] == "download":
                raise Uncheckable("pip download (it builds source distributions, which runs their setup code)")
        elif cmd == "uv":
            rest = toks[1:]
            j = _first_positional(rest, PIP_VALUE_FLAGS)
            if j is not None:
                if rest[j] == "add":
                    eco, args, flags = "pypi", rest[j + 1:], rest[:j]
                elif rest[j] in ("pip", "tool"):
                    sub = rest[j + 1:]
                    k = _first_positional(sub, PIP_VALUE_FLAGS)            # uv pip --quiet install
                    if k is not None and sub[k] == "install":
                        eco, args, flags = "pypi", sub[k + 1:], rest[:j] + sub[:k]
                    elif k is not None and sub[k] == "run" and rest[j] == "tool":
                        _ask_on_with(sub[k + 1:])
                elif rest[j] == "run":
                    _ask_on_with(rest[j + 1:])
        if eco is None:
            joined = " ".join(toks)
            m = _SUBST_RE.search(toks[0])
            if len(toks) > 1 and toks[1] in ("add", "install", "i"):
                if _MANAGER_VAR.match(toks[0]) or (m and _MGR_WORD.search(pre.subs[int(m.group(1))])):
                    raise Uncheckable("a package manager chosen at run time")
            if info["wrapped"] and looks_like_install(joined):
                raise Uncheckable(f"an install behind a wrapper this hook does not parse ({safe(joined, 60)})")
            continue
        if info["dynamic"]:
            raise Uncheckable("package names supplied at run time (xargs)")
        why = info["env_override"] or override
        if why:
            raise Uncheckable(f"a registry/index override ({safe(why, 60)})")
        out += _packages(eco, flags + args, cmd)
    return out


def _ask_on_with(args: list) -> None:
    """`uv run --with x`, `uv tool run --with x`: packages installed for the run."""
    for t in args:
        if t in ("--with", "-w", "--with-requirements", "--with-editable") or \
                t.startswith(("--with=", "--with-requirements=", "--with-editable=")) or re.match(r"^-w.", t):
            raise Uncheckable("packages added for a single run (uv run --with)")


def _first_positional(toks: list[str], value_flags: set) -> int | None:
    i = 0
    while i < len(toks):
        t = toks[i]
        if t.startswith("-"):
            i += 2 if (t in value_flags) else 1
            continue
        return i
    return None


def _packages(eco: str, args: list[str], manager: str = "npm") -> list[tuple[str, str, str | None]]:
    if eco == "npm":
        value_flags = NPM_VALUE_FLAGS | NPM_SHORT_VALUE.get(manager, set())
    else:
        value_flags = PIP_VALUE_FLAGS
    pkgs, i = [], 0
    while i < len(args):
        t = args[i]
        if t.startswith("-") and t != "-":
            flag = t.split("=", 1)[0]
            if eco == "npm":
                if flag in NPM_UNCHECKABLE or NPM_REGISTRY_FLAG.match(flag):
                    raise Uncheckable(f"installs from {NPM_UNCHECKABLE.get(flag, 'a custom npm registry')}")
            else:
                if flag in PIP_UNCHECKABLE:
                    raise Uncheckable(f"installs from {PIP_UNCHECKABLE[flag]}")
                if not t.startswith("--") and len(t) > 2:
                    # -rreq.txt, -e., -ihttps://..., or combined short flags (-Ur req.txt).
                    if t[1] in PIP_ATTACHED_UNCHECKABLE:
                        raise Uncheckable(f"installs from {PIP_ATTACHED_UNCHECKABLE[t[1]]} ({safe(t, 60)})")
                    if t[1] in PIP_SHORT_VALUE_LETTERS:
                        i += 1                    # -tDIR, -p3.12: value attached
                        continue
                    for k, ch in enumerate(t[1:], 1):   # boolean cluster, e.g. -qU or -Ur
                        if ch in PIP_ATTACHED_UNCHECKABLE and ch != "c":
                            raise Uncheckable(f"installs from {PIP_ATTACHED_UNCHECKABLE[ch]} ({safe(t, 60)})")
                        if ch in PIP_SHORT_VALUE_LETTERS:
                            i += 1 if k < len(t) - 1 else 2
                            break
                    else:
                        i += 1
                    continue
            i += 2 if (t in value_flags) else 1
            continue
        if "$" in t or "`" in t or "*" in t or "?" in t:
            raise Uncheckable(f"a package name built at run time ({safe(t, 60)})")
        if t == "@":
            raise Uncheckable("a direct URL reference (name @ url)")
        name, ver = _npm_spec(t) if eco == "npm" else _pip_spec(t)
        pkgs.append((eco, name, ver))
        i += 1
    return pkgs


# --- Typosquat ----------------------------------------------------------------------

def _osa(a: str, b: str, cap: int = 3) -> int:
    """Optimal-string-alignment distance (edits incl. one adjacent swap), early exit at cap."""
    if abs(len(a) - len(b)) >= cap:
        return cap
    prev2, prev = None, list(range(len(b) + 1))
    for i in range(1, len(a) + 1):
        cur = [i] + [0] * len(b)
        for j in range(1, len(b) + 1):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            cur[j] = min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + cost)
            if i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                cur[j] = min(cur[j], prev2[j - 2] + 1)
        prev2, prev = prev, cur
    return min(prev[-1], cap)


def _norm(eco: str, name: str) -> str:
    return re.sub(r"[-_.]+", "-", name.lower()) if eco == "pypi" else name.lower()


def typosquat_of(eco: str, name: str) -> tuple[str, int] | None:
    """(popular name, edit distance) when `name` is a lookalike of a popular name.

    The limit is 1 edit for popular names under 10 characters and 2 edits from 10 up;
    a name that differs only in separators (py-yaml / pyyaml) counts as 0 edits."""
    popular = NPM_POPULAR if eco == "npm" else PYPI_POPULAR
    n = _norm(eco, name)
    if n in popular:
        return None
    bare = re.sub(r"[-_.]", "", n)
    for p in sorted(popular):
        if len(p) < 4:
            continue
        if bare == re.sub(r"[-_.]", "", p):
            return p, 0
        limit = 2 if len(p) >= 10 else 1
        d = _osa(n, p)
        if d <= limit:
            return p, d
    return None


def _typo_reason(eco: str, sq: tuple[str, int]) -> str:
    p, d = sq
    what = "package" if eco == "npm" else "project"
    how = "differs only in separators from" if d == 0 else f"is {d} edit{'s' if d > 1 else ''} from"
    return (f"name {how} the popular {what} '{p}' (typosquat candidate; lookalike limit: 1 edit "
            f"below 10 characters, 2 from 10)")


# --- Network checks ------------------------------------------------------------------

class Budget:
    def __init__(self, seconds: float):
        self.end = time.monotonic() + seconds

    def left(self) -> float:
        return self.end - time.monotonic()


def _get(url: str, budget: Budget, accept: str = "application/json"):
    """(status, body, error). No retries: the whole hook has a few seconds."""
    if os.environ.get("SECAUDIT_PKG_GATE_OFFLINE") == "1":
        return None, None, "offline mode (SECAUDIT_PKG_GATE_OFFLINE=1)"
    t = min(REQ_TIMEOUT, budget.left())
    if t < 0.2:
        return None, None, "time budget exhausted"
    req = urllib.request.Request(url, headers={"User-Agent": UA, "Accept": accept})
    try:
        with urllib.request.urlopen(req, timeout=t) as r:
            raw = r.read(MAX_BODY + 1)
        if len(raw) > MAX_BODY:
            return None, None, "response too large"
        try:
            return 200, json.loads(raw), None
        except ValueError:
            return None, None, "malformed JSON"
    except urllib.error.HTTPError as e:
        e.close()
        if e.code == 404:
            return 404, None, None
        return None, None, f"HTTP {e.code}"
    except Exception as e:
        return None, None, safe(f"{type(e).__name__}: {e}", 100)


def _date(v):
    if not isinstance(v, str):
        return None
    try:
        d = datetime.datetime.fromisoformat(v.replace("Z", "+00:00"))
    except ValueError:
        return None
    return d if d.tzinfo else d.replace(tzinfo=datetime.timezone.utc)


def _days_since(d) -> int | None:
    return (datetime.datetime.now(datetime.timezone.utc) - d).days if d else None


_PRE_ALIASES = {"alpha": "a", "beta": "b", "c": "rc", "pre": "rc", "preview": "rc", "rev": "post", "r": "post"}


def pep440_key(v: str):
    """Comparable form of a PEP 440 version: 1.0 == 1.0.0 == v1.0, 1.0RC1 == 1.0rc1."""
    s = v.strip().lower()
    s = s[1:] if s.startswith("v") else s
    m = re.match(r"^(?:(\d+)!)?(\d+(?:\.\d+)*)(.*)$", s)
    if not m:
        return ("", s)
    rel = [int(x) for x in m.group(2).split(".")]
    while len(rel) > 1 and rel[-1] == 0:
        rel.pop()
    rest = m.group(3).split("+")[0]
    parts = []
    for word, num in re.findall(r"([a-z]+)[-_.]?(\d*)", rest):
        parts.append((_PRE_ALIASES.get(word, word), int(num or 0)))
    if re.match(r"^-\d+$", rest):                     # 1.0-1 is a post-release
        parts = [("post", int(rest[1:]))]
    return (int(m.group(1) or 0), tuple(rel), tuple(parts))


class Result:
    def __init__(self, eco, name):
        self.eco, self.name, self.decision, self.reasons, self.notes = eco, name, None, [], []

    def ask(self, why):
        if self.decision != "deny":
            self.decision = "ask"
        self.reasons.append(why)

    def deny(self, why):
        if NUMERICISH.match(self.name):
            self.ask(why + "; not denied because the name is only digits or date-like, so it is more "
                     "likely a flag value this hook mis-read")
            return
        self.decision = "deny"
        self.reasons.append(why)


def check_npm(name: str, version: str | None, budget: Budget) -> Result:
    r = Result("npm", name)
    sq = typosquat_of("npm", name)
    path = name.replace("/", "%2F")
    st, doc, err = _get(f"{NPM_REGISTRY}/{path}/{version or 'latest'}", budget)
    if err:
        if sq:
            r.ask(_typo_reason("npm", sq))
        r.ask(f"registry check did not complete ({err})")
        return r
    if st == 404 or not isinstance(doc, dict):
        if sq:
            r.ask(_typo_reason("npm", sq))
        st2, pk, err2 = _get(f"{NPM_REGISTRY}/{path}", budget, "application/vnd.npm.install-v1+json")
        if err2:
            r.ask(f"registry check did not complete ({err2})")
        elif st2 == 404:
            msg = "does not exist on the public npm registry: a slopsquat candidate (a name an attacker can register)"
            if name.startswith("@"):
                r.ask(msg + "; if this scope comes from a private registry, approve only if you expected that")
            else:
                r.deny(msg)
        else:
            r.ask(f"exists, but {'version ' + version if version else 'no latest release'} is not published (unpublished or removed?)")
        return r
    holder = isinstance(doc.get("version"), str) and doc["version"].endswith("-security")
    if holder:
        r.ask("npm security holding package: npm removed the original (often a malicious typosquat); "
              "you probably meant a different name")
    scripts = doc.get("scripts") if isinstance(doc.get("scripts"), dict) else {}
    hooks = [k for k in ("preinstall", "install", "postinstall") if scripts.get(k)]
    if hooks:
        r.notes.append(f"runs {'/'.join(hooks)} script(s) at install time")
    # Age: first publish, from deps.dev; a package too new for deps.dev falls back to the packument.
    created = None
    dname = urllib.parse.quote(name, safe="")
    st, pdoc, err = _get(f"{DEPSDEV}/npm/packages/{dname}", budget)
    if st == 200 and isinstance(pdoc, dict):
        dates = [_date(v.get("publishedAt")) for v in pdoc.get("versions") or [] if isinstance(v, dict)]
        dates = [d for d in dates if d]
        created = min(dates) if dates else None
    if created is None:
        st, full, err = _get(f"{NPM_REGISTRY}/{path}", budget)
        if st == 200 and isinstance(full, dict) and isinstance(full.get("time"), dict):
            created = _date(full["time"].get("created"))
    _age(r, created, err)
    st, dl, err = _get(f"{NPM_DOWNLOADS}/{path}", budget)
    downloads = None
    if err:
        r.ask(f"download count unavailable ({err})")
    elif st == 404 or not isinstance(dl, dict) or not isinstance(dl.get("downloads"), int):
        r.ask("no download statistics yet (new or unindexed package)")
    else:
        downloads = dl["downloads"]
        if downloads < MIN_WEEKLY_DOWNLOADS:
            r.ask(f"only {downloads} downloads last week (< {MIN_WEEKLY_DOWNLOADS})")
    age = _days_since(created)
    established = (downloads is not None and downloads >= ESTABLISHED_WEEKLY_DOWNLOADS
                   and age is not None and age >= ESTABLISHED_DAYS)
    if sq and (holder or not established):
        r.ask(_typo_reason("npm", sq))
    return r


def check_pypi(name: str, version: str | None, budget: Budget) -> Result:
    r = Result("pypi", name)
    sq = typosquat_of("pypi", name)
    st, doc, err = _get(f"{PYPI_JSON}/{urllib.parse.quote(name, safe='')}/json", budget)
    if err:
        if sq:
            r.ask(_typo_reason("pypi", sq))
        r.ask(f"PyPI check did not complete ({err})")
        return r
    if st == 404:
        if sq:
            r.ask(_typo_reason("pypi", sq))
        r.deny("does not exist on PyPI: a slopsquat candidate (a name an attacker can register)")
        return r
    if not isinstance(doc, dict):
        if sq:
            r.ask(_typo_reason("pypi", sq))
        r.ask("PyPI returned an unexpected response")
        return r
    releases = doc.get("releases") if isinstance(doc.get("releases"), dict) else {}
    times = [_date(f.get("upload_time_iso_8601")) for files in releases.values() if isinstance(files, list)
             for f in files if isinstance(f, dict)]
    times = [t for t in times if t]
    created = min(times) if times else None
    _age(r, created, None if times else "no uploaded files listed")
    if version and not any(isinstance(k, str) and pep440_key(k) == pep440_key(version) for k in releases):
        r.ask(f"version {version} is not published on PyPI")
    urls = doc.get("urls") if isinstance(doc.get("urls"), list) else []
    if urls and not any(isinstance(u, dict) and u.get("packagetype") == "bdist_wheel" for u in urls):
        r.notes.append("latest release is sdist-only: its build backend (setup.py) runs at install time")
    age = _days_since(created)
    if sq and not (age is not None and age >= ESTABLISHED_DAYS_PYPI):   # PyPI publishes no download counts
        r.ask(_typo_reason("pypi", sq))
    return r


def _age(r: Result, created, err):
    if created is None:
        r.ask(f"could not determine when it was first published{f' ({err})' if err else ''}")
        return
    days = _days_since(created)
    if days < YOUNG_DAYS:
        r.ask(f"first published {days} day(s) ago (< {YOUNG_DAYS})")


# --- Decision ------------------------------------------------------------------------

def evaluate(command: str) -> tuple[str | None, str, str | None]:
    """(decision or None, reason, additionalContext or None)."""
    started = time.monotonic()
    if len(command) > MAX_PARSE:
        if looks_like_install(command):
            return "ask", (f"pkg-gate: this command is too long to parse ({len(command)} characters) and "
                           "looks like it contains a package install; not checked."), None
        return None, "", None
    try:
        pkgs = find_installs(command)
    except Uncheckable as e:
        return "ask", f"pkg-gate: this install uses {e}; it cannot be checked against the public registry. Review it before approving.", None
    except ParseTimeout:
        return "ask", (f"pkg-gate: could not finish parsing this command within {PARSE_BUDGET:g} s; "
                       "not checked."), None
    except (ValueError, RecursionError):        # unbalanced quotes etc.
        if looks_like_install(command):
            return "ask", "pkg-gate: could not parse this command, and it looks like a package install; not checked.", None
        return None, "", None
    if not pkgs:
        return None, "", None
    pkgs = list(dict.fromkeys(pkgs))
    extra = pkgs[MAX_PKGS:]
    pkgs = pkgs[:MAX_PKGS]
    # Parsing time comes out of the network budget, so the whole hook stays inside its timeout.
    budget = Budget(max(1.0, DEADLINE - (time.monotonic() - started)))
    results: dict = {}

    def work(i, eco, name, ver):
        try:
            results[i] = (check_npm if eco == "npm" else check_pypi)(name, ver, budget)
        except Exception as e:                      # a bug must not read as "passed"
            res = Result(eco, name)
            res.ask(f"check failed ({type(e).__name__})")
            results[i] = res

    threads = [threading.Thread(target=work, args=(i, *p), daemon=True) for i, p in enumerate(pkgs)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(max(0.0, budget.left() + 0.5))
    final: list[Result] = []
    for i, (eco, name, _ver) in enumerate(pkgs):
        res = results.get(i)
        if res is None:
            res = Result(eco, name)
            res.ask(f"check did not finish within {DEADLINE:.0f}s")
        final.append(res)
    if extra:
        res = Result(extra[0][0], f"{len(extra)} more package(s)")
        res.ask(f"not checked (more than {MAX_PKGS} packages in one command)")
        final.append(res)

    no_deny = os.environ.get("SECAUDIT_PKG_GATE_NO_DENY") == "1"
    decision = None
    for res in final:
        d = "ask" if (res.decision == "deny" and no_deny) else res.decision
        if d == "deny" or (d == "ask" and decision is None):
            decision = d
    parts = []
    for res in final:
        bits = res.reasons + res.notes
        if bits:
            parts.append(f"{res.eco} '{safe(res.name, 80)}': " + "; ".join(safe(b, 200) for b in bits))
    if decision == "deny":
        reason = ("pkg-gate blocked this install. " + " | ".join(parts) +
                  ". Do not guess a similar name: confirm the real package name with the user or the "
                  "project's documentation first.")
    elif decision == "ask":
        reason = "pkg-gate: review before installing. " + " | ".join(parts) + "."
    else:
        notes = " | ".join(parts)
        return None, "", (f"pkg-gate checked {len(final)} package(s): registry checks passed. Note: {notes}."
                          if notes else None)
    return decision, safe(reason, 1500), None


def emit(out, decision, reason, context) -> None:
    spec = {"hookEventName": "PreToolUse"}
    if decision:
        spec["permissionDecision"] = decision
        spec["permissionDecisionReason"] = reason
    if context:
        spec["additionalContext"] = safe(context, 1500)
    out.write(json.dumps({"hookSpecificOutput": spec}) + "\n")


TOO_LARGE = ("pkg-gate: the command is too large to inspect (over 1 MB) and looks like it contains a "
             "package install; not checked.")


def main(stdin=None, stdout=None) -> int:
    stdin, stdout = stdin or sys.stdin, stdout or sys.stdout
    try:
        raw = stdin.read(MAX_READ + 1)
    except Exception:
        return 0
    if len(raw) > MAX_STDIN:
        # Not parsed. Ask only when it is a Bash call that looks like it installs something.
        if re.search(r'"tool_name"\s*:\s*"Bash"', raw[:4096] + raw[-4096:]) and looks_like_install(raw):
            emit(stdout, "ask", TOO_LARGE, None)
        return 0
    try:
        data = json.loads(raw)
    except Exception:
        return 0                      # not the documented input: no decision, normal flow
    if not isinstance(data, dict) or data.get("tool_name") != "Bash":
        return 0
    ti = data.get("tool_input")
    command = ti.get("command") if isinstance(ti, dict) else None
    if not isinstance(command, str):
        return 0
    try:
        decision, reason, context = evaluate(command)
    except Exception as e:            # an install we failed to check is never waved through
        if not looks_like_install(command):
            return 0
        decision, reason, context = "ask", f"pkg-gate failed while checking ({type(e).__name__}); not checked.", None
    if decision or context:
        emit(stdout, decision, reason, context)
    return 0


if __name__ == "__main__":
    sys.exit(main())
