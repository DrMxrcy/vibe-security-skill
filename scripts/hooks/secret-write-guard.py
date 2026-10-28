#!/usr/bin/env python3
"""Claude Code PreToolUse hook: ask before secret-shaped content is written.

Opt-in. Install it yourself from the settings snippet in scripts/hooks/README.md; nothing
in secaudit installs it for you. It is a best-effort tripwire, not a security boundary:
if the hook is disabled, crashes or times out, Claude Code carries on without it (fails
open), and a secret that does not match a known shape passes unnoticed.

It reads the documented PreToolUse input (https://code.claude.com/docs/en/hooks) and
scans the text about to be written:

    Write         tool_input.content
    Edit          tool_input.new_string
    MultiEdit     tool_input.edits[].new_string
    NotebookEdit  tool_input.new_source
    Bash          tool_input.command (echo/printf/heredoc/export of a secret)

for AWS access key IDs (AKIA/ASIA), GitHub tokens (ghp_/gho_/ghu_/ghs_/ghr_, github_pat_),
GitLab (glpat-), npm (npm_), SendGrid (SG.), Twilio (SK/AC + 32 hex) and DigitalOcean
(dop_v1_) tokens, Stripe live keys (sk_live_/rk_live_), Slack tokens (xox?-, xapp-) and webhook URLs, OpenAI
keys (sk-proj-/sk-svcacct-/sk-admin-/sk-None- and the legacy sk- + 48 form), Anthropic
keys, Google API keys (AIza), Hugging Face tokens (hf_), private-key PEM blocks,
JWT-shaped tokens, `Bearer <token>` values, URLs with an embedded password
(postgres://user:pass@host), and high-entropy values assigned to a name containing SECRET /
TOKEN / PASSWORD / PWD / API_KEY / PRIVATE_KEY / ACCESS_KEY / AUTH_KEY or ending in _KEY
(the "generic assignment" rule, which also reads os.environ['NAME'] = '...').

On a match it answers "ask" — never "deny", never "allow" — naming the rule that matched
and a redacted preview (the first 4 characters of the value only; never the variable name,
which can itself hold secret text, and never the length), so the user decides. Obvious
placeholders are ignored (xxx, example, your_..., <...>, ${...}, process.env...,
os.environ...), as are the public dummy values vendors publish in their docs
(AKIAIOSFODNN7EXAMPLE, the jwt.io sample). The generic rule also skips file paths
(SECRET_FILE=/run/secrets/x), algorithm identifiers (PASSWORD_HASH_ALGO=argon2id...) and
id/config-style names (API_KEY_ID, TOKEN_TTL, SECRET_NAME) and values that are names
(CONSTANT_NAMES, snake_case_words, ARNs). A PEM header counts only when the next lines
hold a contiguous run of at least 40 base64 characters. In .env.example-style files and
test/fixture paths the generic rule is skipped; provider-shaped keys are still flagged
there, because a real key pasted into an example file is a classic leak.

Limits, so a big write cannot push the hook past its timeout (which would fail open):
it scans at most the first 2 MB of a write; lines are split with str.find (no regex), and
the generic rule reads at most the first and last 4 KB of any line longer than 8 KB
(minified bundles, embedded base64), names of up to 128 characters and values of 12 to
512 characters; every pattern is anchored on a literal prefix and bounded, so none can
backtrack far; and the 3 second budget is checked between lines and matches: if it runs
out the hook answers "ask" ("could not finish scanning") instead of letting the timeout
wave the write through. Python 3.8+ (no possessive quantifiers, which need 3.11).

Hook input that is not the documented JSON produces no output (no decision: the normal
permission flow applies). Pure Python: no grep, so no BSD-grep pitfalls with patterns
that begin with '-'.
"""

from __future__ import annotations

import sys

if sys.version_info < (3, 8):     # one valid decision instead of a traceback (which would fail open)
    sys.stdout.write('{"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "ask", '
                     '"permissionDecisionReason": "%s: this hook needs python3 >= 3.8 (it is running under '
                     '%d.%d), so nothing was checked. Point the hook command at a newer interpreter, e.g. '
                     'python3.11 /path/to/%s.py."}}\n' % (("secret-write-guard",) + tuple(sys.version_info[:2]) + ("secret-write-guard",)))
    sys.exit(0)

import bisect
import json
import math
import os
import re
import sys
import time

MAX_STDIN = 8 * 1024 * 1024
MAX_SCAN = 2 * 1024 * 1024
MAX_LINE = 8192           # generic rule: longer lines are read at head and tail only
LINE_EDGE = 4096
MAX_LISTED = 5
MAX_FINDINGS = 50
TIME_BUDGET = 3.0         # seconds; the settings snippet gives the hook 5

# (label, regex, group holding the secret value (0 = whole match), needles). A rule runs
# only when one of its needles occurs in the text (a fast substring test); the regexes use
# bounded, possessive repeats so a near-miss cannot backtrack.
# Each pattern starts with its literal prefix (so the regex engine can jump between
# occurrences) and checks the character before it with a fixed-width lookbehind. Where a
# near-miss could backtrack far, `(?=(X))\N` stands in for an atomic group / possessive
# repeat, which Python only gained in 3.11 (these hooks support 3.8+).
PROVIDER = [
    ("AWS access key ID", re.compile(r"A(?:KIA|SIA)(?<![A-Z0-9]A[KS]IA)[A-Z0-9]{16}(?![A-Z0-9])"), 0, ("AKIA", "ASIA")),
    ("GitHub token", re.compile(r"gh[pousr]_(?<![A-Za-z0-9_]gh[pousr]_)(?=([A-Za-z0-9]{36,255}))\1(?![A-Za-z0-9_])"), 0,
     ("ghp_", "gho_", "ghu_", "ghs_", "ghr_")),
    ("GitHub fine-grained token", re.compile(r"github_pat_(?<![A-Za-z0-9_]github_pat_)[A-Za-z0-9_]{60,255}"), 0,
     ("github_pat_",)),
    ("GitLab token", re.compile(r"glpat-(?<![A-Za-z0-9_-]glpat-)[A-Za-z0-9_-]{20,255}"), 0, ("glpat-",)),
    ("npm access token", re.compile(r"npm_(?<![A-Za-z0-9_]npm_)[A-Za-z0-9]{36}(?![A-Za-z0-9_])"), 0, ("npm_",)),
    ("Stripe live key", re.compile(r"[sr]k_live_(?<![A-Za-z0-9_][sr]k_live_)[A-Za-z0-9]{20,255}"), 0, ("_live_",)),
    ("Slack token", re.compile(r"x(?:ox[abposre]|app)-(?<![A-Za-z0-9]x(?:ox[abposre]|app)-)[A-Za-z0-9-]{10,255}"), 0,
     ("xox", "xapp-")),
    ("Slack webhook URL", re.compile(r"https://hooks\.slack\.com/(?:services|workflows|triggers)/[A-Za-z0-9_/-]{20,255}"), 0,
     ("hooks.slack.com",)),
    ("SendGrid API key", re.compile(r"SG\.(?<![A-Za-z0-9_-]SG\.)[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}(?![A-Za-z0-9_-])"), 0,
     ("SG.",)),
    ("Twilio key or account SID", re.compile(r"(?:SK|AC)(?<![A-Za-z0-9](?:SK|AC))[0-9a-f]{32}(?![0-9A-Za-z])"), 0,
     ("SK", "AC")),
    ("DigitalOcean token", re.compile(r"do[opr]_v1_(?<![A-Za-z0-9_]do[opr]_v1_)[a-f0-9]{64}(?![a-f0-9])"), 0,
     ("_v1_",)),
    ("Anthropic API key", re.compile(r"sk-ant-(?<![A-Za-z0-9]sk-ant-)[A-Za-z0-9_-]{20,255}"), 0, ("sk-ant-",)),
    ("OpenAI API key", re.compile(r"sk-(?<![A-Za-z0-9_-]sk-)(?:proj|svcacct|admin|None)-[A-Za-z0-9_-]{20,255}"), 0, ("sk-",)),
    ("OpenAI API key (legacy)", re.compile(
        r"sk-(?<![A-Za-z0-9_-]sk-)(?:[A-Za-z0-9]{48}|[A-Za-z0-9_-]{8,200}?T3BlbkFJ(?=([A-Za-z0-9_-]{8,200}))\1)"
        r"(?![A-Za-z0-9_-])"), 0, ("sk-",)),
    ("Google API key", re.compile(r"AIza(?<![A-Za-z0-9_-]AIza)[0-9A-Za-z_-]{35}(?![A-Za-z0-9_-])"), 0, ("AIza",)),
    ("Hugging Face token", re.compile(r"hf_(?<![A-Za-z0-9_]hf_)(?=([A-Za-z0-9]{30,255}))\1(?![A-Za-z0-9_])"), 0, ("hf_",)),
    ("private key", re.compile(r"-----BEGIN (?:[A-Z0-9]+ ){0,4}PRIVATE KEY(?: BLOCK)?-----"), 0, ("PRIVATE KEY",)),
    ("JWT", re.compile(r"eyJ(?<![A-Za-z0-9_-]eyJ)(?=([A-Za-z0-9_-]{10,8192}))\1\.eyJ(?=([A-Za-z0-9_-]{10,16384}))\2"
                       r"\.(?=([A-Za-z0-9_-]{10,8192}))\3"), 0, ("eyJ",)),
    ("bearer token", re.compile(r"(?i)bearer(?<![A-Za-z0-9]bearer)[ \t]+(?=([A-Za-z0-9._~+/-]{20,1024}=*))\1"
                                r"(?![A-Za-z0-9._~+/=-])"), 1, ("bearer", "Bearer", "BEARER")),
    ("password in URL", re.compile(
        r"://(?<=[A-Za-z0-9]://)[^\s:/@'\"`<>]{1,128}:([^\s:/@'\"`<>]{1,256})@[A-Za-z0-9.\[\]-]{1,255}"), 1, ("://",)),
]
# High-entropy-checked rules: a value must also look random, not just match the shape.
ENTROPY_CHECKED = {"bearer token"}
URL_DEV_PASSWORDS = {"password", "pass", "passwd", "pwd", "secret", "postgres", "root", "admin", "user",
                     "test", "example", "changeme", "mysql", "guest", "redis", "mongo", "default"}

# Generic rule: NAME = VALUE. One start per run of name characters (the lookbehind) and
# bounded repeats keep it linear; the name is judged in Python afterwards.
GENERIC = re.compile(
    r"(?<![A-Za-z0-9_.-])([A-Za-z0-9_.-]{1,128})[\"']?\]?[ \t]*[:=][ \t]*[\"']?"
    r"(?=([^\s\"'`,;<>(){}\[\]]{12,512}))\2(?![^\s\"'`,;<>(){}\[\]])")
SECRET_NAME = re.compile(r"(?i)secret|token|passw(?:or)?d|pwd|api[_-]?key|apikey|private[_-]?key|"
                         r"access[_-]?key|auth[_-]?key")
KEY_SUFFIX = re.compile(r"(?:[A-Za-z0-9][_.-][Kk][Ee][Yy]|[a-z0-9]Key)$")      # STRIPE_KEY, stripeKey
# ..._key names that are almost never credentials.
NOT_SECRET_KEY = re.compile(r"(?i)(?:cache|sort|primary|foreign|partition|idempotency|lookup|map|dict|row|"
                            r"group|query|storage|translation|i18n|object|bucket|s3|file|redis|dedupe|"
                            r"unique|composite|shard|routing|hot|short|react|list|item|column|index)[_.-]?key$")
# Names that hold a reference or a setting, not the secret itself.
NOT_SECRET_NAME = re.compile(
    r"(?:[_.-](?:file|path|dir|filename|location|algo|algorithm|cipher|mode|type|kind|format|"
    r"encoding|length|len|ttl|expiry|expires|expiration|timeout|rounds|cost|iterations|policy|"
    r"header|name|field|param|version|id|ids|kid|url_path|prefix|count|enabled|required)|"
    r"(?:File|Path|Dir|Algo|Algorithm|Type|Mode|Format|Length|Ttl|Expiry|Timeout|Header|Name|Field|"
    r"Version|Id|Ids|Prefix|Count|Enabled))$", re.I)
ALGO_VALUE = re.compile(r"(?i)^(?:argon2(?:id|i|d)?|bcrypt|scrypt|pbkdf2|sha-?\d+|hs\d{3}|rs\d{3}|es\d{3}|"
                        r"ps\d{3}|aes-?\d+|chacha20)")
PATH_VALUE = re.compile(r"^(?:/|\./|\.\./|~/|[A-Za-z]:\\)")
# Values that are names, not secrets: CONSTANT_NAMES, snake_case_words, ARNs.
IDENT_VALUE = re.compile(r"^(?:[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+|[a-z][a-z0-9]*(?:_[a-z0-9]+)+|arn:[a-z0-9-]+:.*)$")
PEM_BODY = re.compile(r"(?:[ \t]*(?:\r?\n|\\(?:r\\)?n))+"                      # newline(s), real or JSON-escaped
                      r"(?:[ \t]*[A-Za-z-]+:[^\n\\]{0,200}(?:\r?\n|\\(?:r\\)?n))*"   # Proc-Type: / DEK-Info: headers
                      r"(?:[ \t]*(?:\r?\n|\\(?:r\\)?n))*"
                      r"[ \t]*[A-Za-z0-9+/=]{40}")                             # a contiguous base64 run
UUID_VALUE = re.compile(r"(?i)^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")

PLACEHOLDER = re.compile(
    r"(?i)xxx|example|your[_-]|yourkey|changeme|change[_-]me|placeholder|dummy|sample|redacted|"
    r"replace[_-]?me|insert[_-]|todo|fake|mock|\*{3}|\.\.\.|<[^>]*>|\$\{|\{\{|process\.env|os\.environ|"
    r"getenv|import\.meta\.env|secrets\.")
KNOWN_DUMMIES = {
    "AKIAIOSFODNN7EXAMPLE",
    "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
    "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ"
    ".SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c",
}
EXAMPLE_FILE = re.compile(r"(?i)(?:^|[/\\])(?:\.env\.(?:example|sample|template|dist|defaults)|"
                          r"example\.env|[^/\\]*\.example)$")
TEST_PATH = re.compile(r"(?i)(?:^|[/\\])(?:tests?|__tests__|spec|specs|fixtures?|__fixtures__|testdata|"
                       r"test_data|__mocks__|mocks?)[/\\]|(?:^|[/\\])test_[^/\\]*$|[._-](?:test|spec)\.[^/\\]+$")
CODE_REF = re.compile(r"^[A-Za-z_$][A-Za-z0-9_$]*(?:\.[A-Za-z_$][A-Za-z0-9_$]*)+$")


def safe(text, limit: int = 80) -> str:
    s = re.sub(r"[^\x20-\x7e]", "?", str(text)).replace("`", "'")
    s = re.sub(r"\s+", " ", s).strip()
    return s if len(s) <= limit else s[:limit - 3] + "..."


def preview(value: str) -> str:
    """First 4 characters only; the rest of a secret, and its length, never reach the prompt."""
    return f"'{safe(value[:4], 4)}...'"


def _entropy(s: str) -> float:
    counts = {c: s.count(c) for c in set(s)}
    return -sum(n / len(s) * math.log2(n / len(s)) for n in counts.values())


def _random_looking(v: str) -> bool:
    return bool(re.search(r"\d", v) and re.search(r"[A-Za-z]", v) and _entropy(v) >= 3.0)


def _is_placeholder(value: str) -> bool:
    if value in KNOWN_DUMMIES or PLACEHOLDER.search(value) or value.startswith(("$", "%")):
        return True
    tail = re.sub(r"^[A-Za-z]+[_-]", "", value)          # ghp_aaaa... -> aaaa...
    return len(set(tail)) <= 3


def _pem_has_body(text: str, end: int) -> bool:
    """A PEM header followed, on the next lines, by a contiguous run of at least 40 base64
    characters: a real key, not a placeholder string or a documentation example."""
    return bool(PEM_BODY.match(text, end))


def _generic_name_ok(name: str) -> bool:
    bare = name.strip("-.")
    if NOT_SECRET_NAME.search(bare):
        return False
    return bool(SECRET_NAME.search(bare) or (KEY_SUFFIX.search(bare) and not NOT_SECRET_KEY.search(bare)))


def _generic_spans(text: str, check_time):
    """(start, end) spans the generic rule reads: every line, except that a line longer than
    MAX_LINE is read only at its first and last LINE_EDGE characters. Lines are found with
    str.find (no regex), and the time budget is checked once per line."""
    n, pos, span = len(text), 0, 0
    while pos < n:
        check_time()
        nl = text.find("\n", pos)
        end = n if nl < 0 else nl
        if end - pos > MAX_LINE:
            if span < pos:
                yield span, pos
            yield pos, pos + LINE_EDGE
            yield end - LINE_EDGE, end
            span = end
        pos = end + 1
    if span < n:
        yield span, n


class Incomplete(Exception):
    """The time budget ran out before the scan finished."""


def scan(text: str, path: str = "", deadline: float | None = None) -> list[str]:
    """Findings for one text. Raises Incomplete (carrying the findings so far) past the deadline."""
    text = text[:MAX_SCAN]
    deadline = deadline if deadline is not None else time.monotonic() + TIME_BUDGET
    example_file = bool(EXAMPLE_FILE.search(path))
    test_path = bool(TEST_PATH.search(path))
    findings, seen = [], []
    newlines: list[int] = []

    def line_of(pos: int) -> int:
        if not newlines:
            newlines.extend(m.start() for m in re.finditer("\n", text))
            newlines.append(len(text) + 1)
        return bisect.bisect_left(newlines, pos) + 1

    def add(label: str, v: str, pos: int) -> bool:
        if any(v in s or s in v for s in seen):
            return False
        seen.append(v)
        findings.append(f"{label} {preview(v)} on line {line_of(pos)}")
        return len(findings) >= MAX_FINDINGS

    def check_time():
        if time.monotonic() > deadline:
            e = Incomplete()
            e.findings = findings
            raise e

    for label, rx, grp, needles in PROVIDER:
        check_time()
        if not any(n in text for n in needles):
            continue
        for m in rx.finditer(text):
            check_time()
            v = m.group(grp)
            if v in seen:
                continue
            if label == "private key":
                if not _pem_has_body(text, m.end()):
                    continue
            elif _is_placeholder(v):
                continue
            if label in ENTROPY_CHECKED and (not _random_looking(v) or CODE_REF.match(v)):
                continue
            if label == "password in URL" and (v.lower() in URL_DEV_PASSWORDS or len(v) < 8):
                continue
            if add(label, v, m.start(grp)):
                return findings
    if not (example_file or test_path):
        for start, end in _generic_spans(text, check_time):
            for m in GENERIC.finditer(text, start, end):
                check_time()
                name, v = m.group(1), m.group(2)
                if not _generic_name_ok(name):
                    continue
                if (_is_placeholder(v) or CODE_REF.match(v) or PATH_VALUE.match(v) or ALGO_VALUE.match(v)
                        or IDENT_VALUE.match(v) or not _random_looking(v)):
                    continue
                if add("generic assignment", v, m.start(2)):
                    return findings
    return findings


def texts_of(tool: str, ti: dict) -> list[str]:
    if tool == "Write":
        return [ti.get("content")]
    if tool == "Edit":
        return [ti.get("new_string")]
    if tool == "MultiEdit":
        edits = ti.get("edits")
        return [e.get("new_string") for e in edits if isinstance(e, dict)] if isinstance(edits, list) else []
    if tool == "NotebookEdit":
        return [ti.get("new_source")]
    if tool == "Bash":
        return [ti.get("command")]
    return []


def main(stdin=None, stdout=None) -> int:
    stdin, stdout = stdin or sys.stdin, stdout or sys.stdout
    try:
        data = json.loads(stdin.read(MAX_STDIN + 1))
    except Exception:
        return 0                          # not the documented input: no decision, normal flow
    if not isinstance(data, dict) or not isinstance(data.get("tool_input"), dict):
        return 0
    tool, ti = data.get("tool_name"), data["tool_input"]
    path = ti.get("file_path") or ti.get("notebook_path") or ""
    path = path if isinstance(path, str) else ""
    findings, incomplete = [], False
    deadline = time.monotonic() + TIME_BUDGET
    try:
        for t in texts_of(tool, ti):
            if isinstance(t, str) and t:
                findings += scan(t, path, deadline)
    except Incomplete as e:
        findings += getattr(e, "findings", [])
        incomplete = True
    except Exception:
        return 0                          # advisory hook: a crash must not block writes
    if not findings and not incomplete:
        return 0
    where = f"the write to {safe(os.path.basename(path), 60)}" if path else f"this {safe(tool, 20)} call"
    listed = "; ".join(findings[:MAX_LISTED])
    more = f"; and {len(findings) - MAX_LISTED} more" if len(findings) > MAX_LISTED else ""
    if incomplete:
        so_far = f" Found so far: {listed}{more}." if findings else ""
        reason = (f"secret-write-guard: could not finish scanning {where} within {TIME_BUDGET:.0f} s, so it "
                  f"was not fully checked for secrets.{so_far} Review the content before approving.")
    else:
        reason = (f"secret-write-guard: {where} contains what looks like a secret: {listed}{more}. "
                  "Hardcoded secrets end up in git history, logs and the model transcript. Prefer an untracked "
                  ".env or a secret manager read through an environment variable. Approve only if this is a "
                  "placeholder or a deliberate fake fixture.")
    stdout.write(json.dumps({"hookSpecificOutput": {
        "hookEventName": "PreToolUse", "permissionDecision": "ask",
        "permissionDecisionReason": safe(reason, 1500)}}) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
