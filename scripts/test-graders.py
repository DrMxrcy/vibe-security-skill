#!/usr/bin/env python3
"""Offline self-test for the eval suite in evals/. Stdlib only, no network, no model calls.

    python3 scripts/test-graders.py                 # check every case and grader in evals/
    python3 scripts/test-graders.py --root <repo>   # check another checkout (used by the tests)

A real eval run (`claude plugin eval`) costs money, so grader bugs should not be found by
paying for one. This script catches them for free:

1. Every case's prompt.md and graders/*.md frontmatter is checked against the schema that
   `claude plugin eval` enforces (it rejects unknown keys), plus this suite's own conventions
   (category tags, a deterministic grader in every case, cited skill lines in the case README).
2. Every `regex` and `tool_used` grader carries its own known-good and known-bad examples in
   its body:

       - pass: text the grader must accept
       - fail: text the grader must reject

   and each one is run here. Adding a grader without examples is an error, so nobody can add a
   regex that has never been run against anything. For `tool_used` the example is the JSON
   input of one tool call, or a JSON list of calls for a whole run (`[]` = no calls).
3. Suite-level rules: at least three must-not-fire trigger cases; the `no-secaudit-skill` and
   `secaudit-skill-fired` graders must match every skill on disk (so adding a skill cannot
   silently weaken them); every `fire` trigger case has a scored (`arm: both`) Skill-fired
   grader; and no scored `contains` regex matches its own case's prompt.md, so a reply that just
   quotes the prompt back cannot pass.

Patterns are written for JavaScript (the runner's engine) and tested here with Python's `re`.
`translate_js_pattern` rewrites the constructs whose meaning differs between the two (`.`, `$`,
`^` with `m`, `\\s`, ASCII-only `\\b \\w \\d`, `-` next to a class escape in a set) and rejects the
ones it cannot rewrite (`{,n}`, `[]`, inline flags, named groups, ...).
"""
from __future__ import annotations

import argparse
import json
import math
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

# --- The runner's schema (claude plugin eval, Claude Code 2.1.312) -----------
# Mirrors the keys the CLI accepts; it rejects any other key in prompt.md and validates
# grader objects strictly. Keep in step with https://code.claude.com/docs/en/plugin-evals.md
PROMPT_KEYS = {
    "schema_version", "name", "description", "tags", "plugins", "runs", "expected_outcome",
    "model", "max_turns", "timeout_seconds", "allowed_tools", "disallowed_tools",
    "artifact_publish", "growthbook_overrides", "append_system_prompt", "env",
}
COMMON_GRADER_KEYS = {"type", "name", "weight", "arm"}
GRADER_KEYS = {
    "regex": {"target", "pattern", "flags", "match"},
    "tool_used": {"tool", "input_match", "min", "max"},
    "tool_order": {"before", "after"},
    "file_exists": {"path", "exists"},
    "llm": {"criteria", "focus"},
    "baseline": {"baseline_file", "criteria"},
}
DETERMINISTIC = {"regex", "tool_used", "tool_order", "file_exists"}
TARGETS = {"last_message", "trace", "files", "mock_calls"}
JS_FLAGS = re.compile(r"^[dgimsuvy]*$")

# --- This suite's conventions (stricter than the runner) ---------------------
CATEGORIES = {"decoy", "safe-code", "conditional-risk", "real-bug", "trigger"}
TRIGGER_KINDS = {"fire", "no-fire"}
REQUIRED_PROMPT_KEYS = ("model", "max_turns", "timeout_seconds", "allowed_tools", "tags")
MIN_NO_FIRE_CASES = 3
# Graders that carry a hard-coded list of every skill. Each must match every skill on disk,
# prefixed or bare, so adding a skill cannot slip past them.
ANY_SKILL_GRADER = "no-secaudit-skill.md"      # must-not-fire check (max: 0)
FIRED_SKILL_GRADER = "secaudit-skill-fired.md"  # at-least-one-fired check (min >= 1)
SKILL_LIST_GRADERS = {ANY_SKILL_GRADER, FIRED_SKILL_GRADER}
SKIP_DIRS = {"results", "mocks"}

EXAMPLE_RE = re.compile(r"^\s*-\s*(pass|fail):[ \t]?(.*)$")
CITATION_RE = re.compile(r"((?:skills/[\w./-]+|README)\.md):(\d+)\s+(?:-|—|–)+\s+\"([^\"]+)\"")

# Constructs that mean something different (or nothing) in JavaScript vs Python `re`.
NON_PORTABLE = [
    (re.compile(r"\(\?[aiLmsux-]+[):]"), "inline flags like (?i) are not JavaScript; use `flags:`"),
    (re.compile(r"\(\?P"), "Python-only (?P...) group syntax"),
    (re.compile(r"\(\?<[A-Za-z]"), "named groups differ between JavaScript and Python"),
    (re.compile(r"\(\?>"), "atomic groups are not JavaScript"),
    (re.compile(r"\(\?#"), "inline comments are not JavaScript"),
    (re.compile(r"(?<!\\)\\[AZzGhRK]"), r"anchor/escape not shared by JavaScript and Python (\A \Z \z \G \h \R \K)"),
]
# Possessive quantifiers (a*+, a{2}+) are detected while translating, outside [...] sets only.


class FrontmatterError(ValueError):
    pass


# --- A strict YAML-subset reader ---------------------------------------------
# The runner uses a full YAML parser. This reads the subset the suite allows (one `key: value`
# per line; plain, quoted, or flow-list/flow-map values) and refuses everything else, so a
# grader can never parse one way here and another way in the runner.
def _split_flow(inner: str) -> list[str]:
    items, buf, quote, depth = [], [], None, 0
    i = 0
    while i < len(inner):
        ch = inner[i]
        if quote:
            buf.append(ch)
            if ch == quote:
                if quote == "'" and inner[i + 1:i + 2] == "'":
                    buf.append("'")
                    i += 1
                else:
                    quote = None
        elif ch in "'\"":
            quote = ch
            buf.append(ch)
        elif ch in "[{":
            depth += 1
            buf.append(ch)
        elif ch in "]}":
            depth -= 1
            buf.append(ch)
        elif ch == "," and depth == 0:
            items.append("".join(buf).strip())
            buf = []
        else:
            buf.append(ch)
        i += 1
    if quote:
        raise FrontmatterError(f"unterminated quote in {inner!r}")
    tail = "".join(buf).strip()
    if tail or items:
        items.append(tail)
    if any(not it for it in items):
        raise FrontmatterError(f"empty item in flow collection {inner!r}")
    return items


def parse_scalar(raw: str):
    v = raw.strip()
    if v == "":
        return None
    if v.startswith("'"):
        if len(v) < 2 or not v.endswith("'"):
            raise FrontmatterError(f"unterminated single-quoted value {v!r}")
        inner = v[1:-1]
        if "'" in inner.replace("''", ""):
            raise FrontmatterError(f"stray quote inside {v!r} (write '' for a literal ')")
        return inner.replace("''", "'")
    if v.startswith('"'):
        if len(v) < 2 or not v.endswith('"'):
            raise FrontmatterError(f"unterminated double-quoted value {v!r}")
        try:
            return json.loads(v)
        except json.JSONDecodeError as e:
            raise FrontmatterError(f"double-quoted value {v!r} uses an escape this reader "
                                   f"does not share with YAML; single-quote it ({e})") from None
    if v.startswith("["):
        if not v.endswith("]"):
            raise FrontmatterError(f"unterminated flow list {v!r}")
        return [parse_scalar(it) for it in _split_flow(v[1:-1])]
    if v.startswith("{"):
        if not v.endswith("}"):
            raise FrontmatterError(f"unterminated flow map {v!r}")
        out = {}
        for it in _split_flow(v[1:-1]):
            k, sep, val = it.partition(":")
            if not sep or not k.strip():
                raise FrontmatterError(f"bad flow-map entry {it!r}")
            out[k.strip()] = parse_scalar(val)
        return out
    v = re.sub(r"\s+#.*$", "", v)
    if v[0] in "&*!|>%@`" or ": " in v or v.endswith(":"):
        raise FrontmatterError(f"plain value {v!r} needs quoting")
    if re.fullmatch(r"-?\d+", v):
        return int(v)
    if re.fullmatch(r"-?\d+\.\d+", v):
        return float(v)
    if v in ("true", "True", "TRUE"):
        return True
    if v in ("false", "False", "FALSE"):
        return False
    if v in ("null", "Null", "NULL", "~"):
        return None
    return v


FM_RE = re.compile(r"\A---[ \t]*\n(.*?)^---[ \t]*(?:\n|\Z)", re.S | re.M)


def parse_frontmatter(text: str) -> tuple[dict, dict, str, bool]:
    """Return (values, raw_values, body, had_frontmatter)."""
    text = text.lstrip("﻿").replace("\r\n", "\n")
    m = FM_RE.match(text)
    if not m:
        if re.match(r"---\s*\n", text):
            raise FrontmatterError('unterminated frontmatter (opening "---" with no closing "---")')
        return {}, {}, text, False
    values, raw = {}, {}
    for n, line in enumerate(m.group(1).split("\n"), start=2):
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        if line[0] in " \t-":
            raise FrontmatterError(f"line {n}: indented or block-style YAML is not allowed here; "
                                   f"use one `key: value` per line (flow style for lists)")
        km = re.match(r"([A-Za-z_][\w-]*):(?:[ \t]+(.*))?$", line)
        if not km:
            raise FrontmatterError(f"line {n}: expected `key: value`, got {line!r}")
        key, val = km.group(1), (km.group(2) or "")
        if key in values:
            raise FrontmatterError(f"line {n}: duplicate key {key!r}")
        if val.strip() == "":
            raise FrontmatterError(f"line {n}: {key!r} has no value (block style is not allowed)")
        values[key] = parse_scalar(val)
        raw[key] = val.strip()
    return values, raw, text[m.end():], True


# --- Grading, the way the runner does it -------------------------------------
# JavaScript's \s (ECMA-262 WhiteSpace + LineTerminator) and line terminators, spelled out so
# Python matches exactly the same characters.
JS_WHITESPACE = "\\t\\n\\v\\f\\r \\u00a0\\u1680\\u2000-\\u200a\\u2028\\u2029\\u202f\\u205f\\u3000\\ufeff"
JS_LINE_TERMINATORS = "\\n\\r\\u2028\\u2029"
CLASS_ESCAPES = set("dDwWsS")


def translate_js_pattern(pattern: str, flags: str = "") -> str:
    """Rewrite a JavaScript (non-`u`) pattern into Python `re` syntax with the same meaning.

    Compiled with re.ASCII, so \\b \\w \\d are ASCII-only as in JavaScript. What re.ASCII does not
    cover is rewritten here: \\s and \\S (JavaScript includes Unicode spaces), `.` (JavaScript also
    stops at \\r, U+2028 and U+2029), `$` without `m` (Python also matches before a final
    newline), `^`/`$` with `m` (JavaScript also breaks lines at \\r, U+2028, U+2029), and a `-`
    beside a class escape in a set (`[\\w-.]` is legal JavaScript, an error in Python).
    Constructs with no faithful rewrite raise ValueError.
    """
    multiline, dotall = "m" in flags, "s" in flags
    out: list[str] = []
    i, n = 0, len(pattern)
    in_class = False
    class_items = 0            # items seen so far in the current set
    prev_class_escape = False  # previous set item was \w \d \s ...
    after_quantifier = False   # previous token outside a set was a quantifier
    while i < n:
        ch = pattern[i]
        if not in_class:
            if ch == "+" and after_quantifier:
                raise ValueError("possessive quantifiers (a*+, a{2}+) are not JavaScript")
            brace = re.match(r"\{\d+(?:,\d*)?\}", pattern[i:]) if ch == "{" else None
            if ch == "(" and pattern[i + 1:i + 2] == "?":
                out.append("(?")
                i += 2
                after_quantifier = False
                continue
            if brace:
                out.append(brace.group(0))
                i += brace.end()
                after_quantifier = True
                continue
            # A lazy "?" right after a quantifier is part of it.
            after_quantifier = ch in "*+?"
        if ch == "\\":
            if i + 1 >= n:
                raise ValueError("pattern ends with a lone backslash")
            nxt = pattern[i + 1]
            if nxt == "s":
                out.append(JS_WHITESPACE if in_class else f"[{JS_WHITESPACE}]")
            elif nxt == "S":
                if in_class:
                    raise ValueError(r"\S inside a [...] set has no exact Python rewrite; "
                                     r"write the set another way")
                out.append(f"[^{JS_WHITESPACE}]")
            else:
                out.append(pattern[i:i + 2])
            if in_class:
                class_items += 1
                prev_class_escape = nxt in CLASS_ESCAPES
            i += 2
            continue
        if in_class:
            if ch == "]":
                in_class = False
                out.append(ch)
            elif ch == "-" and class_items and i + 1 < n and pattern[i + 1] != "]" and (
                    prev_class_escape
                    or (pattern[i + 1] == "\\" and pattern[i + 2:i + 3] in CLASS_ESCAPES)):
                # JavaScript (Annex B) reads a range with a class escape at either end as a
                # literal "-"; Python rejects it as a bad range.
                out.append("\\-")
                class_items += 1
                prev_class_escape = False
            else:
                if ch == "[":
                    raise ValueError("unescaped [ inside a [...] set; write \\[ "
                                     "(Python warns about nested sets)")
                out.append(ch)
                class_items += 1
                prev_class_escape = False
            i += 1
            continue
        if ch == "[":
            neg = pattern[i + 1:i + 2] == "^"
            j = i + (2 if neg else 1)
            if pattern[j:j + 1] == "]":
                raise ValueError("[] and [^] mean 'nothing' / 'anything' in JavaScript but start "
                                 "a set containing ] in Python")
            out.append(pattern[i:j])
            in_class, class_items, prev_class_escape = True, 0, False
            i = j
            continue
        if ch == "{" and re.match(r"\{,\d*\}", pattern[i:]):
            raise ValueError("{,n} is a literal in JavaScript but a quantifier in Python; "
                             "write {0,n}")
        if ch == ".":
            out.append("." if dotall else f"[^{JS_LINE_TERMINATORS}]")
        elif ch == "$":
            out.append("(?:$|(?=[\\r\\u2028\\u2029]))" if multiline else "\\Z")
        elif ch == "^" and multiline:
            out.append("(?:^|(?<=[\\r\\u2028\\u2029]))")
        else:
            out.append(ch)
        i += 1
    if in_class:
        raise ValueError("unterminated [...] set")
    return "".join(out)


def compile_js_pattern(pattern: str, flags: str = "") -> re.Pattern:
    for rx, why in NON_PORTABLE:
        if rx.search(pattern):
            raise ValueError(why)
    if "v" in flags or "y" in flags or "u" in flags:
        raise ValueError("flags u, v and y change matching semantics; not supported by this self-test")
    if "i" in flags and any(ord(c) > 127 for c in pattern):
        raise ValueError("non-ASCII characters with flag i: JavaScript case-folds them, "
                         "Python's ASCII mode does not")
    pyflags = re.ASCII
    if "i" in flags:
        pyflags |= re.IGNORECASE
    if "m" in flags:
        pyflags |= re.MULTILINE
    if "s" in flags:
        pyflags |= re.DOTALL
    translated = translate_js_pattern(pattern, flags)
    try:
        return re.compile(translated, pyflags)
    except re.error as e:
        raise ValueError(f"does not compile: {e}") from None


def regex_grade(rx: re.Pattern, match: str, text: str) -> bool:
    if match == "not_contains":
        return rx.search(text) is None
    if match.startswith("count:"):
        return sum(1 for _ in rx.finditer(text)) == int(match[6:])
    return rx.search(text) is not None


def tool_used_grade(rx: re.Pattern | None, lo: int, hi: float, calls: list) -> bool:
    # The runner JSON-encodes each call's input before matching; json.dumps with compact
    # separators produces the same text as JavaScript's JSON.stringify for these inputs.
    count = 0
    for call in calls:
        encoded = json.dumps(call, separators=(",", ":"), ensure_ascii=False)
        if rx is None or rx.search(encoded):
            count += 1
    return lo <= count <= hi


def parse_examples(body: str) -> tuple[list[str], list[str]]:
    passes, fails = [], []
    for line in body.split("\n"):
        m = EXAMPLE_RE.match(line)
        if m:
            text = m.group(2).replace("\\n", "\n")
            (passes if m.group(1) == "pass" else fails).append(text)
    return passes, fails


# --- Checking ------------------------------------------------------------------
@dataclass
class Report:
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    cases: int = 0
    graders: int = 0
    examples: int = 0

    def err(self, where, msg):
        self.errors.append(f"{where}: {msg}")


def read_utf8(path: Path, where: str, rep: Report) -> str | None:
    """Read a file as UTF-8, turning an unreadable or non-UTF-8 file into a FAIL line."""
    try:
        return path.read_text(encoding="utf-8")
    except UnicodeDecodeError as e:
        rep.err(where, f"not valid UTF-8 (byte {e.start}: {e.reason}); save it as UTF-8")
    except OSError as e:
        rep.err(where, f"cannot read: {e.strerror or e}")
    return None


@dataclass
class GraderInfo:
    gtype: str
    fm: dict
    rx: re.Pattern | None = None


def skills_on_disk(root: Path) -> set[str]:
    d = root / "skills"
    if not d.is_dir():
        return set()
    return {p.name for p in d.iterdir() if (p / "SKILL.md").is_file()}


def case_dirs(evals: Path) -> list[Path]:
    out = []
    for p in sorted(evals.iterdir()):
        if not p.is_dir() or p.name.startswith(".") or p.name in SKIP_DIRS:
            continue
        out.append(p)
    return out


def _is_int(v) -> bool:
    return isinstance(v, int) and not isinstance(v, bool)


def check_prompt(case: Path, rel: str, skills: set[str], rep: Report) -> tuple[dict, str] | None:
    path = case / "prompt.md"
    where = f"{rel}/prompt.md"
    if not path.is_file():
        rep.err(rel, "no prompt.md (this suite writes every case as prompt.md + graders/)")
        return None
    text = read_utf8(path, where, rep)
    if text is None:
        return None
    try:
        fm, _raw, body, _had = parse_frontmatter(text)
    except FrontmatterError as e:
        rep.err(where, str(e))
        return None
    for k in fm:
        if k not in PROMPT_KEYS:
            rep.err(where, f"unknown frontmatter key {k!r} (the runner rejects it; "
                           f"expected one of {', '.join(sorted(PROMPT_KEYS))})")
    for k in REQUIRED_PROMPT_KEYS:
        if k not in fm:
            rep.err(where, f"missing {k!r} (suite convention: every case pins it)")
    if not body.strip():
        rep.err(where, "empty prompt body")
    if "max_turns" in fm and not (_is_int(fm["max_turns"]) and 1 <= fm["max_turns"] <= 200):
        rep.err(where, "max_turns must be an integer 1..200")
    if "timeout_seconds" in fm and not (_is_int(fm["timeout_seconds"]) and 1 <= fm["timeout_seconds"] <= 3600):
        rep.err(where, "timeout_seconds must be an integer 1..3600")
    if "runs" in fm and not (_is_int(fm["runs"]) and 1 <= fm["runs"] <= 50):
        rep.err(where, "runs must be an integer 1..50")
    if "allowed_tools" in fm and not (isinstance(fm["allowed_tools"], list)
                                      and all(isinstance(t, str) for t in fm["allowed_tools"])):
        rep.err(where, "allowed_tools must be a list of tool names")
    if "env" in fm:
        rep.err(where, "env must be a map; this suite does not use it")
    tags = fm.get("tags")
    if "tags" in fm:
        if not (isinstance(tags, list) and tags and all(isinstance(t, str) for t in tags)):
            rep.err(where, "tags must be a non-empty list of strings")
            tags = []
        cats = [t for t in tags if t in CATEGORIES]
        if len(cats) != 1:
            rep.err(where, f"tags must include exactly one category from {sorted(CATEGORIES)}")
        kinds = [t for t in tags if t in TRIGGER_KINDS]
        if "trigger" in cats and len(kinds) != 1:
            rep.err(where, "a trigger case is tagged exactly one of `fire` / `no-fire`")
        if "trigger" not in cats and kinds:
            rep.err(where, "`fire` / `no-fire` tags belong to trigger cases only")
        for t in tags:
            if t not in CATEGORIES and t not in TRIGGER_KINDS and t not in skills:
                rep.err(where, f"tag {t!r} is neither a category nor a skill under skills/ "
                               f"(skill tags are what `--tag <skill>` selects)")
    return fm, body


def check_citations(case: Path, rel: str, root: Path, rep: Report) -> None:
    readme = case / "README.md"
    if not readme.is_file():
        rep.err(rel, "no README.md: a non-trigger case must cite the skill text its expected "
                     "answer is derived from")
        return
    text = read_utf8(readme, f"{rel}/README.md", rep)
    if text is None:
        return
    cites = CITATION_RE.findall(text)
    if not cites:
        rep.err(f"{rel}/README.md", 'no citation in the form skills/<skill>/SKILL.md:<line> — "<phrase>"')
        return
    for file, line, phrase in cites:
        target = root / file
        if not target.is_file():
            rep.err(f"{rel}/README.md", f"cites {file}, which does not exist")
            continue
        cited = read_utf8(target, f"{rel}/README.md: cited {file}", rep)
        if cited is None:
            continue
        lines = cited.split("\n")
        hits = [i + 1 for i, ln in enumerate(lines) if phrase in ln]
        if not hits:
            rep.err(f"{rel}/README.md", f"cited phrase not found in {file}: {phrase!r} "
                                        f"(the skill text changed; re-derive the expected answer)")
        elif int(line) not in hits:
            rep.warnings.append(f"{rel}/README.md: {file}:{line} has drifted; the phrase is now "
                                f"on line {hits[0]}")


def check_grader(path: Path, where: str, skills: set[str], rep: Report) -> GraderInfo | None:
    text = read_utf8(path, where, rep)
    if text is None:
        return None
    try:
        fm, raw, body, had = parse_frontmatter(text)
    except FrontmatterError as e:
        rep.err(where, str(e))
        return None
    if not had:
        rep.err(where, "no frontmatter (the runner silently skips such a file, so it grades nothing)")
        return None
    gtype = fm.get("type")
    if gtype not in GRADER_KEYS:
        rep.err(where, f"type must be one of {sorted(GRADER_KEYS)}, got {gtype!r}")
        return None
    allowed = COMMON_GRADER_KEYS | GRADER_KEYS[gtype]
    for k in fm:
        if k not in allowed:
            rep.err(where, f"unknown key {k!r} for a {gtype} grader (the runner rejects it; "
                           f"allowed: {', '.join(sorted(allowed))})")
    if "name" in fm:
        rep.err(where, "do not set `name`; the file name is the grader name")
    if "weight" in fm and not (isinstance(fm["weight"], (int, float)) and not isinstance(fm["weight"], bool)
                               and fm["weight"] > 0):
        rep.err(where, "weight must be a positive number")
    if "arm" in fm and fm["arm"] not in ("with-only", "both"):
        rep.err(where, "arm must be `with-only` or `both`")
    for k in ("target", "focus"):
        if k in fm:
            v = fm[k]
            ok = v in TARGETS or (isinstance(v, dict) and set(v) == {"source", "path"}
                                  and v.get("source") == "file" and isinstance(v.get("path"), str))
            if not ok:
                rep.err(where, f"{k} must be one of {sorted(TARGETS)} or {{source: file, path: <p>}}")

    passes, fails = parse_examples(body)

    if gtype in ("llm", "baseline"):
        if not body.strip() and "criteria" not in fm:
            rep.err(where, f"{gtype} grader has no rubric (write it in the body)")
        if gtype == "baseline" and "baseline_file" not in fm:
            rep.err(where, "baseline grader needs baseline_file")
        return GraderInfo(gtype, fm)

    if gtype == "regex":
        pattern = fm.get("pattern")
        if not isinstance(pattern, str) or not pattern:
            rep.err(where, "regex grader: put `pattern:` in the frontmatter (single-quoted) so the "
                           "body is free for the self-test examples")
            return GraderInfo(gtype, fm)
        if not raw.get("pattern", "").startswith("'"):
            rep.err(where, "pattern must be single-quoted so YAML passes every backslash through")
        flags = fm.get("flags", "")
        if not isinstance(flags, str) or not JS_FLAGS.match(flags):
            rep.err(where, "flags must be JavaScript RegExp flags (d g i m s u v y)")
            return GraderInfo(gtype, fm)
        match = fm.get("match", "contains")
        if not (match in ("contains", "not_contains") or re.fullmatch(r"count:\d+", str(match))):
            rep.err(where, "match must be contains | not_contains | count:N")
            return GraderInfo(gtype, fm)
        try:
            rx = compile_js_pattern(pattern, flags)
        except ValueError as e:
            rep.err(where, f"pattern: {e}")
            return GraderInfo(gtype, fm)
        if not passes or not fails:
            rep.err(where, "needs at least one `- pass:` and one `- fail:` example in its body")
        for text in passes:
            rep.examples += 1
            if not regex_grade(rx, match, text):
                rep.err(where, f"should PASS but fails on: {text!r}")
        for text in fails:
            rep.examples += 1
            if regex_grade(rx, match, text):
                rep.err(where, f"should FAIL but passes on: {text!r}")
        return GraderInfo(gtype, fm, rx)

    if gtype == "tool_used":
        tool = fm.get("tool")
        if not isinstance(tool, str) or not re.fullmatch(r"[A-Za-z0-9_-]+", tool or ""):
            rep.err(where, "tool must be a tool name (letters, digits, _ and -)")
            return GraderInfo(gtype, fm)
        lo, hi = fm.get("min", 1), fm.get("max", math.inf)
        if not _is_int(lo) or lo < 0 or (hi != math.inf and (not _is_int(hi) or hi < 0)):
            rep.err(where, "min/max must be non-negative integers")
            return GraderInfo(gtype, fm)
        if lo > hi:
            rep.err(where, f"min ({lo}) > max ({hi}): this grader can never pass "
                           f"(min defaults to 1; a must-not-fire check sets `min: 0`)")
        if tool == "Skill" and hi == 0 and fm.get("arm") != "both":
            rep.err(where, "a must-not-fire Skill check needs `arm: both`, or the runner drops it "
                           "from the score under with/without ablation")
        im = fm.get("input_match")
        rx = None
        if im is not None:
            if not raw.get("input_match", "").startswith("'"):
                rep.err(where, "input_match must be single-quoted")
            try:
                rx = compile_js_pattern(str(im))
            except ValueError as e:
                rep.err(where, f"input_match: {e}")
                return GraderInfo(gtype, fm)
        if not passes or not fails:
            rep.err(where, "needs at least one `- pass:` and one `- fail:` example in its body")
        for label, group, want in (("PASS", passes, True), ("FAIL", fails, False)):
            for text in group:
                rep.examples += 1
                try:
                    data = json.loads(text)
                except json.JSONDecodeError:
                    rep.err(where, f"example is not JSON (a tool input or a list of them): {text!r}")
                    continue
                calls = data if isinstance(data, list) else [data]
                if tool == "Skill":
                    for c in calls:
                        name = c.get("skill", "") if isinstance(c, dict) else ""
                        if name.startswith("secaudit:") and name[9:] not in skills:
                            rep.err(where, f"example names {name!r}, which is not a skill under skills/")
                if tool_used_grade(rx, lo, hi, calls) != want:
                    rep.err(where, f"should {label} but does not on: {text!r}")
        if path.name in SKILL_LIST_GRADERS:
            must_not_fire = path.name == ANY_SKILL_GRADER
            if tool != "Skill" or (hi != 0 if must_not_fire else lo < 1):
                rep.err(where, f"{path.name} must be a Skill check with "
                               f"{'max: 0' if must_not_fire else 'min >= 1'}")
            elif rx is not None:
                # One call naming the skill must flip the verdict: a must-not-fire grader
                # fails on it, a fired grader passes on it.
                for s in sorted(skills):
                    for name in (f"secaudit:{s}", s):
                        if not rx.search(json.dumps({"skill": name}, separators=(",", ":"))):
                            rep.err(where, f"does not catch skill {name!r}; add it to input_match")
            else:
                rep.err(where, f"{path.name} needs an input_match naming the skills")
        return GraderInfo(gtype, fm, rx)

    # tool_order / file_exists: schema only (no examples to run)
    if gtype == "tool_order":
        for k in ("before", "after"):
            if k not in fm:
                rep.err(where, f"tool_order needs {k!r}")
    if gtype == "file_exists" and not isinstance(fm.get("path"), str):
        rep.err(where, "file_exists needs a path glob")
    return GraderInfo(gtype, fm)


def is_scored_fired_check(info: GraderInfo) -> bool:
    fm = info.fm
    hi = fm.get("max", math.inf)
    return (info.gtype == "tool_used" and fm.get("tool") == "Skill" and fm.get("arm") == "both"
            and _is_int(fm.get("min", 1)) and fm.get("min", 1) >= 1 and (hi == math.inf or hi >= 1))


def run(root: Path = ROOT) -> Report:
    rep = Report()
    evals = root / "evals"
    if not evals.is_dir():
        rep.err("evals/", "directory not found")
        return rep
    skills = skills_on_disk(root)
    no_fire = fire = 0
    for case in case_dirs(evals):
        rel = f"evals/{case.name}"
        rep.cases += 1
        parsed = check_prompt(case, rel, skills, rep)
        fm, prompt_body = parsed if parsed else (None, "")
        tags = (fm or {}).get("tags") or []
        tags = tags if isinstance(tags, list) else []
        if "trigger" in tags:
            no_fire += "no-fire" in tags
            fire += "fire" in tags
        # A trigger case's README is optional; every other case must say where its expected
        # answer comes from in our own skill text.
        if fm is not None and ("trigger" not in tags or (case / "README.md").is_file()):
            check_citations(case, rel, root, rep)
        gdir = case / "graders"
        files = sorted(gdir.glob("*.md")) if gdir.is_dir() else []
        if not files:
            rep.err(rel, "no graders/*.md (the runner refuses a case with no grader)")
            continue
        infos: list[tuple[str, GraderInfo]] = []
        for g in files:
            rep.graders += 1
            info = check_grader(g, f"{rel}/graders/{g.name}", skills, rep)
            if info:
                infos.append((g.name, info))
        if infos and not any(i.gtype in DETERMINISTIC for _, i in infos):
            rep.err(rel, "every case needs at least one deterministic grader (regex, tool_used, "
                         "tool_order or file_exists), not only llm judges")
        if "fire" in tags and infos and not any(is_scored_fired_check(i) for _, i in infos):
            rep.err(rel, "a `fire` trigger case needs a Skill check that must fire (min >= 1) with "
                         "`arm: both`; under with/without ablation any other Skill grader is an "
                         "unscored indicator, so a run where the skill never loads could still pass")
        # A reply that only quotes the prompt back must not pass a finding check. No-fire trigger
        # cases are exempt: their regexes check the coding task was done, which names prompt
        # identifiers by design.
        if prompt_body and "no-fire" not in tags:
            for name, info in infos:
                if (info.gtype == "regex" and info.rx is not None
                        and info.fm.get("match", "contains") == "contains"
                        and info.fm.get("target", "last_message") == "last_message"
                        and info.rx.search(prompt_body)):
                    hit = info.rx.search(prompt_body).group(0).strip().replace("\n", " ")[:80]
                    rep.err(f"{rel}/graders/{name}",
                            f"matches the case's own prompt.md ({hit!r}), so a reply that quotes "
                            f"the prompt passes; require finding language, not a prompt word")
    if rep.cases and no_fire < MIN_NO_FIRE_CASES:
        rep.err("evals/", f"{no_fire} must-not-fire trigger case(s); the suite needs at least "
                          f"{MIN_NO_FIRE_CASES}")
    if rep.cases and fire < 1:
        rep.err("evals/", "no positive (`fire`) trigger case")
    if rep.cases == 0:
        rep.err("evals/", "no cases found")
    return rep


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--root", type=Path, default=ROOT, help="repository root (default: this repo)")
    args = ap.parse_args(argv)
    rep = run(args.root.resolve())
    for w in rep.warnings:
        print(f"warning: {w}")
    for e in rep.errors:
        print(f"FAIL {e}")
    summary = (f"{rep.cases} case(s), {rep.graders} grader(s), {rep.examples} grader example(s)")
    if rep.errors:
        print(f"\n{len(rep.errors)} problem(s) in the eval suite ({summary}).")
        print("Fix the grader or its examples; nothing here needs a model or a network.")
        return 1
    print(f"eval suite OK: {summary}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
