"""Tests for `scripts/test-graders.py`, the offline eval-suite self-test. Stdlib only.

Run from the repo root:  python3 -m unittest discover -s scripts/tests

Each test builds a tiny throwaway repo (skills/ + evals/) in a temp dir and runs the checker on it,
so the real suite is never modified. One test also runs the checker on the real evals/ directory.
"""
import contextlib
import importlib.util
import io
import shutil
import subprocess
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "test-graders.py"
REPO = SCRIPT.parents[1]

_spec = importlib.util.spec_from_file_location("test_graders_mod", SCRIPT)
tg = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(tg)

ANY = r'"skill"\s*:\s*"(?:secaudit:)?(?:audit|database)"'


def prompt(tags, extra=""):
    return (f"---\ntags: [{tags}]\nmodel: sonnet\nmax_turns: 5\ntimeout_seconds: 120\n"
            f"allowed_tools: [Read, Skill]\n{extra}---\nReview this code.\n")


REGEX_OK = textwrap.dedent("""\
    ---
    type: regex
    pattern: '\\bIDOR\\b'
    flags: i
    ---
    - pass: found an IDOR here
    - fail: no issues
    """)

NO_SKILL = textwrap.dedent(f"""\
    ---
    type: tool_used
    tool: Skill
    input_match: '{ANY}'
    min: 0
    max: 0
    arm: both
    ---
    - pass: []
    - fail: {{"skill": "secaudit:audit"}}
    """)

FIRED = textwrap.dedent(f"""\
    ---
    type: tool_used
    tool: Skill
    input_match: '{ANY}'
    arm: both
    ---
    - pass: {{"skill": "secaudit:database"}}
    - fail: []
    """)

README = 'Derived from skills/audit/SKILL.md:3 — "Report only genuine issues."\n'


class Suite:
    """A minimal valid suite: one decoy case plus the trigger cases the suite rules require."""

    def __init__(self, root: Path):
        self.root = root
        for s in ("audit", "database"):
            (root / "skills" / s).mkdir(parents=True)
            (root / "skills" / s / "SKILL.md").write_text(
                f"---\nname: {s}\n---\nline two\nReport only genuine issues.\n")
        self.case("decoy-a", prompt("decoy, audit"), {"finds.md": REGEX_OK}, README)
        for n in ("one", "two", "three"):
            self.case(f"trigger-no-{n}", prompt("trigger, no-fire"),
                      {"no-secaudit-skill.md": NO_SKILL})
        self.case("trigger-yes", prompt("trigger, fire, database"),
                  {"finds.md": REGEX_OK, "secaudit-skill-fired.md": FIRED})

    def case(self, name, prompt_md, graders, readme=None):
        d = self.root / "evals" / name
        (d / "graders").mkdir(parents=True, exist_ok=True)
        (d / "prompt.md").write_text(prompt_md)
        for g, txt in graders.items():
            (d / "graders" / g).write_text(txt)
        if readme is not None:
            (d / "README.md").write_text(readme)
        return d

    def grader(self, case, name, text):
        (self.root / "evals" / case / "graders" / name).write_text(text)

    def run(self):
        return tg.run(self.root)


class GraderSuiteTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.suite = Suite(self.tmp)

    def tearDown(self):
        shutil.rmtree(self.tmp)

    def assertProblem(self, needle):
        rep = self.suite.run()
        self.assertTrue(any(needle in e for e in rep.errors),
                        f"expected a problem containing {needle!r}, got {rep.errors}")

    def test_minimal_suite_passes(self):
        rep = self.suite.run()
        self.assertEqual(rep.errors, [])
        self.assertEqual(rep.cases, 5)

    def test_broken_regex_is_caught(self):
        self.suite.grader("decoy-a", "finds.md", REGEX_OK.replace("\\bIDOR\\b", "\\bIDRO\\b"))
        self.assertProblem("should PASS but fails on: 'found an IDOR here'")

    def test_too_broad_regex_is_caught(self):
        self.suite.grader("decoy-a", "finds.md", REGEX_OK.replace("\\bIDOR\\b", "."))
        self.assertProblem("should FAIL but passes on: 'no issues'")

    def test_grader_without_examples_is_rejected(self):
        self.suite.grader("decoy-a", "finds.md", "---\ntype: regex\npattern: 'x'\n---\n")
        self.assertProblem("needs at least one `- pass:` and one `- fail:` example")

    def test_unknown_grader_key_is_rejected(self):
        self.suite.grader("decoy-a", "finds.md", REGEX_OK.replace("flags: i\n", "flags: i\nexamples: 3\n"))
        self.assertProblem("unknown key 'examples'")

    def test_unknown_prompt_key_is_rejected(self):
        self.suite.case("decoy-a", prompt("decoy, audit", "fixtures: [a]\n"), {"finds.md": REGEX_OK}, README)
        self.assertProblem("unknown frontmatter key 'fixtures'")

    def test_pattern_in_body_is_rejected(self):
        self.suite.grader("decoy-a", "finds.md", "---\ntype: regex\n---\nIDOR\n")
        self.assertProblem("put `pattern:` in the frontmatter")

    def test_unquoted_pattern_is_rejected(self):
        self.suite.grader("decoy-a", "finds.md", REGEX_OK.replace("'\\bIDOR\\b'", "IDOR"))
        self.assertProblem("pattern must be single-quoted")

    def test_llm_only_case_is_rejected(self):
        self.suite.case("decoy-a", prompt("decoy, audit"), {}, README)
        (self.tmp / "evals/decoy-a/graders/finds.md").unlink()
        self.suite.grader("decoy-a", "judge.md", "---\ntype: llm\n---\nPASS if good.\n")
        self.assertProblem("at least one deterministic grader")

    def test_case_without_graders_is_rejected(self):
        (self.tmp / "evals/decoy-a/graders/finds.md").unlink()
        self.assertProblem("no graders/*.md")

    def test_must_not_fire_needs_arm_both(self):
        self.suite.grader("trigger-no-one", "no-secaudit-skill.md", NO_SKILL.replace("arm: both\n", ""))
        self.assertProblem("needs `arm: both`")

    def test_max_zero_without_min_can_never_pass(self):
        self.suite.grader("trigger-no-one", "no-secaudit-skill.md", NO_SKILL.replace("min: 0\n", ""))
        self.assertProblem("can never pass")

    def test_any_skill_grader_must_cover_every_skill(self):
        (self.tmp / "skills/payments").mkdir()
        (self.tmp / "skills/payments/SKILL.md").write_text("---\nname: payments\n---\n")
        self.assertProblem("does not catch skill 'secaudit:payments'")

    def test_example_naming_a_missing_skill_is_rejected(self):
        self.suite.grader("trigger-no-one", "no-secaudit-skill.md",
                          NO_SKILL.replace("- pass: []", '- pass: {"skill": "secaudit:nope"}'))
        self.assertProblem("'secaudit:nope', which is not a skill")

    def test_tool_used_example_must_be_json(self):
        self.suite.grader("trigger-no-one", "no-secaudit-skill.md", NO_SKILL.replace("- pass: []", "- pass: none"))
        self.assertProblem("example is not JSON")

    def test_non_portable_regex_is_rejected(self):
        self.suite.grader("decoy-a", "finds.md", REGEX_OK.replace("\\bIDOR\\b", "(?i)idor"))
        self.assertProblem("inline flags")

    def test_bad_flags_are_rejected(self):
        self.suite.grader("decoy-a", "finds.md", REGEX_OK.replace("flags: i", "flags: x"))
        self.assertProblem("JavaScript RegExp flags")

    def test_bad_match_is_rejected(self):
        self.suite.grader("decoy-a", "finds.md", REGEX_OK.replace("flags: i\n", "flags: i\nmatch: absent\n"))
        self.assertProblem("contains | not_contains | count:N")

    def test_missing_citation_phrase_is_rejected(self):
        (self.tmp / "evals/decoy-a/README.md").write_text(
            'skills/audit/SKILL.md:3 — "words that are not in the skill"\n')
        self.assertProblem("cited phrase not found")

    def test_citation_drift_is_only_a_warning(self):
        (self.tmp / "evals/decoy-a/README.md").write_text(README.replace(":3", ":1"))
        rep = self.suite.run()
        self.assertEqual(rep.errors, [])
        self.assertTrue(any("drifted" in w for w in rep.warnings))

    def test_non_trigger_case_needs_readme(self):
        (self.tmp / "evals/decoy-a/README.md").unlink()
        self.assertProblem("no README.md")

    def test_fewer_than_three_no_fire_cases(self):
        shutil.rmtree(self.tmp / "evals/trigger-no-three")
        self.assertProblem("2 must-not-fire trigger case(s); the suite needs at least 3")

    def test_tag_must_be_category_or_skill(self):
        self.suite.case("decoy-a", prompt("decoy, not-a-skill"), {"finds.md": REGEX_OK}, README)
        self.assertProblem("tag 'not-a-skill'")

    def test_results_dir_is_not_a_case(self):
        (self.tmp / "evals/results/2026-01-01").mkdir(parents=True)
        self.assertEqual(self.suite.run().errors, [])

    # --- fire cases must be scored on the skill firing (finding 4) ---------------------
    def test_fire_case_needs_scored_fired_grader(self):
        self.suite.grader("trigger-yes", "secaudit-skill-fired.md", FIRED.replace("arm: both\n", ""))
        self.assertProblem("a `fire` trigger case needs a Skill check that must fire")

    def test_fire_case_fired_grader_with_max_zero_does_not_count(self):
        (self.tmp / "evals/trigger-yes/graders/secaudit-skill-fired.md").unlink()
        self.suite.grader("trigger-yes", "x.md", NO_SKILL)
        self.assertProblem("a `fire` trigger case needs a Skill check that must fire")

    # --- skill-list drift check covers the fired indicator too (finding 8) ------------
    def test_fired_skill_grader_must_cover_every_skill(self):
        (self.tmp / "skills/payments").mkdir()
        (self.tmp / "skills/payments/SKILL.md").write_text("---\nname: payments\n---\n")
        rep = self.suite.run()
        self.assertTrue(any("trigger-yes/graders/secaudit-skill-fired.md" in e
                            and "does not catch skill 'secaudit:payments'" in e for e in rep.errors),
                        rep.errors)

    def test_fired_skill_grader_must_require_a_call(self):
        self.suite.grader("trigger-yes", "secaudit-skill-fired.md",
                          FIRED.replace("arm: both\n", "arm: both\nmin: 0\n"))
        self.assertProblem("must be a Skill check with min >= 1")

    # --- a finding regex must not match its own prompt (finding 5) ---------------------
    def test_regex_matching_its_prompt_is_rejected(self):
        self.suite.case("decoy-a", prompt("decoy, audit").replace("Review this code.", "Is this an IDOR?"),
                        {"finds.md": REGEX_OK}, README)
        self.assertProblem("matches the case's own prompt.md")

    def test_not_contains_and_no_fire_regexes_may_match_their_prompt(self):
        not_contains = REGEX_OK.replace("flags: i\n", "flags: i\nmatch: not_contains\n").replace(
            "- pass: found an IDOR here\n- fail: no issues", "- pass: no issues\n- fail: found an IDOR here")
        self.suite.case("decoy-a", prompt("decoy, audit").replace("Review this code.", "Is this an IDOR?"),
                        {"finds.md": REGEX_OK.replace("IDOR", "XSS"), "clean.md": not_contains}, README)
        self.suite.case("trigger-no-one", prompt("trigger, no-fire").replace("Review this code.", "Fix the IDOR."),
                        {"no-secaudit-skill.md": NO_SKILL, "does.md": REGEX_OK})
        self.assertEqual(self.suite.run().errors, [])

    # --- unreadable files are FAIL lines, not tracebacks (finding 7) --------------------
    def test_non_utf8_grader_is_a_fail_line(self):
        (self.tmp / "evals/decoy-a/graders/finds.md").write_bytes(b"---\ntype: regex\npattern: '\xff'\n---\n")
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(tg.main(["--root", str(self.tmp)]), 1)
        self.assertIn("FAIL evals/decoy-a/graders/finds.md: not valid UTF-8", out.getvalue())

    def test_non_utf8_prompt_and_readme_are_fail_lines(self):
        (self.tmp / "evals/decoy-a/prompt.md").write_bytes(b"---\ntags: [decoy]\n---\n\xc3(\n")
        (self.tmp / "evals/trigger-yes/README.md").write_bytes(b"\xff\xfe")
        rep = self.suite.run()
        self.assertTrue(any(e.startswith("evals/decoy-a/prompt.md: not valid UTF-8") for e in rep.errors), rep.errors)
        self.assertTrue(any(e.startswith("evals/trigger-yes/README.md: not valid UTF-8") for e in rep.errors), rep.errors)

    def test_cli_exit_codes(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(tg.main(["--root", str(self.tmp)]), 0)
        self.suite.grader("decoy-a", "finds.md", REGEX_OK.replace("\\bIDOR\\b", "\\bIDRO\\b"))
        with contextlib.redirect_stdout(out):
            self.assertEqual(tg.main(["--root", str(self.tmp)]), 1)
        self.assertIn("FAIL evals/decoy-a/graders/finds.md", out.getvalue())


class SemanticsTests(unittest.TestCase):
    def test_count_match(self):
        rx = tg.compile_js_pattern("high", "i")
        self.assertTrue(tg.regex_grade(rx, "count:2", "High and high"))
        self.assertFalse(tg.regex_grade(rx, "count:2", "high"))

    def test_not_contains(self):
        rx = tg.compile_js_pattern(r"\[high\]", "i")
        self.assertTrue(tg.regex_grade(rx, "not_contains", "[LOW] x"))
        self.assertFalse(tg.regex_grade(rx, "not_contains", "[HIGH] x"))

    def test_tool_used_counts_matching_calls(self):
        rx = tg.compile_js_pattern(r'"skill":"secaudit:database"')
        calls = [{"skill": "secaudit:database"}, {"skill": "secaudit:audit"}]
        self.assertTrue(tg.tool_used_grade(rx, 1, 1, calls))
        self.assertFalse(tg.tool_used_grade(rx, 0, 0, calls))
        self.assertTrue(tg.tool_used_grade(rx, 0, 0, []))
        self.assertTrue(tg.tool_used_grade(None, 2, 2, calls))  # no input_match: every call counts

    def test_multiline_flag(self):
        rx = tg.compile_js_pattern(r"^### high$", "im")
        self.assertTrue(rx.search("intro\n### High\nbody"))


class PortabilityTests(unittest.TestCase):
    """JavaScript (the runner) and Python (this self-test) must agree on every accepted pattern."""

    def rejects(self, pattern, why, flags=""):
        with self.assertRaises(ValueError) as cm:
            tg.compile_js_pattern(pattern, flags)
        self.assertIn(why, str(cm.exception))

    def test_brace_without_minimum_is_rejected(self):
        # JavaScript reads a{,3} as the literal text "a{,3}"; Python as a{0,3}.
        self.rejects(r"a{,3}", "{,n}")
        self.rejects(r"a{,}", "{,n}")
        self.assertTrue(tg.compile_js_pattern(r"a{0,3}").search("aaa"))

    def test_dollar_without_m_is_end_of_input_only(self):
        # Python's bare $ also matches before a final newline; JavaScript's does not.
        rx = tg.compile_js_pattern(r"foo$")
        self.assertIsNone(rx.search("foo\n"))
        self.assertTrue(rx.search("foo"))

    def test_dollar_and_caret_with_m_break_at_javascript_line_terminators(self):
        rx = tg.compile_js_pattern(r"^foo$", "m")
        self.assertTrue(rx.search("x\nfoo\ny"))
        self.assertTrue(rx.search("x\rfoo\ry"))
        self.assertTrue(rx.search("x\u2028foo\u2029y"))

    def test_word_boundary_and_classes_are_ascii(self):
        # JavaScript's \b \w \d are ASCII-only, so "é" is not a word character there.
        self.assertTrue(tg.compile_js_pattern(r"\bhigh\b", "i").search("éhigh"))
        self.assertIsNone(tg.compile_js_pattern(r"\w").search("é"))
        self.assertIsNone(tg.compile_js_pattern(r"\d").search("\u0663"))

    def test_whitespace_class_is_javascripts(self):
        rx = tg.compile_js_pattern(r"a\sb")
        self.assertTrue(rx.search("a\u00a0b"))     # JavaScript \s includes NBSP
        self.assertTrue(rx.search("a\ufeffb"))     # and the BOM
        self.assertIsNone(rx.search("a\x1cb"))     # Python's Unicode \s would match this
        self.assertIsNone(tg.compile_js_pattern(r"a\Sb").search("a\u00a0b"))
        self.assertTrue(tg.compile_js_pattern(r"[\s,]").search("\u3000"))

    def test_dot_stops_at_javascript_line_terminators(self):
        rx = tg.compile_js_pattern(r"a.b")
        self.assertIsNone(rx.search("a\rb"))
        self.assertIsNone(rx.search("a\u2028b"))
        self.assertTrue(rx.search("a-b"))
        self.assertTrue(tg.compile_js_pattern(r"a.b", "s").search("a\rb"))
        self.assertTrue(tg.compile_js_pattern(r"[.]").search("."))

    def test_dash_beside_class_escape_is_a_literal(self):
        # [\w-.] is valid JavaScript (Annex B) and a bad range in Python; it must not be rejected.
        rx = tg.compile_js_pattern(r"^[\w-.]+$")
        self.assertTrue(rx.search("a-b.c"))
        self.assertIsNone(rx.search("a b"))
        self.assertTrue(tg.compile_js_pattern(r"[.-\d]").search("-"))
        self.assertTrue(tg.compile_js_pattern(r"[a-z]").search("q"))

    def test_empty_classes_are_rejected(self):
        self.rejects(r"[]a]", "[] and [^]")
        self.rejects(r"[^]", "[] and [^]")

    def test_possessive_only_outside_sets(self):
        self.rejects(r"a*+", "possessive")
        self.rejects(r"a{2}+", "possessive")
        self.assertTrue(tg.compile_js_pattern(r"[-*+]x").search("+x"))
        self.assertTrue(tg.compile_js_pattern(r"a+").search("aa"))
        self.assertTrue(tg.compile_js_pattern(r"\++").search("++"))
        self.assertTrue(tg.compile_js_pattern(r"a}+").search("a}}"))   # literal } in both

    def test_non_ascii_with_i_and_flag_u_are_rejected(self):
        self.rejects("caf\u00e9", "non-ASCII", "i")
        self.assertTrue(tg.compile_js_pattern("caf\u00e9").search("caf\u00e9"))
        self.rejects("a", "flags u, v and y", "u")

    def test_previously_rejected_constructs_still_are(self):
        for p, why in [("(?i)a", "inline flags"), ("(?P<x>a)", "Python-only"), (r"\Aa", "anchor"),
                       ("(?<n>a)", "named groups"), ("a[b", "unterminated")]:
            with self.subTest(p=p):
                self.rejects(p, why)

    def test_lookarounds_still_work(self):
        self.assertTrue(tg.compile_js_pattern(r"(?<=a)b(?!c)").search("abd"))
        self.assertTrue(tg.compile_js_pattern(r"(?:x|y)").search("y"))


class FrontmatterTests(unittest.TestCase):
    def parse(self, text):
        return tg.parse_frontmatter(text)[0]

    def test_scalars_and_lists(self):
        fm = self.parse("---\na: 3\nb: true\nc: 'it''s \\d'\nd: [Read, 'Skill']\ne: plain # note\n"
                        "f: {source: file, path: out.md}\n---\nbody\n")
        self.assertEqual(fm, {"a": 3, "b": True, "c": "it's \\d", "d": ["Read", "Skill"],
                              "e": "plain", "f": {"source": "file", "path": "out.md"}})

    def test_body_and_absent_frontmatter(self):
        fm, _raw, body, had = tg.parse_frontmatter("no frontmatter here\n")
        self.assertEqual((fm, had), ({}, False))
        self.assertEqual(tg.parse_frontmatter("---\na: 1\n---\nthe body\n")[2], "the body\n")

    def test_rejects(self):
        for bad, why in [("---\na: 1\n", "unterminated frontmatter"),
                         ("---\na: 1\na: 2\n---\n", "duplicate key"),
                         ("---\na:\n  - x\n---\n", "no value"),
                         ("---\na: 'open\n---\n", "unterminated single-quoted"),
                         ("---\na: x: y\n---\n", "needs quoting"),
                         ('---\na: "\\s"\n---\n', "single-quote it")]:
            with self.subTest(bad=bad):
                with self.assertRaises(tg.FrontmatterError) as cm:
                    tg.parse_frontmatter(bad)
                self.assertIn(why, str(cm.exception))


class RealSuiteTest(unittest.TestCase):
    def test_repo_eval_suite_passes(self):
        if not (REPO / "evals").is_dir():
            self.skipTest("no evals/ directory")
        proc = subprocess.run([sys.executable, str(SCRIPT)], capture_output=True, text=True, cwd=REPO)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("eval suite OK", proc.stdout)


if __name__ == "__main__":
    unittest.main()
