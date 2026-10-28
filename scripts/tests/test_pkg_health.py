"""Fixture tests for `pkg-health.py`. Stdlib only; the network is fully mocked.

Run from the repo root:  python3 -m unittest discover -s scripts/tests

urllib's urlopen is replaced for the whole module, so an unmocked request fails the test
instead of reaching a real API. Nothing is written outside a temp directory.
"""
import contextlib
import datetime
import email.message
import importlib.util
import io
import json
import os
import shutil
import socket
import tempfile
import unittest
import urllib.error
import urllib.request
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "pkg-health.py"
_REAL_URLOPEN = urllib.request.urlopen
_TMP = None
_OLD_ENV = {}
NOW = datetime.datetime.now(datetime.timezone.utc)


def _iso(days_ago: int) -> str:
    return (NOW - datetime.timedelta(days=days_ago)).strftime("%Y-%m-%dT%H:%M:%SZ")


def setUpModule():
    global _TMP
    _TMP = Path(tempfile.mkdtemp(prefix="pkghealth-tests-"))
    _OLD_ENV["XDG_CACHE_HOME"] = os.environ.get("XDG_CACHE_HOME")
    os.environ["XDG_CACHE_HOME"] = str(_TMP / "xdg")
    urllib.request.urlopen = _no_network


def tearDownModule():
    urllib.request.urlopen = _REAL_URLOPEN
    if _OLD_ENV["XDG_CACHE_HOME"] is None:
        os.environ.pop("XDG_CACHE_HOME", None)
    else:
        os.environ["XDG_CACHE_HOME"] = _OLD_ENV["XDG_CACHE_HOME"]
    shutil.rmtree(_TMP, ignore_errors=True)


def _no_network(*a, **k):
    raise AssertionError("unmocked network request in a test")


def load():
    spec = importlib.util.spec_from_file_location("pkg_health_under_test", SCRIPT)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    mod.BACKOFF = 0
    mod.PAUSE = 0
    return mod


class _Resp:
    def __init__(self, body: bytes):
        self._b, self.status, self.headers = body, 200, email.message.Message()

    def read(self, n=-1):
        return self._b if n < 0 else self._b[:n]

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


class FakeNet:
    """Routes a URL to a fixture: dict/list -> JSON 200, int -> HTTP error, bytes -> raw body,
    Exception -> raised. A list under key '<url>#seq' is consumed one response per call."""

    def __init__(self, routes):
        self.routes, self.calls = routes, []

    def __call__(self, req, timeout=None):
        url = req.full_url if hasattr(req, "full_url") else req
        self.calls.append(url)
        if url + "#seq" in self.routes and self.routes[url + "#seq"]:
            r = self.routes[url + "#seq"].pop(0)
        elif url in self.routes:
            r = self.routes[url]
        else:
            r = 404
        if isinstance(r, BaseException):
            raise r
        if isinstance(r, int):
            raise urllib.error.HTTPError(url, r, "err", email.message.Message(), io.BytesIO(b""))
        if isinstance(r, bytes):
            return _Resp(r)
        return _Resp(json.dumps(r).encode())


NPM = "https://registry.npmjs.org"
DD = "https://api.deps.dev/v3/systems"
SC = "https://api.securityscorecards.dev/projects/github.com"
GH = "https://api.github.com/repos"


def npm_routes(name, version, *, doc=None, versions=None, vdoc=None, graph=None, repo="acme/" + "lib",
               maintained=10, archived=False):
    q = name.replace("/", "%2F")
    dq = name.replace("@", "%40").replace("/", "%2F")
    doc = doc if doc is not None else {
        "name": name, "version": version, "maintainers": [{"name": "a", "email": "a@x"}, {"name": "b", "email": "b@x"}],
        "scripts": {"test": "jest"}, "dist": {"integrity": "sha512-x"}, "dependencies": {"x": "1"}}
    vdoc = vdoc if vdoc is not None else {
        "isDeprecated": False, "attestations": [{"type": "https://slsa.dev/provenance/v1", "verified": True}],
        "slsaProvenances": [],
        "relatedProjects": [{"projectKey": {"id": f"github.com/{repo}"}, "relationType": "SOURCE_REPO",
                             "relationProvenance": "SLSA_ATTESTATION"}]}
    versions = versions if versions is not None else {"versions": [{"publishedAt": _iso(400)}, {"publishedAt": _iso(20)}]}
    graph = graph if graph is not None else {"nodes": [{"relation": "SELF"}] + [{"relation": "DIRECT"}] * 3
                                             + [{"relation": "INDIRECT"}] * 5}
    # deps.dev names what each document describes; a document without its key is not trusted.
    if isinstance(versions, dict):
        versions.setdefault("packageKey", {"system": "NPM", "name": name})
    if isinstance(vdoc, dict):
        vdoc.setdefault("versionKey", {"system": "NPM", "name": name, "version": version})
    if isinstance(graph, dict) and isinstance(graph.get("nodes"), list):
        graph["nodes"] = [dict(nd, versionKey=nd.get("versionKey", {"system": "NPM", "name": name, "version": version}))
                          if isinstance(nd, dict) and nd.get("relation") == "SELF" else nd for nd in graph["nodes"]]
    owner, rname = repo.split("/")
    return {
        f"{NPM}/{q}/{version}": doc,
        f"{DD}/npm/packages/{dq}": versions,
        f"{DD}/npm/packages/{dq}/versions/{version}": vdoc,
        f"{DD}/npm/packages/{dq}/versions/{version}:dependencies": graph,
        f"{SC}/{owner}/{rname}": {"score": 7.1, "checks": [{"name": "Maintained", "score": maintained, "reason": "x"}]},
        f"{GH}/{owner}/{rname}": {"archived": archived},
    }


def lock(*deps):
    pk = {"": {"name": "app", "dependencies": {n: v for n, v in deps}}}
    for n, v in deps:
        pk[f"node_modules/{n}"] = {"version": v, "resolved": f"{NPM}/{n}/-/{n.split('/')[-1]}-{v}.tgz"}
    return json.dumps({"name": "app", "lockfileVersion": 3, "packages": pk})


def make_repo(files: dict) -> Path:
    root = Path(tempfile.mkdtemp(dir=_TMP))
    for name, content in files.items():
        p = root / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content)
    return root


def run(path, *args, routes=None):
    ph = load()
    net = FakeNet(routes or {})
    urllib.request.urlopen = net
    out, err = io.StringIO(), io.StringIO()
    try:
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = ph.main(["--path", str(path), *args])
    finally:
        urllib.request.urlopen = _no_network
    return code, out.getvalue(), err.getvalue(), net


def crit(out, name):
    data = json.loads(out)
    return next(p for p in data["packages"] if p["name"] == name)["criteria"]


class Outcomes(unittest.TestCase):
    def test_clean_package(self):
        repo = make_repo({"package-lock.json": lock(("lib", "1.0.0"))})
        code, out, err, _ = run(repo, "--json", routes=npm_routes("lib", "1.0.0"))
        c = crit(out, "lib")
        for key, v in c.items():
            self.assertEqual(v["state"], "ASSESSED-CLEAN", (key, v))
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out)["summary"]["UNASSESSABLE"], 0)

    def test_flagged_package(self):
        doc = {"name": "lib", "version": "1.0.0", "maintainers": [{"name": "solo"}], "deprecated": "use something else",
               "scripts": {"postinstall": "node x.js"}, "dist": {}, "dependencies": {}}
        vdoc = {"isDeprecated": True, "attestations": [], "slsaProvenances": [],
                "relatedProjects": [{"projectKey": {"id": "github.com/old/lib"}, "relationType": "SOURCE_REPO",
                                     "relationProvenance": "SLSA_ATTESTATION"}]}
        graph = {"nodes": [{"relation": "SELF"}] + [{"relation": "DIRECT"}] * 31 + [{"relation": "INDIRECT"}] * 101}
        routes = npm_routes("lib", "1.0.0", doc=doc, vdoc=vdoc, graph=graph, repo="old/lib", maintained=0,
                            archived=True, versions={"versions": [{"publishedAt": _iso(1000)}]})
        repo = make_repo({"package-lock.json": lock(("lib", "1.0.0"))})
        code, out, err, _ = run(repo, "--json", "--fail-on", "flagged", routes=routes)
        c = crit(out, "lib")
        for key in ("last_release", "deprecated", "maintainers", "install_scripts", "provenance",
                    "direct_deps", "transitive_deps", "upstream_activity", "archived"):
            self.assertEqual(c[key]["state"], "FLAGGED", key)
        self.assertEqual(c["last_release"]["level"], "high")
        self.assertIn("abandoned", c["last_release"]["reason"])
        self.assertIn("postinstall", c["install_scripts"]["reason"])
        self.assertEqual(code, 1)

    def test_stale_and_medium_bands(self):
        graph = {"nodes": [{"relation": "SELF"}] + [{"relation": "DIRECT"}] * 12}
        routes = npm_routes("lib", "1.0.0", graph=graph, versions={"versions": [{"publishedAt": _iso(500)}]})
        repo = make_repo({"package-lock.json": lock(("lib", "1.0.0"))})
        code, out, _, _ = run(repo, "--json", routes=routes)
        c = crit(out, "lib")
        self.assertEqual((c["last_release"]["state"], c["last_release"]["level"]), ("FLAGGED", "warn"))
        self.assertEqual(c["direct_deps"]["state"], "ASSESSED-CLEAN")
        self.assertIn("medium", c["direct_deps"]["reason"])

    def test_not_on_registry_is_flagged(self):
        routes = npm_routes("ghost-pkg", "1.0.0")
        routes[f"{NPM}/ghost-pkg/1.0.0"] = 404
        repo = make_repo({"package-lock.json": lock(("ghost-pkg", "1.0.0"))})
        code, out, _, _ = run(repo, "--json", "--fail-on", "high", routes=routes)
        c = crit(out, "ghost-pkg")
        self.assertEqual(c["exists"]["state"], "FLAGGED")
        for key in ("maintainers", "install_scripts"):
            self.assertEqual(c[key]["state"], "UNASSESSABLE", key)
        self.assertEqual(code, 1)


class NeverCleanWithoutData(unittest.TestCase):
    def test_every_api_down_is_unassessable_not_clean(self):
        repo = make_repo({"package-lock.json": lock(("lib", "1.0.0"))})
        routes = {u: 503 for u in npm_routes("lib", "1.0.0")}
        code, out, err, net = run(repo, "--json", "--fail-on", "flagged", routes=routes)
        c = crit(out, "lib")
        self.assertTrue(all(v["state"] == "UNASSESSABLE" for v in c.values()), c)
        self.assertIn("NOT clean", err)
        self.assertEqual(code, 0)              # UNASSESSABLE alone never sets exit 1
        self.assertGreaterEqual(len(net.calls), 3 * 4)   # retried

    def test_timeouts_and_malformed_json(self):
        routes = npm_routes("lib", "1.0.0")
        routes[f"{NPM}/lib/1.0.0"] = socket.timeout("timed out")
        routes[f"{DD}/npm/packages/lib"] = b"{not json"
        routes[f"{DD}/npm/packages/lib/versions/1.0.0:dependencies"] = b"<html>oops</html>"
        repo = make_repo({"package-lock.json": lock(("lib", "1.0.0"))})
        code, out, _, _ = run(repo, "--json", routes=routes)
        c = crit(out, "lib")
        self.assertEqual(c["exists"]["state"], "UNASSESSABLE")
        self.assertIn("timed out", c["exists"]["reason"])
        self.assertEqual(c["last_release"]["state"], "UNASSESSABLE")
        self.assertIn("malformed JSON", c["last_release"]["reason"])
        for key in ("maintainers", "install_scripts", "direct_deps", "transitive_deps"):
            self.assertEqual(c[key]["state"], "UNASSESSABLE", key)

    def test_missing_fields_are_unassessable(self):
        doc = {"name": "lib"}                     # no maintainers, no dist, no dependencies
        vdoc = {"isDeprecated": False}             # no attestation fields, no repo
        routes = npm_routes("lib", "1.0.0", doc=doc, vdoc=vdoc, graph={"nodes": None},
                            versions={"versions": [{"publishedAt": None}]})
        repo = make_repo({"package-lock.json": lock(("lib", "1.0.0"))})
        _, out, _, _ = run(repo, "--json", routes=routes)
        c = crit(out, "lib")
        for key in ("last_release", "maintainers", "provenance", "direct_deps", "transitive_deps",
                    "upstream_activity", "archived"):
            self.assertEqual(c[key]["state"], "UNASSESSABLE", key)

    def test_scorecard_and_github_failures(self):
        routes = npm_routes("lib", "1.0.0")
        routes[f"{SC}/acme/lib"] = 404
        routes[f"{GH}/acme/lib"] = 403              # rate limited
        repo = make_repo({"package-lock.json": lock(("lib", "1.0.0"))})
        _, out, _, _ = run(repo, "--json", routes=routes)
        c = crit(out, "lib")
        self.assertEqual(c["upstream_activity"]["state"], "UNASSESSABLE")
        self.assertEqual(c["archived"]["state"], "UNASSESSABLE")
        self.assertIn("HTTP 403", c["archived"]["reason"])

    def test_retry_after_429(self):
        routes = npm_routes("lib", "1.0.0")
        url = f"{NPM}/lib/1.0.0"
        routes[url + "#seq"] = [429, routes[url]]
        repo = make_repo({"package-lock.json": lock(("lib", "1.0.0"))})
        _, out, _, net = run(repo, "--json", routes=routes)
        self.assertEqual(crit(out, "lib")["exists"]["state"], "ASSESSED-CLEAN")
        self.assertEqual(net.calls.count(url), 2)

    def test_offline_makes_no_requests(self):
        repo = make_repo({"package-lock.json": lock(("lib", "1.0.0"), ("other", "2.0.0"))})
        code, out, err, net = run(repo, "--offline", "--fail-on", "flagged")
        self.assertEqual(net.calls, [])
        self.assertNotIn("ASSESSED-CLEAN  ", out.split("Summary")[0])
        self.assertIn("0 ASSESSED-CLEAN, 0 FLAGGED (0 high), 20 UNASSESSABLE", out)
        self.assertIn("--offline", err)
        self.assertEqual(code, 0)

    def test_no_dependency_files_is_a_failure(self):
        code, _, err, _ = run(make_repo({"README.md": "hi"}))
        self.assertEqual(code, 2)
        self.assertIn("not a clean result", err)

    def test_internal_error_is_unassessable(self):
        ph = load()

        def boom(*a):
            raise RuntimeError("bug")
        ph.measure = boom
        r = ph.measure_safe(("npm", "lib", "1.0.0"), NOW, False)
        self.assertTrue(all(v["state"] == "UNASSESSABLE" for v in r["criteria"].values()))


HOSTILE = "evil \x1b[31mRED\x1b[0m\nFAKE: ASSESSED-CLEAN `$(rm -rf ~)` ‮\x07"


class Hostile(unittest.TestCase):
    def test_hostile_registry_strings_never_reach_output(self):
        doc = {"name": "lib", "version": "1.0.0", "maintainers": [{"name": HOSTILE}, {"name": "b"}], "deprecated": HOSTILE,
               "scripts": {"postinstall": HOSTILE}, "dist": {}}
        vdoc = {"isDeprecated": True, "deprecatedReason": HOSTILE, "attestations": [], "slsaProvenances": []}
        routes = npm_routes("lib", "1.0.0", doc=doc, vdoc=vdoc, graph={"nodes": [], "error": HOSTILE})
        repo = make_repo({"package-lock.json": lock(("lib", "1.0.0"))})
        for fmt in ((), ("--json",)):
            _, out, err, _ = run(repo, *fmt, routes=routes)
            for text in (out, err):
                self.assertNotIn("\x1b", text)
                self.assertNotIn("`", text)
                self.assertNotIn("‮", text)
                self.assertNotIn("\x07", text)
                self.assertNotIn("\nFAKE", text)
            self.assertNotIn("a@x", out)          # maintainer e-mails are never printed

    def test_hostile_lockfile_name_is_not_queried(self):
        bad = "evil\x1b[2J/../../x"
        lk = json.dumps({"lockfileVersion": 3, "packages": {"": {"dependencies": {bad: "1"}},
                                                           f"node_modules/{bad}": {"version": "1.0.0"}}})
        repo = make_repo({"package-lock.json": lk})
        _, out, _, net = run(repo, routes={})
        self.assertEqual(net.calls, [])
        self.assertNotIn("\x1b", out)
        self.assertIn("not a valid registry identifier", out)


class Discovery(unittest.TestCase):
    def setUp(self):
        self.ph = load()
        self.md = self.ph.load_monitor()

    def test_lock_v3_direct_only(self):
        lk = {"lockfileVersion": 3, "packages": {
            "": {"dependencies": {"a": "^1"}, "devDependencies": {"b": "^2"}},
            "node_modules/a": {"version": "1.0.0", "resolved": f"{NPM}/a/-/a-1.0.0.tgz"},
            "node_modules/b": {"version": "2.0.0", "resolved": f"{NPM}/b/-/b-2.0.0.tgz"},
            "node_modules/transitive": {"version": "9.9.9"}, "node_modules/ws": {"version": "1.0.0", "link": True}}}
        repo = make_repo({"package-lock.json": json.dumps(lk)})
        deps, notes, found = self.ph.collect(repo, self.md, False)
        self.assertEqual(deps, [("npm", "a", "1.0.0"), ("npm", "b", "2.0.0")])
        deps_all, _, _ = self.ph.collect(repo, self.md, True)
        self.assertIn(("npm", "transitive", "9.9.9"), deps_all)

    def test_lock_v1_uses_package_json(self):
        lk = {"lockfileVersion": 1, "dependencies": {"a": {"version": "1.0.0"}, "t": {"version": "3.0.0"}}}
        repo = make_repo({"package-lock.json": json.dumps(lk), "package.json": json.dumps({"dependencies": {"a": "1"}})})
        deps, _, _ = self.ph.collect(repo, self.md, False)
        self.assertEqual(deps, [("npm", "a", "1.0.0")])

    def test_requirements_and_uv_lock(self):
        uv = ('version = 1\n[[package]]\nname = "app"\nversion = "0.1.0"\nsource = { virtual = "." }\n'
              'dependencies = [{ name = "requests" }]\n'
              '[[package]]\nname = "requests"\nversion = "2.32.3"\n'
              '[[package]]\nname = "idna"\nversion = "3.7"\n')
        repo = make_repo({"requirements.txt": "flask==3.0.0\nrich>=13\n# c\n", "uv.lock": uv})
        deps, notes, _ = self.ph.collect(repo, self.md, False)
        self.assertIn(("PyPI", "flask", "3.0.0"), deps)
        self.assertIn(("PyPI", "requests", "2.32.3"), deps)
        self.assertNotIn(("PyPI", "idna", "3.7"), deps)
        self.assertTrue(any("without an == pin" in n for n in notes))

    def test_pypi_measurement(self):
        base = "https://pypi.org/pypi/flask/3.0.0/json"
        routes = {
            base: {"info": {"name": "Flask", "version": "3.0", "yanked": False, "classifiers": [],
                            "requires_dist": ["a", "b; extra == 'x'"]},
                   "ownership": {"organization": None, "roles": [{"role": "Owner", "user": "solo"}]},
                   "urls": [{"packagetype": "sdist"}]},
            f"{DD}/pypi/packages/flask": {"packageKey": {"system": "PYPI", "name": "flask"},
                                          "versions": [{"publishedAt": _iso(10)}]},
            f"{DD}/pypi/packages/flask/versions/3.0.0": {"versionKey": {"system": "PYPI", "name": "flask", "version": "3.0.0"},
                                                         "attestations": [], "slsaProvenances": []},
            f"{DD}/pypi/packages/flask/versions/3.0.0:dependencies": 500,
        }
        repo = make_repo({"requirements.txt": "flask==3.0.0\n"})
        _, out, _, _ = run(repo, "--json", routes=routes)
        c = crit(out, "flask")
        self.assertEqual(c["exists"]["state"], "ASSESSED-CLEAN")
        self.assertEqual(c["maintainers"]["state"], "FLAGGED")
        self.assertEqual(c["install_scripts"]["state"], "FLAGGED")
        self.assertEqual(c["provenance"]["state"], "FLAGGED")
        self.assertEqual(c["direct_deps"]["state"], "ASSESSED-CLEAN")     # registry fallback
        self.assertIn("registry metadata", c["direct_deps"]["reason"])
        self.assertIn("lower confidence", c["direct_deps"]["reason"])
        self.assertEqual(c["direct_deps"]["confidence"], "lower")
        self.assertEqual(c["transitive_deps"]["state"], "UNASSESSABLE")
        self.assertEqual(c["archived"]["state"], "UNASSESSABLE")


NPM_FX = json.dumps({"name": "app", "lockfileVersion": 3, "packages": {
    "": {"name": "app", "workspaces": ["packages/*"],
         "dependencies": {"utils": "git+ssh://git@github.com/acme/utils.git", "priv": "^1.0.0",
                          "myalias": "npm:lodash@^4", "localtar": "file:./x.tgz", "web": "*", "norez": "^1"}},
    "node_modules/utils": {"version": "1.0.0", "resolved": "git+ssh://git@github.com/acme/utils.git#abc"},
    "node_modules/priv": {"version": "1.0.0", "resolved": "https://tok:SECRET@npm.pkg.github.com/download/priv/1.0.0"},
    "node_modules/myalias": {"name": "lodash", "version": "4.17.21",
                             "resolved": "https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz"},
    "node_modules/localtar": {"version": "0.0.1", "resolved": "file:x.tgz"},
    "node_modules/norez": {"version": "1.0.0"},
    "node_modules/web": {"resolved": "packages/web", "link": True},
    "packages/web": {"name": "web", "version": "0.1.0", "dependencies": {"react": "^19", "evil-dep": "^1"}},
    "node_modules/react": {"version": "19.0.0", "resolved": "https://registry.npmjs.org/react/-/react-19.0.0.tgz"},
    "packages/web/node_modules/evil-dep": {"version": "1.0.0",
                                           "resolved": "https://registry.npmjs.org/evil-dep/-/evil-dep-1.0.0.tgz"}}})
UV_FX = ('version = 1\n[[package]]\nname = "app"\nversion = "0.1.0"\nsource = { virtual = "." }\n'
         'dependencies = [{ name = "internal-lib" }, { name = "gitdep" }, { name = "requests" }, { name = "member" }]\n'
         '[package.optional-dependencies]\nextra = [{ name = "rich" }]\n'
         '[package.dev-dependencies]\ndev = [{ name = "pytest" }]\n'
         '[[package]]\nname = "member"\nversion = "0.2.0"\nsource = { editable = "packages/member" }\n'
         'dependencies = [{ name = "httpx" }]\n'
         '[[package]]\nname = "internal-lib"\nversion = "1.0.0"\nsource = { registry = "https://pypi.internal.corp/simple" }\n'
         '[[package]]\nname = "gitdep"\nversion = "0.1.0"\nsource = { git = "https://github.com/acme/gitdep?rev=abc" }\n'
         '[[package]]\nname = "requests"\nversion = "2.32.3"\nsource = { registry = "https://pypi.org/simple" }\n'
         '[[package]]\nname = "rich"\nversion = "13.0.0"\nsource = { registry = "https://pypi.org/simple" }\n'
         '[[package]]\nname = "pytest"\nversion = "8.0.0"\nsource = { registry = "https://pypi.org/simple" }\n'
         '[[package]]\nname = "httpx"\nversion = "0.27.0"\nsource = { registry = "https://pypi.org/simple" }\n')


class ReviewFixes(unittest.TestCase):
    """Regression tests for the plan 83 review."""

    def setUp(self):
        self.ph = load()
        self.md = self.ph.load_monitor()

    def test_npm_non_registry_deps_are_unassessable_and_listed(self):
        repo = make_repo({"package-lock.json": NPM_FX})
        code, out, err, net = run(repo, "--json", "--offline")
        data = json.loads(out)
        byname = {p["name"]: p for p in data["packages"]}
        for n in ("utils", "priv", "localtar", "norez"):
            self.assertIn("not_public", byname[n], n)
            self.assertTrue(all(c["state"] == "UNASSESSABLE" and "not from the public registry" in c["reason"]
                                for c in byname[n]["criteria"].values()), n)
        self.assertIn("git+ssh://github.com", byname["utils"]["not_public"])
        self.assertIn("npm.pkg.github.com", byname["priv"]["not_public"])
        self.assertNotIn("SECRET", out)                    # a token in a resolved URL is never printed
        self.assertNotIn("not_public", byname["lodash"])   # the alias resolves to the public lodash
        self.assertEqual(len(data["summary"]["not_public_registry"]), 4)
        _, text, _, _ = run(repo, "--offline")
        self.assertIn("Not from the public registry", text)

    def test_non_public_dep_is_never_queried(self):
        repo = make_repo({"package-lock.json": NPM_FX})
        _, out, _, net = run(repo, "--json", routes={})
        self.assertFalse(any("/utils" in u or "/priv" in u or "/localtar" in u or "/norez" in u for u in net.calls))
        self.assertNotIn("FLAGGED", json.dumps([p for p in json.loads(out)["packages"] if p.get("not_public")]))

    def test_workspace_deps_are_measured_and_marked(self):
        meta = {}
        deps, notes, _ = self.ph.collect(make_repo({"package-lock.json": NPM_FX}), self.md, False, meta)
        self.assertIn(("npm", "react", "19.0.0"), deps)
        self.assertIn(("npm", "evil-dep", "1.0.0"), deps)          # nested under the workspace
        self.assertEqual(meta[("npm", "evil-dep", "1.0.0")]["via"], ["workspace packages/web"])
        self.assertNotIn(("npm", "web", "0.1.0"), deps)

    def test_uv_sources_groups_and_workspace_members(self):
        meta = {}
        deps, notes, _ = self.ph.collect(make_repo({"uv.lock": UV_FX}), self.md, False, meta)
        names = {d[1] for d in deps}
        self.assertEqual(names, {"internal-lib", "gitdep", "requests", "rich", "pytest", "httpx"})
        self.assertIn("pypi.internal.corp", meta[("PyPI", "internal-lib", "1.0.0")]["not_public"])
        self.assertIn("git", meta[("PyPI", "gitdep", "0.1.0")]["not_public"])
        self.assertNotIn("not_public", meta.get(("PyPI", "requests", "2.32.3"), {}))
        self.assertEqual(meta[("PyPI", "rich", "13.0.0")]["via"], ["extra extra"])
        self.assertEqual(meta[("PyPI", "pytest", "8.0.0")]["via"], ["group dev"])
        self.assertEqual(meta[("PyPI", "httpx", "0.27.0")]["via"], ["workspace packages/member"])

    def test_all_mode_excludes_the_project_and_tags_sources(self):
        meta = {}
        deps, notes, _ = self.ph.collect(make_repo({"uv.lock": UV_FX, "package-lock.json": NPM_FX}), self.md, True, meta)
        self.assertNotIn(("PyPI", "app", "0.1.0"), deps)
        self.assertNotIn(("PyPI", "member", "0.2.0"), deps)
        self.assertNotIn(("npm", "web", "0.1.0"), deps)
        self.assertTrue(any("is the project or a workspace member" in n for n in notes))
        self.assertIn("not_public", meta[("PyPI", "gitdep", "0.1.0")])
        self.assertIn("not_public", meta[("npm", "utils", "1.0.0")])

    def test_requirements_with_custom_index_is_not_public(self):
        meta = {}
        repo = make_repo({"requirements.txt": "--extra-index-url https://pkgs.corp.example/simple\nacme-core==1.0\n"})
        deps, _, _ = self.ph.collect(repo, self.md, False, meta)
        self.assertIn("--extra-index-url", meta[("PyPI", "acme-core", "1.0")]["not_public"])
        repo = make_repo({"requirements.txt": "-i https://pypi.org/simple\nflask==3.0.0\n"})
        meta = {}
        self.ph.collect(repo, self.md, False, meta)
        self.assertNotIn("not_public", meta.get(("PyPI", "flask", "3.0.0"), {}))

    def test_unverified_repo_link_is_unassessable(self):
        routes = npm_routes("lib", "1.0.0")
        vurl = f"{DD}/npm/packages/lib/versions/1.0.0"
        routes[vurl]["relatedProjects"][0]["relationProvenance"] = "UNVERIFIED_METADATA"
        repo = make_repo({"package-lock.json": lock(("lib", "1.0.0"))})
        _, out, _, net = run(repo, "--json", routes=routes)
        c = crit(out, "lib")
        for key in ("upstream_activity", "archived"):
            self.assertEqual(c[key]["state"], "UNASSESSABLE", key)
            self.assertIn("(unverified link)", c[key]["reason"])
        self.assertFalse(any(u.startswith(SC) or u.startswith(GH) for u in net.calls))

    def test_empty_registry_document_is_not_a_measurement(self):
        for doc in ({}, {"name": "other", "version": "1.0.0"}, {"name": "lib", "version": "9.9.9"}):
            with self.subTest(doc=doc):
                routes = npm_routes("lib", "1.0.0", doc=doc)
                repo = make_repo({"package-lock.json": lock(("lib", "1.0.0"))})
                _, out, _, _ = run(repo, "--json", routes=routes)
                c = crit(out, "lib")
                for key in ("exists", "maintainers", "install_scripts"):
                    self.assertEqual(c[key]["state"], "UNASSESSABLE", key)
                self.assertIn("does not name lib 1.0.0", c["exists"]["reason"])

    def test_empty_or_unrelated_graph_is_not_a_measurement(self):
        for graph in ({"nodes": []}, {"nodes": [{"relation": "DIRECT"}] * 3},
                      {"nodes": [{"relation": "SELF", "versionKey": {"name": "other", "version": "1.0.0"}}]}):
            with self.subTest(graph=graph):
                routes = npm_routes("lib", "1.0.0", graph=graph)
                repo = make_repo({"package-lock.json": lock(("lib", "1.0.0"))})
                _, out, _, _ = run(repo, "--json", routes=routes)
                c = crit(out, "lib")
                self.assertEqual(c["transitive_deps"]["state"], "UNASSESSABLE")
                self.assertIn("no node for this package", c["transitive_deps"]["reason"])
                self.assertEqual(c["direct_deps"].get("confidence"), "lower")   # registry fallback, labelled

    def test_pypi_document_names_are_normalised(self):
        ph = self.ph
        self.assertTrue(ph._same("PyPI", "python_dateutil", "2.9.0", "python-dateutil", "2.9"))
        self.assertFalse(ph._same("PyPI", "requests", "2.32.3", "requests", "2.32.4"))

    def test_hostile_lockfile_sources_are_sanitised(self):
        lk = json.dumps({"lockfileVersion": 3, "packages": {
            "": {"dependencies": {"a": "1"}},
            "node_modules/a": {"version": "1.0.0", "resolved": "https://u:p@\x1b[31mevil`$(x)`.example/a.tgz"},
            "packages/\x1b[2Jws\n FAKE": {"name": "ws", "dependencies": {"b": "1"}},
            "node_modules/b": {"version": "1.0.0", "resolved": "https://registry.npmjs.org/b/-/b-1.0.0.tgz"}}})
        repo = make_repo({"package-lock.json": lk})
        for fmt in ((), ("--json",)):
            _, out, err, _ = run(repo, "--offline", *fmt)
            for text in (out, err):
                self.assertNotIn("\x1b", text)
                self.assertNotIn("`", text)
                self.assertNotIn("\n FAKE", text)
                self.assertNotIn("u:p@", text)


class ReviewRound2(unittest.TestCase):
    """Second review of plan 83: keyless deps.dev documents, non-finite numbers, future dates."""

    def measure(self, routes):
        repo = make_repo({"package-lock.json": lock(("lib", "1.0.0"))})
        code, out, err, net = run(repo, "--json", routes=routes)
        return crit(out, "lib"), out

    def test_keyless_version_document_is_not_a_measurement(self):
        routes = npm_routes("lib", "1.0.0")
        routes[f"{DD}/npm/packages/lib/versions/1.0.0"] = {
            "isDeprecated": False, "attestations": [{"verified": True}], "slsaProvenances": []}
        c, _ = self.measure(routes)
        # The keyless "verified" attestation is ignored: provenance falls back to the npm
        # registry document, which carries none.
        self.assertNotEqual(c["provenance"]["state"], "ASSESSED-CLEAN")
        self.assertEqual(c["upstream_activity"]["state"], "UNASSESSABLE")
        self.assertIn("versionKey", c["upstream_activity"]["reason"])
        # deprecated still has the registry's own answer; deps.dev's keyless one is ignored
        self.assertEqual(c["deprecated"]["state"], "ASSESSED-CLEAN")
        self.assertIn("registry", c["deprecated"]["reason"])

    def test_keyless_package_document_is_not_a_measurement(self):
        routes = npm_routes("lib", "1.0.0")
        routes[f"{DD}/npm/packages/lib"] = {"versions": [{"publishedAt": _iso(10)}]}
        c, _ = self.measure(routes)
        self.assertEqual(c["last_release"]["state"], "UNASSESSABLE")
        self.assertIn("packageKey", c["last_release"]["reason"])

    def test_keyless_self_node_is_not_a_measurement(self):
        routes = npm_routes("lib", "1.0.0")
        routes[f"{DD}/npm/packages/lib/versions/1.0.0:dependencies"] = {"nodes": [{"relation": "SELF"}]}
        c, _ = self.measure(routes)
        self.assertEqual(c["transitive_deps"]["state"], "UNASSESSABLE")
        self.assertNotEqual(c["direct_deps"].get("value"), 0)

    def test_pypi_deps_dev_keys_are_compared_normalised(self):
        ph = load()
        self.assertFalse(ph._key_mismatch("PyPI", "Python_Dateutil", "2.9.0",
                                          {"name": "python-dateutil", "version": "2.9.0"}))
        self.assertTrue(ph._key_mismatch("PyPI", "requests", "2.32.3", {"name": "requests"}))
        self.assertTrue(ph._key_mismatch("npm", "lib", "1.0.0", None))

    def test_non_finite_or_out_of_range_scorecard_is_unassessable(self):
        for score in (float("nan"), float("inf"), -1, 11):
            with self.subTest(score=score):
                routes = npm_routes("lib", "1.0.0")
                routes[f"{SC}/acme/lib"] = (b'{"checks": [{"name": "Maintained", "score": '
                                            + (b"NaN" if score != score else b"Infinity" if score == float("inf")
                                               else str(score).encode()) + b"}]}")
                c, out = self.measure(routes)
                self.assertEqual(c["upstream_activity"]["state"], "UNASSESSABLE")
                self.assertNotIn("NaN", out)
                self.assertNotIn("Infinity", out)
                json.loads(out, parse_constant=lambda x: self.fail(f"non-strict JSON constant {x}"))

    def test_json_output_is_strict(self):
        ph = load()
        self.assertEqual(ph._finite({"a": [float("nan"), 1.5, {"b": float("-inf")}]}), {"a": [None, 1.5, {"b": None}]})

    def test_future_publish_date_is_unassessable(self):
        routes = npm_routes("lib", "1.0.0", versions={"versions": [{"publishedAt": "2099-01-01T00:00:00Z"}]})
        c, _ = self.measure(routes)
        self.assertEqual(c["last_release"]["state"], "UNASSESSABLE")
        self.assertIn("future", c["last_release"]["reason"])


if __name__ == "__main__":
    unittest.main()
