#!/usr/bin/env python3
"""Measure the health of an app's dependencies from free public APIs, one verdict per criterion.

monitor-deps.py answers "does a dependency have a known vulnerability?". This answers the
question before that one: "is this dependency still a sensible thing to depend on?" —
abandoned, deprecated, a single maintainer, install-time scripts, no provenance, a large
tree, an archived upstream. The rubric and the source of every threshold are in
skills/supply-chain/references/package-health.md. The thresholds are heuristics, not
standards: a FLAGGED line is a reason to look, not a verdict on the package.

Every criterion prints exactly one of three states:

  ASSESSED-CLEAN  measured, and inside the rubric's threshold
  FLAGGED         measured, and outside it (the reason names the threshold)
  UNASSESSABLE    not measured: an API failure, a timeout, a missing field, --offline.
                  An absent measurement is NEVER reported as clean.

Usage:
    python3 scripts/pkg-health.py                       # direct dependencies under cwd
    python3 scripts/pkg-health.py --path ../myapp
    python3 scripts/pkg-health.py --all --max 300       # transitive too (capped)
    python3 scripts/pkg-health.py --json
    python3 scripts/pkg-health.py --fail-on flagged     # exit 1 if anything is FLAGGED
    python3 scripts/pkg-health.py --offline             # no network: everything UNASSESSABLE

Reads package-lock.json (v1/v2/v3, with workspaces), requirements.txt (== pins) and
uv.lock (with extras, dependency groups and workspace members), the same files
monitor-deps.py reads (it reuses that script's parsers for --all, leaving out the project
itself and workspace members). A dependency the lockfile shows was NOT installed from the
public registry (git, file:, a private registry or index, or no recorded source) is not
measured against the unrelated public package of the same name: every criterion is
UNASSESSABLE and it is listed at the end. Registry and deps.dev answers that do not
describe the requested package and version are not measurements, and only a verified
deps.dev repository link is used for the upstream criteria. Network calls go
only to registry.npmjs.org, pypi.org, api.deps.dev, api.securityscorecards.dev and
api.github.com (repository archived flag; unauthenticated, 60 requests an hour), with
timeouts, retries on 429/5xx, at most 4 packages in flight and a short pause between calls.

Exit codes: 0 = ran (nothing failed --fail-on), 1 = --fail-on matched, 2 = the script failed.
UNASSESSABLE alone never sets exit 1, but it is printed loudly: it means "nobody checked".
Stdlib only, so there is nothing to install and nothing to keep patched.
"""

from __future__ import annotations

import argparse
import datetime
import importlib.util
import json
import math
import re
import sys
import time
import tomllib
import urllib.error
import urllib.parse
import urllib.request
import zlib
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

NPM_REGISTRY = "https://registry.npmjs.org"
PYPI_JSON = "https://pypi.org/pypi"
DEPSDEV = "https://api.deps.dev/v3"
SCORECARD = "https://api.securityscorecards.dev/projects"
GITHUB_REPOS = "https://api.github.com/repos"
UA = "secaudit-pkg-health (+https://github.com/DrMxrcy/secaudit)"
TIMEOUT = 15
MAX_BYTES = 32 * 1024 * 1024
BACKOFF = 1.5          # seconds; tests set 0
PAUSE = 0.1            # between calls for one package; tests set 0
WORKERS = 4
DEFAULT_MAX = 150

CLEAN, FLAGGED, UNASSESSABLE = "ASSESSED-CLEAN", "FLAGGED", "UNASSESSABLE"

# Thresholds. Where each comes from is in skills/supply-chain/references/package-health.md.
STALE_DAYS = 365          # snyk/studio-recipes heuristic: 1-2 years since a release = stale
ABANDONED_DAYS = 730      # snyk/studio-recipes heuristic: > 2 years = abandoned
DIRECT_MEDIUM = 10        # snyk/studio-recipes heuristic: 10-30 direct deps = medium
DIRECT_HIGH = 30          # > 30 direct deps = high
TRANSITIVE_HIGH = 100     # > 100 transitive deps = high

CRITERIA = ("exists", "last_release", "deprecated", "maintainers", "install_scripts",
            "provenance", "direct_deps", "transitive_deps", "upstream_activity", "archived")

NPM_NAME = re.compile(r"^(?:@[a-z0-9][a-z0-9._~-]{0,213}/)?[a-z0-9][a-z0-9._~-]{0,213}$", re.I)
PYPI_NAME = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9._-]{0,200}[A-Za-z0-9])?$")
VERSION_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.+_!-]{0,100}$")
GH_REPO = re.compile(r"^github\.com/([A-Za-z0-9_.-]{1,100})/([A-Za-z0-9_.-]{1,100})$")
SUPPORTED = ("package-lock.json", "requirements.txt", "uv.lock")


class Unreachable(Exception):
    """Could not get an answer. NOT the same as 'nothing wrong': it becomes UNASSESSABLE."""


# --- Untrusted text -------------------------------------------------------------
# Registry metadata (deprecation messages, script names) and lockfile names are written
# by strangers. Everything printed passes through safe(): printable ASCII only, so no ANSI
# escape, no newline that could fake a line of output, no backtick, capped length.

def safe(text, limit: int = 160) -> str:
    s = re.sub(r"[^\x20-\x7e]", "?", str(text)).replace("`", "'")
    s = re.sub(r"\s+", " ", s).strip()
    return s if len(s) <= limit else s[:limit - 3] + "..."


def _err(e) -> str:
    return safe(e, 200)


# --- HTTP -------------------------------------------------------------------------

def _get(url: str, accept: str = "application/json", attempts: int = 3) -> tuple[int, object]:
    """GET JSON. Returns (200, body) or (404, None). Anything else raises Unreachable."""
    req = urllib.request.Request(url, headers={"User-Agent": UA, "Accept": accept,
                                               "Accept-Encoding": "gzip"})
    last = None
    for i in range(attempts):
        try:
            with urllib.request.urlopen(req, timeout=TIMEOUT) as r:
                raw = r.read(MAX_BYTES + 1)
                headers = getattr(r, "headers", None)
                enc = (headers.get("Content-Encoding") or "").lower() if headers is not None else ""
            if len(raw) > MAX_BYTES:
                raise Unreachable(f"{url}: response larger than {MAX_BYTES} bytes")
            if enc == "gzip":
                d = zlib.decompressobj(16 + zlib.MAX_WBITS)
                raw = d.decompress(raw, MAX_BYTES + 1)
                if d.unconsumed_tail or len(raw) > MAX_BYTES:
                    raise Unreachable(f"{url}: decompressed response too large")
            try:
                return 200, json.loads(raw)
            except ValueError:
                raise Unreachable(f"{url}: malformed JSON")
        except Unreachable:
            raise
        except urllib.error.HTTPError as e:
            e.close()
            if e.code == 404:
                return 404, None
            if e.code == 429 or 500 <= e.code < 600:
                last = e
            else:
                raise Unreachable(f"{url}: HTTP {e.code}")
        except Exception as e:  # timeout, DNS, reset, bad gzip
            last = e
        if i < attempts - 1:
            time.sleep(BACKOFF * (i + 1))
    raise Unreachable(f"{url}: {_err(last)}")


def _fetch(url: str, accept: str = "application/json"):
    """(status, body, error). error is a printable string when the call could not answer."""
    time.sleep(PAUSE)
    try:
        status, body = _get(url, accept)
        return status, body, None
    except Unreachable as e:
        return None, None, safe(e, 200)


def _q(s: str) -> str:
    return urllib.parse.quote(s, safe="")


# --- Dependency discovery ----------------------------------------------------------

def load_monitor():
    """monitor-deps.py (hyphenated, so loaded by path) supplies the --all parsers."""
    path = Path(__file__).resolve().parent / "monitor-deps.py"
    spec = importlib.util.spec_from_file_location("secaudit_monitor_deps", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    for attr in ("discover", "deps_from_requirements", "UNSUPPORTED"):
        if not hasattr(mod, attr):
            raise ImportError(f"{path} does not provide {attr}")
    return mod


def _files(root: Path, name: str) -> list[Path]:
    return [f for f in sorted(root.rglob(name)) if "node_modules" not in f.parts]


NPM_PUBLIC_HOSTS = ("registry.npmjs.org", "registry.yarnpkg.com")   # registry.yarnpkg.com proxies npm
PYPI_PUBLIC_HOSTS = ("pypi.org",)
DEP_FIELDS = ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies")


def _host_of(url: str) -> str:
    """scheme://host only: a lockfile URL can carry a token in its user part or path."""
    try:
        u = urllib.parse.urlsplit(url)
    except ValueError:
        return "an unparseable location"
    if u.hostname:
        return f"{u.scheme}://{u.hostname}" if u.scheme else u.hostname
    return f"{u.scheme}:" if u.scheme else "a local path"


def npm_origin(meta: dict) -> str | None:
    """None when a lockfile entry was resolved from the public npm registry, else why not.

    `resolved` is what npm actually fetched. A git URL, a file: tarball, a private registry
    or a missing `resolved` (npm's omit-lockfile-registry-resolved, bundled dependencies)
    means the public package of the same name is NOT what is installed."""
    r = meta.get("resolved")
    if not isinstance(r, str) or not r:
        return "the lockfile records no resolved source for it"
    try:
        u = urllib.parse.urlsplit(r)
    except ValueError:
        return "its resolved source is not a URL"
    if u.scheme == "https" and u.hostname in NPM_PUBLIC_HOSTS:
        return None
    return f"resolved from {_host_of(r)}"


def uv_origin(pkg: dict) -> str | None:
    """None when a uv.lock package comes from the public PyPI index, else why not."""
    src = pkg.get("source")
    if not isinstance(src, dict):
        return "uv.lock records no source for it"
    reg = src.get("registry")
    if isinstance(reg, str):
        try:
            u = urllib.parse.urlsplit(reg)
        except ValueError:
            return "an unparseable index URL"
        if u.scheme == "https" and u.hostname in PYPI_PUBLIC_HOSTS:
            return None
        return f"from the index {_host_of(reg)}"
    kind = next((k for k in ("git", "url", "path", "directory", "editable", "virtual") if k in src), "unknown")
    return f"a {kind} source"


def _uv_is_local(pkg: dict) -> bool:
    src = pkg.get("source")
    return isinstance(src, dict) and ("virtual" in src or "editable" in src)


def _tag(meta: dict, dep: tuple, *, via: str | None = None, not_public: str | None = None) -> None:
    m = meta.setdefault(dep, {})
    if via:
        m.setdefault("via", [])
        if via not in m["via"]:
            m["via"].append(via)
    if not_public and "not_public" not in m:
        m["not_public"] = not_public


def direct_from_package_lock(path: Path, notes: list, meta: dict | None = None) -> list[tuple[str, str, str]]:
    meta = {} if meta is None else meta
    data = json.loads(path.read_text())
    if not isinstance(data, dict):
        raise ValueError("not a JSON object")
    packages = data.get("packages")
    if isinstance(packages, dict) and isinstance(packages.get(""), dict):   # v2 / v3
        # The root project, and every workspace package ("packages/web"), declare direct deps.
        roots = [("", packages[""])] + [(k, v) for k, v in packages.items()
                                        if k and "node_modules/" not in k and isinstance(v, dict)]
        out = []
        for key, root in roots:
            names: list[str] = []
            for field in DEP_FIELDS:
                if isinstance(root.get(field), dict):
                    names += [n for n in root[field] if isinstance(n, str)]
            for n in dict.fromkeys(names):
                cands = ([f"{key}/node_modules/{n}"] if key else []) + [f"node_modules/{n}"]
                m = next((packages[c] for c in cands if isinstance(packages.get(c), dict)), None)
                where = f" (workspace {safe(key, 80)})" if key else ""
                if m is None:
                    notes.append(f"{path.name}: {safe(n, 80)}{where} is declared but not installed; not measured")
                    continue
                if m.get("link"):
                    continue                              # another workspace package, not from a registry
                v = m.get("version")
                if not isinstance(v, str):
                    notes.append(f"{path.name}: {safe(n, 80)}{where} has no locked version; not measured")
                    continue
                dep = ("npm", m.get("name") if isinstance(m.get("name"), str) else n, v)
                _tag(meta, dep, via=f"workspace {key}" if key else None, not_public=npm_origin(m))
                out.append(dep)
        return list(dict.fromkeys(out))
    deps = data.get("dependencies") if isinstance(data.get("dependencies"), dict) else {}   # v1
    names = []
    pkg_json = path.with_name("package.json")
    try:
        pj = json.loads(pkg_json.read_text())
        for field in DEP_FIELDS:
            if isinstance(pj.get(field), dict):
                names += list(pj[field])
    except (OSError, ValueError, AttributeError):
        notes.append(f"{path.name}: lockfile v1 without a readable package.json; every top-level entry treated as direct")
        names = list(deps)
    out = []
    for n in dict.fromkeys(names):
        m = deps.get(n)
        if isinstance(m, dict) and isinstance(m.get("version"), str):
            dep = ("npm", n, m["version"])
            _tag(meta, dep, not_public=npm_origin(m))
            out.append(dep)
    return out


def direct_from_uv_lock(path: Path, notes: list, meta: dict | None = None) -> list[tuple[str, str, str]]:
    meta = {} if meta is None else meta
    data = tomllib.loads(path.read_text())
    pkgs = [p for p in data.get("package", []) if isinstance(p, dict) and isinstance(p.get("name"), str)]
    by_name: dict[str, list[dict]] = {}
    for p in pkgs:
        by_name.setdefault(p["name"], []).append(p)
    roots = [p for p in pkgs if _uv_is_local(p)]
    if not roots:
        notes.append(f"{path.name}: no root project entry; every locked package treated as direct")
        out = []
        for p in pkgs:
            if isinstance(p.get("version"), str):
                dep = ("PyPI", p["name"], p["version"])
                _tag(meta, dep, not_public=uv_origin(p))
                out.append(dep)
        return out
    local = {p["name"] for p in roots}
    out = []
    for r in roots:
        src = r["source"]
        rpath = src.get("virtual") or src.get("editable")
        ws = None if rpath == "." else f"workspace {safe(rpath, 80)}"
        groups: list[tuple[str | None, list]] = [(None, r.get("dependencies"))]
        for field, label in (("optional-dependencies", "extra"), ("dev-dependencies", "group")):
            table = r.get(field)
            if isinstance(table, dict):
                groups += [(f"{label} {safe(g, 40)}", lst) for g, lst in table.items()]
        for label, lst in groups:
            for d in lst if isinstance(lst, list) else []:
                n = d.get("name") if isinstance(d, dict) else None
                if not isinstance(n, str) or n in local:
                    continue                          # a workspace member: local code
                cands = [p for p in by_name.get(n, []) if isinstance(p.get("version"), str)]
                if isinstance(d.get("version"), str):
                    cands = [p for p in cands if p["version"] == d["version"]] or cands
                if not cands:
                    notes.append(f"{path.name}: {safe(n, 80)} is declared but has no locked version; not measured")
                    continue
                for p in cands:
                    dep = ("PyPI", n, p["version"])
                    via = ", ".join(x for x in (ws, label) if x) or None
                    _tag(meta, dep, via=via, not_public=uv_origin(p))
                    out.append(dep)
    return list(dict.fromkeys(out))


REQ_INDEX = re.compile(r"^\s*(-i|--index-url|--extra-index-url|-f|--find-links)(?:\s*=\s*|\s+)(\S+)")


def requirements_index(path: Path) -> str | None:
    """Why the pins in a requirements file may not come from public PyPI, or None."""
    for line in path.read_text().splitlines():
        m = REQ_INDEX.match(line.split(" #")[0])
        if not m:
            continue
        opt, url = m.groups()
        if opt in ("-i", "--index-url"):
            try:
                host = urllib.parse.urlsplit(url).hostname
            except ValueError:
                host = None
            if host in PYPI_PUBLIC_HOSTS:
                continue
        return f"{path.name} sets {opt} {_host_of(url)}"
    return None


def lock_index(root: Path, notes: list) -> tuple[set, dict]:
    """For --all: (local packages to leave out, {dep: why it is not from the public registry})."""
    local, nonpub = set(), {}
    for f in _files(root, "package-lock.json"):
        try:
            data = json.loads(f.read_text())
        except Exception:
            continue
        packages = data.get("packages") if isinstance(data, dict) else None
        if isinstance(packages, dict):
            for key, m in packages.items():
                if not key or not isinstance(m, dict) or not isinstance(m.get("version"), str):
                    continue
                name = m.get("name") or key.split("node_modules/")[-1]
                dep = ("npm", name, m["version"])
                if "node_modules/" not in key:
                    local.add(dep)                   # a workspace package's own source
                elif not m.get("link"):
                    why = npm_origin(m)
                    if why:
                        nonpub.setdefault(dep, why)

        def walk(d):
            for name, m in (d or {}).items() if isinstance(d, dict) else []:
                if isinstance(m, dict) and isinstance(m.get("version"), str):
                    why = npm_origin(m)
                    if why:
                        nonpub.setdefault(("npm", name, m["version"]), why)
                    walk(m.get("dependencies"))
        if not isinstance(packages, dict) and isinstance(data, dict):
            walk(data.get("dependencies"))
    for f in _files(root, "uv.lock"):
        try:
            data = tomllib.loads(f.read_text())
        except Exception:
            continue
        for p in data.get("package", []):
            if not isinstance(p, dict) or not isinstance(p.get("name"), str) or not isinstance(p.get("version"), str):
                continue
            dep = ("PyPI", p["name"], p["version"])
            if _uv_is_local(p):
                local.add(dep)
                notes.append(f"{f.relative_to(root)}: {safe(p['name'], 80)} {safe(p['version'], 40)} is the project "
                             f"or a workspace member (local code); not measured")
            else:
                why = uv_origin(p)
                if why:
                    nonpub.setdefault(dep, why)
    return local, nonpub


def collect(root: Path, md, include_all: bool, meta: dict | None = None
            ) -> tuple[list[tuple[str, str, str]], list[str], list[str]]:
    """Returns (deps, notes, files found). `meta` (optional) receives, per dep, where it was
    declared ("via") and why it is not from the public registry ("not_public")."""
    meta = {} if meta is None else meta
    notes: list[str] = []
    found = [str(f.relative_to(root)) for name in SUPPORTED for f in _files(root, name)]
    for name, why in md.UNSUPPORTED.items():
        for f in _files(root, name):
            notes.append(f"{f.relative_to(root)}: {why}; its packages were not measured")
    req_tags = []
    for f in _files(root, "requirements.txt"):
        try:
            why = requirements_index(f)
            if why:
                req_tags.append((md.deps_from_requirements(f), why))
        except Exception:
            pass
    if include_all:
        deps, unchecked = md.discover(root)
        notes += unchecked
        local, nonpub = lock_index(root, notes)
        deps = [d for d in deps if d not in local]
        for d in deps:
            if d in nonpub:
                _tag(meta, d, not_public=nonpub[d])
        for pins, why in req_tags:
            for d in pins:
                _tag(meta, d, not_public=why)
        return list(deps), notes, found
    deps: list[tuple[str, str, str]] = []
    for f in _files(root, "package-lock.json"):
        try:
            deps += direct_from_package_lock(f, notes, meta)
        except Exception as e:
            notes.append(f"{f.relative_to(root)}: could not parse ({_err(e)})")
    for f in _files(root, "uv.lock"):
        try:
            deps += direct_from_uv_lock(f, notes, meta)
        except Exception as e:
            notes.append(f"{f.relative_to(root)}: could not parse ({_err(e)})")
    for f in _files(root, "requirements.txt"):
        try:
            pins = md.deps_from_requirements(f)
            deps += pins
            reqs = [ln.split("#")[0].strip() for ln in f.read_text().splitlines()]
            loose = len([ln for ln in reqs if ln and not ln.startswith("-")]) - len(pins)
            if loose > 0:
                notes.append(f"{f.relative_to(root)}: {loose} requirement(s) without an == pin; not measured")
        except Exception as e:
            notes.append(f"{f.relative_to(root)}: could not parse ({_err(e)})")
    for pins, why in req_tags:
        for d in pins:
            _tag(meta, d, not_public=why)
    return sorted(set(deps)), notes, found


# --- Measurement -------------------------------------------------------------------

def _r(state: str, reason: str, level: str | None = None, value=None, confidence: str | None = None) -> dict:
    out = {"state": state, "reason": safe(reason, 240)}
    if level and state == FLAGGED:
        out["level"] = level
    if value is not None:
        out["value"] = value
    if confidence:
        out["confidence"] = confidence
    return out


def _date(value) -> datetime.datetime | None:
    if not isinstance(value, str):
        return None
    try:
        dt = datetime.datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=datetime.timezone.utc)


def all_unassessable(reason: str) -> dict:
    return {c: _r(UNASSESSABLE, reason) for c in CRITERIA}


def valid_name(eco: str, name, version) -> bool:
    if not isinstance(name, str) or not isinstance(version, str) or not VERSION_RE.match(version):
        return False
    return bool((NPM_NAME if eco == "npm" else PYPI_NAME).match(name))


# deps.dev relationProvenance values that prove the package was built from the repository.
# UNVERIFIED_METADATA is the `repository` field anyone publishing can set (starjacking).
VERIFIED_LINKS = {"SLSA_ATTESTATION", "PYPI_PUBLISH_ATTESTATION", "GO_ORIGIN", "RUBYGEMS_PUBLISH_ATTESTATION"}


def _repo_of(vdoc) -> tuple[str | None, bool]:
    """(github.com/owner/repo from deps.dev relatedProjects, verified). A verified link wins."""
    best = None
    related = vdoc.get("relatedProjects") if isinstance(vdoc, dict) else None
    for p in related if isinstance(related, list) else []:
        if not isinstance(p, dict) or p.get("relationType") != "SOURCE_REPO":
            continue
        pid = (p.get("projectKey") or {}).get("id") if isinstance(p.get("projectKey"), dict) else None
        if not isinstance(pid, str) or not GH_REPO.match(pid):
            continue
        if p.get("relationProvenance") in VERIFIED_LINKS:
            return pid, True
        best = best or pid
    return best, False


def _pypi_name(n) -> str:
    return re.sub(r"[-_.]+", "-", n.lower()) if isinstance(n, str) else ""


def _ver_key(v):
    """1.0 == 1.0.0 == v1.0 (enough PEP 440 normalisation to match a document to a request)."""
    if not isinstance(v, str):
        return None
    s = v.strip().lower()
    s = s[1:] if s.startswith("v") else s
    m = re.match(r"^(\d+(?:\.\d+)*)(.*)$", s)
    if not m:
        return s
    rel = [int(x) for x in m.group(1).split(".")]
    while len(rel) > 1 and rel[-1] == 0:
        rel.pop()
    return tuple(rel), re.sub(r"[-_.]", "", m.group(2))


def _same(eco: str, name: str, version: str, got_name, got_version) -> bool:
    if eco == "npm":
        return got_name == name and got_version == version
    return _pypi_name(got_name) == _pypi_name(name) and _ver_key(got_version) == _ver_key(version)


def _key_mismatch(eco: str, name: str, version: str, key, need_version: bool = True) -> bool:
    """True unless a deps.dev key names exactly this package (and version). A missing key
    is a mismatch: a document that does not say what it describes is not a measurement."""
    if not isinstance(key, dict) or not isinstance(key.get("name"), str):
        return True
    if need_version and not isinstance(key.get("version"), str):
        return True
    return not _same(eco, name, version, key.get("name"), key.get("version") if need_version else version)


def measure(eco: str, name: str, version: str, now: datetime.datetime) -> dict:
    if not valid_name(eco, name, version):
        return all_unassessable("name or version is not a valid registry identifier; not queried")
    system = "npm" if eco == "npm" else "pypi"
    host = "registry.npmjs.org" if eco == "npm" else "pypi.org"
    res: dict[str, dict] = {}

    # Registry: the version document.
    if eco == "npm":
        reg_url = f"{NPM_REGISTRY}/{name.replace('/', '%2F')}/{_q(version)}"
    else:
        reg_url = f"{PYPI_JSON}/{_q(name)}/{_q(version)}/json"
    rstatus, doc, rerr = _fetch(reg_url)
    if rerr is None and rstatus == 200 and not isinstance(doc, dict):
        rerr, doc = f"{host}: unexpected response shape", None
    if rerr is None and rstatus == 200:
        # An empty or unrelated document is not a measurement of this package.
        info = doc if eco == "npm" else doc.get("info")
        info = info if isinstance(info, dict) else {}
        if not _same(eco, name, version, info.get("name"), info.get("version")):
            rerr, doc = f"{host} returned a document that does not name {name} {version}", None
    if rerr:
        res["exists"] = _r(UNASSESSABLE, rerr)
    elif rstatus == 404:
        res["exists"] = _r(FLAGGED, f"{version} not found on {host} (private, unpublished, or never existed)", "high")
        rerr = f"{host} has no record of this version"
    else:
        res["exists"] = _r(CLEAN, f"found on {host}")

    # deps.dev: package (all versions), version, resolved dependency graph.
    base = f"{DEPSDEV}/systems/{system}/packages/{_q(name)}"
    pstatus, pdoc, perr = _fetch(base)
    vstatus, vdoc, verr = _fetch(f"{base}/versions/{_q(version)}")
    gstatus, gdoc, gerr = _fetch(f"{base}/versions/{_q(version)}:dependencies")
    for st, d, which in ((pstatus, pdoc, "p"), (vstatus, vdoc, "v"), (gstatus, gdoc, "g")):
        e = None
        if st == 404:
            e = "deps.dev has no record of it (not yet indexed, or not public)"
        elif st == 200 and not isinstance(d, dict):
            e = "deps.dev: unexpected response shape"
        elif st == 200 and which == "p" and _key_mismatch(eco, name, version, d.get("packageKey"), need_version=False):
            e = "deps.dev response does not name this package (missing or different packageKey)"
        elif st == 200 and which == "v" and _key_mismatch(eco, name, version, d.get("versionKey")):
            e = "deps.dev response does not name this version (missing or different versionKey)"
        if e:
            if which == "p":
                perr, pdoc = perr or e, None
            elif which == "v":
                verr, vdoc = verr or e, None
            else:
                gerr, gdoc = gerr or e, None

    # last_release: newest publish of any version.
    if perr:
        res["last_release"] = _r(UNASSESSABLE, perr)
    else:
        dates = [_date(v.get("publishedAt")) for v in pdoc.get("versions") or [] if isinstance(v, dict)]
        dates = [d for d in dates if d]
        if not dates:
            res["last_release"] = _r(UNASSESSABLE, "deps.dev returned no publish dates")
        elif max(dates) > now + datetime.timedelta(days=1):
            res["last_release"] = _r(UNASSESSABLE, "deps.dev reports a publish date in the future; not trusted")
        else:
            newest = max(dates)
            days = (now - newest).days
            when = newest.strftime("%Y-%m-%d")
            if days > ABANDONED_DAYS:
                res["last_release"] = _r(FLAGGED, f"newest release {when}, {days} days ago: abandoned (> 2 years, heuristic)", "high", when)
            elif days > STALE_DAYS:
                res["last_release"] = _r(FLAGGED, f"newest release {when}, {days} days ago: stale (1-2 years, heuristic)", "warn", when)
            else:
                res["last_release"] = _r(CLEAN, f"newest release {when}, {days} days ago", value=when)

    # deprecated
    dd_dep = vdoc.get("isDeprecated") if isinstance(vdoc, dict) else None
    dd_why = vdoc.get("deprecatedReason") if isinstance(vdoc, dict) else None
    if not rerr and eco == "npm":
        msg = doc.get("deprecated")
        if isinstance(msg, str) and msg.strip():
            res["deprecated"] = _r(FLAGGED, f"deprecated by its publisher: {msg}", "high")
        elif dd_dep is True:
            res["deprecated"] = _r(FLAGGED, f"deprecated (deps.dev): {dd_why or 'no reason given'}", "high")
        else:
            # The npm version document carries `deprecated` only when `npm deprecate` set it.
            res["deprecated"] = _r(CLEAN, "no deprecation on the registry version document")
    elif not rerr and isinstance(doc.get("info"), dict):
        info = doc["info"]
        inactive = any(isinstance(c, str) and "Development Status :: 7 - Inactive" in c
                       for c in info.get("classifiers") or [])
        if info.get("yanked") is True:
            res["deprecated"] = _r(FLAGGED, f"release is yanked: {info.get('yanked_reason') or 'no reason given'}", "high")
        elif inactive:
            res["deprecated"] = _r(FLAGGED, "classifier 'Development Status :: 7 - Inactive'", "high")
        elif dd_dep is True:
            res["deprecated"] = _r(FLAGGED, f"deprecated (deps.dev): {dd_why or 'no reason given'}", "high")
        elif info.get("yanked") is False:
            res["deprecated"] = _r(CLEAN, "not yanked, not marked inactive")
        else:
            res["deprecated"] = _r(UNASSESSABLE, "PyPI JSON has no yanked field")
    elif dd_dep is True:
        res["deprecated"] = _r(FLAGGED, f"deprecated (deps.dev): {dd_why or 'no reason given'}", "high")
    elif dd_dep is False:
        res["deprecated"] = _r(CLEAN, "deps.dev reports it not deprecated")
    else:
        res["deprecated"] = _r(UNASSESSABLE, rerr or "no registry data")

    # maintainers (counted, never printed: the registry lists e-mail addresses)
    if rerr:
        res["maintainers"] = _r(UNASSESSABLE, rerr)
    elif eco == "npm":
        ms = doc.get("maintainers")
        names = {m.get("name") for m in ms if isinstance(m, dict) and m.get("name")} if isinstance(ms, list) else set()
        if not names:
            res["maintainers"] = _r(UNASSESSABLE, "registry document has no maintainers list")
        elif len(names) == 1:
            res["maintainers"] = _r(FLAGGED, "single maintainer (warning sign, heuristic)", "warn", 1)
        else:
            res["maintainers"] = _r(CLEAN, f"{len(names)} maintainers", value=len(names))
    else:
        own = doc.get("ownership")
        roles = own.get("roles") if isinstance(own, dict) else None
        org = own.get("organization") if isinstance(own, dict) else None
        users = {x.get("user") for x in roles if isinstance(x, dict) and x.get("user")} if isinstance(roles, list) else set()
        if not isinstance(own, dict):
            res["maintainers"] = _r(UNASSESSABLE, "PyPI JSON has no ownership field")
        elif org:
            res["maintainers"] = _r(CLEAN, f"owned by a PyPI organization ({len(users)} named role(s))", value=len(users))
        elif not users:
            res["maintainers"] = _r(UNASSESSABLE, "PyPI ownership lists no roles")
        elif len(users) == 1:
            res["maintainers"] = _r(FLAGGED, "single owner/maintainer (warning sign, heuristic)", "warn", 1)
        else:
            res["maintainers"] = _r(CLEAN, f"{len(users)} owners/maintainers", value=len(users))

    # install_scripts
    if rerr:
        res["install_scripts"] = _r(UNASSESSABLE, rerr)
    elif eco == "npm":
        scripts = doc.get("scripts") if isinstance(doc.get("scripts"), dict) else {}
        hooks = [k for k in ("preinstall", "install", "postinstall") if scripts.get(k)]
        if doc.get("gypfile") and "install" not in hooks:
            hooks.append("install (implicit node-gyp rebuild)")
        if hooks:
            res["install_scripts"] = _r(FLAGGED, "runs at install: " + ", ".join(hooks), "warn", hooks)
        else:
            res["install_scripts"] = _r(CLEAN, "no preinstall/install/postinstall script")
    else:
        urls = doc.get("urls")
        types = {u.get("packagetype") for u in urls if isinstance(u, dict)} if isinstance(urls, list) else set()
        if not types:
            res["install_scripts"] = _r(UNASSESSABLE, "PyPI lists no files for this release")
        elif "bdist_wheel" in types:
            res["install_scripts"] = _r(CLEAN, "wheel published (no build step when a wheel matches)")
        else:
            res["install_scripts"] = _r(FLAGGED, "sdist only: installing runs the build backend (setup.py)", "warn")

    # provenance
    npm_att = isinstance(doc, dict) and eco == "npm" and isinstance(doc.get("dist"), dict) and doc["dist"].get("attestations")
    atts = vdoc.get("attestations") if isinstance(vdoc, dict) else None
    slsa = vdoc.get("slsaProvenances") if isinstance(vdoc, dict) else None
    if (isinstance(atts, list) and atts) or (isinstance(slsa, list) and slsa) or npm_att:
        verified = any(isinstance(a, dict) and a.get("verified") for a in (atts or []) + (slsa or []))
        res["provenance"] = _r(CLEAN, "provenance attestation published" + (" (verified by deps.dev)" if verified else ""))
    elif isinstance(atts, list) and isinstance(slsa, list):
        res["provenance"] = _r(FLAGGED, "no provenance attestation for this version", "warn")
    elif not rerr and eco == "npm" and isinstance(doc.get("dist"), dict):
        res["provenance"] = _r(FLAGGED, "no provenance attestation on the registry version document", "warn")
    else:
        res["provenance"] = _r(UNASSESSABLE, verr or "deps.dev returned no attestation fields")

    # direct_deps / transitive_deps
    nodes = gdoc.get("nodes") if isinstance(gdoc, dict) else None
    graph_err = gerr
    selves = [n for n in nodes if isinstance(n, dict) and n.get("relation") == "SELF"] if isinstance(nodes, list) else []
    if not graph_err and not isinstance(nodes, list):
        graph_err = "deps.dev returned no dependency graph"
    elif not graph_err and gdoc.get("error"):
        graph_err = f"deps.dev could not fully resolve the graph: {gdoc.get('error')}"
    elif not graph_err and (len(selves) != 1 or _key_mismatch(eco, name, version, selves[0].get("versionKey"))):
        graph_err = "deps.dev graph has no node for this package (empty or unrelated graph)"
    if graph_err:
        # Fallback, stated in the rubric: the registry's own list of declared dependencies.
        # It counts direct dependencies only and cannot see what they resolve to, so it is
        # marked lower confidence; transitive_deps stays UNASSESSABLE.
        fallback = None
        if not rerr and eco == "npm" and isinstance(doc.get("dependencies"), dict):
            fallback = len(doc["dependencies"])
        elif not rerr and isinstance(doc.get("info"), dict) and isinstance(doc["info"].get("requires_dist"), list):
            fallback = len([x for x in doc["info"]["requires_dist"] if isinstance(x, str) and "extra ==" not in x])
        if fallback is None:
            res["direct_deps"] = _r(UNASSESSABLE, graph_err)
        else:
            res["direct_deps"] = _direct(fallback, " (from registry metadata because the deps.dev graph was "
                                                   "unavailable; lower confidence)", confidence="lower")
        res["transitive_deps"] = _r(UNASSESSABLE, graph_err)
    else:
        rel = [n.get("relation") for n in nodes if isinstance(n, dict)]
        direct, indirect = rel.count("DIRECT"), rel.count("INDIRECT")
        res["direct_deps"] = _direct(direct, "")
        if indirect > TRANSITIVE_HIGH:
            res["transitive_deps"] = _r(FLAGGED, f"{indirect} transitive dependencies (> {TRANSITIVE_HIGH}, heuristic)", "warn", indirect)
        else:
            res["transitive_deps"] = _r(CLEAN, f"{indirect} transitive dependencies", value=indirect)

    # upstream_activity (OpenSSF Scorecard Maintained) and archived (GitHub)
    repo, verified = _repo_of(vdoc) if isinstance(vdoc, dict) else (None, False)
    if not repo:
        why = verr or "no GitHub source repository linked on deps.dev"
        res["upstream_activity"] = _r(UNASSESSABLE, why)
        res["archived"] = _r(UNASSESSABLE, why)
    elif not verified:
        # The link comes from metadata the publisher wrote. Measuring that repository would
        # credit this package with someone else's activity (starjacking), so it is not measured.
        why = (f"{repo} (unverified link): deps.dev links it only through package metadata anyone "
               "publishing can set; not measured")
        res["upstream_activity"] = _r(UNASSESSABLE, why)
        res["archived"] = _r(UNASSESSABLE, why)
    else:
        owner, rname = GH_REPO.match(repo).groups()
        sstatus, sdoc, serr = _fetch(f"{SCORECARD}/github.com/{_q(owner)}/{_q(rname)}")
        if serr:
            res["upstream_activity"] = _r(UNASSESSABLE, serr)
        elif sstatus == 404 or not isinstance(sdoc, dict):
            res["upstream_activity"] = _r(UNASSESSABLE, f"{repo} is not in the OpenSSF Scorecard dataset")
        else:
            chk = next((c for c in sdoc.get("checks") or [] if isinstance(c, dict) and c.get("name") == "Maintained"), None)
            score = chk.get("score") if chk else None
            if (not isinstance(score, (int, float)) or isinstance(score, bool) or not math.isfinite(score)
                    or not 0 <= score <= 10):
                res["upstream_activity"] = _r(UNASSESSABLE, "Scorecard has no usable Maintained result")
            elif score == 0:
                res["upstream_activity"] = _r(FLAGGED, f"{repo}: Scorecard Maintained 0/10 (no commit or issue activity in 90 days, or archived)", "warn", score)
            else:
                res["upstream_activity"] = _r(CLEAN, f"{repo}: Scorecard Maintained {score}/10", value=score)
        hstatus, hdoc, herr = _fetch(f"{GITHUB_REPOS}/{_q(owner)}/{_q(rname)}", "application/vnd.github+json")
        if herr:
            res["archived"] = _r(UNASSESSABLE, herr)
        elif hstatus == 404 or not isinstance(hdoc, dict):
            res["archived"] = _r(UNASSESSABLE, f"{repo} not found on GitHub (renamed, private or deleted)")
        elif hdoc.get("archived") is True:
            res["archived"] = _r(FLAGGED, f"{repo} is archived on GitHub (read-only, no further fixes)", "high")
        elif hdoc.get("archived") is False:
            res["archived"] = _r(CLEAN, f"{repo} is not archived")
        else:
            res["archived"] = _r(UNASSESSABLE, "GitHub response has no archived field")
    return {c: res.get(c) or _r(UNASSESSABLE, "not measured") for c in CRITERIA}


def _direct(n: int, suffix: str, confidence: str | None = None) -> dict:
    if n > DIRECT_HIGH:
        return _r(FLAGGED, f"{n} direct dependencies (> {DIRECT_HIGH}, heuristic){suffix}", "warn", n, confidence)
    band = " (10-30: medium, heuristic)" if n >= DIRECT_MEDIUM else ""
    return _r(CLEAN, f"{n} direct dependencies{band}{suffix}", value=n, confidence=confidence)


def measure_safe(dep, now, offline: bool, info: dict | None = None) -> dict:
    eco, name, version = dep
    info = info or {}
    not_public = info.get("not_public")
    if not valid_name(eco, name, version):
        crit = all_unassessable("name or version is not a valid registry identifier; not queried")
    elif not_public:
        # The public package of the same name is not what is installed: measuring it would
        # describe an unrelated package (a false FLAGGED, or a false ASSESSED-CLEAN).
        crit = all_unassessable(f"not from the public registry ({not_public}); not measured")
    elif offline:
        crit = all_unassessable("--offline: not measured")
    else:
        try:
            crit = measure(eco, name, version, now)
        except Exception as e:  # a bug here must not turn into a clean verdict
            crit = all_unassessable(f"internal error while measuring ({type(e).__name__}: {_err(e)})")
    out = {"ecosystem": eco, "name": safe(name, 120), "version": safe(version, 60), "criteria": crit}
    if info.get("via"):
        out["source"] = safe(", ".join(info["via"]), 160)
    if not_public:
        out["not_public"] = safe(not_public, 160)
    return out


# --- Output --------------------------------------------------------------------------

def summarise(results: list[dict]) -> dict:
    s = {CLEAN: 0, FLAGGED: 0, UNASSESSABLE: 0, "flagged_high": 0, "not_public_registry": []}
    for p in results:
        for c in p["criteria"].values():
            s[c["state"]] += 1
            if c["state"] == FLAGGED and c.get("level") == "high":
                s["flagged_high"] += 1
        if p.get("not_public"):
            s["not_public_registry"].append(f"{p['ecosystem']} {p['name']} {p['version']} ({p['not_public']})")
    return s


def render_text(report: dict) -> str:
    lines = [f"pkg-health: {len(report['packages'])} {report['scope']} dependenc{'y' if len(report['packages']) == 1 else 'ies'}"
             f" under {safe(report['path'], 200)} ({report['measured_at'][:10]})"]
    for p in report["packages"]:
        lines.append("")
        lines.append(f"{p['ecosystem']} {p['name']} {p['version']}" + (f"  [{p['source']}]" if p.get("source") else ""))
        for key in CRITERIA:
            c = p["criteria"][key]
            tag = c["state"] + (f" [{c['level']}]" if c.get("level") else "")
            lines.append(f"  {key:<18} {tag:<22} {c['reason']}")
    for n in report["notes"]:
        lines.append(f"note: {safe(n, 300)}")
    s = report["summary"]
    lines.append("")
    lines.append(f"Summary: {s[CLEAN]} {CLEAN}, {s[FLAGGED]} {FLAGGED} ({s['flagged_high']} high), {s[UNASSESSABLE]} {UNASSESSABLE}")
    if s["not_public_registry"]:
        lines.append(f"Not from the public registry, so not measured (every criterion UNASSESSABLE): "
                     f"{'; '.join(s['not_public_registry'])}")
    return "\n".join(lines)


def _finite(obj):
    """JSON-safe copy: NaN and infinities (which Python's json accepts from an API) become None."""
    if isinstance(obj, float) and not math.isfinite(obj):
        return None
    if isinstance(obj, dict):
        return {k: _finite(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_finite(v) for v in obj]
    return obj


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--path", default=".", help="repo root to read dependency files from")
    ap.add_argument("--all", action="store_true", help="measure transitive dependencies too (capped by --max)")
    ap.add_argument("--max", type=int, default=DEFAULT_MAX, help=f"most packages to measure (default {DEFAULT_MAX})")
    ap.add_argument("--offline", action="store_true", help="no network: every criterion is UNASSESSABLE")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--fail-on", choices=["flagged", "high", "never"], default="never",
                    help="exit 1 on any FLAGGED, on FLAGGED [high] only, or never (default). UNASSESSABLE never sets it")
    args = ap.parse_args(argv)

    root = Path(args.path).resolve()
    if not root.is_dir():
        print(f"pkg-health: --path {safe(args.path)} is not a directory", file=sys.stderr)
        return 2
    meta: dict = {}
    try:
        md = load_monitor()
        deps, notes, found = collect(root, md, args.all, meta)
    except Exception as e:
        print(f"pkg-health failed: {_err(e)}", file=sys.stderr)
        return 2
    if not found:
        print("pkg-health: no package-lock.json, requirements.txt or uv.lock found; nothing was measured "
              "(that is not a clean result)", file=sys.stderr)
        for n in notes:
            print(f"note: {safe(n, 300)}", file=sys.stderr)
        return 2
    if args.max < 1:
        print("pkg-health: --max must be at least 1", file=sys.stderr)
        return 2
    if len(deps) > args.max:
        notes.append(f"{len(deps) - args.max} more dependencies NOT measured (raise --max)")
        deps = deps[:args.max]

    now = datetime.datetime.now(datetime.timezone.utc)
    try:
        with ThreadPoolExecutor(max_workers=WORKERS) as pool:
            results = list(pool.map(lambda d: measure_safe(d, now, args.offline, meta.get(d)), deps))
    except Exception as e:
        print(f"pkg-health failed: {_err(e)}", file=sys.stderr)
        return 2

    report = {"tool": "pkg-health", "measured_at": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
              "path": str(root), "scope": "all" if args.all else "direct", "offline": args.offline,
              "files": found, "notes": [safe(n, 300) for n in notes], "packages": results,
              "summary": summarise(results)}
    print(json.dumps(_finite(report), indent=2, ensure_ascii=True, allow_nan=False) if args.json
          else render_text(report))

    s = report["summary"]
    if not deps:
        print("pkg-health: dependency files found but no measurable dependency in them; nothing was assessed",
              file=sys.stderr)
    if s[UNASSESSABLE]:
        print(f"pkg-health: {s[UNASSESSABLE]} criteria UNASSESSABLE. That is NOT clean: those were not measured"
              f"{' (--offline)' if args.offline else ''}; check them by hand or re-run.", file=sys.stderr)
    if args.fail_on == "flagged" and s[FLAGGED]:
        return 1
    if args.fail_on == "high" and s["flagged_high"]:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
