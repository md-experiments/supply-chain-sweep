"""Pinned versions from requirements*.txt, uv.lock, poetry.lock, package-lock.json,
pnpm-lock.yaml and yarn.lock (FR-6)."""

from __future__ import annotations

import json
import re
import tomllib
from pathlib import Path
from urllib.parse import unquote

from ..models import Ecosystem, Package, SourceType
from ..util import normalize_digest, read_text
from . import Context

_REQ_PIN = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*===?\s*([^\s;\\#,]+)")
_REQ_HASH = re.compile(r"--hash[=\s]+([a-z0-9]+:[0-9a-fA-F]+)")


def _pkg(eco: Ecosystem, name: str, version: str, path: Path, hashes=None, extra=None) -> Package:
    return Package(
        ecosystem=eco,
        name=name,
        version=version,
        source_type=SourceType.LOCKFILE,
        location=str(path),
        container=str(path),
        hashes=[d for d in (normalize_digest(h) for h in hashes or ()) if d],
        extra=extra or {},
    )


def parse_requirements(path: Path, text: str) -> list[Package]:
    out = []
    # Join backslash continuations so `--hash` lines attach to their requirement.
    for line in text.replace("\\\n", " ").splitlines():
        line = line.split(" #", 1)[0]
        m = _REQ_PIN.match(line)
        if m:
            out.append(_pkg(Ecosystem.PYPI, m.group(1), m.group(2), path, _REQ_HASH.findall(line)))
    return out


def parse_uv_lock(path: Path, data: dict) -> list[Package]:
    out = []
    for p in data.get("package", []):
        if not p.get("name") or not p.get("version"):
            continue
        hashes = [w.get("hash", "") for w in p.get("wheels", [])]
        if isinstance(p.get("sdist"), dict):
            hashes.append(p["sdist"].get("hash", ""))
        out.append(_pkg(Ecosystem.PYPI, p["name"], str(p["version"]), path, hashes))
    return out


def parse_poetry_lock(path: Path, data: dict) -> list[Package]:
    legacy = (data.get("metadata") or {}).get("files") or {}
    out = []
    for p in data.get("package", []):
        if not p.get("name") or not p.get("version"):
            continue
        files = p.get("files") or legacy.get(p["name"], [])
        out.append(_pkg(Ecosystem.PYPI, p["name"], str(p["version"]), path, [f.get("hash", "") for f in files]))
    return out


def parse_package_lock(path: Path, data: dict) -> list[Package]:
    out = []
    packages = data.get("packages")
    if isinstance(packages, dict):  # lockfileVersion 2 and 3
        for rel, meta in packages.items():
            if not rel or not isinstance(meta, dict) or meta.get("link"):
                continue
            name = meta.get("name") or rel.rsplit("node_modules/", 1)[-1]
            if meta.get("version"):
                out.append(_pkg(Ecosystem.NPM, name, str(meta["version"]), path, str(meta.get("integrity", "")).split()))
        return out

    def walk(deps: dict) -> None:  # lockfileVersion 1
        for name, meta in (deps or {}).items():
            if isinstance(meta, dict) and meta.get("version"):
                out.append(_pkg(Ecosystem.NPM, name, str(meta["version"]), path, str(meta.get("integrity", "")).split()))
                walk(meta.get("dependencies"))

    walk(data.get("dependencies"))
    return out


_PNPM_KEY = re.compile(r"^  (['\"]?)(\S.*?)\1:\s*$")
_PNPM_FIELD = re.compile(r"^    (name|version):\s*['\"]?([^'\"\s]+)")
_INTEGRITY = re.compile(r"\bintegrity:\s*['\"]?(sha\d+-[A-Za-z0-9+/=]+)")


def _pnpm_key(key: str, major: int) -> tuple[str, str]:
    """Split a `packages:` key into (name, version); version is "" for non-registry sources.

    v5: /name/1.0.0_peer   v6: /name@1.0.0(peer@2)   v9: name@1.0.0
    """
    key = key.lstrip("/").split("(", 1)[0]
    if major < 6:
        name, _, version = key.rpartition("/")
        version = version.split("_", 1)[0]
    else:
        at = key.find("@", 1)
        name, version = (key[:at], key[at + 1:]) if at > 0 else ("", "")
    return (name, version) if version[:1].isdigit() else (name if major >= 6 else "", "")


def parse_pnpm_lock(path: Path, text: str) -> list[Package]:
    """pnpm-lock.yaml without a YAML parser: only the two-space keys under `packages:` matter."""
    m = re.search(r"^lockfileVersion:\s*['\"]?(\d+)", text, re.MULTILINE)
    major = int(m.group(1)) if m else 9
    out: list[Package] = []
    section = ""
    cur: dict | None = None

    def flush() -> None:
        if cur and cur["name"] and cur["version"]:
            out.append(_pkg(Ecosystem.NPM, cur["name"], cur["version"], path, cur["hashes"]))

    for line in text.splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        if not line.startswith(" "):
            flush()
            cur = None
            section = line.split(":", 1)[0].strip()
            continue
        if section != "packages":
            continue
        key = _PNPM_KEY.match(line) if line[2:3] != " " else None
        if key:
            flush()
            name, version = _pnpm_key(key.group(2), major)
            cur = {"name": name, "version": version, "hashes": []}
        elif cur is not None:
            fm = _PNPM_FIELD.match(line)
            if fm:  # explicit name/version, written for git and tarball dependencies
                cur[fm.group(1)] = fm.group(2)
            im = _INTEGRITY.search(line)
            if im:
                cur["hashes"].append(im.group(1))
    flush()
    return out


_YARN_FIELD = re.compile(r'^  ([A-Za-z]+):?\s+"?(.*?)"?\s*$')
_YARN_RESOLVED = re.compile(r"^https?://[^/]+/((?:@[^/]+/)?[^/@]+)/-/")


def parse_yarn_lock(path: Path, text: str) -> list[Package]:
    """yarn.lock, both classic (v1) and Berry (v2+)."""
    out: list[Package] = []
    header = ""
    fields: dict[str, str] = {}

    def flush() -> None:
        version = fields.get("version")
        if not header or header == "__metadata" or not version:
            return
        resolution = fields.get("resolution", "")
        if "@workspace:" in resolution or fields.get("linkType") == "soft":
            return
        spec = header.split(",", 1)[0].strip().strip('"')
        name = spec[: spec.find("@", 1)] if spec.find("@", 1) > 0 else spec
        if resolution.find("@", 1) > 0:  # Berry: the real package, also for aliases
            name = resolution[: resolution.find("@", 1)]
        else:
            m = _YARN_RESOLVED.match(unquote(fields.get("resolved", "")))
            if m:
                name = m.group(1)
        out.append(_pkg(Ecosystem.NPM, name, version, path, fields.get("integrity", "").split()))

    for line in text.splitlines():
        if not line.strip() or line.startswith("#"):
            continue
        if not line[0].isspace():
            flush()
            header, fields = line.strip().rstrip(":").strip('"'), {}
        elif line[2:3] != " ":
            m = _YARN_FIELD.match(line)
            if m:
                fields[m.group(1)] = m.group(2)
    flush()
    return out


def scan_lockfile(path: Path, ctx: Context) -> list[Package]:
    text = read_text(path, ctx.warnings)
    if text is None:
        return []
    try:
        if path.name == "uv.lock":
            return parse_uv_lock(path, tomllib.loads(text))
        if path.name == "poetry.lock":
            return parse_poetry_lock(path, tomllib.loads(text))
        if path.name == "package-lock.json":
            return parse_package_lock(path, json.loads(text))
        if path.name == "pnpm-lock.yaml":
            return parse_pnpm_lock(path, text)
        if path.name == "yarn.lock":
            return parse_yarn_lock(path, text)
        return parse_requirements(path, text)
    except (tomllib.TOMLDecodeError, json.JSONDecodeError, AttributeError, TypeError) as exc:
        ctx.warnings.add(path, f"could not parse lockfile: {exc}")
        return []
