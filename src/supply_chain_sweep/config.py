"""Configuration: defaults, optional TOML config file, CLI overrides (FR-7)."""

from __future__ import annotations

import os
import sys
import tomllib
from dataclasses import dataclass, field
from pathlib import Path


def data_dir() -> Path:
    if os.environ.get("SWEEP_HOME"):
        return Path(os.environ["SWEEP_HOME"]).expanduser()
    base = os.environ.get("XDG_DATA_HOME") or "~/.local/share"
    return Path(base).expanduser() / "supply-chain-sweep"


def config_dir() -> Path:
    base = os.environ.get("XDG_CONFIG_HOME") or "~/.config"
    return Path(base).expanduser() / "supply-chain-sweep"


def default_config_path() -> Path:
    if os.environ.get("SWEEP_CONFIG"):
        return Path(os.environ["SWEEP_CONFIG"]).expanduser()
    return config_dir() / "config.toml"


def default_roots() -> list[Path]:
    """Places to walk for environments, node_modules and lockfiles."""
    roots = [Path.home()]
    candidates = [
        "/opt",
        "/usr/lib",
        "/usr/lib64",
        "/usr/local/lib",
        "/usr/local",  # /usr/local/anaconda3 etc.
        "/srv",
    ]
    if sys.platform == "darwin":
        candidates += [
            "/Library/Frameworks/Python.framework",
            "/opt/homebrew",
            "/usr/local/Cellar",
            "/Applications",
        ]
    roots += [Path(c) for c in candidates]
    for var in ("CONDA_PREFIX", "VIRTUAL_ENV"):
        if os.environ.get(var):
            roots.append(Path(os.environ[var]))
    return roots


@dataclass
class PthAllow:
    name: str  # fnmatch pattern against the file name
    sha256: str = ""  # optional: exact content hash
    contains: str = ""  # optional: required substring of the content


@dataclass
class HookAllow:
    """Accepts a reviewed agent config or package.json for the hook heuristics."""

    path: str  # fnmatch pattern against the full file path
    sha256: str = ""  # optional: exact content hash, so any later edit is flagged again
    contains: str = ""  # optional: required substring of the content


@dataclass
class MonitorConfig:
    """`[monitor]` section of config.toml."""

    learning_days: float = 7.0  # MON-14
    new_domain_days: int = 30  # MON-9
    retention_days: float = 30.0  # MON-NFR-3
    rdap: bool = True  # registration-age lookups (sends one domain per request)
    rdap_per_hour: int = 60
    psl_download: bool = True  # fetch the Public Suffix List (sends nothing about the host)
    threat_feeds: list[dict] = field(default_factory=list)  # [{name, url, format: hosts|domains}]
    allow: list[dict] = field(default_factory=list)  # [{domain, category}]
    brands: dict[str, list[str]] = field(default_factory=dict)  # extra lookalike brands
    notify: bool = True
    notify_user: str = ""  # desktop user to notify when the daemon runs as root
    max_alerts_per_day: int = 5  # MON-NFR-12; threat-feed hits are never suppressed
    digest_hour: int = 9  # MON-20, local time
    alert_command: str = ""
    scan_on_critical: bool = True  # MON-26
    interfaces: list[str] = field(default_factory=list)  # empty: all interfaces
    attribution: str = "auto"  # auto | ebpf | proc: eBPF (bpftrace) when available, else /proc
    exclude_browsers: bool = True  # MON-17


@dataclass
class Config:
    roots: list[Path] = field(default_factory=default_roots)
    exclude: list[Path] = field(default_factory=list)
    profile_dirs: list[Path] = field(default_factory=lambda: [config_dir() / "profiles"])
    feeds: list[str] = field(default_factory=lambda: ["PyPI", "npm"])
    docker: bool = True
    caches: bool = True
    lockfiles: bool = True
    hash_archives: bool = True
    pth_allowlist: list[PthAllow] = field(default_factory=list)
    hook_allowlist: list[HookAllow] = field(default_factory=list)
    agent_configs: bool = True
    install_hooks: bool = True
    logs: list[Path] = field(default_factory=list)
    alert_command: str = ""
    max_depth: int = 12
    data_dir: Path = field(default_factory=data_dir)
    monitor: MonitorConfig = field(default_factory=MonitorConfig)


def _paths(values) -> list[Path]:
    return [Path(os.path.expandvars(str(v))).expanduser() for v in values or ()]


def load_config(path: Path | None = None) -> Config:
    cfg = Config()
    explicit = path is not None
    path = path or default_config_path()
    if not path.exists():
        if explicit:
            raise FileNotFoundError(f"config file not found: {path}")
        return cfg
    with open(path, "rb") as fh:
        raw = tomllib.load(fh)

    scan = raw.get("scan", raw)
    if "roots" in scan:
        roots = _paths(scan["roots"])
        cfg.roots = roots if scan.get("only_roots") else cfg.roots + roots
    cfg.exclude += _paths(scan.get("exclude"))
    cfg.profile_dirs += _paths(scan.get("profile_dirs"))
    cfg.logs += _paths(scan.get("logs"))
    for key in ("docker", "caches", "lockfiles", "hash_archives", "agent_configs", "install_hooks"):
        if key in scan:
            setattr(cfg, key, bool(scan[key]))
    if "max_depth" in scan:
        cfg.max_depth = int(scan["max_depth"])
    if "feeds" in raw.get("intel", {}):
        cfg.feeds = list(raw["intel"]["feeds"])
    for entry in raw.get("pth_allowlist", []):
        cfg.pth_allowlist.append(
            PthAllow(entry["name"], entry.get("sha256", ""), entry.get("contains", ""))
        )
    for entry in raw.get("hook_allowlist", []):
        cfg.hook_allowlist.append(
            HookAllow(os.path.expanduser(entry["path"]), entry.get("sha256", ""), entry.get("contains", ""))
        )
    cfg.alert_command = raw.get("alert", {}).get("command", "")
    mon = raw.get("monitor", {})
    for key, value in mon.items():
        if hasattr(cfg.monitor, key):
            setattr(cfg.monitor, key, type(getattr(cfg.monitor, key))(value))
    if raw.get("data_dir"):
        cfg.data_dir = Path(raw["data_dir"]).expanduser()
    return cfg
