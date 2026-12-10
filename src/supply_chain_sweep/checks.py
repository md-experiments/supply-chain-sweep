"""What each check does and what it cannot see.

One catalogue feeds `sweep checks`, the "Checks" block of the scan summary, the
`coverage` section of the JSON report and SARIF rule help, so the stated limits
cannot drift apart between them.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from .config import Config
    from .scanner import ScanOptions

RAN, PARTIAL, SKIPPED, BASELINE = "ran", "partial", "skipped", "baseline"


@dataclass(frozen=True)
class Check:
    id: str
    title: str
    kind: str  # "known threat" (matches published data) or "heuristic" (pattern or change based)
    severity: str
    rules: tuple[str, ...]
    what: str
    limits: tuple[str, ...]


CHECKS: tuple[Check, ...] = (
    Check(
        "known-malicious", "Known-malicious package versions", "known threat", "critical",
        ("malicious-package",),
        "Compares the name and version of every package found (environments, caches, lockfiles, images) with "
        "OSV malicious-package advisories and with the loaded IOC profiles.",
        (
            "Finds only versions someone has already reported: a new attack is invisible until an advisory or "
            "profile exists, usually hours to days later. Re-scan after `sweep update`.",
            "PyPI, conda (by PyPI name) and npm only. Go modules, Packagist, crates, binaries downloaded from "
            "release pages and dependencies resolved straight from Git are not checked.",
            "A package that ran and was then uninstalled is found only if it is still in a cache or lockfile.",
        ),
    ),
    Check(
        "ioc", "Files, hashes and persistence from known attacks", "known threat", "critical",
        ("ioc-hash", "ioc-file", "ioc-persistence"),
        "Looks for file hashes, file names and dropped or persistence paths listed in IOC profiles and in OSV "
        "advisories.",
        (
            "Limited to the indicators in the loaded profiles and advisories; a payload that changes its file "
            "names or contents per victim is missed.",
            "Persistence paths are checked on full scans only, not with --path.",
            "Hashes of cached archives are skipped with --no-hash-archives.",
        ),
    ),
    Check(
        "ioc-domain", "IOC domains in logs", "known threat", "critical",
        ("ioc-domain",),
        "Searches the log files you supply for domains listed in IOC profiles and advisories.",
        (
            "Runs only when logs are given (--logs or the config file); the scanner collects no logs itself.",
            "Says nothing about traffic that was never logged. `sweep monitor` watches live connections.",
        ),
    ),
    Check(
        "pth-exec", "Python startup hooks (.pth files)", "heuristic", "high",
        ("pth-exec",),
        "Reports every .pth file that runs code when the interpreter starts and is not on the allowlist.",
        (
            "Flags by behaviour, not intent: benign tools trip it until allowlisted.",
            "Other startup hooks (sitecustomize.py, usercustomize.py, PYTHONSTARTUP) are not examined.",
            "Not run with --profile.",
        ),
    ),
    Check(
        "agent-config-exec", "AI agent hooks and MCP server commands", "heuristic", "high",
        ("agent-config-exec",),
        "Reads the commands that coding agents run automatically (hooks, helper commands, MCP servers) from "
        ".claude/settings.json, .claude/settings.local.json, .mcp.json, ~/.claude.json and .cursor configs, and "
        "flags download-and-run, decode-and-run and reverse-shell patterns.",
        (
            "Pattern matching on the command text. A hook that runs a local script is not followed into that "
            "script, so a harmful script behind a plain-looking command passes. The change check below is the "
            "backstop.",
            "MCP servers started with npx or uvx are not vetted; the package they fetch is checked only once it "
            "is installed or cached on this host.",
            "Only the file names listed are read. Plugins, organisation-managed settings and other agents' "
            "configs are not.",
            "Your own command that downloads and then runs something is flagged too; accept it with "
            "hook_allowlist.",
            "Not run with --profile.",
        ),
    ),
    Check(
        "npm-install-hook", "npm install scripts", "heuristic", "high",
        ("npm-install-hook",),
        "Reads preinstall, install and postinstall scripts of every installed npm package and of each project's "
        "own package.json (plus prepare there), together with the local script file such a hook runs. Flags "
        "download-and-run, decode-and-run, environment dumps, reverse shells and obfuscated code. A project's "
        "own install scripts with nothing suspicious are listed at info.",
        (
            "A malicious script written in plain, unobfuscated code that avoids these patterns is not flagged: "
            "for a project it appears only in the info list, for a dependency not at all.",
            "Only a .js, .cjs, .mjs, .sh or .py file named directly in the hook command is read, up to 2 MB; "
            "files it loads in turn are not.",
            "npm lifecycle scripts only. Python build hooks (setup.py, build backends) are not examined.",
            "Not run with --profile.",
        ),
    ),
    Check(
        "hook-changed", "New or changed automatic commands since the last scan", "heuristic", "high",
        ("hook-changed",),
        "Remembers every agent hook, MCP server command and project install script, and reports the ones "
        "added or edited since the previous scan of the same scope, whatever they contain. High when the file "
        "was already there last time, info when the whole file is new (for example a fresh clone).",
        (
            "The first scan (and the first scan after upgrading to a version with this check) only records a "
            "baseline; it cannot tell you what changed before it.",
            "A change is reported once, in the scan that first sees it. Something added and removed between "
            "two scans is never seen, so the scan interval matters.",
            "A brand-new file is info, not high: a cloned repository that already carries a harmful hook is "
            "caught only by the pattern checks above.",
            "Install scripts of dependencies are not tracked here; packages that appear or change version are "
            "listed in the inventory changes instead.",
            "Scans with different --path sets keep separate baselines. Not run with --profile.",
        ),
    ),
    Check(
        "vulnerable-package", "Ordinary known vulnerabilities", "known threat", "info",
        ("vulnerable-package",),
        "Lists installed versions with published (non-malicious) vulnerabilities from OSV.",
        ("Informational: it does not say whether the vulnerable code is reachable or exploited.",),
    ),
)

# Things no check in the scanner looks at, stated so that silence is not read as a pass.
NOT_COVERED: tuple[str, ...] = (
    "CI workflow files (.github/workflows) and what CI runs did",
    "Git history, including rewritten commits and commits by impersonated authors",
    "Standalone binaries and tools installed outside pip, conda and npm (Homebrew, curl installers, releases)",
    "Editor, IDE and browser extensions",
    "Tokens and credentials on disk, and whether any were used elsewhere",
    "Running processes and network traffic (see `sweep monitor`)",
)

CLEAN_MEANS = (
    "A clean result means nothing on this host matched published threat data or the heuristic patterns. "
    "It is not proof that the host is safe."
)

BY_ID = {c.id: c for c in CHECKS}
BY_RULE = {rule: c for c in CHECKS for rule in c.rules}


def coverage(cfg: Config, options: ScanOptions, *, osv_feeds: dict, profiles: int, logs: int, images: int,
             image_warning: str, hook_baseline: int | None, hooks_tracked: int) -> dict:
    """Which checks ran in this scan, which did not, and why."""
    restrict, profile = bool(options.paths), options.profile
    status: dict[str, tuple[str, str]] = {}

    if profile:
        status["known-malicious"] = (PARTIAL, f"only profile {profile}; OSV advisories not consulted")
        status["vulnerable-package"] = (SKIPPED, "--profile")
    elif not osv_feeds:
        status["known-malicious"] = (PARTIAL, f"no OSV data cached (run `sweep update`); {profiles} profile(s) only")
        status["vulnerable-package"] = (SKIPPED, "no OSV data cached")
    else:
        synced = ", ".join(f"{k} {v['synced_at']}" for k, v in sorted(osv_feeds.items()))
        status["known-malicious"] = (RAN, f"OSV data synced {synced}; {profiles} profile(s)")
        status["vulnerable-package"] = (RAN, "")

    notes = (["persistence paths not checked with --path"] if restrict else []) + (
        ["archive hashes off"] if not cfg.hash_archives else [])
    status["ioc"] = (PARTIAL if notes else RAN, "; ".join(notes))
    status["ioc-domain"] = (RAN, f"{logs} log path(s)") if logs else (SKIPPED, "no logs given (--logs)")

    heuristics_off = "--profile" if profile else ""
    status["pth-exec"] = (SKIPPED, heuristics_off) if heuristics_off else (RAN, "")
    for check, enabled, key in (("agent-config-exec", cfg.agent_configs, "agent_configs"),
                                ("npm-install-hook", cfg.install_hooks, "install_hooks")):
        if heuristics_off:
            status[check] = (SKIPPED, heuristics_off)
        elif not enabled:
            status[check] = (SKIPPED, f"{key} = false in config")
        else:
            status[check] = (RAN, "")
    if heuristics_off:
        status["hook-changed"] = (SKIPPED, heuristics_off)
    elif not (cfg.agent_configs or cfg.install_hooks):
        status["hook-changed"] = (SKIPPED, "agent_configs and install_hooks are off")
    elif not options.persist and hook_baseline is None:
        status["hook-changed"] = (SKIPPED, "no earlier baseline and --no-save")
    elif hook_baseline is None:
        status["hook-changed"] = (BASELINE, f"baseline of {hooks_tracked} file(s) recorded; changes are reported "
                                            "from the next scan")
    else:
        status["hook-changed"] = (RAN, f"{hooks_tracked} file(s) compared with scan #{hook_baseline}")

    sources = []
    for name, on, why in (("lockfiles", cfg.lockfiles, "--no-lockfiles or config"),
                          ("caches", cfg.caches, "--no-caches or config")):
        sources.append({"source": name, "status": RAN if on else SKIPPED, "note": "" if on else why})
    if not (options.images and cfg.docker):
        docker = (SKIPPED, "--no-images or config")
    elif restrict:
        docker = (SKIPPED, "not scanned with --path")
    elif image_warning:
        docker = (SKIPPED, image_warning)
    else:
        docker = (RAN, f"{images} image(s)")
    sources.append({"source": "docker images", "status": docker[0], "note": docker[1]})

    return {
        "clean_means": CLEAN_MEANS,
        "checks": [
            {"id": c.id, "title": c.title, "kind": c.kind, "rules": list(c.rules),
             "status": status[c.id][0], "note": status[c.id][1], "limits": list(c.limits)}
            for c in CHECKS
        ],
        "sources": sources,
        "not_covered": list(NOT_COVERED),
    }


def describe() -> str:
    """Text for `sweep checks`."""
    lines = [CLEAN_MEANS, ""]
    for c in CHECKS:
        lines.append(f"{c.title}  [{c.kind}, up to {c.severity}; rules: {', '.join(c.rules)}]")
        lines.append(f"    does:    {c.what}")
        for limit in c.limits:
            lines.append(f"    limit:   {limit}")
        lines.append("")
    lines.append("Not looked at by any check:")
    lines += [f"    - {item}" for item in NOT_COVERED]
    return "\n".join(lines) + "\n"
