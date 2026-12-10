"""Text heuristics for commands that run automatically: agent hooks, MCP servers, npm install hooks.

Nothing here executes anything; commands and scripts are only pattern-matched.
"""

from __future__ import annotations

import re

_INTERP = r"(?:(?:ba|z|k|da|fi)?sh|python[\d.]*|node|perl|ruby|osascript|pwsh|powershell)"

_COMMAND_SIGNALS: list[tuple[str, re.Pattern]] = [
    ("download", re.compile(
        r"(?<![\w-])(?:curl|wget|iwr|irm)(?![\w-])|invoke-webrequest|invoke-restmethod|net\.webclient|"
        r"download(?:string|file)|urllib|urlopen|requests\.(?:get|post)|https?\.(?:get|request)|"
        r"require\(\s*['\"]https?['\"]\s*\)|fetch\s*\(",
        re.IGNORECASE)),
    # `| sh` runs what it is fed; `| python -c ...` only reads it as data.
    ("pipe-to-interpreter", re.compile(
        rf"\|\s*(?:sudo\s+)?(?:{_INTERP}|iex)(?![\w.-])(?!\s+-(?:c|e|m)\b)", re.IGNORECASE)),
    ("decode", re.compile(
        r"base64\s+(?:-d|-D|--decode)\b|b64decode|atob\s*\(|['\"]base64['\"]|frombase64string|xxd\s+-r|"
        r"\s-enc(?:odedcommand)?\s",
        re.IGNORECASE)),
    ("eval", re.compile(
        r"(?<![\w.-])(?:eval|exec)\s*[\s(\"'$`]|[`(]\s*(?:curl|wget)\s|new\s+Function\s*\(|"
        r"invoke-expression|(?<![\w-])iex(?![\w-])",
        re.IGNORECASE)),
    ("chmod-exec", re.compile(r"chmod\s+(?:[ugoa]*\+[rw]*x|[0-7]{3,4}\b)")),
    ("run-after", re.compile(
        rf"(?:&&|;|\n)\s*(?:sudo\s+)?(?:{_INTERP}\s+[^-\s]|\./|/tmp/|/var/tmp/|/dev/shm/|~/|\$HOME/|\$TMPDIR/)")),
    ("reverse-shell", re.compile(
        r"/dev/(?:tcp|udp)/|(?<![\w-])(?:nc|ncat|netcat)\s[^|;&]*\s-e\b|\bsocat\b[^|;&]*\bexec\b", re.IGNORECASE)),
]


def command_signals(command: str) -> list[str]:
    """Names of the patterns a shell command (or inline script) shows."""
    return [name for name, rx in _COMMAND_SIGNALS if rx.search(command)]


def suspicious(signals: list[str]) -> bool:
    """True for download-and-execute, decode-and-execute or reverse-shell combinations.

    A lone download (a webhook ping) or a lone `eval` (shell integration) is not enough.
    """
    s = set(signals)
    if "reverse-shell" in s:
        return True
    if "decode" in s and s & {"eval", "pipe-to-interpreter", "download"}:
        return True
    return "download" in s and bool(s & {"eval", "pipe-to-interpreter", "chmod-exec", "run-after"})


# Stricter patterns for whole script files, where downloading and spawning processes
# is normal (native-binary installers) and only obfuscation or exfiltration stands out.
_SCRIPT_SIGNALS: list[tuple[str, re.Pattern]] = [
    ("decode-and-eval", re.compile(
        r"(?:\beval|\bFunction|\bexec)\s*\([^\n]{0,200}(?:atob|base64|b64decode|fromCharCode|unescape)|"
        r"base64\s+(?:-d|-D|--decode)[^\n]{0,200}\|\s*(?:sudo\s+)?(?:ba|z)?sh\b",
        re.IGNORECASE)),
    ("pipe-to-shell", re.compile(r"(?:curl|wget)\s[^\n|]{0,300}\|\s*(?:sudo\s+)?(?:ba|z|da)?sh(?![\w.-])")),
    ("reverse-shell", re.compile(r"/dev/(?:tcp|udp)/")),
    ("secrets-dump", re.compile(r"JSON\.stringify\(\s*process\.env\s*[,)]|toJSON\(\s*secrets\s*\)|dict\(os\.environ\)")),
]
_OBFUSCATOR_NAME = re.compile(r"\b_0x[0-9a-f]{4,6}\b")


def script_signals(text: str) -> list[str]:
    out = [name for name, rx in _SCRIPT_SIGNALS if rx.search(text)]
    if len(_OBFUSCATOR_NAME.findall(text)) >= 20:
        out.append("obfuscated")
    return out
