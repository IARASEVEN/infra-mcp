"""Best-effort masking of secrets in free text (logs, command args).

This is defence in depth, not a guarantee: regexes can't recognise every
secret. The primary controls are structural (Secret/ConfigMap are never read,
env values are masked by position, not by pattern). This catches the common
leaks: credentials echoed into logs, tokens in URLs, keys passed as flags.
"""

import re

MASK = "***"

# Key names whose values should never be shown (args, annotations, labels...).
SENSITIVE_KEY_RE = re.compile(r"pass|secret|token|key|credential|auth", re.IGNORECASE)

_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    # PEM private keys (multi-line).
    (
        re.compile(
            r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----", re.DOTALL
        ),
        f"-----PRIVATE KEY {MASK}-----",
    ),
    # Credentials embedded in URLs: postgres://user:pass@host
    (re.compile(r"(\b[a-zA-Z][a-zA-Z0-9+.-]*://)[^\s/:@]+:[^\s/@]+@"), rf"\1{MASK}:{MASK}@"),
    # Authorization: Bearer <token> / Basic <b64>
    (re.compile(r"(?i)\b(bearer|basic)\s+[A-Za-z0-9\-._~+/]{8,}=*"), rf"\1 {MASK}"),
    # JSON Web Tokens.
    (re.compile(r"\beyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]+"), MASK),
    # AWS access key ids.
    (re.compile(r"\b(AKIA|ASIA)[0-9A-Z]{16}\b"), MASK),
    # GitHub / Slack tokens.
    (re.compile(r"\b(gh[pousr]_[A-Za-z0-9]{30,}|xox[abprs]-[A-Za-z0-9-]{10,})\b"), MASK),
    # key=value / key: value / --key=value where the key name looks sensitive.
    (
        re.compile(
            r"(?i)(\b[\w.-]*(?:password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key"
            r"|private[_-]?key|credential)[\w.-]*[\"']?\s*[=:]\s*)(\"[^\"]*\"|'[^']*'|[^\s,;&\"']+)"
        ),
        rf"\1{MASK}",
    ),
]


def redact_text(text: str) -> tuple[str, int]:
    """Return the text with secrets masked and the number of replacements made."""
    total = 0
    for pattern, replacement in _PATTERNS:
        text, count = pattern.subn(replacement, text)
        total += count
    return text, total
