"""Rule catalog and finding model for remmap-rpki-check."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

SEVERITIES = ["error", "warning", "info"]
_RANK = {"error": 3, "warning": 2, "info": 1}

RULES: dict[str, dict[str, str]] = {
    "RPKI000": {
        "severity": "error",
        "title": "Input or target rejected",
        "help": "The input could not be read or parsed, or a live lookup target or resolver was refused by the safety guards.",
    },
    "RPKI001": {
        "severity": "error",
        "title": "Invalid route origin",
        "help": "One or more ROAs cover the prefix, but none authorizes this origin AS for this prefix length (RFC 6811).",
    },
    "RPKI002": {
        "severity": "warning",
        "title": "Unknown route origin (not found)",
        "help": "No ROA covers the prefix, so the origin cannot be confirmed or rejected by RPKI (RFC 6811 NotFound).",
    },
    "RPKI003": {
        "severity": "warning",
        "title": "Reserved or private-use ASN",
        "help": "The origin or ROA AS is reserved (AS 0, AS_TRANS 23456, 65535, 4294967295) or private-use (RFC 6996).",
    },
    "RPKI004": {
        "severity": "warning",
        "title": "ROA maxLength outside the valid range",
        "help": "maxLength must be between the ROA prefix length and the address family length. The ROA is ignored.",
    },
    "RPKI005": {
        "severity": "warning",
        "title": "Unparsable entry skipped",
        "help": "A ROA or announcement entry could not be parsed and was skipped.",
    },
    "RPKI006": {
        "severity": "warning",
        "title": "Private, loopback or special-use prefix",
        "help": "The prefix is not globally routable (for example RFC 1918, loopback, link-local, unique local or multicast space).",
    },
    "RPKI007": {
        "severity": "warning",
        "title": "Ambiguous origin AS",
        "help": "The BGP AS_PATH ends in an AS_SET or is empty, so a single origin AS cannot be determined.",
    },
    "RPKI008": {
        "severity": "info",
        "title": "Prefix has host bits set",
        "help": "The prefix was not in canonical form; host bits were cleared before validation.",
    },
    "RPKI009": {
        "severity": "error",
        "title": "Live lookup failed",
        "help": "The public RPKI validation service did not return a usable answer.",
    },
}


@dataclass
class Finding:
    rule_id: str
    path: str
    message: str
    severity: str = ""
    prefix: str = ""
    origin: int | None = None
    line: int | None = None
    extra: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not self.severity:
            self.severity = RULES.get(self.rule_id, {}).get("severity", "warning")

    def to_dict(self) -> dict[str, Any]:
        d: dict[str, Any] = {
            "rule_id": self.rule_id,
            "severity": self.severity,
            "path": self.path,
            "message": self.message,
        }
        if self.line is not None:
            d["line"] = self.line
        if self.prefix:
            d["prefix"] = self.prefix
        if self.origin is not None:
            d["origin"] = self.origin
        d.update(self.extra)
        return d


def sort_findings(findings: list[Finding]) -> list[Finding]:
    return sorted(findings, key=lambda f: (-_RANK.get(f.severity, 0), f.path, f.rule_id, f.prefix,
                                          -1 if f.origin is None else f.origin))


def meets_threshold(findings: list[Finding], fail_on: str) -> bool:
    if fail_on == "none":
        return False
    if fail_on == "warning":
        return any(f.severity in ("error", "warning") for f in findings)
    return any(f.severity == "error" for f in findings)


def rules_list() -> list[dict[str, str]]:
    return [{"id": k, **v} for k, v in RULES.items()]
