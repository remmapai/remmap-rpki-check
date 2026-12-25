"""Offline audit of ROA exports and BGP announcements. Never performs network calls."""

from __future__ import annotations

from typing import Any

from .core import roa_findings, validate_announcements
from .inputs import Loaded, load_paths, load_text
from .report import build_report
from .rules import Finding


def audit_loaded(loaded: Loaded) -> dict[str, Any]:
    findings: list[Finding] = list(loaded.findings)
    findings += roa_findings(loaded.roas)
    results: list[dict[str, Any]] = []
    if loaded.anns:
        if not loaded.saw_roa_data:
            findings.append(Finding("RPKI000", ", ".join(loaded.sources) or ".",
                                    "No ROA data found; supply a ROA export with --roas or in the input files."))
        else:
            results, vf = validate_announcements(loaded.anns, loaded.roas)
            findings += vf
    elif not loaded.saw_roa_data and not any(f.rule_id == "RPKI000" for f in findings):
        findings.append(Finding("RPKI000", ", ".join(loaded.sources) or ".", "No ROA or announcement data found."))
    return build_report("audit", results, findings, loaded.sources, len(loaded.roas))


def audit_paths(paths: list[str], roas: list[str] | None = None) -> dict[str, Any]:
    loaded = Loaded()
    if roas:
        load_paths(roas, loaded, role="roas")
    load_paths(paths, loaded, role=None if not roas else "announcements")
    return audit_loaded(loaded)


def audit_texts(roas_text: str | None, announcements_text: str | None, roas_name: str = "roas",
                announcements_name: str = "announcements") -> dict[str, Any]:
    loaded = Loaded()
    if roas_text is not None:
        load_text(roas_text, roas_name, loaded, role="roas")
    if announcements_text is not None:
        load_text(announcements_text, announcements_name, loaded, role="announcements" if roas_text is not None else None)
    return audit_loaded(loaded)
