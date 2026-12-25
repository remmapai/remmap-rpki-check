"""Render validation reports as text, JSON or SARIF 2.1.0."""

from __future__ import annotations

import json
from collections import Counter
from typing import Any

from . import __version__
from .rules import RULES, SEVERITIES, Finding, sort_findings

INFO_URI = "https://github.com/remmapai/remmap-rpki-check"
_SARIF_LEVEL = {"error": "error", "warning": "warning", "info": "note"}


def build_report(mode: str, results: list[dict[str, Any]], findings: list[Finding], sources: list[str],
                 roa_count: int | None, extra: dict[str, Any] | None = None) -> dict[str, Any]:
    findings = sort_findings(findings)
    states = Counter(r.get("state") for r in results)
    sev = Counter(f.severity for f in findings)
    summary: dict[str, Any] = {}
    if roa_count is not None:
        summary["roas"] = roa_count
    summary["announcements"] = len(results)
    for s in ("valid", "invalid", "unknown"):
        summary[s] = states.get(s, 0)
    for s in SEVERITIES:
        summary[s] = sev.get(s, 0)
    rep: dict[str, Any] = {
        "tool": "remmap-rpki-check",
        "version": __version__,
        "mode": mode,
        "sources": sources,
        "summary": summary,
        "results": results,
        "findings": [f.to_dict() for f in findings],
    }
    if extra:
        rep.update(extra)
    return rep


def render_text(rep: dict[str, Any]) -> str:
    lines = ["remmap-rpki-check %s (%s): " % (rep["version"], rep["mode"]) +
             ", ".join("%s=%s" % (k, v) for k, v in rep["summary"].items())]
    for r in rep["results"]:
        origin = "AS?" if r.get("origin") is None else "AS%s" % r.get("origin")
        lines.append("  %-8s %s %s (%s)" % (r.get("state", ""), r.get("prefix", ""), origin,
                                           str(r.get("reason", "")).replace("_", " ")))
    for f in rep["findings"]:
        lines.append("%s: %-7s %s %s" % (f["path"], f["severity"].upper(), f["rule_id"], f["message"]))
    return "\n".join(lines) + "\n"


def to_sarif(rep: dict[str, Any]) -> dict[str, Any]:
    used = sorted({f["rule_id"] for f in rep["findings"]})
    rules = []
    for rid in used:
        meta = RULES.get(rid, {})
        rules.append({
            "id": rid,
            "name": meta.get("title", rid).replace(" ", ""),
            "shortDescription": {"text": meta.get("title", rid)},
            "help": {"text": meta.get("help", "")},
            "defaultConfiguration": {"level": _SARIF_LEVEL.get(meta.get("severity", "warning"), "warning")},
        })
    results = []
    for f in rep["findings"]:
        loc: dict[str, Any] = {"physicalLocation": {"artifactLocation": {"uri": f["path"] or "."}}}
        if f.get("line"):
            loc["physicalLocation"]["region"] = {"startLine": f["line"]}
        results.append({
            "ruleId": f["rule_id"],
            "level": _SARIF_LEVEL.get(f["severity"], "warning"),
            "message": {"text": f["message"]},
            "locations": [loc],
        })
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "remmap-rpki-check", "version": __version__, "informationUri": INFO_URI,
                                "rules": rules}},
            "results": results,
            "invocations": [{"executionSuccessful": True}],
        }],
    }


def render(rep: dict[str, Any], fmt: str) -> str:
    if fmt == "json":
        return json.dumps(rep, indent=2, sort_keys=True) + "\n"
    if fmt == "sarif":
        return json.dumps(to_sarif(rep), indent=2, sort_keys=True) + "\n"
    return render_text(rep)
