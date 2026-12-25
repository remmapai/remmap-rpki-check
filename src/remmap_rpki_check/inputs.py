"""Offline input loading: ROA JSON / CSV exports, announcement JSON, and MRT dumps. No network calls."""

from __future__ import annotations

import csv
import io
import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from . import mrt
from .core import Announcement, ParseError, Roa, parse_asn, parse_prefix
from .rules import Finding

MAX_FILE = 512 * 1024 * 1024
ROA_KEYS = ("roas", "vrps", "roas_list", "roa")
ANN_KEYS = ("announcements", "routes", "bgp_routes", "rib")
SUFFIXES = {".json", ".csv", ".mrt", ".gz", ".bz2", ".txt", ""}


class InputError(ValueError):
    """An input file could not be used."""


@dataclass
class Loaded:
    roas: list[Roa] = field(default_factory=list)
    anns: list[Announcement] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    sources: list[str] = field(default_factory=list)
    saw_roa_data: bool = False
    saw_ann_data: bool = False


def _rows(data: Any, keys: tuple[str, ...]) -> list | None:
    if isinstance(data, dict):
        for k in keys:
            if isinstance(data.get(k), list):
                return data[k]
    return None


def _roa_row(row: Any, source: str, loaded: Loaded) -> None:
    try:
        if not isinstance(row, dict):
            raise ParseError("ROA entry is not an object")
        net, hostbits = parse_prefix(row.get("prefix"))
        asn = parse_asn(row.get("asn", row.get("origin", row.get("origin_asn", row.get("as")))))
        ml = row.get("maxLength", row.get("max_length", row.get("maxLen", row.get("max_len"))))
        ml = net.prefixlen if ml is None or ml == "" else int(ml)
    except (ParseError, ValueError, TypeError):
        loaded.findings.append(Finding("RPKI005", source, "Unparsable ROA entry skipped."))
        return
    if hostbits:
        loaded.findings.append(Finding("RPKI008", source, "ROA prefix %s had host bits set; using %s." % (row.get("prefix"), net),
                                       prefix=str(net)))
    loaded.roas.append(Roa(net, asn, ml, source))


def _origin_from_row(row: dict) -> tuple[int | None, bool]:
    for k in ("origin", "origin_asn", "origin_as", "asn"):
        if k in row and row[k] not in (None, ""):
            return parse_asn(row[k]), False
    path = row.get("as_path", row.get("asPath"))
    if isinstance(path, str):
        parts = [p for p in path.replace(",", " ").split() if p]
        if not parts:
            return None, True
        last = parts[-1]
        if last.startswith("{") or last.endswith("}"):
            return None, True
        return parse_asn(last), False
    if isinstance(path, list):
        if not path:
            return None, True
        last = path[-1]
        if isinstance(last, list):
            return None, True
        return parse_asn(last), False
    raise ParseError("announcement has no origin")


def _ann_row(row: Any, source: str, loaded: Loaded) -> None:
    try:
        if isinstance(row, str):
            parts = row.split()
            if len(parts) != 2:
                raise ParseError("expected 'prefix origin'")
            row = {"prefix": parts[0], "origin": parts[1]}
        if not isinstance(row, dict):
            raise ParseError("announcement is not an object")
        net, hostbits = parse_prefix(row.get("prefix", row.get("network")))
        origin, ambiguous = _origin_from_row(row)
    except (ParseError, ValueError, TypeError):
        loaded.findings.append(Finding("RPKI005", source, "Unparsable announcement skipped."))
        return
    if hostbits:
        loaded.findings.append(Finding("RPKI008", source, "Announced prefix %s had host bits set; using %s." % (
            row.get("prefix", row.get("network")), net), prefix=str(net)))
    loaded.anns.append(Announcement(net, origin, source, ambiguous))


def _load_json(data: Any, source: str, loaded: Loaded, role: str | None) -> None:
    roa_rows = _rows(data, ROA_KEYS)
    ann_rows = _rows(data, ANN_KEYS)
    if isinstance(data, dict) and roa_rows is None and ann_rows is None and "prefix" in data:
        data = [data]
    if isinstance(data, list) and roa_rows is None and ann_rows is None:
        first = next((r for r in data if isinstance(r, dict)), None)
        if role == "roas":
            roa_rows = data
        elif role == "announcements":
            ann_rows = data
        elif first is not None and any(k in first for k in ("maxLength", "max_length", "maxLen", "ta")):
            roa_rows = data
        elif first is not None and any(k in first for k in ("origin", "origin_asn", "origin_as", "as_path", "asPath")):
            ann_rows = data
        elif data and all(isinstance(r, str) for r in data):
            ann_rows = data
        else:
            roa_rows = data
    if roa_rows is None and ann_rows is None:
        raise InputError("JSON does not contain ROAs or announcements")
    if roa_rows is not None:
        loaded.saw_roa_data = True
        for row in roa_rows:
            _roa_row(row, source, loaded)
    if ann_rows is not None:
        loaded.saw_ann_data = True
        for row in ann_rows:
            _ann_row(row, source, loaded)


def _load_csv(text: str, source: str, loaded: Loaded, role: str | None) -> None:
    sample = text.lstrip()
    if not sample:
        raise InputError("empty CSV")
    reader = csv.reader(io.StringIO(text))
    rows = [r for r in reader if r and not r[0].lstrip().startswith("#")]
    if not rows:
        raise InputError("empty CSV")
    header = [h.strip().lower().replace(" ", "_") for h in rows[0]]
    has_header = any(h in header for h in ("prefix", "ip_prefix", "asn", "origin"))
    if has_header:
        body = rows[1:]
    else:
        header = []
        body = rows
    is_roa = role == "roas" or any(h in header for h in ("max_length", "maxlength", "trust_anchor"))
    if role == "announcements":
        is_roa = False
    if not header and not is_roa and body and len(body[0]) >= 3:
        is_roa = True
    if is_roa:
        loaded.saw_roa_data = True
    else:
        loaded.saw_ann_data = True
    for r in body:
        if header:
            d = {header[i]: r[i].strip() for i in range(min(len(header), len(r)))}
            prefix = d.get("prefix", d.get("ip_prefix"))
            if is_roa:
                _roa_row({"prefix": prefix, "asn": d.get("asn", d.get("origin")),
                          "max_length": d.get("max_length", d.get("maxlength"))}, source, loaded)
            else:
                row = {"prefix": prefix}
                if "origin" in d or "origin_asn" in d or "asn" in d:
                    row["origin"] = d.get("origin", d.get("origin_asn", d.get("asn")))
                if "as_path" in d:
                    row["as_path"] = d["as_path"]
                _ann_row(row, source, loaded)
        else:
            cells = [c.strip() for c in r]
            if is_roa and len(cells) >= 2:
                # rpki-client CSV: ASN,IP Prefix,Max Length,Trust Anchor
                if "/" in cells[0]:
                    row = {"prefix": cells[0], "asn": cells[1], "max_length": cells[2] if len(cells) > 2 else None}
                else:
                    row = {"asn": cells[0], "prefix": cells[1], "max_length": cells[2] if len(cells) > 2 else None}
                _roa_row(row, source, loaded)
            elif len(cells) >= 2:
                _ann_row({"prefix": cells[0], "origin": cells[1]}, source, loaded)
            else:
                loaded.findings.append(Finding("RPKI005", source, "Unparsable CSV row skipped."))


def _load_mrt(data: bytes, source: str, loaded: Loaded) -> None:
    try:
        rows = mrt.extract_announcements(data)
    except (mrt.MrtError, OSError, EOFError) as exc:
        raise InputError("could not parse MRT data (" + str(exc) + ")")
    loaded.saw_ann_data = True
    seen: set[tuple[str, int | None, bool]] = set()
    for prefix, origin, ambiguous in rows:
        key = (prefix, origin, ambiguous)
        if key in seen:
            continue
        seen.add(key)
        net, _ = parse_prefix(prefix)
        loaded.anns.append(Announcement(net, origin, source, ambiguous or origin is None))


def load_bytes(data: bytes, source: str, loaded: Loaded, role: str | None = None) -> None:
    loaded.sources.append(source)
    if data[:2] == b"\x1f\x8b" or mrt.looks_like_mrt(data):
        _load_mrt(data, source, loaded)
        return
    if data[:3] == b"BZh":
        import bz2
        try:
            data = bz2.decompress(data)
        except OSError:
            raise InputError("could not decompress bzip2 data")
        if mrt.looks_like_mrt(data):
            _load_mrt(data, source, loaded)
            return
    try:
        text = data.decode("utf-8-sig")
    except UnicodeDecodeError:
        raise InputError("input is neither JSON, CSV nor MRT")
    stripped = text.lstrip()
    if stripped[:1] in ("{", "["):
        try:
            parsed = json.loads(stripped)
        except ValueError:
            raise InputError("invalid JSON")
        _load_json(parsed, source, loaded, role)
        return
    _load_csv(text, source, loaded, role)


def _files(path: Path) -> list[Path]:
    if path.is_dir():
        out = []
        for p in sorted(path.rglob("*")):
            if p.is_file() and not p.name.startswith(".") and p.suffix.lower() in SUFFIXES:
                out.append(p)
        return out
    return [path]


def load_paths(paths: list[str], loaded: Loaded | None = None, role: str | None = None) -> Loaded:
    loaded = loaded or Loaded()
    for raw in paths:
        if raw == "-":
            import sys
            load_bytes(sys.stdin.buffer.read(MAX_FILE + 1), "<stdin>", loaded, role)
            continue
        p = Path(raw)
        if not p.exists():
            loaded.findings.append(Finding("RPKI000", raw, "Could not read input: file not found."))
            loaded.sources.append(raw)
            continue
        for f in _files(p):
            label = str(f)
            try:
                if f.stat().st_size > MAX_FILE:
                    raise InputError("file is larger than the size limit")
                load_bytes(f.read_bytes(), label, loaded, role)
            except InputError as exc:
                loaded.findings.append(Finding("RPKI000", label, "Could not read input: " + str(exc) + "."))
                if label not in loaded.sources:
                    loaded.sources.append(label)
            except OSError as exc:
                loaded.findings.append(Finding("RPKI000", label, "Could not read input: " + (exc.strerror or "error") + "."))
    return loaded


def load_text(text: str, source: str, loaded: Loaded, role: str | None = None) -> None:
    try:
        load_bytes(text.encode("utf-8"), source, loaded, role)
    except InputError as exc:
        loaded.findings.append(Finding("RPKI000", source, "Could not read input: " + str(exc) + "."))
