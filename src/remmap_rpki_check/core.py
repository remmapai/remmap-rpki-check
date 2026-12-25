"""RPKI route-origin validation (RFC 6811) and ASN/prefix safety guards. Standard library only."""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass
from typing import Any

from .rules import Finding

IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network

# Special-use space that is not globally routed. Documentation ranges (192.0.2.0/24,
# 198.51.100.0/24, 203.0.113.0/24, 2001:db8::/32) are deliberately not listed so
# examples and test data validate normally.
_SPECIAL_V4 = [ipaddress.ip_network(n) for n in (
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
    "172.16.0.0/12", "192.168.0.0/16", "192.0.0.0/24", "198.18.0.0/15",
    "224.0.0.0/4", "240.0.0.0/4",
)]
_SPECIAL_V6 = [ipaddress.ip_network(n) for n in (
    "::/128", "::1/128", "::ffff:0:0/96", "64:ff9b:1::/48", "100::/64",
    "fc00::/7", "fe80::/10", "ff00::/8",
)]
_DOC_V4 = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")]


class ParseError(ValueError):
    """An ASN or prefix could not be parsed."""


def parse_asn(value: Any) -> int:
    if isinstance(value, bool) or value is None:
        raise ParseError("ASN must be an integer or AS-prefixed string")
    if isinstance(value, int):
        n = value
    elif isinstance(value, float):
        if not value.is_integer():
            raise ParseError("ASN must be an integer")
        n = int(value)
    else:
        s = str(value).strip().upper()
        if s.startswith("AS"):
            s = s[2:].strip()
        if not s.isdigit():
            raise ParseError("ASN is not numeric")
        n = int(s)
    if n < 0 or n > 4294967295:
        raise ParseError("ASN out of range (0-4294967295)")
    return n


def parse_prefix(value: Any) -> tuple[IPNetwork, bool]:
    """Return (canonical network, host_bits_were_set)."""
    if not isinstance(value, str) or not value.strip():
        raise ParseError("prefix must be a string")
    s = value.strip()
    try:
        strict = ipaddress.ip_network(s, strict=True)
        return strict, False
    except ValueError:
        pass
    try:
        net = ipaddress.ip_network(s, strict=False)
    except ValueError:
        raise ParseError("invalid IP prefix")
    if "/" not in s:
        # A bare address is treated as a host route.
        return net, False
    return net, True


def special_use_reason(net: IPNetwork) -> str | None:
    if net.version == 4:
        for doc in _DOC_V4:
            if net.subnet_of(doc):  # type: ignore[arg-type]
                return None
        for sp in _SPECIAL_V4:
            if net.overlaps(sp):  # type: ignore[arg-type]
                return "IPv4 special-use space " + str(sp)
        return None
    if net.version == 6 and net.subnet_of(ipaddress.ip_network("2001:db8::/32")):  # type: ignore[arg-type]
        return None
    for sp in _SPECIAL_V6:
        if net.overlaps(sp):  # type: ignore[arg-type]
            return "IPv6 special-use space " + str(sp)
    return None


def asn_issue(asn: int) -> str | None:
    if asn == 0:
        return "AS 0 is reserved (RFC 7607)"
    if asn == 23456:
        return "AS 23456 (AS_TRANS) is reserved"
    if asn in (65535, 4294967295):
        return "AS %d is reserved" % asn
    if 64512 <= asn <= 65534:
        return "AS %d is private-use (RFC 6996)" % asn
    if 4200000000 <= asn <= 4294967294:
        return "AS %d is private-use (RFC 6996)" % asn
    return None


@dataclass(frozen=True)
class Roa:
    prefix: IPNetwork
    asn: int
    max_length: int
    source: str = ""

    @property
    def usable(self) -> bool:
        return self.prefix.prefixlen <= self.max_length <= self.prefix.max_prefixlen


@dataclass
class Announcement:
    prefix: IPNetwork
    origin: int | None
    source: str = ""
    ambiguous: bool = False


def covers(roa: IPNetwork, route: IPNetwork) -> bool:
    return roa.version == route.version and roa.prefixlen <= route.prefixlen and route.subnet_of(roa)  # type: ignore[arg-type]


RoaIndex = dict[tuple[int, int, int], list[Roa]]


def build_roa_index(roas: list[Roa]) -> RoaIndex:
    """Index usable ROAs by (version, prefix length, network address) for fast covering lookups."""
    index: RoaIndex = {}
    for r in roas:
        if r.usable:
            index.setdefault((r.prefix.version, r.prefix.prefixlen, int(r.prefix.network_address)), []).append(r)
    return index


def covering_roas(route: IPNetwork, index: RoaIndex) -> list[Roa]:
    out: list[Roa] = []
    addr = int(route.network_address)
    bits = route.max_prefixlen
    for plen in range(route.prefixlen, -1, -1):
        shift = bits - plen
        key = (route.version, plen, (addr >> shift) << shift)
        found = index.get(key)
        if found:
            out.extend(found)
    return out


def validate_origin(route: IPNetwork, origin: int, roas: list[Roa] | RoaIndex) -> tuple[str, str, list[Roa]]:
    """RFC 6811 validation. Returns (state, reason, covering ROAs).

    state is one of valid, invalid, unknown. A ROA with AS 0 authorizes no origin,
    and an announcement whose origin is AS 0 is never valid. ROAs accepts a list or
    an index built by build_roa_index.
    """
    if isinstance(roas, dict):
        covering = covering_roas(route, roas)
    else:
        covering = [r for r in roas if r.usable and covers(r.prefix, route)]
    if not covering:
        return "unknown", "no_covering_roa", covering
    for r in covering:
        if origin != 0 and r.asn != 0 and r.asn == origin and route.prefixlen <= r.max_length:
            return "valid", "authorized", covering
    if origin == 0:
        return "invalid", "origin_as_zero", covering
    same_origin = [r for r in covering if r.asn == origin and r.asn != 0]
    if same_origin:
        return "invalid", "max_length_exceeded", covering
    if all(r.asn == 0 for r in covering):
        return "invalid", "as0_roa_disallows_announcement", covering
    return "invalid", "origin_as_mismatch", covering


def roa_findings(roas: list[Roa]) -> list[Finding]:
    out: list[Finding] = []
    for r in roas:
        if not r.usable:
            out.append(Finding("RPKI004", r.source,
                               "ROA %s AS%d has maxLength %d outside %d-%d; ignored for validation."
                               % (r.prefix, r.asn, r.max_length, r.prefix.prefixlen, r.prefix.max_prefixlen),
                               prefix=str(r.prefix), origin=r.asn))
        issue = asn_issue(r.asn)
        if issue and r.asn != 0:
            out.append(Finding("RPKI003", r.source, "ROA %s: %s." % (r.prefix, issue), prefix=str(r.prefix), origin=r.asn))
        reason = special_use_reason(r.prefix)
        if reason:
            out.append(Finding("RPKI006", r.source, "ROA prefix %s is in %s." % (r.prefix, reason),
                               prefix=str(r.prefix), origin=r.asn))
    return out


def validate_announcements(anns: list[Announcement], roas: list[Roa]) -> tuple[list[dict[str, Any]], list[Finding]]:
    results: list[dict[str, Any]] = []
    findings: list[Finding] = []
    index = build_roa_index(roas)
    for a in anns:
        reason_sp = special_use_reason(a.prefix)
        if reason_sp:
            findings.append(Finding("RPKI006", a.source, "Announced prefix %s is in %s." % (a.prefix, reason_sp),
                                    prefix=str(a.prefix), origin=a.origin))
        if a.origin is None or a.ambiguous:
            results.append({"prefix": str(a.prefix), "origin": None, "state": "unknown", "reason": "ambiguous_origin",
                            "source": a.source})
            findings.append(Finding("RPKI007", a.source,
                                    "Announcement %s has no single origin AS (AS_SET or empty AS_PATH)." % a.prefix,
                                    prefix=str(a.prefix)))
            continue
        issue = asn_issue(a.origin)
        if issue:
            findings.append(Finding("RPKI003", a.source, "Announcement %s origin %s." % (a.prefix, issue),
                                    prefix=str(a.prefix), origin=a.origin))
        state, reason, covering = validate_origin(a.prefix, a.origin, index)
        row: dict[str, Any] = {"prefix": str(a.prefix), "origin": a.origin, "state": state, "reason": reason,
                               "source": a.source}
        if covering:
            row["covering_roas"] = sorted(
                ({"prefix": str(r.prefix), "asn": r.asn, "max_length": r.max_length} for r in covering),
                key=lambda d: (d["prefix"], d["asn"], d["max_length"]))
        results.append(row)
        if state == "invalid":
            findings.append(Finding("RPKI001", a.source,
                                    "Invalid route origin: %s AS%d (%s)." % (a.prefix, a.origin, reason.replace("_", " ")),
                                    prefix=str(a.prefix), origin=a.origin))
        elif state == "unknown":
            findings.append(Finding("RPKI002", a.source,
                                    "Unknown route origin: %s AS%d is not covered by any ROA." % (a.prefix, a.origin),
                                    prefix=str(a.prefix), origin=a.origin))
    return results, findings
