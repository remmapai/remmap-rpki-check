"""Live route-origin validation against a public HTTPS RPKI validation service."""

from __future__ import annotations

import ipaddress
import json
import os
import ssl
import socket
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Callable

from . import __version__
from .core import ParseError, parse_asn, parse_prefix, special_use_reason, asn_issue
from .rules import Finding

DEFAULT_SERVICE = "https://stat.ripe.net/data/rpki-validation/data.json"
USER_AGENT = "remmap-rpki-check/" + __version__ + " (+https://github.com/remmapai/remmap-rpki-check)"
TIMEOUT = 15
MAX_RESPONSE = 2_000_000

BLOCKED_SUFFIXES = (
    ".local", ".localhost", ".internal", ".intranet", ".lan", ".home", ".corp", ".localdomain",
    ".home.arpa", ".ts.net", ".onion", ".alt", ".invalid", ".test",
)
BLOCKED_EXACT = {"localhost", "local", "broadcasthost", "home.arpa", "ts.net"}


class TargetRejected(ValueError):
    """The prefix, origin or service URL is not allowed for a live lookup."""


class LookupError_(RuntimeError):
    """The validation service did not return a usable answer."""


def _host_blocked_name(host: str) -> bool:
    host = host.strip("[]").rstrip(".").lower()
    if host in BLOCKED_EXACT or host.endswith(BLOCKED_SUFFIXES):
        return True
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return "." not in host
    return not ip.is_global


def validate_service(url: str) -> str:
    parts = urllib.parse.urlsplit(url.strip())
    if parts.scheme != "https":
        raise TargetRejected("validation service URL must use https")
    if not parts.hostname:
        raise TargetRejected("validation service URL has no host")
    if parts.username or parts.password:
        raise TargetRejected("validation service URL must not contain credentials")
    if _host_blocked_name(parts.hostname):
        raise TargetRejected("validation service host is local, private or special-use")
    return url.strip()


def check_resolved_public(host: str, resolver: Callable[..., Any] | None = None) -> None:
    resolver = resolver or socket.getaddrinfo
    try:
        infos = resolver(host, 443, proto=socket.IPPROTO_TCP)
    except OSError:
        raise LookupError_("could not resolve validation service host")
    for info in infos:
        addr = info[4][0]
        try:
            ip = ipaddress.ip_address(addr.split("%")[0])
        except ValueError:
            raise TargetRejected("validation service resolved to an unparsable address")
        if not ip.is_global:
            raise TargetRejected("validation service host resolves to a local or private address")


def ssl_context() -> ssl.SSLContext:
    """Default TLS verification; fall back to the system CA bundle when Python has none configured."""
    ctx = ssl.create_default_context()
    if ctx.cert_store_stats().get("x509_ca", 0) == 0 and not os.environ.get("SSL_CERT_FILE"):
        for cafile in ("/etc/ssl/cert.pem", "/etc/pki/tls/certs/ca-bundle.crt", "/etc/ssl/certs/ca-certificates.crt"):
            if os.path.exists(cafile):
                ctx.load_verify_locations(cafile=cafile)
                break
    return ctx


class _SafeRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[override]
        validate_service(newurl)
        host = urllib.parse.urlsplit(newurl).hostname or ""
        check_resolved_public(host)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def normalize_target(prefix: str, origin: Any) -> tuple[str, int]:
    raw = str(prefix).strip()
    low = raw.lower().rstrip(".")
    if low in BLOCKED_EXACT or low.endswith(BLOCKED_SUFFIXES) or low.endswith(".ts.net"):
        raise TargetRejected("local, private and special-use names are not looked up")
    try:
        net, _ = parse_prefix(raw)
    except ParseError:
        raise TargetRejected("prefix must be an IP prefix such as 192.0.2.0/24")
    reason = special_use_reason(net)
    if reason:
        raise TargetRejected("prefix %s is in %s and is not looked up" % (net, reason))
    try:
        asn = parse_asn(origin)
    except ParseError:
        raise TargetRejected("origin must be an ASN")
    return str(net), asn


def fetch_json(url: str, opener: Any = None) -> Any:
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, "Accept": "application/json"})
    op = opener or urllib.request.build_opener(urllib.request.HTTPSHandler(context=ssl_context()), _SafeRedirect)
    try:
        with op.open(req, timeout=TIMEOUT) as resp:
            final = resp.geturl() if hasattr(resp, "geturl") else url
            validate_service(final)
            body = resp.read(MAX_RESPONSE + 1)
    except urllib.error.HTTPError as exc:
        raise LookupError_("validation service returned HTTP %d" % exc.code)
    except (urllib.error.URLError, OSError, ValueError) as exc:
        if isinstance(exc, TargetRejected):
            raise
        raise LookupError_("validation service request failed (" + type(exc).__name__ + ")")
    if len(body) > MAX_RESPONSE:
        raise LookupError_("validation service response too large")
    try:
        return json.loads(body.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        raise LookupError_("validation service returned invalid JSON")


def live_validate(prefix: str, origin: Any, service: str | None = None, fetch: Callable[[str], Any] | None = None,
                  resolve_check: bool = True) -> tuple[dict[str, Any], list[Finding]]:
    """Validate one prefix/origin pair live. Raises TargetRejected before any network call."""
    net, asn = normalize_target(prefix, origin)
    base = validate_service(service or DEFAULT_SERVICE)
    findings: list[Finding] = []
    issue = asn_issue(asn)
    if issue:
        findings.append(Finding("RPKI003", base, "Origin %s." % issue, prefix=net, origin=asn))
    if fetch is None:
        if resolve_check:
            check_resolved_public(urllib.parse.urlsplit(base).hostname or "")
        fetch = fetch_json
    query = urllib.parse.urlencode({"resource": str(asn), "prefix": net})
    sep = "&" if urllib.parse.urlsplit(base).query else "?"
    url = base + sep + query
    try:
        data = fetch(url)
    except TargetRejected:
        raise
    except LookupError_ as exc:
        findings.append(Finding("RPKI009", base, "Live lookup failed: %s." % exc, prefix=net, origin=asn))
        return {"prefix": net, "origin": asn, "state": "unknown", "reason": "lookup_failed", "source": base}, findings
    payload = data.get("data") if isinstance(data, dict) else None
    status = str((payload or {}).get("status", "")).lower().replace("-", "_").replace(" ", "_")
    mapping = {"valid": "valid", "invalid": "invalid", "unknown": "unknown", "not_found": "unknown",
               "notfound": "unknown", "invalid_asn": "invalid", "invalid_length": "invalid"}
    state = mapping.get(status)
    if state is None:
        findings.append(Finding("RPKI009", base, "Live lookup failed: unrecognized validation status.", prefix=net, origin=asn))
        return {"prefix": net, "origin": asn, "state": "unknown", "reason": "lookup_failed", "source": base}, findings
    reason = {"valid": "authorized", "invalid": status if status != "invalid" else "roa_mismatch",
              "unknown": "no_covering_roa"}[state]
    row: dict[str, Any] = {"prefix": net, "origin": asn, "state": state, "reason": reason, "source": base}
    roas = (payload or {}).get("validating_roas")
    if isinstance(roas, list):
        cov = []
        for r in roas:
            if isinstance(r, dict):
                try:
                    cov.append({"prefix": str(r.get("prefix", "")), "asn": parse_asn(r.get("origin")),
                                "max_length": int(r.get("max_length", 0)), "validity": str(r.get("validity", ""))})
                except (ParseError, ValueError, TypeError):
                    continue
        row["covering_roas"] = cov
    if state == "invalid":
        findings.append(Finding("RPKI001", base, "Invalid route origin: %s AS%d (%s)." % (net, asn, reason.replace("_", " ")),
                                prefix=net, origin=asn))
    elif state == "unknown":
        findings.append(Finding("RPKI002", base, "Unknown route origin: %s AS%d is not covered by any ROA." % (net, asn),
                                prefix=net, origin=asn))
    return row, findings
