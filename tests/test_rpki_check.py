"""Offline tests for remmap-rpki-check. No network access: live lookups are mocked."""

from __future__ import annotations

import bz2
import gzip
import io
import json
import socket
import struct
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

from remmap_rpki_check import mrt
from remmap_rpki_check.audit import audit_paths, audit_texts
from remmap_rpki_check.cli import main
from remmap_rpki_check.core import Roa, parse_asn, parse_prefix, validate_origin
from remmap_rpki_check.live import TargetRejected, live_validate, normalize_target, validate_service
from remmap_rpki_check.mcp_server import handle_request

FIX = Path(__file__).parent / "fixtures"

ROAS = {"roas": [
    {"prefix": "192.0.2.0/24", "maxLength": 24, "asn": 64496},
    {"prefix": "198.51.100.0/22", "max_length": 24, "asn": "AS64497"},
    {"prefix": "2001:db8::/32", "maxLength": 48, "asn": 64498},
    {"prefix": "203.0.113.0/24", "maxLength": 24, "asn": 0},
]}


def run_cli(args):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        try:
            code = main(args)
        except SystemExit as exc:
            code = exc.code
    return code, out.getvalue(), err.getvalue()


def roa(prefix, asn, ml=None):
    net, _ = parse_prefix(prefix)
    return Roa(net, asn, net.prefixlen if ml is None else ml)


class Rfc6811Tests(unittest.TestCase):
    def v(self, prefix, origin, roas):
        net, _ = parse_prefix(prefix)
        return validate_origin(net, origin, roas)[:2]

    def test_valid(self):
        self.assertEqual(self.v("192.0.2.0/24", 64496, [roa("192.0.2.0/24", 64496)]), ("valid", "authorized"))

    def test_more_specific_within_max_length(self):
        self.assertEqual(self.v("198.51.100.0/24", 64497, [roa("198.51.100.0/22", 64497, 24)])[0], "valid")

    def test_max_length_exceeded(self):
        self.assertEqual(self.v("198.51.100.0/25", 64497, [roa("198.51.100.0/22", 64497, 24)]),
                         ("invalid", "max_length_exceeded"))

    def test_origin_mismatch(self):
        self.assertEqual(self.v("192.0.2.0/24", 64500, [roa("192.0.2.0/24", 64496)]), ("invalid", "origin_as_mismatch"))

    def test_unknown(self):
        self.assertEqual(self.v("203.0.113.0/24", 64496, [roa("192.0.2.0/24", 64496)]), ("unknown", "no_covering_roa"))

    def test_less_specific_than_roa_is_not_covered(self):
        self.assertEqual(self.v("192.0.2.0/23", 64496, [roa("192.0.2.0/24", 64496)])[0], "unknown")

    def test_one_matching_roa_among_several_is_valid(self):
        roas = [roa("192.0.2.0/24", 64500), roa("192.0.2.0/23", 64496, 24)]
        self.assertEqual(self.v("192.0.2.0/24", 64496, roas)[0], "valid")

    def test_as0_roa_invalidates(self):
        self.assertEqual(self.v("203.0.113.0/24", 64496, [roa("203.0.113.0/24", 0)]),
                         ("invalid", "as0_roa_disallows_announcement"))

    def test_origin_as0_never_valid(self):
        self.assertEqual(self.v("192.0.2.0/24", 0, [roa("192.0.2.0/24", 0)])[0], "invalid")

    def test_family_mismatch_not_covered(self):
        self.assertEqual(self.v("2001:db8::/32", 64496, [roa("192.0.2.0/24", 64496)])[0], "unknown")

    def test_malformed_max_length_roa_ignored(self):
        self.assertEqual(self.v("192.0.2.0/24", 64496, [roa("192.0.2.0/24", 64496, 16)])[0], "unknown")

    def test_ipv6_valid(self):
        self.assertEqual(self.v("2001:db8:1::/48", 64498, [roa("2001:db8::/32", 64498, 48)])[0], "valid")

    def test_asn_parsing(self):
        self.assertEqual(parse_asn("AS64496"), 64496)
        self.assertEqual(parse_asn(" as 42 "), 42)
        for bad in ("", "AS", "-1", "4294967296", True, "1.5", None):
            with self.assertRaises(ValueError):
                parse_asn(bad)

    def test_host_bits(self):
        net, hb = parse_prefix("192.0.2.7/24")
        self.assertTrue(hb)
        self.assertEqual(str(net), "192.0.2.0/24")


class AuditTests(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.TemporaryDirectory()
        self.dir = Path(self.d.name)
        self.roas = self.write("roas.json", json.dumps(ROAS))

    def tearDown(self):
        self.d.cleanup()

    def write(self, name, content, mode="w"):
        p = self.dir / name
        if mode == "wb":
            p.write_bytes(content)
        else:
            p.write_text(content, encoding="utf-8")
        return str(p)

    def audit(self, anns, roas=None):
        p = self.write("anns.json", json.dumps({"announcements": anns}))
        return audit_paths([p], [roas or self.roas])

    def states(self, rep):
        return [r["state"] for r in rep["results"]]

    def ids(self, rep):
        return [f["rule_id"] for f in rep["findings"]]

    def test_states_and_rules(self):
        rep = self.audit([
            {"prefix": "192.0.2.0/24", "origin": 64496},
            {"prefix": "192.0.2.0/24", "origin": 64500},
            {"prefix": "198.51.100.0/25", "origin": 64497},
            {"prefix": "2001:db8:1::/48", "origin": 64498},
            {"prefix": "203.0.113.0/24", "origin": 64499},
            {"prefix": "100.64.0.0/24", "origin": 64496},
        ])
        self.assertEqual(self.states(rep), ["valid", "invalid", "invalid", "valid", "invalid", "unknown"])
        self.assertEqual(rep["summary"]["valid"], 2)
        self.assertEqual(rep["summary"]["invalid"], 3)
        self.assertEqual(rep["summary"]["unknown"], 1)
        ids = self.ids(rep)
        self.assertEqual(ids.count("RPKI001"), 3)
        self.assertIn("RPKI002", ids)

    def test_combined_file(self):
        p = self.write("both.json", json.dumps({"roas": ROAS["roas"], "announcements": [{"prefix": "192.0.2.0/24", "origin": "AS64496"}]}))
        rep = audit_paths([p])
        self.assertEqual(self.states(rep), ["valid"])

    def test_csv_roa_export(self):
        csv_text = "ASN,IP Prefix,Max Length,Trust Anchor\nAS64496,192.0.2.0/24,24,ripe\nAS64497,198.51.100.0/22,24,arin\n"
        r = self.write("vrps.csv", csv_text)
        a = self.write("a.json", json.dumps([{"prefix": "198.51.100.0/23", "origin": 64497}, {"prefix": "192.0.2.0/24", "origin": 1}]))
        rep = audit_paths([a], [r])
        self.assertEqual(self.states(rep), ["valid", "invalid"])

    def test_csv_without_header_rpki_client_order(self):
        r = self.write("vrps.csv", "64496,192.0.2.0/24,24,ripe\n")
        a = self.write("a.csv", "prefix,origin\n192.0.2.0/24,64496\n")
        rep = audit_paths([a], [r])
        self.assertEqual(self.states(rep), ["valid"])

    def test_cloudflare_style_export(self):
        data = {"metadata": {"roas": 1}, "roas": [{"prefix": "192.0.2.0/24", "maxLength": 24, "asn": 64496, "ta": "arin"}]}
        r = self.write("rpki.json", json.dumps(data))
        a = self.write("a.json", json.dumps({"routes": [{"prefix": "192.0.2.0/24", "as_path": "64510 64496"}]}))
        rep = audit_paths([a], [r])
        self.assertEqual(self.states(rep), ["valid"])

    def test_as_set_origin_is_ambiguous(self):
        rep = self.audit([{"prefix": "192.0.2.0/24", "as_path": "64510 {64496,64497}"}])
        self.assertEqual(self.states(rep), ["unknown"])
        self.assertIn("RPKI007", self.ids(rep))

    def test_bad_entries_do_not_crash(self):
        rep = self.audit([{"prefix": "not-a-prefix", "origin": 1}, {"prefix": "192.0.2.0/24", "origin": "bogus"},
                          {"prefix": "192.0.2.0/24", "origin": 64496}])
        self.assertEqual(self.ids(rep).count("RPKI005"), 2)
        self.assertEqual(self.states(rep), ["valid"])

    def test_private_prefix_and_bogon_asn_flagged(self):
        rep = self.audit([{"prefix": "10.1.0.0/16", "origin": 64512}, {"prefix": "127.0.0.0/8", "origin": 64496},
                          {"prefix": "fd00::/8", "origin": 64496}])
        ids = self.ids(rep)
        self.assertGreaterEqual(ids.count("RPKI006"), 3)
        self.assertIn("RPKI003", ids)

    def test_documentation_prefixes_not_flagged(self):
        rep = self.audit([{"prefix": "192.0.2.0/24", "origin": 64496}, {"prefix": "2001:db8::/32", "origin": 64498}])
        self.assertNotIn("RPKI006", self.ids(rep))
        self.assertNotIn("RPKI003", self.ids(rep))

    def test_bad_roa_max_length(self):
        r = self.write("bad.json", json.dumps({"roas": [{"prefix": "192.0.2.0/24", "maxLength": 16, "asn": 64496}]}))
        rep = self.audit([{"prefix": "192.0.2.0/24", "origin": 64496}], roas=r)
        self.assertIn("RPKI004", self.ids(rep))
        self.assertEqual(self.states(rep), ["unknown"])

    def test_missing_roa_data_is_input_error(self):
        p = self.write("anns.json", json.dumps({"announcements": [{"prefix": "192.0.2.0/24", "origin": 1}]}))
        rep = audit_paths([p])
        self.assertIn("RPKI000", self.ids(rep))
        code, _, _ = run_cli(["audit", p])
        self.assertEqual(code, 1)

    def test_missing_file(self):
        code, out, _ = run_cli(["audit", str(self.dir / "nope.json"), "--format", "json"])
        self.assertEqual(code, 1)
        self.assertIn("RPKI000", out)

    def test_invalid_json(self):
        p = self.write("broken.json", "{not json")
        code, out, _ = run_cli(["audit", p])
        self.assertEqual(code, 1)

    def test_roa_only_audit(self):
        rep = audit_paths([self.roas])
        self.assertEqual(rep["summary"]["roas"], 4)
        self.assertEqual(rep["results"], [])

    def test_directory_input(self):
        sub = self.dir / "d"
        sub.mkdir()
        (sub / "roas.json").write_text(json.dumps(ROAS))
        (sub / "anns.json").write_text(json.dumps({"announcements": [{"prefix": "192.0.2.0/24", "origin": 64496}]}))
        rep = audit_paths([str(sub)])
        self.assertEqual(self.states(rep), ["valid"])

    def test_host_bits_info(self):
        rep = self.audit([{"prefix": "192.0.2.9/24", "origin": 64496}])
        self.assertIn("RPKI008", self.ids(rep))
        self.assertEqual(self.states(rep), ["valid"])

    def test_text_audit_for_mcp(self):
        rep = audit_texts(json.dumps(ROAS), json.dumps({"announcements": [{"prefix": "192.0.2.0/24", "origin": 5}]}))
        self.assertEqual(self.states(rep), ["invalid"])


def _attr(typ, value, flags=0x40):
    if len(value) > 255:
        return bytes([flags | 0x10, typ]) + struct.pack("!H", len(value)) + value
    return bytes([flags, typ, len(value)]) + value


def _as_path(segments, size):
    out = b""
    for st, ases in segments:
        out += bytes([st, len(ases)]) + b"".join(a.to_bytes(size, "big") for a in ases)
    return out


def _mrt_record(typ, sub, body):
    return struct.pack("!IHHI", 1700000000, typ, sub, len(body)) + body


def peer_index(peers):
    body = b"\x00\x00\x00\x00" + struct.pack("!H", 0) + struct.pack("!H", len(peers))
    for asn in peers:
        body += bytes([0x02]) + b"\x00\x00\x00\x00" + b"\xc0\x00\x02\x01" + asn.to_bytes(4, "big")
    return _mrt_record(13, 1, body)


def rib_v2(prefix, entries, seq=1):
    net = parse_prefix(prefix)[0]
    version = net.version
    raw = net.network_address.packed
    nbytes = (net.prefixlen + 7) // 8
    body = struct.pack("!I", seq) + bytes([net.prefixlen]) + raw[:nbytes] + struct.pack("!H", len(entries))
    for peer_index_, attrs in entries:
        body += struct.pack("!HIH", peer_index_, 1700000000, len(attrs)) + attrs
    return _mrt_record(13, 2 if version == 4 else 4, body)


def bgp4mp_update(prefix, path_segments, as4=True, withdraw=False):
    net = parse_prefix(prefix)[0]
    attrs = b"" if withdraw else _attr(1, b"\x00") + _attr(2, _as_path(path_segments, 4 if as4 else 2))
    nlri = b""
    wd = b""
    enc = bytes([net.prefixlen]) + net.network_address.packed[:(net.prefixlen + 7) // 8]
    if withdraw:
        wd = enc
    else:
        nlri = enc
    body_upd = struct.pack("!H", len(wd)) + wd + struct.pack("!H", len(attrs)) + attrs + nlri
    msg = b"\xff" * 16 + struct.pack("!HB", 19 + len(body_upd), 2) + body_upd
    afi = 1 if net.version == 4 else 2
    if as4:
        hdr = struct.pack("!IIHH", 64496, 64497, 0, afi)
    else:
        hdr = struct.pack("!HHHH", 64496, 64497, 0, afi)
    ip = b"\xc0\x00\x02\x01" if afi == 1 else b"\x20\x01\x0d\xb8" + b"\x00" * 12
    return _mrt_record(16, 4 if as4 else 1, hdr + ip + ip + msg)


class MrtTests(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.TemporaryDirectory()
        self.dir = Path(self.d.name)
        self.roas = self.dir / "roas.json"
        self.roas.write_text(json.dumps(ROAS))

    def tearDown(self):
        self.d.cleanup()

    def audit_mrt(self, data, name="dump.mrt"):
        p = self.dir / name
        p.write_bytes(data)
        return audit_paths([str(p)], [str(self.roas)])

    def test_table_dump_v2(self):
        attrs_ok = _attr(2, _as_path([(2, [64510, 64496])], 4))
        attrs_bad = _attr(2, _as_path([(2, [64510, 64500])], 4))
        data = peer_index([64510]) + rib_v2("192.0.2.0/24", [(0, attrs_ok), (0, attrs_bad)])
        data += rib_v2("2001:db8:5::/48", [(0, _attr(2, _as_path([(2, [64498])], 4)))])
        rows = mrt.extract_announcements(data)
        self.assertEqual(sorted((r[0], r[1]) for r in rows),
                         [("192.0.2.0/24", 64496), ("192.0.2.0/24", 64500), ("2001:db8:5::/48", 64498)])
        rep = self.audit_mrt(data)
        self.assertEqual(sorted(r["state"] for r in rep["results"]), ["invalid", "valid", "valid"])

    def test_table_dump_v2_as_set_and_empty_path(self):
        data = peer_index([64496])
        data += rib_v2("192.0.2.0/24", [(0, _attr(2, _as_path([(2, [64510]), (1, [64496, 64497])], 4)))])
        data += rib_v2("198.51.100.0/24", [(0, _attr(2, b""))])
        rows = mrt.extract_announcements(data)
        self.assertIn(("192.0.2.0/24", None, True), rows)
        self.assertIn(("198.51.100.0/24", 64496, False), rows)  # empty path: originated by the peer

    def test_gzip_and_bzip2(self):
        data = peer_index([64496]) + rib_v2("192.0.2.0/24", [(0, _attr(2, _as_path([(2, [64496])], 4)))])
        for name, blob in (("d.mrt.gz", gzip.compress(data)), ("d.mrt.bz2", bz2.compress(data))):
            rep = self.audit_mrt(blob, name)
            self.assertEqual([r["state"] for r in rep["results"]], ["valid"], name)

    def test_bgp4mp_update_as4(self):
        data = bgp4mp_update("192.0.2.0/24", [(2, [64510, 64496])])
        data += bgp4mp_update("2001:db8::/48", [(2, [64499])])
        data += bgp4mp_update("198.51.100.0/24", [], withdraw=True)
        rows = mrt.extract_announcements(data)
        self.assertEqual(sorted((r[0], r[1]) for r in rows), [("192.0.2.0/24", 64496), ("2001:db8::/48", 64499)])

    def test_bgp4mp_update_2byte_with_as4_path(self):
        net_attrs = _attr(1, b"\x00") + _attr(2, _as_path([(2, [64510, 23456])], 2)) + \
            _attr(17, _as_path([(2, [64510, 400000])], 4), flags=0xC0)
        nlri = bytes([24]) + bytes([192, 0, 2])
        body_upd = struct.pack("!H", 0) + struct.pack("!H", len(net_attrs)) + net_attrs + nlri
        msg = b"\xff" * 16 + struct.pack("!HB", 19 + len(body_upd), 2) + body_upd
        hdr = struct.pack("!HHHH", 64496, 64497, 0, 1)
        rec = _mrt_record(16, 1, hdr + b"\xc0\x00\x02\x01" * 2 + msg)
        self.assertEqual(mrt.extract_announcements(rec), [("192.0.2.0/24", 400000, False)])

    def test_truncated_mrt(self):
        data = peer_index([64496]) + rib_v2("192.0.2.0/24", [(0, _attr(2, _as_path([(2, [64496])], 4)))])
        rep = self.audit_mrt(data[:-3])
        self.assertIn("RPKI000", [f["rule_id"] for f in rep["findings"]])


def fake_fetch(status, roas=None):
    calls = []

    def fetch(url):
        calls.append(url)
        return {"status": "ok", "data": {"status": status, "validating_roas": roas or []}}
    fetch.calls = calls
    return fetch


class LiveTests(unittest.TestCase):
    def test_valid_invalid_unknown_mapping(self):
        for status, state in (("valid", "valid"), ("invalid", "invalid"), ("unknown", "unknown"), ("not-found", "unknown")):
            row, findings = live_validate("193.0.0.0/21", "AS3333", fetch=fake_fetch(status))
            self.assertEqual(row["state"], state)
        row, findings = live_validate("193.0.0.0/21", 3333, fetch=fake_fetch("invalid"))
        self.assertEqual([f.rule_id for f in findings], ["RPKI001"])

    def test_query_url(self):
        f = fake_fetch("valid")
        live_validate("193.0.0.0/21", 3333, fetch=f)
        self.assertEqual(f.calls, ["https://stat.ripe.net/data/rpki-validation/data.json?resource=3333&prefix=193.0.0.0%2F21"])

    def test_private_targets_rejected_without_network(self):
        for prefix in ("10.0.0.0/8", "192.168.0.0/16", "172.16.0.0/12", "127.0.0.0/8", "169.254.0.0/16",
                       "100.64.0.0/10", "fd00::/8", "::1/128", "fe80::/10", "localhost", "printer.local",
                       "node.example.ts.net", "router.home.arpa"):
            f = fake_fetch("valid")
            with self.assertRaises(TargetRejected, msg=prefix):
                live_validate(prefix, 64496, fetch=f)
            self.assertEqual(f.calls, [])

    def test_documentation_prefix_allowed(self):
        self.assertEqual(normalize_target("192.0.2.0/24", 64496), ("192.0.2.0/24", 64496))

    def test_resolver_guards(self):
        for url in ("http://stat.ripe.net/x", "https://localhost/x", "https://127.0.0.1/x", "https://10.0.0.1/x",
                    "https://host.ts.net/x", "https://user:pw@stat.ripe.net/x", "https://intranet/x", "ftp://a.example/"):
            with self.assertRaises(TargetRejected, msg=url):
                validate_service(url)
        self.assertEqual(validate_service("https://stat.ripe.net/data/rpki-validation/data.json"),
                         "https://stat.ripe.net/data/rpki-validation/data.json")

    def test_cli_rejects_private_prefix(self):
        with mock.patch("urllib.request.build_opener", side_effect=AssertionError("network used")):
            code, out, _ = run_cli(["check", "10.0.0.0/8", "64496", "--format", "json"])
        self.assertEqual(code, 1)
        self.assertIn("RPKI000", out)

    def test_cli_live_with_mock(self):
        payload = json.dumps({"data": {"status": "invalid", "validating_roas": [
            {"origin": "3333", "prefix": "193.0.0.0/21", "validity": "invalid", "max_length": 21}]}}).encode()

        class Resp(io.BytesIO):
            def geturl(self):
                return "https://stat.ripe.net/data/rpki-validation/data.json"
            def __enter__(self):
                return self
            def __exit__(self, *a):
                return False

        opener = mock.Mock()
        opener.open.return_value = Resp(payload)
        with mock.patch("urllib.request.build_opener", return_value=opener), \
                mock.patch("socket.getaddrinfo", return_value=[(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("193.0.0.1", 443))]):
            code, out, _ = run_cli(["check", "193.0.0.0/21", "3334", "--format", "json", "--fail-on", "error"])
        self.assertEqual(code, 2)
        rep = json.loads(out)
        self.assertEqual(rep["results"][0]["state"], "invalid")
        self.assertEqual(rep["mode"], "check")

    def test_cli_service_resolving_private_is_rejected(self):
        with mock.patch("socket.getaddrinfo", return_value=[(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.0.0.5", 443))]), \
                mock.patch("urllib.request.build_opener", side_effect=AssertionError("network used")):
            code, out, _ = run_cli(["check", "193.0.0.0/21", "3333"])
        self.assertEqual(code, 1)
        self.assertIn("RPKI000", out)

    def test_lookup_failure(self):
        def fetch(url):
            from remmap_rpki_check.live import LookupError_
            raise LookupError_("boom")
        row, findings = live_validate("193.0.0.0/21", 3333, fetch=fetch)
        self.assertIn("RPKI009", [f.rule_id for f in findings])


class CliTests(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.TemporaryDirectory()
        self.dir = Path(self.d.name)
        self.roas = self.dir / "roas.json"
        self.roas.write_text(json.dumps(ROAS))
        self.bad = self.dir / "bad.json"
        self.bad.write_text(json.dumps({"announcements": [{"prefix": "192.0.2.0/24", "origin": 64500}]}))
        self.nf = self.dir / "nf.json"
        self.nf.write_text(json.dumps({"announcements": [{"prefix": "100.65.0.0/24", "origin": 64496}]}))
        self.ok = self.dir / "ok.json"
        self.ok.write_text(json.dumps({"announcements": [{"prefix": "192.0.2.0/24", "origin": 64496}]}))

    def tearDown(self):
        self.d.cleanup()

    def test_version_help_rules(self):
        code, out, _ = run_cli(["--version"])
        self.assertEqual(code, 0)
        self.assertIn("remmap-rpki-check 0.1.0", out)
        code, out, _ = run_cli(["--help"])
        self.assertEqual(code, 0)
        for word in ("check", "audit", "list-rules", "mcp-server"):
            self.assertIn(word, out)
        code, out, _ = run_cli(["list-rules"])
        self.assertEqual(code, 0)
        self.assertIn("RPKI001", out)
        code, _, _ = run_cli([])
        self.assertEqual(code, 1)

    def test_fail_on_thresholds(self):
        base = ["audit", str(self.bad), "--roas", str(self.roas)]
        self.assertEqual(run_cli(base)[0], 0)
        self.assertEqual(run_cli(base + ["--fail-on", "error"])[0], 2)
        self.assertEqual(run_cli(base + ["--fail-on", "none"])[0], 0)
        nf = ["audit", str(self.nf), "--roas", str(self.roas)]
        self.assertEqual(run_cli(nf + ["--fail-on", "error"])[0], 0)
        self.assertEqual(run_cli(nf + ["--fail-on", "warning"])[0], 2)
        ok = ["audit", str(self.ok), "--roas", str(self.roas), "--fail-on", "warning"]
        self.assertEqual(run_cli(ok)[0], 0)

    def test_formats_and_output(self):
        code, out, _ = run_cli(["audit", str(self.bad), "--roas", str(self.roas), "--format", "sarif"])
        sarif = json.loads(out)
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual(sarif["runs"][0]["results"][0]["ruleId"], "RPKI001")
        self.assertEqual(sarif["runs"][0]["results"][0]["level"], "error")
        code, out, _ = run_cli(["audit", str(self.ok), "--roas", str(self.roas), "--format", "text"])
        self.assertIn("valid", out)
        target = self.dir / "out.json"
        code, out, _ = run_cli(["audit", str(self.ok), "--roas", str(self.roas), "--format", "json", "--output", str(target)])
        self.assertEqual(out, "")
        self.assertEqual(json.loads(target.read_text())["summary"]["valid"], 1)

    def test_bad_fail_on_value(self):
        code, _, err = run_cli(["audit", str(self.ok), "--fail-on", "invalid"])
        self.assertEqual(code, 1)

    def test_audit_makes_no_network_calls(self):
        with mock.patch("socket.socket", side_effect=AssertionError("network")), \
                mock.patch("socket.create_connection", side_effect=AssertionError("network")), \
                mock.patch("socket.getaddrinfo", side_effect=AssertionError("network")):
            code, out, _ = run_cli(["audit", str(self.bad), "--roas", str(self.roas), "--format", "json"])
        self.assertEqual(code, 0)


class McpTests(unittest.TestCase):
    def test_initialize_and_list(self):
        res = handle_request({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-03-26"}})
        self.assertEqual(res["result"]["protocolVersion"], "2025-03-26")
        res = handle_request({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
        names = [t["name"] for t in res["result"]["tools"]]
        self.assertEqual(names, ["check_origin", "audit_routes", "list_rules"])
        self.assertIsNone(handle_request({"jsonrpc": "2.0", "method": "notifications/initialized"}))

    def test_audit_tool(self):
        res = handle_request({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {
            "name": "audit_routes", "arguments": {"roas": json.dumps(ROAS), "announcements": json.dumps(
                {"announcements": [{"prefix": "192.0.2.0/24", "origin": 64500}]})}}})
        rep = json.loads(res["result"]["content"][0]["text"])
        self.assertEqual(rep["results"][0]["state"], "invalid")
        res = handle_request({"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {
            "name": "audit_routes", "arguments": {"roas": json.dumps(ROAS), "format": "sarif"}}})
        self.assertEqual(json.loads(res["result"]["content"][0]["text"])["version"], "2.1.0")

    def test_check_tool_mocked_and_guarded(self):
        res = handle_request({"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {
            "name": "check_origin", "arguments": {"prefix": "193.0.0.0/21", "origin": 3333}}}, fetch=fake_fetch("valid"))
        self.assertEqual(json.loads(res["result"]["content"][0]["text"])["results"][0]["state"], "valid")
        res = handle_request({"jsonrpc": "2.0", "id": 6, "method": "tools/call", "params": {
            "name": "check_origin", "arguments": {"prefix": "10.0.0.0/8", "origin": 3333}}}, fetch=fake_fetch("valid"))
        self.assertTrue(res["result"]["isError"])

    def test_errors(self):
        res = handle_request({"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {"name": "nope"}})
        self.assertEqual(res["error"]["code"], -32602)
        res = handle_request({"jsonrpc": "2.0", "id": 8, "method": "tools/call", "params": {"name": "check_origin", "arguments": {}}})
        self.assertEqual(res["error"]["code"], -32602)
        res = handle_request({"jsonrpc": "2.0", "id": 9, "method": "no/such"})
        self.assertEqual(res["error"]["code"], -32601)

    def test_stdio_roundtrip(self):
        from remmap_rpki_check.mcp_server import serve_stdio
        stdin = io.StringIO('{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}\nnot json\n{"jsonrpc":"2.0","id":2,"method":"tools/list"}\n')
        stdout = io.StringIO()
        self.assertEqual(serve_stdio(stdin, stdout), 0)
        lines = [json.loads(l) for l in stdout.getvalue().splitlines()]
        self.assertEqual(len(lines), 3)
        self.assertEqual(lines[1]["error"]["code"], -32700)


if __name__ == "__main__":
    unittest.main()
