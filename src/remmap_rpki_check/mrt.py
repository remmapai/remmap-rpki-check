"""Minimal MRT (RFC 6396) reader that extracts prefix/origin pairs. Standard library only."""

from __future__ import annotations

import gzip
import ipaddress
import struct
from typing import Iterator

TABLE_DUMP = 12
TABLE_DUMP_V2 = 13
BGP4MP = 16
BGP4MP_ET = 17

TD_V2_PEER_INDEX = 1
TD_V2_RIB_V4 = 2
TD_V2_RIB_V6 = 4  # RFC 6396: 3 is RIB_IPV4_MULTICAST, 4 is RIB_IPV6_UNICAST

BGP4MP_MESSAGE = 1
BGP4MP_MESSAGE_AS4 = 4
BGP4MP_MESSAGE_LOCAL = 6
BGP4MP_MESSAGE_AS4_LOCAL = 7

AS_SET = 1
AS_SEQUENCE = 2
AS_CONFED_SEQUENCE = 3
AS_CONFED_SET = 4
AS_TRANS = 23456

MAX_DECOMPRESSED = 512 * 1024 * 1024


class MrtError(ValueError):
    """The MRT data could not be parsed."""


def looks_like_mrt(data: bytes) -> bool:
    if data[:2] == b"\x1f\x8b":
        return True
    if len(data) < 12:
        return False
    _ts, typ, _sub, length = struct.unpack("!IHHI", data[:12])
    return typ in (TABLE_DUMP, TABLE_DUMP_V2, BGP4MP, BGP4MP_ET) and length < (1 << 24)


def decompress(data: bytes) -> bytes:
    if data[:2] != b"\x1f\x8b":
        return data
    import io
    out = bytearray()
    with gzip.GzipFile(fileobj=io.BytesIO(data)) as gz:
        while True:
            chunk = gz.read(1 << 20)
            if not chunk:
                break
            out += chunk
            if len(out) > MAX_DECOMPRESSED:
                raise MrtError("decompressed MRT exceeds size limit")
    return bytes(out)


def records(data: bytes) -> Iterator[tuple[int, int, bytes]]:
    i = 0
    n = len(data)
    while i + 12 <= n:
        _ts, typ, sub, length = struct.unpack("!IHHI", data[i:i + 12])
        i += 12
        if typ == BGP4MP_ET:
            i += 4  # microseconds
        if i + length > n:
            raise MrtError("truncated MRT record")
        yield typ, sub, data[i:i + length]
        i += length
    if i != n and n - i >= 1 and any(data[i:]):
        raise MrtError("trailing bytes after last MRT record")


def _prefix(buf: bytes, off: int, plen: int, version: int) -> tuple[ipaddress._BaseNetwork, int]:
    nbytes = (plen + 7) // 8
    raw = buf[off:off + nbytes]
    if len(raw) < nbytes:
        raise MrtError("truncated prefix")
    raw = raw + b"\x00" * ((4 if version == 4 else 16) - nbytes)
    addr = ipaddress.ip_address(raw)
    maxbits = 32 if version == 4 else 128
    if plen > maxbits:
        raise MrtError("prefix length out of range")
    return ipaddress.ip_network((addr, plen), strict=False), off + nbytes


def parse_attributes(attrs: bytes) -> dict[int, bytes]:
    out: dict[int, bytes] = {}
    i = 0
    while i + 3 <= len(attrs):
        flags = attrs[i]
        typ = attrs[i + 1]
        if flags & 0x10:
            if i + 4 > len(attrs):
                break
            ln = struct.unpack("!H", attrs[i + 2:i + 4])[0]
            i += 4
        else:
            ln = attrs[i + 2]
            i += 3
        out[typ] = attrs[i:i + ln]
        i += ln
    return out


def parse_as_path(data: bytes, asn_size: int) -> list[tuple[int, list[int]]]:
    segs: list[tuple[int, list[int]]] = []
    i = 0
    while i + 2 <= len(data):
        st = data[i]
        cnt = data[i + 1]
        i += 2
        ases = []
        for _ in range(cnt):
            if i + asn_size > len(data):
                raise MrtError("truncated AS_PATH")
            ases.append(int.from_bytes(data[i:i + asn_size], "big"))
            i += asn_size
        segs.append((st, ases))
    return segs


def origin_from_path(segs: list[tuple[int, list[int]]]) -> tuple[int | None, bool]:
    """Return (origin, ambiguous). Empty path returns (None, False) meaning 'use peer AS'."""
    segs = [s for s in segs if s[0] in (AS_SET, AS_SEQUENCE)]
    if not segs:
        return None, False
    st, ases = segs[-1]
    if not ases:
        return None, False
    if st == AS_SET:
        return None, True
    return ases[-1], False


def _origin_from_attrs(attrs: dict[int, bytes], asn_size: int) -> tuple[int | None, bool, bool]:
    """Return (origin, ambiguous, path_present)."""
    if 2 not in attrs:
        return None, False, False
    segs = parse_as_path(attrs[2], asn_size)
    origin, ambiguous = origin_from_path(segs)
    if asn_size == 2 and origin == AS_TRANS and 17 in attrs:
        o4, amb4 = origin_from_path(parse_as_path(attrs[17], 4))
        if o4 is not None or amb4:
            origin, ambiguous = o4, amb4
    return origin, ambiguous, True


def _peer_index_table(body: bytes) -> list[int]:
    off = 4
    vlen = struct.unpack("!H", body[off:off + 2])[0]
    off += 2 + vlen
    count = struct.unpack("!H", body[off:off + 2])[0]
    off += 2
    peers: list[int] = []
    for _ in range(count):
        ptype = body[off]
        off += 1 + 4
        off += 16 if ptype & 0x01 else 4
        size = 4 if ptype & 0x02 else 2
        peers.append(int.from_bytes(body[off:off + size], "big"))
        off += size
    return peers


def _rib(body: bytes, version: int, peers: list[int]) -> list[tuple[str, int | None, bool]]:
    out = []
    off = 4
    plen = body[off]
    off += 1
    net, off = _prefix(body, off, plen, version)
    count = struct.unpack("!H", body[off:off + 2])[0]
    off += 2
    for _ in range(count):
        peer_index = struct.unpack("!H", body[off:off + 2])[0]
        off += 6  # peer index (2) + originated time (4)
        alen = struct.unpack("!H", body[off:off + 2])[0]
        off += 2
        attrs = parse_attributes(body[off:off + alen])
        off += alen
        origin, ambiguous, present = _origin_from_attrs(attrs, 4)
        if present and origin is None and not ambiguous and peer_index < len(peers):
            origin = peers[peer_index]
        if not present:
            continue
        out.append((str(net), origin, ambiguous))
    return out


def _table_dump(body: bytes, version: int) -> list[tuple[str, int | None, bool]]:
    iplen = 4 if version == 4 else 16
    off = 4  # view + sequence
    raw = body[off:off + iplen]
    off += iplen
    plen = body[off]
    off += 2 + 4  # prefix length, status, originated time
    off += iplen  # peer IP
    peer_as = struct.unpack("!H", body[off:off + 2])[0]
    off += 2
    alen = struct.unpack("!H", body[off:off + 2])[0]
    off += 2
    net = ipaddress.ip_network((ipaddress.ip_address(raw), plen), strict=False)
    attrs = parse_attributes(body[off:off + alen])
    origin, ambiguous, present = _origin_from_attrs(attrs, 2)
    if present and origin is None and not ambiguous:
        origin = peer_as
    if not present:
        return []
    return [(str(net), origin, ambiguous)]


def _bgp4mp(sub: int, body: bytes) -> list[tuple[str, int | None, bool]]:
    as4 = sub in (BGP4MP_MESSAGE_AS4, BGP4MP_MESSAGE_AS4_LOCAL)
    if sub not in (BGP4MP_MESSAGE, BGP4MP_MESSAGE_AS4, BGP4MP_MESSAGE_LOCAL, BGP4MP_MESSAGE_AS4_LOCAL):
        return []
    off = 8 if as4 else 4
    off += 2
    if off + 2 > len(body):
        return []
    afi = struct.unpack("!H", body[off:off + 2])[0]
    off += 2
    iplen = 4 if afi == 1 else 16
    off += 2 * iplen
    msg = body[off:]
    if len(msg) < 19 or msg[18] != 2:
        return []
    mlen = struct.unpack("!H", msg[16:18])[0]
    msg = msg[:mlen]
    p = 19
    wlen = struct.unpack("!H", msg[p:p + 2])[0]
    p += 2 + wlen
    alen = struct.unpack("!H", msg[p:p + 2])[0]
    p += 2
    attrs = parse_attributes(msg[p:p + alen])
    p += alen
    nlri = msg[p:]
    origin, ambiguous, present = _origin_from_attrs(attrs, 4 if as4 else 2)
    if not present:
        return []
    out = []
    if afi not in (1, 2):
        return []
    q = 0
    while q < len(nlri):
        plen = nlri[q]
        q += 1
        net, q = _prefix(nlri, q, plen, 4 if afi == 1 else 6)
        out.append((str(net), origin, ambiguous))
    return out


def extract_announcements(data: bytes) -> list[tuple[str, int | None, bool]]:
    """Return [(prefix, origin or None, ambiguous)] from an MRT file (plain or gzip)."""
    data = decompress(data)
    peers: list[int] = []
    out: list[tuple[str, int | None, bool]] = []
    for typ, sub, body in records(data):
        try:
            if typ == TABLE_DUMP_V2 and sub == TD_V2_PEER_INDEX:
                peers = _peer_index_table(body)
            elif typ == TABLE_DUMP_V2 and sub in (TD_V2_RIB_V4, TD_V2_RIB_V6):
                out += _rib(body, 4 if sub == TD_V2_RIB_V4 else 6, peers)
            elif typ == TABLE_DUMP and sub in (1, 2):
                out += _table_dump(body, 4 if sub == 1 else 6)
            elif typ in (BGP4MP, BGP4MP_ET):
                out += _bgp4mp(sub, body)
        except (IndexError, struct.error) as exc:
            raise MrtError("malformed MRT record: " + type(exc).__name__)
    return out
