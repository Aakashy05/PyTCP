"""IPv4 header parsing and building (RFC 791). 20-byte header, no options."""

import socket
import struct
from dataclasses import dataclass

from .utils import checksum

PROTO_ICMP = 1
PROTO_TCP = 6

_HEADER = struct.Struct("!BBHHHBBH4s4s")  # fixed 20-byte header


@dataclass
class IPv4Packet:
    src: str
    dst: str
    proto: int
    payload: bytes
    ttl: int = 64


def parse(raw: bytes) -> IPv4Packet | None:
    """Parse a raw IPv4 packet. Returns None for anything we deliberately skip
    (non-IPv4 or fragmented), so the caller can just drop it."""
    if len(raw) < 20:
        return None

    (ver_ihl, _tos, total_len, _ident, flags_frag, ttl, proto, _csum,
     src, dst) = _HEADER.unpack(raw[:20])

    if (ver_ihl >> 4) != 4:
        return None  # not IPv4 (e.g. the IPv6 traffic Linux also sends to tun0)

    # Fragmentation is out of scope: drop packets with MF set or a non-zero offset.
    if flags_frag & 0x2000 or (flags_frag & 0x1FFF) != 0:
        return None

    ihl = (ver_ihl & 0x0F) * 4
    total_len = min(total_len, len(raw))
    payload = raw[ihl:total_len]

    return IPv4Packet(
        src=socket.inet_ntoa(src),
        dst=socket.inet_ntoa(dst),
        proto=proto,
        payload=payload,
        ttl=ttl,
    )


def build(src: str, dst: str, proto: int, payload: bytes, ttl: int = 64,
          ident: int = 0) -> bytes:
    """Serialize a 20-byte-header IPv4 packet with a correct header checksum."""
    total_len = 20 + len(payload)
    ver_ihl = (4 << 4) | 5  # version 4, header length 5 words (20 bytes)

    header = _HEADER.pack(
        ver_ihl, 0, total_len, ident, 0x4000,  # 0x4000 = Don't Fragment
        ttl, proto, 0,
        socket.inet_aton(src), socket.inet_aton(dst),
    )
    csum = checksum(header)
    header = header[:10] + struct.pack("!H", csum) + header[12:]
    return header + payload
