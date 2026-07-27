"""ICMP echo (RFC 792): reply to pings so `ping 10.0.0.2` works."""

import struct

from . import ipv4
from .utils import checksum

ECHO_REQUEST = 8
ECHO_REPLY = 0


def handle(ip: ipv4.IPv4Packet) -> bytes | None:
    """Given an IP packet carrying ICMP, return a reply IP packet (raw bytes),
    or None if it isn't an echo request."""
    msg = ip.payload
    if len(msg) < 8:
        return None

    icmp_type, _code, _csum, rest = struct.unpack("!BBHI", msg[:8])
    if icmp_type != ECHO_REQUEST:
        return None

    data = msg[8:]
    reply = _build_echo_reply(rest, data)
    # The reply's source is the address that was pinged (our stack's IP).
    return ipv4.build(src=ip.dst, dst=ip.src, proto=ipv4.PROTO_ICMP, payload=reply)


def _build_echo_reply(rest: int, data: bytes) -> bytes:
    # `rest` carries the identifier + sequence number; echo it back unchanged.
    header = struct.pack("!BBHI", ECHO_REPLY, 0, 0, rest)
    csum = checksum(header + data)
    header = struct.pack("!BBHI", ECHO_REPLY, 0, csum, rest)
    return header + data
