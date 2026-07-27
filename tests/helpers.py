"""Test helpers: act as a remote client by crafting and parsing packets."""

from pytcp import ipv4, tcp

CLIENT_IP = "10.0.0.1"
SERVER_IP = "10.0.0.2"


def client_tcp(seg: tcp.TCPSegment, src=CLIENT_IP, dst=SERVER_IP) -> bytes:
    """Wrap a TCP segment (from the client's perspective) in an IP packet."""
    return ipv4.build(src, dst, ipv4.PROTO_TCP, tcp.build(seg, src, dst))


def parse_reply(raw: bytes):
    """Parse a raw IP packet from the server into (IPv4Packet, TCPSegment)."""
    ip = ipv4.parse(raw)
    return ip, tcp.parse(ip.payload)


def icmp_echo_request(ident=1, seq=1, data=b"ping-data", src=CLIENT_IP, dst=SERVER_IP) -> bytes:
    import struct

    from pytcp.utils import checksum

    rest = (ident << 16) | seq
    header = struct.pack("!BBHI", 8, 0, 0, rest)  # type 8 = echo request
    csum = checksum(header + data)
    msg = struct.pack("!BBHI", 8, 0, csum, rest) + data
    return ipv4.build(src, dst, ipv4.PROTO_ICMP, msg)
