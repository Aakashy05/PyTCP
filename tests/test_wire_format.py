"""Unit tests for the checksum and the IPv4 / ICMP / TCP wire formats."""

import struct

from pytcp import ipv4, tcp
from pytcp.tcp import ACK, PSH, SYN
from pytcp.utils import checksum


def test_checksum_of_zeros_is_all_ones():
    assert checksum(b"\x00\x00") == 0xFFFF


def test_checksum_makes_header_verify_to_zero():
    # Zero the checksum field, compute it, insert it back: the header must then
    # checksum to 0. This is the invariant every receiver relies on.
    header = bytearray.fromhex("4500003c1c46400040060000c0a80001c0a800c7")
    csum = checksum(bytes(header))
    header[10:12] = csum.to_bytes(2, "big")
    assert checksum(bytes(header)) == 0


def test_ipv4_roundtrip():
    raw = ipv4.build("10.0.0.2", "10.0.0.1", ipv4.PROTO_TCP, b"payload")
    pkt = ipv4.parse(raw)
    assert pkt is not None
    assert pkt.src == "10.0.0.2"
    assert pkt.dst == "10.0.0.1"
    assert pkt.proto == ipv4.PROTO_TCP
    assert pkt.payload == b"payload"


def test_ipv4_header_checksum_is_valid():
    raw = ipv4.build("1.2.3.4", "5.6.7.8", ipv4.PROTO_ICMP, b"")
    # Summing a valid header (including its checksum field) yields zero.
    assert checksum(raw[:20]) == 0


def test_ipv4_rejects_non_ipv4():
    raw = ipv4.build("10.0.0.2", "10.0.0.1", 6, b"x")
    broken = bytes([0x60]) + raw[1:]  # set version nibble to 6
    assert ipv4.parse(broken) is None


def test_tcp_roundtrip():
    seg = tcp.TCPSegment(
        src_port=1234, dst_port=80, seq=1000, ack=2000,
        flags=SYN | ACK | PSH, window=65535, payload=b"hello",
    )
    raw = tcp.build(seg, "10.0.0.2", "10.0.0.1")
    parsed = tcp.parse(raw)
    assert parsed.src_port == 1234
    assert parsed.dst_port == 80
    assert parsed.seq == 1000
    assert parsed.ack == 2000
    assert parsed.flags == (SYN | ACK | PSH)
    assert parsed.payload == b"hello"


def test_tcp_checksum_is_valid():
    seg = tcp.TCPSegment(src_port=7, dst_port=5000, seq=1, ack=1, flags=ACK, payload=b"data")
    raw = tcp.build(seg, "10.0.0.2", "10.0.0.1")
    pseudo = struct.pack(
        "!4s4sBBH",
        __import__("socket").inet_aton("10.0.0.2"),
        __import__("socket").inet_aton("10.0.0.1"),
        0, 6, len(raw),
    )
    assert checksum(pseudo + raw) == 0
