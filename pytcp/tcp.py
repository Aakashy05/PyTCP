"""TCP segment parsing and building (RFC 793).

We handle a 20-byte header (options are skipped on parse and never emitted) and
compute the checksum over the IPv4 pseudo-header, which is what makes a TCP
segment valid to the kernel on the other end.
"""

import socket
import struct
from dataclasses import dataclass

from .utils import checksum

# Control flags.
FIN = 0x01
SYN = 0x02
RST = 0x04
PSH = 0x08
ACK = 0x10
URG = 0x20

_HEADER = struct.Struct("!HHIIHHHH")  # 20-byte fixed header


@dataclass
class TCPSegment:
    src_port: int
    dst_port: int
    seq: int
    ack: int
    flags: int
    window: int = 65535
    payload: bytes = b""


def parse(data: bytes) -> TCPSegment | None:
    if len(data) < 20:
        return None

    (src_port, dst_port, seq, ack, off_flags, window,
     _csum, _urg) = _HEADER.unpack(data[:20])

    data_offset = (off_flags >> 12) * 4
    flags = off_flags & 0x3F  # FIN, SYN, RST, PSH, ACK, URG
    payload = data[data_offset:]

    return TCPSegment(src_port, dst_port, seq, ack, flags, window, payload)


def build(seg: TCPSegment, src: str, dst: str) -> bytes:
    """Serialize a segment, computing the checksum over the IPv4 pseudo-header."""
    off_flags = (5 << 12) | (seg.flags & 0x1FF)  # data offset = 5 words, no options
    header = _HEADER.pack(
        seg.src_port, seg.dst_port, seg.seq, seg.ack,
        off_flags, seg.window, 0, 0,
    )
    body = header + seg.payload

    pseudo = struct.pack(
        "!4s4sBBH",
        socket.inet_aton(src), socket.inet_aton(dst),
        0, 6, len(body),  # zero byte, protocol 6 (TCP), TCP length
    )
    csum = checksum(pseudo + body)

    header = _HEADER.pack(
        seg.src_port, seg.dst_port, seg.seq, seg.ack,
        off_flags, seg.window, csum, 0,
    )
    return header + seg.payload
