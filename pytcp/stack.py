"""The stack core: turn one inbound IP packet into zero or more replies.

`handle_packet` is deliberately pure — bytes in, list-of-bytes out — so the
whole protocol path can be tested without a real network interface. The TUN
loop in main.py is just a thin shell that reads packets, calls this, and writes
whatever comes back.
"""

from . import icmp, ipv4, tcp
from .connection import TCPConnection, CLOSED
from .tcp import SYN


class Stack:
    def __init__(self, ip: str, apps: dict):
        self.ip = ip
        self.apps = apps  # {port: app_callable}
        self.connections = {}  # (remote_ip, remote_port, local_port) -> TCPConnection

    def handle_packet(self, raw: bytes) -> list[bytes]:
        ip = ipv4.parse(raw)
        if ip is None or ip.dst != self.ip:
            return []

        if ip.proto == ipv4.PROTO_ICMP:
            reply = icmp.handle(ip)
            return [reply] if reply else []

        if ip.proto == ipv4.PROTO_TCP:
            seg = tcp.parse(ip.payload)
            if seg is None:
                return []
            return self._handle_tcp(ip, seg)

        return []

    def _handle_tcp(self, ip: ipv4.IPv4Packet, seg: tcp.TCPSegment) -> list[bytes]:
        key = (ip.src, seg.src_port, seg.dst_port)
        conn = self.connections.get(key)

        if conn is None:
            # Only open a connection for a SYN aimed at a port we serve.
            if (seg.flags & SYN) and seg.dst_port in self.apps:
                conn = TCPConnection(
                    self.ip, seg.dst_port, ip.src, seg.src_port,
                    self.apps[seg.dst_port],
                )
                self.connections[key] = conn
            else:
                return []

        out_segments = conn.on_segment(seg)
        replies = [
            ipv4.build(self.ip, ip.src, ipv4.PROTO_TCP, tcp.build(s, self.ip, ip.src))
            for s in out_segments
        ]

        if conn.state == CLOSED:
            self.connections.pop(key, None)

        return replies
