"""Thin wrapper around a Linux TUN device.

A TUN interface hands us raw IPv4 packets (layer 3) and sends back whatever we
write. IFF_NO_PI strips the 4-byte packet-info prefix so reads/writes are pure
IP packets. Requires Linux and CAP_NET_ADMIN (run with sudo).
"""

import fcntl
import os
import struct

TUNSETIFF = 0x400454CA
IFF_TUN = 0x0001
IFF_NO_PI = 0x1000


class Tun:
    def __init__(self, name: str = "tun0"):
        self.fd = os.open("/dev/net/tun", os.O_RDWR)
        ifr = struct.pack("16sH", name.encode(), IFF_TUN | IFF_NO_PI)
        fcntl.ioctl(self.fd, TUNSETIFF, ifr)
        self.name = name

    def read(self, n: int = 65535) -> bytes:
        return os.read(self.fd, n)

    def write(self, data: bytes) -> int:
        return os.write(self.fd, data)

    def close(self) -> None:
        os.close(self.fd)
