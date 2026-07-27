"""Low-level helpers shared by every layer: the Internet checksum and a hexdump."""


def checksum(data: bytes) -> int:
    """16-bit one's-complement sum used by IP, ICMP and TCP (RFC 1071).

    Pad to an even length, sum 16-bit words, fold the carry bits back in,
    then invert.
    """
    if len(data) % 2:
        data += b"\x00"
    total = 0
    for i in range(0, len(data), 2):
        total += (data[i] << 8) + data[i + 1]
    total = (total >> 16) + (total & 0xFFFF)
    total += total >> 16
    return (~total) & 0xFFFF


def hexdump(data: bytes) -> str:
    """Human-readable hex + ASCII view, handy when eyeballing raw packets."""
    lines = []
    for off in range(0, len(data), 16):
        chunk = data[off : off + 16]
        hex_part = " ".join(f"{b:02x}" for b in chunk)
        ascii_part = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        lines.append(f"{off:04x}  {hex_part:<47}  {ascii_part}")
    return "\n".join(lines)
