"""Tiny applications that sit on top of TCP.

An app is a callable ``(data: bytes, conn) -> (response: bytes, close: bool)``.
Return ``close=True`` to make the stack send a FIN after the response.
"""


def echo_app(data: bytes, conn) -> tuple[bytes, bool]:
    """Send back exactly what was received. Try: ``nc 10.0.0.2 7``."""
    return data, False


def http_app(data: bytes, conn) -> tuple[bytes, bool]:
    """Answer any request with a fixed HTTP 200. Try: ``curl http://10.0.0.2``."""
    body = b"Hello from a TCP/IP stack written in Python!\n"
    response = (
        b"HTTP/1.1 200 OK\r\n"
        b"Content-Type: text/plain\r\n"
        b"Content-Length: " + str(len(body)).encode() + b"\r\n"
        b"Connection: close\r\n"
        b"\r\n" + body
    )
    return response, True
