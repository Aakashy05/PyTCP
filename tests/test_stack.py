"""Integration tests: drive the whole stack with crafted packets (no TUN needed).

These act as a remote client and assert the stack answers correctly — a real
`ping`, TCP handshake, echo, teardown, and HTTP response, exercised purely
through `Stack.handle_packet`.
"""

from helpers import client_tcp, icmp_echo_request, parse_reply, SERVER_IP

from pytcp import ipv4
from pytcp.apps import echo_app, http_app
from pytcp.stack import Stack
from pytcp.tcp import ACK, FIN, PSH, SYN, TCPSegment


def test_ping_reply():
    stack = Stack(SERVER_IP, apps={})
    replies = stack.handle_packet(icmp_echo_request(data=b"hello-ping"))

    assert len(replies) == 1
    ip = ipv4.parse(replies[0])
    assert ip.proto == ipv4.PROTO_ICMP
    assert ip.src == SERVER_IP and ip.dst == "10.0.0.1"
    assert ip.payload[0] == 0            # ICMP type 0 = echo reply
    assert ip.payload[8:] == b"hello-ping"


def _handshake(stack, port, client_isn=1000, client_port=40000):
    syn = TCPSegment(client_port, port, seq=client_isn, ack=0, flags=SYN)
    replies = stack.handle_packet(client_tcp(syn))
    assert len(replies) == 1

    _, synack = parse_reply(replies[0])
    assert synack.flags & SYN and synack.flags & ACK
    assert synack.ack == client_isn + 1
    server_isn = synack.seq

    ack = TCPSegment(client_port, port, seq=client_isn + 1, ack=server_isn + 1, flags=ACK)
    assert stack.handle_packet(client_tcp(ack)) == []  # nothing to send on a bare ACK
    return server_isn, client_isn, client_port


def test_tcp_echo_and_teardown():
    stack = Stack(SERVER_IP, apps={7: echo_app})
    server_isn, client_isn, cport = _handshake(stack, 7)

    # Client sends "hello"; the echo app mirrors it back.
    payload = b"hello"
    data = TCPSegment(cport, 7, seq=client_isn + 1, ack=server_isn + 1,
                      flags=ACK | PSH, payload=payload)
    replies = stack.handle_packet(client_tcp(data))
    assert len(replies) == 1
    _, seg = parse_reply(replies[0])
    assert seg.payload == b"hello"
    assert seg.seq == server_isn + 1
    assert seg.ack == client_isn + 1 + len(payload)

    # Client closes; the stack acks the FIN and sends its own FIN.
    fin = TCPSegment(cport, 7, seq=client_isn + 1 + len(payload),
                     ack=server_isn + 1, flags=ACK | FIN)
    replies = stack.handle_packet(client_tcp(fin))
    assert any(parse_reply(r)[1].flags & FIN for r in replies)

    # Final ACK from the client closes the connection and frees the state.
    last = TCPSegment(cport, 7, seq=client_isn + 2 + len(payload),
                      ack=server_isn + 2, flags=ACK)
    assert stack.handle_packet(client_tcp(last)) == []
    assert stack.connections == {}


def test_http_response():
    stack = Stack(SERVER_IP, apps={80: http_app})
    server_isn, client_isn, cport = _handshake(stack, 80)

    request = b"GET / HTTP/1.1\r\nHost: 10.0.0.2\r\n\r\n"
    data = TCPSegment(cport, 80, seq=client_isn + 1, ack=server_isn + 1,
                      flags=ACK | PSH, payload=request)
    replies = stack.handle_packet(client_tcp(data))

    segments = [parse_reply(r)[1] for r in replies]
    assert any(b"200 OK" in s.payload for s in segments)   # HTTP response sent
    assert any(s.flags & FIN for s in segments)            # connection closed after
