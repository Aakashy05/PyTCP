"""A single TCP connection modeled as a state machine.

This implements a passive open (server side): LISTEN -> SYN_RECEIVED ->
ESTABLISHED -> (data) -> LAST_ACK -> CLOSED. Each incoming segment is fed to
`on_segment`, which returns the list of segments to send in reply. Keeping this
pure (no sockets, no I/O) is what makes the whole stack unit-testable.

Scope notes: no retransmission timers, no sliding window / flow control, and
in-order data only. These are documented as future work in the README.
"""

import random

from .tcp import TCPSegment, FIN, SYN, RST, PSH, ACK

# Connection states.
LISTEN = "LISTEN"
SYN_RECEIVED = "SYN_RECEIVED"
ESTABLISHED = "ESTABLISHED"
LAST_ACK = "LAST_ACK"
CLOSED = "CLOSED"


class TCPConnection:
    def __init__(self, local_ip, local_port, remote_ip, remote_port, app, iss=None):
        self.local_ip = local_ip
        self.local_port = local_port
        self.remote_ip = remote_ip
        self.remote_port = remote_port
        self.app = app  # callable(data: bytes, conn) -> (response: bytes, close: bool)

        self.state = LISTEN
        self.iss = iss if iss is not None else random.randint(0, 0xFFFFFFFF)  # our initial seq
        self.irs = 0            # peer's initial seq
        self.snd_nxt = 0        # next seq we'll send
        self.rcv_nxt = 0        # next seq we expect from the peer

    def _segment(self, flags, payload=b""):
        return TCPSegment(
            src_port=self.local_port,
            dst_port=self.remote_port,
            seq=self.snd_nxt,
            ack=self.rcv_nxt,
            flags=flags,
            payload=payload,
        )

    def on_segment(self, seg):
        """Advance the state machine and return segments to send back."""
        if seg.flags & RST:
            self.state = CLOSED
            return []

        if self.state == LISTEN:
            return self._on_listen(seg)
        if self.state == SYN_RECEIVED:
            return self._on_syn_received(seg)
        if self.state == ESTABLISHED:
            return self._on_established(seg)
        if self.state == LAST_ACK:
            if seg.flags & ACK:
                self.state = CLOSED
            return []
        return []

    def _on_listen(self, seg):
        if not (seg.flags & SYN):
            return []
        # Three-way handshake, step 1 received. Reply with SYN+ACK.
        self.irs = seg.seq
        self.rcv_nxt = seg.seq + 1
        self.snd_nxt = self.iss
        out = self._segment(SYN | ACK)   # seq = iss, ack = rcv_nxt
        self.snd_nxt += 1                # the SYN consumes one sequence number
        self.state = SYN_RECEIVED
        return [out]

    def _on_syn_received(self, seg):
        if not (seg.flags & ACK):
            return []
        # Handshake complete. Any piggybacked data is handled immediately.
        self.state = ESTABLISHED
        return self._on_established(seg)

    def _on_established(self, seg):
        out = []
        data = seg.payload

        if data and seg.seq == self.rcv_nxt:
            self.rcv_nxt += len(data)
            response, close = self.app(data, self)
            if response:
                out.append(self._segment(ACK | PSH, response))
                self.snd_nxt += len(response)
            else:
                out.append(self._segment(ACK))  # acknowledge the data
            if close:
                out.append(self._segment(FIN | ACK))
                self.snd_nxt += 1
                self.state = LAST_ACK
        elif data:
            # Out-of-order or retransmitted: re-acknowledge what we have.
            out.append(self._segment(ACK))

        # Peer wants to close.
        if seg.flags & FIN and self.state == ESTABLISHED:
            self.rcv_nxt += 1               # FIN consumes one sequence number
            out.append(self._segment(ACK))
            out.append(self._segment(FIN | ACK))
            self.snd_nxt += 1
            self.state = LAST_ACK

        return out
