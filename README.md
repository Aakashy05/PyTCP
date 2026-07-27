# PyTCP

A userspace **TCP/IP stack written from scratch in Python** — no networking
libraries, just raw bytes off a Linux TUN device. It implements the three core
protocols that carry almost all internet traffic (IP, ICMP, and TCP) well
enough that standard tools like `ping`, `nc`, and `curl` talk to it directly.

```
$ ping 10.0.0.2
64 bytes from 10.0.0.2: icmp_seq=1 ttl=64 time=0.4 ms

$ curl http://10.0.0.2
Hello from a TCP/IP stack written in Python!
```

## What it does

- **IPv4** — parses and builds packets with a correct header checksum; drops
  non-IPv4 and fragmented packets.
- **ICMP** — replies to echo requests, so `ping` works.
- **TCP** — the full connection lifecycle by hand:
  - three-way handshake (`SYN` → `SYN/ACK` → `ACK`)
  - in-order data transfer with acknowledgements
  - graceful teardown (`FIN` handshake)
  - checksums computed over the IPv4 pseudo-header
- **Apps on top of TCP** — an echo service (port 7) and a minimal HTTP server
  (port 80).

## How it's built

The heart of the project is a **pure function**:

```python
Stack.handle_packet(raw_ip_bytes) -> [raw_ip_bytes_to_send]
```

All protocol logic lives behind that signature with no I/O, so the entire stack
is unit-testable without root or a real interface. `main.py` is just a thin loop
that reads packets off a TUN device and writes back whatever the stack returns.

```
   ping / nc / curl
         │  (raw IP packets)
   ┌─────▼─────┐   read      ┌───────────────┐
   │   tun0    │ ──────────► │    main.py    │
   │ (TUN dev) │ ◄────────── │   (I/O loop)  │
   └───────────┘   write     └──────┬────────┘
                                     │ handle_packet(bytes) -> [bytes]
                              ┌──────▼────────┐
                              │     Stack     │  dispatch by protocol
                              ├───────────────┤
                              │ ipv4  icmp    │
                              │ tcp   TCPConnection (state machine)
                              │ apps: echo, http
                              └───────────────┘
```

## Project layout

```
pytcp/
  utils.py       # internet checksum + hexdump
  ipv4.py        # IPv4 parse / build
  icmp.py        # ICMP echo reply
  tcp.py         # TCP segment parse / build (pseudo-header checksum)
  connection.py  # TCP state machine (LISTEN → ... → CLOSED)
  stack.py       # protocol dispatch + connection table (the pure core)
  apps.py        # echo + HTTP applications
  tun.py         # Linux TUN device wrapper
main.py          # TUN read/write loop
tests/           # pytest: wire-format units + full-path integration
setup_tun.sh     # create + configure the tun0 interface
```

## Run it

Requires **Linux** (TUN + `CAP_NET_ADMIN`). Python 3.10+.

```bash
# 1. Create the virtual interface (host = 10.0.0.1, pytcp = 10.0.0.2)
sudo ./setup_tun.sh

# 2. Start the stack
sudo python3 main.py

# 3. In another terminal
ping 10.0.0.2               # ICMP echo
nc 10.0.0.2 7              # TCP echo — type a line, see it mirrored back
curl http://10.0.0.2       # TCP + a minimal HTTP response

# Tear down when done
sudo ip link delete tun0
```

## Tests

The protocol logic runs without any special privileges:

```bash
pip install -r requirements-dev.txt
python -m pytest -q
```

The integration tests act as a remote client — crafting a `SYN`, a data
segment, a `FIN` — and assert the stack produces the right replies, covering a
full connection from handshake to teardown plus a real HTTP exchange.

## Scope & future work

Deliberately in scope: IPv4, ICMP echo, and a working TCP subset (handshake,
in-order data, teardown) with correct checksums.

Not implemented (natural next steps): retransmission timers / RTO, a sliding
window and flow control, congestion control, IP fragmentation/reassembly, and
ARP (using TAP instead of TUN). These are where a production stack goes next.

## License

MIT — see [LICENSE](LICENSE).
