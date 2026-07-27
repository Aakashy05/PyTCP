"""Entry point: read packets off a TUN device and let the stack answer them.

    sudo ./setup_tun.sh           # create + configure tun0 (once)
    sudo python3 main.py          # run the stack as 10.0.0.2

Then, from another terminal:
    ping 10.0.0.2                 # ICMP echo
    nc 10.0.0.2 7                 # TCP echo (type and see it mirrored back)
    curl http://10.0.0.2          # TCP + a minimal HTTP response
"""

import argparse

from pytcp.apps import echo_app, http_app
from pytcp.stack import Stack
from pytcp.tun import Tun


def main() -> None:
    parser = argparse.ArgumentParser(description="Userspace TCP/IP stack over TUN")
    parser.add_argument("--iface", default="tun0", help="TUN interface name")
    parser.add_argument("--ip", default="10.0.0.2", help="IP address this stack answers as")
    args = parser.parse_args()

    stack = Stack(args.ip, apps={7: echo_app, 80: http_app})
    tun = Tun(args.iface)

    print(f"pytcp up as {args.ip} on {args.iface}  (echo: port 7, http: port 80)")
    print("try:  ping", args.ip, " |  nc", args.ip, "7  |  curl http://" + args.ip)

    try:
        while True:
            packet = tun.read()
            for reply in stack.handle_packet(packet):
                tun.write(reply)
    except KeyboardInterrupt:
        print("\nshutting down")
    finally:
        tun.close()


if __name__ == "__main__":
    main()
