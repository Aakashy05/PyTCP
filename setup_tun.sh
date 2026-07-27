#!/usr/bin/env bash
# Create and configure the TUN interface pytcp answers on.
# The host owns 10.0.0.1/24; pytcp responds as 10.0.0.2 on the same subnet.
set -e

IFACE="${1:-tun0}"

sudo ip tuntap add dev "$IFACE" mode tun user "$USER"
sudo ip addr add 10.0.0.1/24 dev "$IFACE"
sudo ip link set up dev "$IFACE"

echo "Interface '$IFACE' is up. Host = 10.0.0.1, pytcp = 10.0.0.2"
echo "Now run:  sudo python3 main.py --iface $IFACE"
echo "Tear down later with:  sudo ip link delete $IFACE"
