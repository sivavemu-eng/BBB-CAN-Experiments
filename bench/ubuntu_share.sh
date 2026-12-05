#!/bin/bash
# Run on Ubuntu after each reboot: share Wi-Fi internet with the BBB on eno1.
# Usage: sudo bash ubuntu_share.sh
set -e
LAN=eno1        # cable to BBB
WAN=wlp5s0      # Wi-Fi with internet
ip addr show $LAN | grep -q "192.168.100.1/24" || ip addr add 192.168.100.1/24 dev $LAN
ip link set $LAN up
sysctl -w net.ipv4.ip_forward=1
iptables -t nat -C POSTROUTING -o $WAN -j MASQUERADE 2>/dev/null || iptables -t nat -A POSTROUTING -o $WAN -j MASQUERADE
iptables -C FORWARD -i $LAN -o $WAN -j ACCEPT 2>/dev/null || iptables -A FORWARD -i $LAN -o $WAN -j ACCEPT
iptables -C FORWARD -i $WAN -o $LAN -m state --state RELATED,ESTABLISHED -j ACCEPT 2>/dev/null || \
  iptables -A FORWARD -i $WAN -o $LAN -m state --state RELATED,ESTABLISHED -j ACCEPT
echo "archive.debian.org resolves to: $(getent hosts archive.debian.org | awk '{print $1}' | head -1)"
echo "Ubuntu side ready."

# CAN adapter: 500 kbit/s with a deep TX queue so cangen/canplayer bursts don't hit ENOBUFS
if ip link show can0 >/dev/null 2>&1; then
  ip link set can0 down
  ip link set can0 type can bitrate 500000
  ip link set can0 txqueuelen 1000
  ip link set can0 up
  echo "can0 up at 500 kbit/s, txqueuelen 1000"
fi
