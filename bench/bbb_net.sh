#!/bin/bash
# Run on the BBB (as root) after each reboot: static IP, route via Ubuntu, DNS, clock.
# Usage: bash bbb_net.sh "2026-12-05 17:40:00"   (pass the current UTC time; the BBB has no battery clock)
ip addr show eth0 | grep -q "192.168.100.2/24" || ip addr add 192.168.100.2/24 dev eth0
ip link set eth0 up
ip route replace default via 192.168.100.1 dev eth0
rm -f /etc/resolv.conf
printf "nameserver 8.8.8.8\nnameserver 1.1.1.1\n" > /etc/resolv.conf
[ -n "$1" ] && date -u -s "$1"
ping -c 2 8.8.8.8 && ping -c 2 archive.debian.org && echo "BBB online."
