#!/bin/bash
# Run on the BBB after each reboot: DCAN1 (P9.24 RX / P9.26 TX) = can1 at 500 kbit/s.
config-pin p9.24 can; config-pin p9.26 can
ip link set can0 down 2>/dev/null
ip link set can1 down 2>/dev/null
ip link set can1 type can bitrate 500000 restart-ms 100
ip link set can1 txqueuelen 1000
ip link set can1 up
ip -details link show can1 | head -4
