# Bench capacity test (2026-12-05)

Setup: Ubuntu 24.04 desktop + CANable-type USB-CAN (candleLight, SocketCAN can0)  <->  SN65HVD230  <->  BeagleBone Black DCAN1 (can1, P9.24/P9.26), Debian 8, kernel 4.4.9-ti-r25.
Bus: classic CAN, 500 kbit/s, sample point 0.875, 120 ohm at both ends. Receiver: `candump can1 > /dev/null`.
Traffic: `cangen` random IDs/DLC/payload.

| Test | Sent | BBB RX | Rate | RX errors / dropped / overrun |
|---|---|---|---|---|
| `cangen -g 1 -n 10000` | 10,000 | 10,000 | ~1,000 fps | 0 / 0 / 0 |
| `cangen -g 0.3 -n 10000` | 10,000 | 10,000 | ~3,300 fps | 0 / 0 / 0 |
| `timeout 10 cangen -g 0 -i` (saturated bus) | bus-limited | 52,346 in 10 s | **~5,235 fps** | 0 / 0 / 0 |

Saturated test: 300,501 payload bytes received (avg 5.7 data bytes per frame), i.e. the bus at ~100% load.
Conclusion: the BBB's CAN controller and kernel stack receive a fully loaded 500 kbit/s bus with no loss, so any drops in later detector runs are due to the detector, not the platform.
Paper use: worst-case input rate for the per-frame latency budget = ~5,200 frames/s, i.e. ~190 us per frame.
