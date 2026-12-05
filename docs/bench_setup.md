# Bench setup

```
Ubuntu desktop ──USB── CANable-type USB-CAN adapter (candleLight firmware, SocketCAN can0)
                              │ CANH / CANL (120 ohm ON)
                         SN65HVD230 3.3 V transceiver board (120 ohm on board)
                              │ CTX / CRX / 3V3 / GND
                         BeagleBone Black DCAN1 (can1)  ──USB-serial── Ubuntu (PuTTY, 115200)
                              │ eth0 ── Ethernet ── Ubuntu eno1 (192.168.100.x, NAT to Wi-Fi)
```

## Wiring (BBB powered off)

| SN65HVD230 | BeagleBone Black |
|---|---|
| 3V3 / VCC | P9.3 (3.3 V) |
| GND | P9.1 (GND) |
| CTX (D) | P9.26 (DCAN1 TX) |
| CRX (R) | P9.24 (DCAN1 RX) |

- Use a **3.3 V** transceiver. A 5 V part (e.g. TJA1050) drives RX at 5 V and can damage the AM335x.
- CANH to CANH, CANL to CANL between the transceiver and the USB-CAN adapter. Turn the adapter's 120 ohm
  switch on; most SN65HVD230 boards already carry 120 ohm. With power off, CANH-CANL should read ~60 ohm.
- Ground: the USB-serial cable already ties BBB ground to the Ubuntu PC; without it, wire adapter GND to BBB P9.2.
- If no frames arrive, swap CTX/CRX first (board labelling varies).

## Which interface is DCAN1

On the 4.4 kernel both controllers appear. Check with
`ls -l /sys/class/net/can0/device /sys/class/net/can1/device`: the one pointing at `481d0000.can` is DCAN1
(P9.24/P9.26). On our board that was **can1**.

## Networking and packages

- `bench/ubuntu_share.sh` (Ubuntu, `sudo`): gives `eno1` 192.168.100.1/24, enables NAT to Wi-Fi (`wlp5s0`),
  brings `can0` up at 500 kbit/s with `txqueuelen 1000`. Edit `LAN`/`WAN` for your interface names.
- `bench/bbb_net.sh` (BBB, root): 192.168.100.2/24, default route via Ubuntu, DNS, clock (the BBB has no RTC).
- `bench/bbb_setup_once.sh` (BBB, once): points apt at the Debian 8 archive and installs `can-utils` and `python3-numpy`.
- `bench/bbb_can_up.sh` (BBB, each boot): pinmux P9.24/P9.26 to CAN, `can1` at 500 kbit/s, `txqueuelen 1000`.

Gotchas we hit: the old image's connman replaces static addresses (use `ip route replace`), `/etc/resolv.conf`
is a symlink connman rewrites (replace it with a plain file), the eMMC was full (`tune2fs -m 1`, `apt-get clean`),
and the stored SSH host key changes when you reflash (`ssh-keygen -R 192.168.100.2`).

## Sanity checks

```
# BBB                       # Ubuntu
candump -td can1            cansend can0 123#DEADBEEF
cansend can1 321#CAFEBABE   candump -td can0
```
Capacity test (results in `results/01_bench_capacity.md`):
```
# BBB: candump can1 > /dev/null &  ; ip -s link show can1   (before and after)
# Ubuntu:
cangen can0 -g 1 -n 10000
cangen can0 -g 0.3 -n 10000
timeout 10 cangen can0 -g 0 -i
```
