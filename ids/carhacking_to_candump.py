#!/usr/bin/env python3
"""Convert HCRL Car-Hacking captures to candump log format for canplayer.

Handles both formats shipped with the dataset:
  * attack CSVs (DoS_dataset.csv, Fuzzy_dataset.csv, gear_dataset.csv, RPM_dataset.csv):
      1478198376.389427,0316,8,05,21,68,09,21,21,00,6f,R
    last field is the label: R = regular, T = injected
  * normal_run_data.txt:
      Timestamp: 1479121434.850202        ID: 0350    000    DLC: 8    05 28 84 66 6d 00 00 a2

Output (one line per frame, readable by `canplayer` and by ids_baseline.py):
  (1479121434.850202) can0 350#052884666D0000A2

Optional --labels FILE writes one label per output line (0 = benign, 1 = attack),
so offline evaluation can line up alerts with ground truth.

Replay on Ubuntu:
  canplayer -I out.log can0=can0          # real-time, original timing
  canplayer -I out.log -g 1 can0=can0     # ignore timestamps, 1 ms gap
"""
import argparse
import binascii
import re
import sys

TXT_RE = re.compile(
    r"Timestamp:\s*([\d.]+)\s+ID:\s*([0-9a-fA-F]+)\s+\S+\s+DLC:\s*(\d+)\s*(.*)$"
)


def parse_line(line):
    """Return (ts, can_id, data_bytes, label) or None for lines to skip."""
    line = line.strip()
    if not line:
        return None
    if line.startswith("Timestamp:"):
        m = TXT_RE.match(line)
        if not m:
            return None
        ts, cid, dlc, rest = m.groups()
        data = rest.split()[: int(dlc)]
        return float(ts), int(cid, 16), bytes(int(b, 16) for b in data), 0
    parts = [p.strip() for p in line.split(",")]
    if len(parts) < 4:
        return None
    try:
        ts = float(parts[0])
        cid = int(parts[1], 16)
        dlc = int(parts[2])
    except ValueError:
        return None  # header or malformed row
    data = parts[3 : 3 + dlc]
    flag = parts[3 + dlc] if len(parts) > 3 + dlc else "R"
    label = 1 if flag.upper() == "T" else 0
    return ts, cid, bytes(int(b, 16) for b in data), label


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("input", help="Car-Hacking .csv or normal_run_data.txt")
    ap.add_argument("output", help="candump-format log to write")
    ap.add_argument("--iface", default="can0", help="interface name written into the log (default can0)")
    ap.add_argument("--labels", help="also write per-frame labels (0/1) to this file")
    ap.add_argument("--limit", type=int, default=0, help="stop after N frames (0 = all)")
    args = ap.parse_args()

    n = n_attack = skipped = 0
    lab = open(args.labels, "w") if args.labels else None
    with open(args.input, errors="replace") as fin, open(args.output, "w") as fout:
        for line in fin:
            rec = parse_line(line)
            if rec is None:
                skipped += 1
                continue
            ts, cid, data, label = rec
            id_str = "{:08X}".format(cid) if cid > 0x7FF else "{:03X}".format(cid)
            fout.write("({:.6f}) {} {}#{}\n".format(ts, args.iface, id_str, binascii.hexlify(data).decode().upper()))
            if lab:
                lab.write("{}\n".format(label))
            n += 1
            n_attack += label
            if args.limit and n >= args.limit:
                break
    if lab:
        lab.close()
    print("wrote {} frames ({} attack, {} benign), skipped {} lines".format(n, n_attack, n - n_attack, skipped), file=sys.stderr)


if __name__ == "__main__":
    main()
