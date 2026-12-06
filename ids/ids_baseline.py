#!/usr/bin/env python3
"""Baseline A: per-ID timing and rate CAN intrusion detector (stdlib only).

Runs unchanged on the Ubuntu desktop and on the BeagleBone Black (Python 3, no pip installs).

Rules, learned from benign traffic only:
  unknown_id  - a CAN ID never seen in training
  too_fast    - gap since the previous frame with the same ID is below
                factor x (low percentile of that ID's benign gaps)
  flood       - frames in the last window exceed factor x the busiest benign window

Subcommands
  train   benign.log -o model.json
  eval    test.log --labels test.labels -m model.json      (offline: precision/recall/F1, FPR, alerts/hour, us/frame)
  live    -m model.json --iface can0                       (SocketCAN, prints alerts, reports us/frame on Ctrl-C)

Logs are candump format: "(ts) iface ID#DATA" (see carhacking_to_candump.py, or `candump -L`).
"""
import argparse
import json
import math
import socket
import struct
import sys
import time
from collections import defaultdict, deque

# Works on Python 3.4+ (the stock BeagleBone Debian 8 image ships 3.4).
if hasattr(time, "perf_counter_ns"):
    CLOCK_NS = time.perf_counter_ns
else:
    def CLOCK_NS():
        return int(time.perf_counter() * 1e9)


# ---------------------------------------------------------------- live SocketCAN input

SO_TIMESTAMPNS = getattr(socket, "SO_TIMESTAMPNS", 35)
SO_RXQ_OVFL = getattr(socket, "SO_RXQ_OVFL", 40)
_TS_FMT = "@ll"  # struct timespec: native longs (32-bit on the BBB, 64-bit on x86_64)


class CanSource(object):
    """Raw SocketCAN reader with kernel receive timestamps and a socket-overflow drop counter.

    Kernel timestamps are taken when the frame arrives, so the timing rules are not fooled
    when Python falls behind and drains a backlog of queued frames in quick succession.
    """
    FMT = "=IB3x8s"

    def __init__(self, iface, rcvbuf=1 << 20):
        self.s = socket.socket(socket.AF_CAN, socket.SOCK_RAW, socket.CAN_RAW)
        self.s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, rcvbuf)
        self.kernel_ts = True
        try:
            self.s.setsockopt(socket.SOL_SOCKET, SO_TIMESTAMPNS, 1)
        except OSError:
            self.kernel_ts = False
        try:
            self.s.setsockopt(socket.SOL_SOCKET, SO_RXQ_OVFL, 1)
        except OSError:
            pass
        self.s.bind((iface,))
        self.size = struct.calcsize(self.FMT)
        self.dropped = 0

    def frames(self):
        while True:
            raw, anc, _flags, _addr = self.s.recvmsg(self.size, 256)
            ts = None
            for lvl, typ, d in anc:
                if lvl != socket.SOL_SOCKET:
                    continue
                if typ == SO_TIMESTAMPNS and len(d) >= struct.calcsize(_TS_FMT):
                    sec, nsec = struct.unpack(_TS_FMT, d[:struct.calcsize(_TS_FMT)])
                    ts = sec + nsec * 1e-9
                elif typ == SO_RXQ_OVFL and len(d) >= 4:
                    self.dropped = struct.unpack("=I", d[:4])[0]
            if ts is None:
                ts = time.time()
            can_id, dlc, data = struct.unpack(self.FMT, raw)
            if can_id & socket.CAN_EFF_FLAG:
                cid = can_id & socket.CAN_EFF_MASK
            else:
                cid = can_id & socket.CAN_SFF_MASK
            yield ts, cid, data[:dlc]


# ---------------------------------------------------------------- input

def read_candump(path):
    """Yield (ts, can_id, data) from a candump -L style log."""
    with open(path) as f:
        for line in f:
            line = line.strip()
            if not line.startswith("("):
                continue
            try:
                ts_s, _iface, frame = line.split()
                cid_s, data_s = frame.split("#", 1)
                data_s = data_s.lstrip("R")  # remote frames
                yield float(ts_s[1:-1]), int(cid_s, 16), bytes.fromhex(data_s)
            except ValueError:
                continue


def read_labels(path):
    with open(path) as f:
        return [int(x) for x in f if x.strip()]


def percentile(sorted_vals, q):
    if not sorted_vals:
        return 0.0
    k = (len(sorted_vals) - 1) * q
    lo, hi = math.floor(k), math.ceil(k)
    return sorted_vals[lo] + (sorted_vals[hi] - sorted_vals[lo]) * (k - lo)


# ---------------------------------------------------------------- training

def train(log, window_s, low_q):
    last = {}
    gaps = defaultdict(list)
    win = deque()
    max_win = 0
    n = 0
    t0 = t1 = None
    for ts, cid, _ in read_candump(log):
        if t0 is None:
            t0 = ts
        t1 = ts
        n += 1
        if cid in last:
            gaps[cid].append(ts - last[cid])
        else:
            gaps[cid]  # register ID even if seen once
        last[cid] = ts
        win.append(ts)
        while win and ts - win[0] > window_s:
            win.popleft()
        max_win = max(max_win, len(win))
    ids = {}
    for cid, g in gaps.items():
        g.sort()
        ids["{:X}".format(cid)] = {
            "count": len(g) + 1,
            "gap_low": percentile(g, low_q),
            "gap_median": percentile(g, 0.5),
        }
    return {
        "window_s": window_s,
        "low_q": low_q,
        "max_frames_per_window": max_win,
        "train_frames": n,
        "train_seconds": (t1 - t0) if n else 0,
        "ids": ids,
    }


# ---------------------------------------------------------------- detector

class Detector:
    def __init__(self, model, gap_factor=0.5, flood_factor=1.2, min_gaps=20):
        self.window_s = model["window_s"]
        self.flood_limit = model["max_frames_per_window"] * flood_factor
        # IDs with too few training gaps get no timing rule (their stats are unreliable)
        self.known = set()
        self.gap_limit = {}
        for k, v in model["ids"].items():
            cid = int(k, 16)
            self.known.add(cid)
            if v["count"] > min_gaps and v["gap_low"] > 0:
                self.gap_limit[cid] = v["gap_low"] * gap_factor
        self.last = {}
        self.win = deque()

    def step(self, ts, cid):
        """Return a list of rule names that fired for this frame (empty = benign)."""
        hits = []
        if cid not in self.known:
            hits.append("unknown_id")
        lim = self.gap_limit.get(cid)
        prev = self.last.get(cid)
        if lim is not None and prev is not None and ts - prev < lim:
            hits.append("too_fast")
        self.last[cid] = ts
        win = self.win
        win.append(ts)
        while win and ts - win[0] > self.window_s:
            win.popleft()
        if len(win) > self.flood_limit:
            hits.append("flood")
        return hits


def timing_summary(ns):
    if not ns:
        return "no frames"
    ns.sort()
    us = [x / 1000 for x in ns]
    return ("per-frame cost: mean {:.1f} us, p50 {:.1f} us, p99 {:.1f} us, max {:.1f} us over {} frames"
            .format(sum(us) / len(us), percentile(us, 0.5), percentile(us, 0.99), us[-1], len(us)))


# ---------------------------------------------------------------- commands

def cmd_train(a):
    model = train(a.log, a.window, a.low_q)
    with open(a.output, "w") as f:
        json.dump(model, f, indent=1)
    print("trained on {} frames / {:.0f} s, {} IDs, busiest {:.0f} ms window = {} frames".format(
          model['train_frames'], model['train_seconds'], len(model['ids']), a.window * 1000,
          model['max_frames_per_window']),
          file=sys.stderr)


def cmd_eval(a):
    model = json.load(open(a.model))
    det = Detector(model, a.gap_factor, a.flood_factor)
    labels = read_labels(a.labels) if a.labels else None
    tp = fp = tn = fn = 0
    flood_events = 0
    in_flood = False
    rule_hits = defaultdict(int)
    cost = []
    t0 = t1 = None
    clock = CLOCK_NS
    for i, (ts, cid, _) in enumerate(read_candump(a.log)):
        t0 = ts if t0 is None else min(t0, ts)
        t1 = ts if t1 is None else max(t1, ts)
        s = clock()
        hits = det.step(ts, cid)
        cost.append(clock() - s)
        for h in hits:
            rule_hits[h] += 1
        if "flood" in hits and not in_flood:
            flood_events += 1
        in_flood = "flood" in hits
        # flood marks every frame in a busy window, benign ones included, so by default it is
        # reported as a bus-level event and not used for the per-frame verdict
        pred = 1 if (hits if a.flood_frames else [h for h in hits if h != "flood"]) else 0
        if labels is not None:
            y = labels[i]
            if pred and y: tp += 1
            elif pred and not y: fp += 1
            elif y: fn += 1
            else: tn += 1
    n = len(cost)
    dur_h = max((t1 - t0) / 3600, 1e-9) if n else 1e-9
    print("frames {}, duration {:.0f} s, rule hits {}, flood events {}".format(n, dur_h * 3600, dict(rule_hits), flood_events))
    if labels is not None:
        p = tp / (tp + fp) if tp + fp else 0
        r = tp / (tp + fn) if tp + fn else 0
        f1 = 2 * p * r / (p + r) if p + r else 0
        fpr = fp / (fp + tn) if fp + tn else 0
        print("TP {}  FP {}  TN {}  FN {}".format(tp, fp, tn, fn))
        print("precision {:.4f}  recall {:.4f}  F1 {:.4f}  FPR {:.6f}  false alarms/hour {:.1f}"
              .format(p, r, f1, fpr, fp / dur_h))
    print(timing_summary(cost))


def cmd_live(a):
    model = json.load(open(a.model))
    det = Detector(model, a.gap_factor, a.flood_factor)
    src = CanSource(a.iface)
    cost = []
    alerts = 0
    clock = CLOCK_NS
    print("listening on {} (kernel timestamps: {}), Ctrl-C to stop".format(a.iface, src.kernel_ts), file=sys.stderr)
    try:
        for ts, cid, _data in src.frames():
            st = clock()
            hits = det.step(ts, cid)
            cost.append(clock() - st)
            if hits:
                alerts += 1
                if not a.quiet:
                    print("{:.6f} ALERT id=0x{:X} {}".format(ts, cid, ",".join(hits)), flush=True)
    except KeyboardInterrupt:
        pass
    print("\nframes {}, alerts {}, socket drops {}".format(len(cost), alerts, src.dropped), file=sys.stderr)
    print(timing_summary(cost), file=sys.stderr)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd")  # required= needs 3.7; checked below

    t = sub.add_parser("train", help="learn per-ID timing from a benign log")
    t.add_argument("log")
    t.add_argument("-o", "--output", default="model.json")
    t.add_argument("--window", type=float, default=0.1, help="flood window in seconds (default 0.1)")
    t.add_argument("--low-q", type=float, default=0.01, help="gap percentile used as the per-ID floor (default 0.01)")
    t.set_defaults(func=cmd_train)

    for name, fn in (("eval", cmd_eval), ("live", cmd_live)):
        p = sub.add_parser(name)
        p.add_argument("-m", "--model", default="model.json")
        p.add_argument("--gap-factor", type=float, default=0.5)
        p.add_argument("--flood-factor", type=float, default=1.2)
        if name == "eval":
            p.add_argument("log")
            p.add_argument("--labels")
            p.add_argument("--flood-frames", action="store_true",
                           help="count flood-window frames as per-frame alerts too")
        else:
            p.add_argument("--iface", default="can0")
            p.add_argument("--quiet", action="store_true", help="count alerts without printing each one")
        p.set_defaults(func=fn)

    a = ap.parse_args()
    if not getattr(a, "func", None):
        ap.error("choose a command: train, eval or live")
    a.func(a)


if __name__ == "__main__":
    main()
