"""Per-frame CAN features, shared by nn_train.py (Ubuntu) and nn_eval.py (BBB).

Python 3.4+ and standard library only, so the exact same code runs on both machines.

Per frame (dimension 13 + K + 1, K = number of IDs seen in benign training):
  0      log2(gap since previous frame with the same ID / that ID's benign median gap) / 6, clipped to +-1
  1      1 if the ID has no previous frame or no learned median (first sighting / unknown)
  2      gap since the previous frame of any ID, log10 scaled to [0, 1] over 1 us .. 1 s
  3      DLC / 8
  4..11  payload bytes / 255 (zero padded)
  12     fraction of payload bits that changed vs the previous frame with the same ID
  13..   one-hot ID over the K training IDs, last slot = unknown ID
"""
import math


class FeatureExtractor(object):
    def __init__(self, ids, gap_median):
        self.ids = [int(c) for c in ids]
        self.index = dict((c, i) for i, c in enumerate(self.ids))
        self.med = dict(zip(self.ids, [float(g) for g in gap_median]))
        self.K = len(self.ids)
        self.dim = 13 + self.K + 1
        self.reset()

    def reset(self):
        self.last_ts = {}
        self.last_data = {}
        self.prev_ts = None

    def step(self, ts, cid, data):
        f = [0.0] * self.dim
        prev = self.last_ts.get(cid)
        med = self.med.get(cid, 0.0)
        if prev is None or med <= 0:
            f[1] = 1.0
        else:
            r = (ts - prev) / med
            if r < 1.0 / 64:
                r = 1.0 / 64
            elif r > 64.0:
                r = 64.0
            f[0] = math.log(r, 2) / 6.0
        if self.prev_ts is not None:
            g = ts - self.prev_ts
            if g < 1e-6:
                g = 1e-6
            elif g > 1.0:
                g = 1.0
            f[2] = (math.log10(g) + 6.0) / 6.0
        self.prev_ts = ts
        n = len(data)
        f[3] = n / 8.0
        for i in range(min(n, 8)):
            f[4 + i] = data[i] / 255.0
        pd = self.last_data.get(cid)
        if pd is not None:
            m = min(len(pd), n)
            diff = 8 * abs(len(pd) - n)
            for i in range(m):
                diff += bin(pd[i] ^ data[i]).count("1")
            f[12] = min(diff / 64.0, 1.0)
        self.last_ts[cid] = ts
        self.last_data[cid] = data
        f[13 + self.index.get(cid, self.K)] = 1.0
        return f


def read_candump(path):
    """Yield (ts, can_id, data) from a candump -L style log."""
    with open(path) as fh:
        for line in fh:
            line = line.strip()
            if not line.startswith("("):
                continue
            try:
                ts_s, _iface, frame = line.split()
                cid_s, data_s = frame.split("#", 1)
                data_s = data_s.lstrip("R")
                yield float(ts_s[1:-1]), int(cid_s, 16), bytes.fromhex(data_s)
            except ValueError:
                continue


def read_labels(path):
    with open(path) as fh:
        return [int(x) for x in fh if x.strip()]


def percentile(sorted_vals, q):
    if not sorted_vals:
        return 0.0
    k = (len(sorted_vals) - 1) * q
    lo, hi = int(math.floor(k)), int(math.ceil(k))
    return sorted_vals[lo] + (sorted_vals[hi] - sorted_vals[lo]) * (k - lo)
