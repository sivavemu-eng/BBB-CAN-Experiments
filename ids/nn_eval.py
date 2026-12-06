#!/usr/bin/env python3
"""Run the trained neural CAN IDS (from nn_train.py) on Ubuntu or the BeagleBone Black.

Python 3.4+ and numpy 1.8+ only (BBB Debian 8: apt-get install python3-numpy).
Needs features.py in the same folder.

  eval  LOG [--labels L] -m nn_sup.npz [--batch B]   offline metrics + per-frame cost
  live  --iface can1 -m nn_sup.npz [--batch B]       SocketCAN, Ctrl-C prints summary

--batch 1 (default) scores every frame as it arrives (lowest latency).
--batch B scores B frames together: higher throughput, but up to B frames of extra detection delay.
Per-frame cost includes feature extraction and inference.
"""
import argparse
import collections
import ctypes
import os
import socket
import struct
import sys
import time

import numpy as np

from features import FeatureExtractor, read_candump, read_labels, percentile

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


class NeuralIDS(object):
    """Loads the .npz model.

    Fast path (default): the input normalisation is folded into the first layer, and the one-hot
    ID part of every frame becomes a single row lookup. The first layer then costs 13 x W dense
    inputs plus W row additions instead of a dense (13 + K + 1) x W product. Same maths as the
    dense path (--dense), up to float rounding.
    """
    def __init__(self, path, dense=False):
        z = np.load(path)
        self.supervised = int(z["mode"][0]) == 0
        self.W = int(z["window"][0])
        self.thr = float(z["threshold"][0])
        self.mu = z["mu"].astype(np.float32)
        self.sd = z["sd"].astype(np.float32)
        n = int(z["n_layers"][0])
        self.layers = [(z["W%d" % i].astype(np.float32), z["b%d" % i].astype(np.float32)) for i in range(n)]
        self.fx = FeatureExtractor(list(z["ids"]), list(z["gap_median"]))
        self.nparams = sum(w.size + b.size for w, b in self.layers)
        self.dense = dense or not self.supervised   # autoencoder needs the full normalised input
        F = self.fx.dim
        self.F = F
        self.zero = [0.0] * F
        self.win = collections.deque([self.zero] * self.W, maxlen=self.W)
        # fast path tables
        W0, b0 = self.layers[0]
        Wf = W0 / self.sd[:, None]
        bf = b0 - np.dot(self.mu / self.sd, W0)
        dense_rows = [k * F + j for k in range(self.W) for j in range(13)]
        self.Wd = np.ascontiguousarray(Wf[dense_rows], dtype=np.float32)      # (13W, H)
        self.Wf = np.ascontiguousarray(Wf, dtype=np.float32)                  # rows for one-hot lookups
        self.bf = bf.astype(np.float32)
        self.fwin = collections.deque([([0.0] * 13, -1)] * self.W, maxlen=self.W)

    def features(self, ts, cid, data):
        """Update the frame window; return the model input for the newest frame."""
        f = self.fx.step(ts, cid, data)
        if self.dense:
            self.win.append(f)
            x = np.array([v for g in self.win for v in g], dtype=np.float32)
            return (x - self.mu) / self.sd
        self.fwin.append((f[:13], f.index(1.0, 13)))
        dvec = []
        rows = []
        for k, (d, j) in enumerate(self.fwin):
            dvec.extend(d)
            if j >= 13:
                rows.append(k * self.F + j)
        return (dvec, rows)

    def use_ckernel(self, path):
        """Run the forward pass in mlp_kernel.so (see mlp_kernel.c)."""
        if self.dense:
            raise SystemExit("--ckernel works with the supervised model only")
        lib = ctypes.CDLL(os.path.abspath(path))
        fp = ctypes.POINTER(ctypes.c_float)
        lib.mlp_logit.restype = ctypes.c_float
        lib.mlp_logit.argtypes = [fp, ctypes.POINTER(ctypes.c_int), ctypes.c_int]
        self._keep = [self.Wd, self.Wf, self.bf] + [np.ascontiguousarray(a, dtype=np.float32)
                                                    for l in self.layers[1:] for a in l]
        rest = self._keep[3:]
        n = len(self.layers)
        sizes = (ctypes.c_int * n)(*[int(l[1].shape[0]) for l in self.layers])
        ws = (fp * max(n - 1, 1))(*[a.ctypes.data_as(fp) for a in rest[0::2]])
        bs = (fp * max(n - 1, 1))(*[a.ctypes.data_as(fp) for a in rest[1::2]])
        self._keep += [sizes, ws, bs]
        rc = lib.mlp_init(13 * self.W, n, sizes, self.Wd.ctypes.data_as(fp), self.Wf.ctypes.data_as(fp),
                          self.bf.ctypes.data_as(fp), ws, bs)
        if rc != 0:
            raise SystemExit("mlp_init failed: %d" % rc)
        self._lib = lib
        self._DT = ctypes.c_float * (13 * self.W)
        self._RT = ctypes.c_int * self.W

    def use_cfull(self, path):
        """Feature extraction + window + MLP all in mlp_kernel.so: one C call per frame."""
        self.use_ckernel(path)
        lib = self._lib
        lib.feat_init.argtypes = [ctypes.c_int, ctypes.POINTER(ctypes.c_int), ctypes.POINTER(ctypes.c_double), ctypes.c_int]
        lib.ids_step.restype = ctypes.c_float
        lib.ids_step.argtypes = [ctypes.c_double, ctypes.c_int, ctypes.c_char_p, ctypes.c_int]
        ids = (ctypes.c_int * self.fx.K)(*self.fx.ids)
        med = (ctypes.c_double * self.fx.K)(*[self.fx.med[c] for c in self.fx.ids])
        self._keep += [ids, med]
        if lib.feat_init(self.fx.K, ids, med, self.W) != 0:
            raise SystemExit("feat_init failed")
        step = lib.ids_step
        self.features = lambda ts, cid, data: step(ts, cid, data, len(data))
        self.full = True

    def _c_one(self, x):
        d, rows = x
        return self._lib.mlp_logit(self._DT(*d), self._RT(*rows), len(rows)) > self.thr

    def _rest(self, h):
        last = len(self.layers) - 1
        for i in range(1, len(self.layers)):
            Wm, b = self.layers[i]
            h = np.maximum(h, 0)
            h = np.dot(h, Wm) + b
        return h

    def scores(self, X):
        """X: one input (from features) or a list of them. Returns alarm boolean(s)."""
        if self.dense:
            if isinstance(X, list):
                X = np.vstack(X)
            h = X
            last = len(self.layers) - 1
            for i, (Wm, b) in enumerate(self.layers):
                h = np.dot(h, Wm) + b
                if i < last:
                    h = np.maximum(h, 0)
            if self.supervised:
                s = h[..., 0]
            else:
                s = np.mean((h - X) ** 2, axis=-1)
            return s > self.thr
        if getattr(self, "full", False):
            if isinstance(X, list):
                return [x > self.thr for x in X]
            return X > self.thr
        if getattr(self, "_lib", None) is not None:
            if isinstance(X, list):
                return [self._c_one(x) for x in X]
            return self._c_one(X)
        if isinstance(X, list):
            D = np.array([x[0] for x in X], dtype=np.float32)
            h = np.dot(D, self.Wd) + self.bf
            for r, (_d, rows) in enumerate(X):
                if rows:
                    h[r] += self.Wf[rows].sum(0)
            return self._rest(h)[:, 0] > self.thr
        d, rows = X
        h = np.dot(np.array(d, dtype=np.float32), self.Wd) + self.bf
        if rows:
            h = h + self.Wf[rows].sum(0)
        return self._rest(h)[0] > self.thr


def summary(ns, label="per-frame cost"):
    if not ns:
        return "no frames"
    ns.sort()
    us = [x / 1000.0 for x in ns]
    return ("{}: mean {:.1f} us, p50 {:.1f} us, p99 {:.1f} us, max {:.1f} us over {} samples"
            .format(label, sum(us) / len(us), percentile(us, 0.5), percentile(us, 0.99), us[-1], len(us)))


def run(ids, frames, batch, labels=None, on_alarm=None):
    """frames: iterator of (ts, cid, data). Returns counts and cost lists."""
    tp = fp = tn = fn = 0
    cost, batch_cost = [], []
    pend_x, pend_i, pend_cid = [], [], []
    clock = CLOCK_NS
    i = -1
    alarms = 0

    def judge(idx, alarm, cid):
        if on_alarm and alarm:
            on_alarm(cid)
        if labels is None:
            return (0, 0, 0, 0)
        y = labels[idx]
        if alarm and y:
            return (1, 0, 0, 0)
        if alarm:
            return (0, 1, 0, 0)
        if y:
            return (0, 0, 0, 1)
        return (0, 0, 1, 0)

    try:
        for i, (ts, cid, data) in enumerate(frames):
            s = clock()
            x = ids.features(ts, cid, data)
            if batch <= 1:
                alarm = bool(ids.scores(x))
                cost.append(clock() - s)
                alarms += alarm
                d = judge(i, alarm, cid)
                tp += d[0]; fp += d[1]; tn += d[2]; fn += d[3]
            else:
                pend_x.append(x); pend_i.append(i); pend_cid.append(cid)
                fcost = clock() - s
                if len(pend_x) >= batch:
                    s2 = clock()
                    res = ids.scores(pend_x)
                    bc = clock() - s2
                    batch_cost.append(bc)
                    for k in range(len(pend_x)):
                        alarms += bool(res[k])
                        d = judge(pend_i[k], bool(res[k]), pend_cid[k])
                        tp += d[0]; fp += d[1]; tn += d[2]; fn += d[3]
                    pend_x, pend_i, pend_cid = [], [], []
                    fcost += bc // batch
                cost.append(fcost)
    except KeyboardInterrupt:
        pass
    if pend_x:  # score the last partial batch
        res = ids.scores(pend_x)
        for k in range(len(pend_x)):
            alarms += bool(res[k])
            d = judge(pend_i[k], bool(res[k]), pend_cid[k])
            tp += d[0]; fp += d[1]; tn += d[2]; fn += d[3]
    return i + 1, alarms, (tp, fp, tn, fn), cost, batch_cost


def cmd_eval(a):
    ids = NeuralIDS(a.model, a.dense)
    if a.cfull:
        ids.use_cfull(a.cfull)
    elif a.ckernel:
        ids.use_ckernel(a.ckernel)
    if a.threshold is not None:
        ids.thr = a.threshold
    labels = read_labels(a.labels) if a.labels else None
    frames = list(read_candump(a.log))
    t0, t1 = frames[0][0], frames[-1][0]
    n, alarms, (tp, fp, tn, fn), cost, bcost = run(ids, iter(frames), a.batch, labels)
    dur_h = max((max(t0, t1) - min(t0, t1)) / 3600.0, 1e-9)
    print("model: {}, window {}, {} parameters, batch {}, {} path, threshold {}".format(
        "supervised" if ids.supervised else "autoencoder", ids.W, ids.nparams, a.batch,
        "dense" if ids.dense else ("C features+MLP" if a.cfull else ("C kernel" if a.ckernel else "fast")), ids.thr))
    print("frames {}, duration {:.0f} s, alarms {}".format(n, dur_h * 3600, alarms))
    if labels is not None:
        p = tp / float(tp + fp) if tp + fp else 0.0
        r = tp / float(tp + fn) if tp + fn else 0.0
        f1 = 2 * p * r / (p + r) if p + r else 0.0
        fpr = fp / float(fp + tn) if fp + tn else 0.0
        print("TP {}  FP {}  TN {}  FN {}".format(tp, fp, tn, fn))
        print("precision {:.4f}  recall {:.4f}  F1 {:.4f}  FPR {:.6f}  false alarms/hour {:.1f}".format(
            p, r, f1, fpr, fp / dur_h))
    else:
        print("false alarms/hour (all alarms, benign input) {:.1f}".format(alarms / dur_h))
    print(summary(cost))
    if bcost:
        print(summary(bcost, "batch-of-{} inference".format(a.batch)))


def cmd_live(a):
    ids = NeuralIDS(a.model, a.dense)
    if a.cfull:
        ids.use_cfull(a.cfull)
    elif a.ckernel:
        ids.use_ckernel(a.ckernel)
    if a.threshold is not None:
        ids.thr = a.threshold
    src = CanSource(a.iface)

    def alarm(cid):
        if not a.quiet:
            print("{:.6f} ALERT id=0x{:X}".format(time.time(), cid), flush=True)

    print("listening on {} (kernel timestamps: {}), Ctrl-C to stop".format(a.iface, src.kernel_ts), file=sys.stderr)
    n, alarms, _, cost, bcost = run(ids, src.frames(), a.batch, None, alarm)
    print("\nframes {}, alarms {}, socket drops {}".format(n, alarms, src.dropped), file=sys.stderr)
    print(summary(cost), file=sys.stderr)
    if bcost:
        print(summary(bcost, "batch-of-{} inference".format(a.batch)), file=sys.stderr)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd")
    e = sub.add_parser("eval")
    e.add_argument("log")
    e.add_argument("--labels")
    l = sub.add_parser("live")
    l.add_argument("--iface", default="can1")
    l.add_argument("--quiet", action="store_true")
    for p in (e, l):
        p.add_argument("-m", "--model", default="nn_model.npz")
        p.add_argument("--batch", type=int, default=1)
        p.add_argument("--cfull", metavar="SO", help="features + MLP in C (mlp_kernel.so); one C call per frame")
        p.add_argument("--ckernel", metavar="SO", help="run the forward pass in a compiled mlp_kernel.so")
        p.add_argument("--dense", action="store_true", help="use the plain dense forward pass (reference)")
        p.add_argument("--threshold", type=float, help="override the stored alarm threshold (e.g. a logit from the sweep)")
    e.set_defaults(func=cmd_eval)
    l.set_defaults(func=cmd_live)
    a = ap.parse_args()
    if not getattr(a, "func", None):
        ap.error("choose a command: eval or live")
    a.func(a)


if __name__ == "__main__":
    main()
