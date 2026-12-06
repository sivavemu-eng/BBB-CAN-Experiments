#!/usr/bin/env python3
"""Train the small neural CAN IDS on Ubuntu (numpy only, no PyTorch needed).

Two modes, both on windows of the last W frames (features.py):
  supervised   MLP classifier (in -> 32 -> 16 -> 1) trained on labelled attack captures.
               Time-based split: first --train-frac of every capture trains, the rest tests.
  autoencoder  MLP autoencoder (in -> 32 -> 8 -> 32 -> in) trained on benign traffic only;
               alarm when reconstruction error exceeds the 99.9th percentile of benign validation error.
               Can flag attacks it never saw, at the price of lower accuracy.

Example (in the folder with the .log/.labels files and the baseline model.json):
  python3 nn_train.py --mode supervised --base model.json --benign train.log --benign-test benign_test.log \
      --attack DoS DoS.log DoS.labels --attack Fuzzy Fuzzy.log Fuzzy.labels \
      --attack Gear gear.log gear.labels --attack RPM RPM.log RPM.labels --out nn_sup.npz

Writes the model (.npz, loadable by nn_eval.py on the BBB) and a markdown results table (.md).
"""
import argparse
import json
import sys
import time

import numpy as np

from features import FeatureExtractor, read_candump, read_labels


# ---------------------------------------------------------------- data

def count_lines(path):
    n = 0
    with open(path, "rb") as f:
        for _ in f:
            n += 1
    return n


def extract(path, fx, limit=0):
    """Return (X float32 [n, F], timestamps float64 [n])."""
    n = count_lines(path)
    if limit:
        n = min(n, limit)
    X = np.zeros((n, fx.dim), dtype=np.float32)
    ts = np.zeros(n, dtype=np.float64)
    fx.reset()
    i = 0
    t0 = time.time()
    for t, cid, data in read_candump(path):
        if i >= n:
            break
        X[i] = fx.step(t, cid, data)
        ts[i] = t
        i += 1
    print(f"  {path}: {i} frames, features in {time.time() - t0:.0f} s", file=sys.stderr)
    return X[:i], ts[:i]


def windows(X, W, idx):
    """Stack the W frames ending at each index (oldest first); zero padding at the start."""
    Xp = np.vstack([np.zeros((W - 1, X.shape[1]), dtype=X.dtype), X])
    return np.hstack([Xp[idx + k] for k in range(W)])


# ---------------------------------------------------------------- model

class MLP:
    def __init__(self, sizes, rng):
        self.W = [(rng.standard_normal((a, b)) * np.sqrt(2.0 / a)).astype(np.float32)
                  for a, b in zip(sizes[:-1], sizes[1:])]
        self.b = [np.zeros(b, dtype=np.float32) for b in sizes[1:]]
        self.m = [np.zeros_like(p) for p in self.W + self.b]
        self.v = [np.zeros_like(p) for p in self.W + self.b]
        self.t = 0

    def forward(self, X):
        acts = [X]
        h = X
        for i, (W, b) in enumerate(zip(self.W, self.b)):
            h = h @ W + b
            if i < len(self.W) - 1:
                h = np.maximum(h, 0)
            acts.append(h)
        return acts

    def step(self, acts, dout, lr):
        gW, gb = [None] * len(self.W), [None] * len(self.b)
        d = dout
        for i in reversed(range(len(self.W))):
            gW[i] = acts[i].T @ d
            gb[i] = d.sum(0)
            if i:
                d = (d @ self.W[i].T) * (acts[i] > 0)
        self.t += 1
        b1, b2, eps = 0.9, 0.999, 1e-8
        for j, (p, g) in enumerate(zip(self.W + self.b, gW + gb)):
            self.m[j] = b1 * self.m[j] + (1 - b1) * g
            self.v[j] = b2 * self.v[j] + (1 - b2) * g * g
            mh = self.m[j] / (1 - b1 ** self.t)
            vh = self.v[j] / (1 - b2 ** self.t)
            p -= (lr * mh / (np.sqrt(vh) + eps)).astype(np.float32)


def train(model, X, y, mode, epochs, lr, batch, rng):
    n = len(X)
    for ep in range(epochs):
        perm = rng.permutation(n)
        tot = 0.0
        t0 = time.time()
        for s in range(0, n, batch):
            idx = perm[s:s + batch]
            xb = X[idx]
            acts = model.forward(xb)
            out = acts[-1]
            if mode == "supervised":
                yb = y[idx].reshape(-1, 1)
                p = 1 / (1 + np.exp(-np.clip(out, -30, 30)))
                loss = -np.mean(yb * np.log(p + 1e-7) + (1 - yb) * np.log(1 - p + 1e-7))
                dout = (p - yb) / len(idx)
            else:
                diff = out - xb
                loss = np.mean(diff * diff)
                dout = 2 * diff / diff.size
            model.step(acts, dout.astype(np.float32), lr)
            tot += loss * len(idx)
        print(f"  epoch {ep + 1}/{epochs}: loss {tot / n:.5f} ({time.time() - t0:.0f} s)", file=sys.stderr)


def score(model, Xw, mode):
    out = model.forward(Xw)[-1]
    if mode == "supervised":
        return out[:, 0]                       # logit; alarm if > threshold (0 = p 0.5)
    return np.mean((out - Xw) ** 2, axis=1)    # reconstruction error


# ---------------------------------------------------------------- main

def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--mode", choices=["supervised", "autoencoder"], default="supervised")
    ap.add_argument("--base", default="model.json", help="ids_baseline.py model (ID list and median gaps)")
    ap.add_argument("--benign", required=True, help="benign training log (e.g. train.log)")
    ap.add_argument("--benign-test", help="held-out benign log, for false alarms per hour")
    ap.add_argument("--attack", nargs=3, action="append", default=[], metavar=("NAME", "LOG", "LABELS"))
    ap.add_argument("--window", type=int, default=4)
    ap.add_argument("--hidden", default="", help="comma list; default 32,16 (supervised) or 32,8,32 (autoencoder)")
    ap.add_argument("--epochs", type=int, default=5)
    ap.add_argument("--lr", type=float, default=1e-3)
    ap.add_argument("--batch", type=int, default=1024)
    ap.add_argument("--train-frac", type=float, default=0.7)
    ap.add_argument("--max-train", type=int, default=400000, help="max training windows sampled per capture")
    ap.add_argument("--limit", type=int, default=0, help="read only the first N frames of each log (quick tests)")
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--out", default="nn_model.npz")
    a = ap.parse_args()

    rng = np.random.default_rng(a.seed)
    base = json.load(open(a.base))
    ids = sorted(int(k, 16) for k in base["ids"])
    med = [base["ids"]["{:X}".format(c)]["gap_median"] for c in ids]
    fx = FeatureExtractor(ids, med)
    W = a.window
    sup = a.mode == "supervised"
    hidden = [int(h) for h in a.hidden.split(",")] if a.hidden else ([32, 16] if sup else [32, 8, 32])
    print(f"mode {a.mode}, window {W}, {fx.dim} features/frame -> input {fx.dim * W}, hidden {hidden}", file=sys.stderr)

    # ---- build training set
    print("extracting features", file=sys.stderr)
    Xb, _ = extract(a.benign, fx, a.limit)
    nb = len(Xb)
    if sup:
        parts_x, parts_y = [], []
        idx = np.arange(nb)
        if len(idx) > a.max_train:
            idx = np.sort(rng.choice(idx, a.max_train, replace=False))
        parts_x.append(windows(Xb, W, idx)); parts_y.append(np.zeros(len(idx), np.float32))
        tests = []
        for name, log, lab in a.attack:
            X, ts = extract(log, fx, a.limit)
            y = np.array(read_labels(lab)[:len(X)], dtype=np.float32)
            cut = int(len(X) * a.train_frac)
            idx = np.arange(cut)
            if len(idx) > a.max_train:
                idx = np.sort(rng.choice(idx, a.max_train, replace=False))
            parts_x.append(windows(X, W, idx)); parts_y.append(y[idx])
            tests.append((name, X, ts, y, cut))
        Xtr = np.vstack(parts_x); ytr = np.concatenate(parts_y)
        del parts_x
    else:
        cut = int(nb * 0.9)
        idx = np.arange(cut)
        if len(idx) > a.max_train * 2:
            idx = np.sort(rng.choice(idx, a.max_train * 2, replace=False))
        Xtr = windows(Xb, W, idx); ytr = None
        tests = []
        for name, log, lab in a.attack:
            X, ts = extract(log, fx, a.limit)
            y = np.array(read_labels(lab)[:len(X)], dtype=np.float32)
            tests.append((name, X, ts, y, int(len(X) * a.train_frac)))  # same test portion as supervised

    mu = Xtr.mean(0); sd = np.maximum(Xtr.std(0), 1e-3)
    Xtr = ((Xtr - mu) / sd).astype(np.float32)
    D = Xtr.shape[1]
    sizes = [D] + hidden + ([1] if sup else [D])
    model = MLP(sizes, rng)
    nparams = sum(w.size for w in model.W) + sum(b.size for b in model.b)
    print(f"training on {len(Xtr)} windows, {nparams} parameters", file=sys.stderr)
    train(model, Xtr, ytr, a.mode, a.epochs, a.lr, a.batch, rng)
    del Xtr

    def scores_for(X, idx):
        out = []
        for s in range(0, len(idx), 200000):
            xw = ((windows(X, W, idx[s:s + 200000]) - mu) / sd).astype(np.float32)
            out.append(score(model, xw, a.mode))
        return np.concatenate(out) if out else np.zeros(0)

    if sup:
        thr = 0.0
    else:
        val = scores_for(Xb, np.arange(cut, nb))
        thr = float(np.quantile(val, 0.999))
        print(f"autoencoder threshold (99.9th pct of benign validation error): {thr:.5f}", file=sys.stderr)

    # ---- evaluate
    rows = []
    kept = []
    for name, X, ts, y, c in tests:
        idx = np.arange(c, len(X))
        sc = scores_for(X, idx)
        kept.append((name, sc, y[idx] > 0.5))
        pred = sc > thr
        yt = y[idx] > 0.5
        tp = int(np.sum(pred & yt)); fp = int(np.sum(pred & ~yt)); fn = int(np.sum(~pred & yt)); tn = int(np.sum(~pred & ~yt))
        p = tp / (tp + fp) if tp + fp else 0.0; r = tp / (tp + fn) if tp + fn else 0.0
        f1 = 2 * p * r / (p + r) if p + r else 0.0; fpr = fp / (fp + tn) if fp + tn else 0.0
        rows.append((name, len(idx), int(yt.sum()), tp, fp, fn, p, r, f1, fpr))
    benign_row = None
    if a.benign_test:
        Xt, ts = extract(a.benign_test, fx, a.limit)
        bsc = scores_for(Xt, np.arange(len(Xt)))
        fa = int(np.sum(bsc > thr))
        dur = (ts.max() - ts.min()) if len(ts) else 0.0
        benign_row = (len(Xt), dur, fa, fa / max(dur / 3600, 1e-9))

    # ---- save
    arrays = {"mode": np.array([0 if sup else 1]), "window": np.array([W]), "threshold": np.array([thr]),
              "ids": np.array(ids, dtype=np.int64), "gap_median": np.array(med, dtype=np.float64),
              "mu": mu.astype(np.float32), "sd": sd.astype(np.float32), "n_layers": np.array([len(model.W)])}
    for i, (Wm, b) in enumerate(zip(model.W, model.b)):
        arrays["W%d" % i] = Wm; arrays["b%d" % i] = b
    np.savez(a.out, **arrays)

    lines = [f"# Neural IDS ({a.mode}), window {W}, layers {sizes}, {nparams} parameters",
             f"Test = last {1 - a.train_frac:.0%} of each capture (time-based split).", "",
             "| Attack | Test frames | Attack frames | TP | FP | FN | Precision | Recall | F1 | FPR |",
             "|---|---|---|---|---|---|---|---|---|---|"]
    for name, n, na, tp, fp, fn, p, r, f1, fpr in rows:
        lines.append(f"| {name} | {n:,} | {na:,} | {tp:,} | {fp:,} | {fn:,} | {p:.4f} | {r:.4f} | {f1:.4f} | {fpr:.6f} |")
    if benign_row:
        n, dur, fa, fah = benign_row
        lines += ["", f"Held-out benign: {n:,} frames, {dur:.0f} s, {fa} false alarms ({fah:.1f} per hour)"]
    # threshold sweep: per-attack F1 and benign false alarms at stricter thresholds
    if sup:
        sweep = [0.0, 1.0, 2.0, 3.0, 4.0, 5.0, 6.0]
    else:
        base_q = [0.999, 0.9995, 0.9999, 0.99995, 1.0]
        sweep = sorted(set(float(np.quantile(val, q)) for q in base_q))
    lines += ["", "## Threshold sweep" + (" (logit; 0 = p 0.5)" if sup else " (reconstruction error)"), "",
              "| Threshold | " + " | ".join(n + " F1" for n, _, _ in kept) + (" | Benign false alarms | per hour" if benign_row else "") + " |",
              "|---" * (1 + len(kept) + (2 if benign_row else 0)) + "|"]
    for t in sweep:
        cells = []
        for _n, sc, yt in kept:
            pr = sc > t
            tp = int(np.sum(pr & yt)); fp = int(np.sum(pr & ~yt)); fn = int(np.sum(~pr & yt))
            p = tp / (tp + fp) if tp + fp else 0.0; r = tp / (tp + fn) if tp + fn else 0.0
            cells.append("%.4f" % (2 * p * r / (p + r) if p + r else 0.0))
        row = "| %.4g | " % t + " | ".join(cells)
        if benign_row:
            fa_t = int(np.sum(bsc > t))
            row += " | %d | %.1f" % (fa_t, fa_t / max(benign_row[1] / 3600, 1e-9))
        lines.append(row + " |")
    report = "\n".join(lines)
    print(report)
    with open(a.out.rsplit(".", 1)[0] + "_results.md", "w") as f:
        f.write(report + "\n")
    print(f"\nsaved {a.out} and {a.out.rsplit('.', 1)[0]}_results.md", file=sys.stderr)


if __name__ == "__main__":
    main()
