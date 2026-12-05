# Neural IDS results, Ubuntu, 2026-12-05 (run 2, identical to run 1 at threshold 0)

Test = last 30% of each HCRL Car-Hacking capture (time-based split). Held-out benign = benign_test.log (288,871 frames, 148 s).

## Supervised MLP: window 4, layers [164, 32, 16, 1], 5,825 parameters
Training: 2,000,000 windows, 5 epochs x 13 s (numpy only). Feature extraction ~20-25 s per 4M-frame capture.

### Threshold sweep (alarm if logit > t; t = 0 is p > 0.5)

| Logit t | DoS F1 | Fuzzy F1 | Gear F1 | RPM F1 | Benign false alarms (148 s) | per hour |
|---|---|---|---|---|---|---|
| 0 | 0.9997 | 0.9985 | 0.9986 | 0.9999 | 289 | 7,032.4 |
| 1 | 0.9998 | 0.9987 | 0.9985 | 0.9999 | 148 | 3,601.4 |
| 2 | 1.0000 | 0.9987 | 0.9980 | 1.0000 |  70 | 1,703.3 |
| 3 | 1.0000 | 0.9985 | 0.9970 | 0.9999 |  38 |   924.7 |
| **4** | **1.0000** | **0.9977** | **0.9955** | **0.9999** | **10** | **243.3** |
| 5 | 1.0000 | 0.9955 | 0.9923 | 0.9997 |   6 |   146.0 |
| 6 | 0.9999 | 0.9908 | 0.9850 | 0.9995 |   1 |    24.3 |

Detail at t = 0:
| Attack | Test frames | Attack frames | TP | FP | FN | Precision | Recall | F1 | FPR |
|---|---|---|---|---|---|---|---|---|---|
| DoS   | 1,099,732 | 21,164 | 21,164 |  13 |  0 | 0.9994 | 1.0000 | 0.9997 | 0.000012 |
| Fuzzy | 1,151,658 | 43,423 | 43,385 |  88 | 38 | 0.9980 | 0.9991 | 0.9985 | 0.000079 |
| Gear  | 1,332,943 | 69,037 | 68,964 | 119 | 73 | 0.9983 | 0.9989 | 0.9986 | 0.000094 |
| RPM   | 1,386,511 | 82,652 | 82,651 |  15 |  1 | 0.9998 | 1.0000 | 0.9999 | 0.000012 |

## Unsupervised autoencoder (benign-only training): window 4, layers [164, 32, 8, 32, 164], 11,244 parameters
Training: 630,000 benign windows, 5 epochs x 9 s. Threshold = 99.9th pct of benign validation error = 14.246.

| Attack | TP | FP | FN | Precision | Recall | F1 | FPR |
|---|---|---|---|---|---|---|---|
| DoS   | 21,164 | 18,546 |      0 | 0.5330 | 1.0000 | 0.6953 | 0.017195 |
| Fuzzy | 43,316 | 48,998 |    107 | 0.4692 | 0.9975 | 0.6382 | 0.044213 |
| Gear  | 33,959 | 34,936 | 35,078 | 0.4929 | 0.4919 | 0.4924 | 0.027641 |
| RPM   | 29,274 | 36,863 | 53,378 | 0.4426 | 0.3542 | 0.3935 | 0.028272 |
Held-out benign: 293 false alarms (7,129.7 per hour). Stricter thresholds lower benign alarms (30 at t = 24.8) but Gear/RPM F1 collapse (0.22 / 0.09).

## Comparison on the same test split (F1)

| Attack | Baseline A (timing rules) | Autoencoder | Supervised MLP t=0 | Supervised MLP t=4 |
|---|---|---|---|---|
| DoS   | 0.9996 | 0.6953 | 0.9997 | 1.0000 |
| Fuzzy | 0.9922 | 0.6382 | 0.9985 | 0.9977 |
| Gear  | 0.9008 | 0.4924 | 0.9986 | 0.9955 |
| RPM   | 0.9102 | 0.3935 | 0.9999 | 0.9999 |
| Benign false alarms/h | 0 | 7,129.7 | 7,032.4 | 243.3 |

Baseline same-split detail: DoS TP 21,164 FP 18 FN 0 (98.0 FA/h); Fuzzy TP 42,956 FP 211 FN 467; Gear TP 62,762 FP 7,553 FN 6,275; RPM TP 76,981 FP 9,523 FN 5,671.

## Takeaways for the paper
1. A 5.8k-parameter MLP closes the spoofing gap: Gear F1 0.9008 -> 0.9955, RPM 0.9102 -> 0.9999 (t = 4).
2. Operating point matters: raising the logit threshold to 4 cuts clean-traffic false alarms 29x (289 -> 10 in 148 s) for <0.3 pt F1. The timing baseline still has the fewest false alarms on clean traffic (0), so a hybrid (rules for new IDs, MLP for spoofing) is a natural deployment.
3. The benign-only autoencoder performs poorly here (F1 0.39-0.70): the benign traffic inside the attack captures differs from normal_run_data (distribution shift), so reconstruction error flags normal frames, and spoofed frames with plausible payloads reconstruct well. Unsupervised detection on this dataset needs per-vehicle/per-session calibration - report as a negative result / limitation.

# Supervised MLP on the BeagleBone Black (threshold logit 4), 2026-12-05

Slices: 100,000 frames from each test split (last 30%), starting 1,000 frames before the first attack frame.

| Attack | Attack frames | TP | FP | FN | Precision | Recall | F1 | FPR |
|---|---|---|---|---|---|---|---|---|
| DoS   | 19,102 | 19,102 | 0 |   0 | 1.0000 | 1.0000 | 1.0000 | 0.000000 |
| Fuzzy | 11,616 | 11,492 | 5 | 124 | 0.9996 | 0.9893 | 0.9944 | 0.000057 |
| Gear  | 17,301 | 17,204 | 1 |  97 | 0.9999 | 0.9944 | 0.9972 | 0.000012 |
| RPM   | 17,725 | 17,721 | 0 |   4 | 1.0000 | 0.9998 | 0.9999 | 0.000000 |

Identical decisions with the numpy fast path and the C kernel (Gear checked on both).

## BBB per-frame cost by implementation (feature extraction + inference, Python 3.4.2 / numpy 1.8.2)

| Path | Mean | p50 | p99 | Max | Notes |
|---|---|---|---|---|---|
| numpy dense, batch 32 (gear, slice w/o attacks) | 591.4 us | 450.7 us | 4,969.9 us | 10,713.1 us | batch-of-32 inference 15.8 ms mean |
| numpy fast path, batch 1 (gear) | 1,318.6 us | 1,051.0 us | 6,684.2 us | 11,575.8 us | |
| Python features + C MLP kernel (4 attacks) | 593.5-610.2 us | 475-488 us | ~5,000 us | ~10,500 us | ctypes marshalling dominates |
| **C features + C MLP (--cfull), DoS** | **95.2 us** | 78.0 us | **180.0 us** | 9,236.4 us | one ctypes call per frame |
| **C features + C MLP (--cfull), Fuzzy** | **96.7 us** | 79.2 us | **179.5 us** | 9,259.9 us | |
| **C features + C MLP (--cfull), Gear** | **96.2 us** | 78.7 us | **176.3 us** | 9,496.5 us | |
| **C features + C MLP (--cfull), RPM** | **97.1 us** | 79.6 us | **180.5 us** | 9,228.3 us | |

Budget at saturated 500 kbit/s: 191 us/frame. With --cfull the detections are identical to the Python paths (same TP/FP/FN on all four attacks) and per-frame cost drops ~6x (595 -> 96 us mean). Mean 96 us = ~10,400 frames/s sustained (2x a saturated bus); p99 176-181 us is inside the 191 us budget. Max ~9.2-9.5 ms outliers (Python GC / scheduler) are absorbed by the socket buffer (~48 frames at full load).
Lesson for the paper: on a Cortex-A8 the cost is dominated by interpreter work around the model, not by the 5.8k-parameter network itself.

# Live demo with the neural model on the bench, 2026-12-05

Ubuntu replays `gear_t100k.log` (17,301 attack frames) with `canplayer` onto the 500 kbit/s bus; BBB runs
`nn_eval.py live --iface can1 -m nn_sup.npz --threshold 4 --cfull mlp_kernel.so` (kernel timestamps on).

| Metric | Live on bus (BBB) | Offline, same frames (BBB) |
|---|---|---|
| Frames processed | 100,000 | 100,000 |
| Alarms | 17,198 | 17,205 (17,204 TP + 1 FP) |
| Socket drops | 0 | n/a |
| Per-frame cost mean / p50 | 174.8 / 122.7 us | 96.2 / 78.7 us |
| Per-frame cost p99 / max | 1,035.0 / 10,525.0 us | 176.3 / 9,496.5 us |

- Live alarms within 0.04% of offline (-7), no frames lost: the network detects gear spoofing in real time on a physical bus.
- Contrast with the timing baseline live (+7.8% alarms vs offline): the network's gap feature is normalised per ID and windowed, so replay jitter barely moves it.
- Live cost includes Python socket receive + ancillary-data parsing per frame; mean 175 us stays under the 191 us budget, p99 does not, bursts absorbed by the socket buffer (0 drops). A C receive loop would remove most of this overhead.
