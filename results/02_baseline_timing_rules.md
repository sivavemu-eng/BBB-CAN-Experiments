# Baseline A (per-ID timing rules), HCRL Car-Hacking, Ubuntu desktop (x86) - run 2026-12-05

Training: first 700,000 frames of normal_run_data (358 s, 27 IDs; busiest 100 ms window = 203 frames).
Held-out benign: remaining 288,871 frames (benign_test.log, 148 s): 0 alarms (0 false alarms per hour; per-frame cost mean 0.4 us, p99 0.6 us, max 45.2 us).
Defaults: gap_factor 0.5 (x 1st-percentile benign gap), flood_factor 1.2, flood reported as bus events, not per-frame.

## Table: per-attack detection (frame level)

| Attack | Frames | Attack frames | TP | FP | FN | Precision | Recall | F1 | FPR | False alarms/h | Flood events |
|---|---|---|---|---|---|---|---|---|---|---|---|
| DoS   | 3,665,771 | 587,521 | 587,521 |   957 |      0 | 0.9984 | 1.0000 | 0.9992 | 0.000311 |  1,216.2 |   415 |
| Fuzzy | 3,838,860 | 491,847 | 486,765 | 2,122 |  5,082 | 0.9957 | 0.9897 | 0.9927 | 0.000634 |  1,392.2 |   488 |
| Gear  | 4,443,142 | 597,252 | 551,094 | 66,021 | 46,158 | 0.8930 | 0.9227 | 0.9076 | 0.017167 | 29,639.0 | 2,471 |
| RPM   | 4,621,702 | 654,897 | 613,834 | 75,321 | 41,063 | 0.8907 | 0.9373 | 0.9134 | 0.018988 | 26,638.7 | 2,705 |

Rule hits: DoS unknown_id 587,521 / too_fast 957; Fuzzy unknown_id 485,710 / too_fast 3,177; Gear too_fast 617,115; RPM too_fast 689,155.

## Table: per-frame processing cost on Ubuntu (Python 3, single thread)

| Capture | mean | p50 | p99 | max |
|---|---|---|---|---|
| DoS   | 0.4 us | 0.4 us | 0.9 us | 2,871.6 us |
| Fuzzy | 0.4 us | 0.4 us | 0.9 us | 2,894.1 us |
| Gear  | 0.4 us | 0.4 us | 0.8 us | 1,577.4 us |
| RPM   | 0.4 us | 0.4 us | 0.7 us | 3,049.3 us |

Budget at saturated 500 kbit/s bus (measured 5,235 fps): ~190 us/frame. Max outliers (~3 ms) are OS scheduling/GC, not steady state.

## Observations for the paper
- Injection attacks with new IDs (DoS uses ID 0x000, Fuzzy random IDs) are almost entirely caught by the unknown-ID rule: easy cases, consistent with the literature's near-perfect scores on this dataset.
- Spoofing attacks (Gear, RPM) reuse legitimate IDs, so only timing exposes them. F1 drops to ~0.91 and false alarms rise ~20x: genuine frames of the spoofed ID that sit next to injected ones are flagged, and injected frames that happen to land at a normal spacing are missed. This is the gap the learned model must close.

# Same detector on BeagleBone Black (Cortex-A8 1 GHz, Debian 8, Python 3.4.2) - run 2026-12-05

Input: first 100,000 frames of each capture (storage limit on the BBB); same model.json.

## Table: detection on BBB (100k-frame slices)

| Capture | Attack frames | TP | FP | FN | Precision | Recall | F1 | FPR |
|---|---|---|---|---|---|---|---|---|
| DoS    | 23,673 | 23,673 |    36 |   0 | 0.9985 | 1.0000 | 0.9992 | 0.000472 |
| Fuzzy  | 12,021 | 11,879 |    55 | 142 | 0.9954 | 0.9882 | 0.9918 | 0.000625 |
| Gear   | 18,817 | 18,072 | 2,102 | 745 | 0.8958 | 0.9604 | 0.9270 | 0.025892 |
| RPM    | 18,952 | 18,267 | 2,169 | 685 | 0.8939 | 0.9639 | 0.9275 | 0.026762 |
| Benign (held-out, 51 s) | 0 | - | 0 | - | - | - | - | 0 alarms |

Detection matches the Ubuntu run (same logic); slice-level differences come from the slice covering only the first part of each capture.

## Table: per-frame cost, Ubuntu vs BBB

| Capture | Ubuntu mean / p99 | BBB mean | BBB p50 | BBB p99 | BBB max |
|---|---|---|---|---|---|
| DoS    | 0.4 / 0.9 us | 50.2 us | 40.2 us | 105.2 us | 9,250.7 us |
| Fuzzy  | 0.4 / 0.9 us | 49.9 us | 40.4 us |  96.3 us | 9,438.5 us |
| Gear   | 0.4 / 0.8 us | 51.9 us | 41.4 us |  93.5 us | 9,220.6 us |
| RPM    | 0.4 / 0.7 us | 51.7 us | 41.1 us |  92.5 us | 9,075.8 us |
| Benign | -            | 48.8 us | 39.8 us |  78.7 us | 9,160.9 us |

Budget: saturated 500 kbit/s bus = 5,235 fps measured = 191 us/frame.
- BBB mean ~50 us -> ~20,000 frames/s sustained, ~3.8x headroom over a fully loaded bus.
- BBB p99 <= 105 us, inside the 191 us budget.
- Max ~9 ms outliers (Python GC / OS scheduling) = ~47 frames arriving meanwhile; absorbed by the socket receive buffer, but should be reported and is a reason for a C implementation in production.
- BBB is ~120x slower than the x86 desktop for this workload.

# Live demo on the bench (2026-12-05)

Ubuntu replays `DoS_100k.log` with `canplayer` (original timing) through the USB-CAN adapter onto the 500 kbit/s bus; the BBB runs `ids_baseline.py live` on can1 with kernel receive timestamps (SO_TIMESTAMPNS) and socket-overflow counting (SO_RXQ_OVFL). No other load on the BBB.

| Metric | Live on bus (BBB) | Offline, same 100k frames (BBB) |
|---|---|---|
| Frames processed | 100,000 | 100,000 |
| Alerts | 25,546 | 23,709 (23,673 TP + 36 FP) |
| Socket drops | 0 | n/a |
| Per-frame cost mean / p50 | 87.4 / 61.8 us | 50.2 / 40.2 us |
| Per-frame cost p99 / max | 234.7 / 12,528.4 us | 105.2 / 9,250.7 us |

Notes
- Zero frames lost: the detector kept up with the replayed DoS traffic in real time.
- +1,837 alerts live (+7.8%) vs offline. Likely cause: replay timing is not bit-exact (canplayer user-space pacing + USB adapter batching compress some gaps), so a few legitimate frames look "too fast". Live alerts are not labelled per frame, so this is an upper bound on extra false alarms, not a measured FPR.
- Live per-frame cost is higher than offline (socket receive + ancillary data parsing included). The p99 of 235 us exceeds the 191 us saturated-bus budget, but the mean (87 us) is well within it and the 1 MB socket buffer absorbed the bursts (0 drops).
- An earlier live attempt (old receive-time timestamps, two overlapping replays, a background candump) was discarded.

# Baseline A on the same test split as the neural model (last 30% of each capture), Ubuntu, 2026-12-05

| Attack | TP | FP | TN | FN | Precision | Recall | F1 | FPR | False alarms/h |
|---|---|---|---|---|---|---|---|---|---|
| DoS   | 21,164 |    18 | 1,078,550 |     0 | 0.9992 | 1.0000 | 0.9996 | 0.000017 |    98.0 |
| Fuzzy | 42,956 |   211 | 1,108,024 |   467 | 0.9951 | 0.9892 | 0.9922 | 0.000190 |   234.8 |
| Gear  | 62,762 | 7,553 | 1,256,353 | 6,275 | 0.8926 | 0.9091 | 0.9008 | 0.005976 | 4,303.0 |
| RPM   | 76,981 | 9,523 | 1,294,336 | 5,671 | 0.8899 | 0.9314 | 0.9102 | 0.007304 | 4,037.5 |

Note: attack-frame counts here (Fuzzy 43,423, Gear 69,037, RPM 82,652) match the neural test split exactly, confirming the same frames are compared.
