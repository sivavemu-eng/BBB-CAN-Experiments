# Neural IDS (supervised MLP), run 1 - Ubuntu, 2026-12-05 (as printed by nn_train.py)

Window 4, 41 features/frame -> input 164, layers [164, 32, 16, 1], 5,825 parameters.
Training: 2,000,000 windows (400k benign from train.log + 400k sampled from the first 70% of each attack capture), 5 epochs, 12 s/epoch, numpy 1.26.4.
Feature extraction: train 4 s, DoS 19 s, Fuzzy 21 s, Gear 23 s, RPM 24 s.
Test = last 30% of each capture (time-based split). Threshold: logit > 0 (p > 0.5).

| Attack | Test frames | Attack frames | TP | FP | FN | Precision | Recall | F1 | FPR |
|---|---|---|---|---|---|---|---|---|---|
| DoS   | 1,099,732 | 21,164 | 21,164 |  13 |  0 | 0.9994 | 1.0000 | 0.9997 | 0.000012 |
| Fuzzy | 1,151,658 | 43,423 | 43,385 |  88 | 38 | 0.9980 | 0.9991 | 0.9985 | 0.000079 |
| Gear  | 1,332,943 | 69,037 | 68,964 | 119 | 73 | 0.9983 | 0.9989 | 0.9986 | 0.000094 |
| RPM   | 1,386,511 | 82,652 | 82,651 |  15 |  1 | 0.9998 | 1.0000 | 0.9999 | 0.000012 |

Held-out benign (benign_test.log): 288,871 frames, 148 s, 289 false alarms (7,032.4 per hour; FPR 0.10%).

Notes
- Spoofing gap closed: Gear F1 0.9986 vs 0.9076 for the timing baseline; RPM 0.9999 vs 0.9134 (baseline numbers are over whole captures; a same-split baseline run is pending for a fair comparison).
- Trade-off: the baseline raised 0 alarms on held-out benign traffic; the network raises 289 (0.1%). Threshold sweep pending.
- Test portions contain fewer attack frames than the 30% share would suggest (e.g. DoS 21k of 588k), because attacks are not uniform over each capture.
