# bbb-can-experiments

Lightweight, deployable intrusion detection for the in-vehicle CAN bus, measured on a real bench:
an Ubuntu desktop replays attack traffic through a USB-CAN adapter onto a 500 kbit/s bus, and a
BeagleBone Black (TI AM335x, single-core Cortex-A8 at 1 GHz) detects it in real time.

This repository contains the code, the bench setup and the measured results behind the paper
*Lightweight, Deployable Anomaly Detection for In-Vehicle CAN: From Public Datasets to ECU Budgets*
(in preparation, IEEE SaTC 2027).

## What is in here

| Folder | Contents |
|---|---|
| [`ids/`](ids) | Detectors and tools: dataset converter, per-ID timing-rule baseline, neural MLP (numpy-only training, BBB inference in Python or C) |
| [`bench/`](bench) | Shell scripts to bring up networking and CAN on Ubuntu and the BBB after each reboot |
| [`docs/`](docs) | [Bench setup and wiring](docs/bench_setup.md), [step-by-step run instructions](docs/running.md) |
| [`results/`](results) | Every measured number used in the paper, with the command that produced it |
| [`data/`](data) | How to obtain the HCRL Car-Hacking dataset (not redistributed) |

## Headline results

HCRL Car-Hacking dataset, time-based split (test = last 30% of each capture), same test frames for every method.

| F1 | Timing rules (baseline) | Autoencoder (benign-only) | **MLP, 5,825 parameters** |
|---|---|---|---|
| DoS | 0.9996 | 0.6953 | **1.0000** |
| Fuzzy | 0.9922 | 0.6382 | **0.9977** |
| Gear spoofing | 0.9008 | 0.4924 | **0.9955** |
| RPM spoofing | 0.9102 | 0.3935 | **0.9999** |
| False alarms per hour on held-out clean traffic | 0 | 7,130 | **243** |

MLP at alarm threshold logit 4 (see the threshold sweep in [`results/03_neural_mlp.md`](results/03_neural_mlp.md)).

On the BeagleBone Black:

| | Result |
|---|---|
| Saturated 500 kbit/s bus received by the BBB | ~5,235 frames/s, 0 errors / drops / overruns -> budget **191 us per frame** |
| Timing-rule baseline, Python | 50 us mean, 105 us p99 per frame |
| MLP, Python features + numpy | 1,319 us mean (too slow) |
| MLP, features + network in C (`--cfull`) | **~96 us mean, ~180 us p99**, identical detections |
| Live: gear spoofing replayed over the physical bus, MLP on the BBB | 17,198 alarms vs 17,205 offline, **0 frames dropped** |

Takeaways: a tiny MLP closes the spoofing gap that timing rules leave; on a Cortex-A8 the cost is the code
around the model, not the model; and a benign-only autoencoder fails on this dataset because the benign
traffic inside the attack captures differs from the normal-driving capture.

## Quick start

```
git clone https://github.com/sivavemu-eng/bbb-can-experiments
cd bbb-can-experiments
# get the dataset into data/raw/ (see data/README.md), then follow docs/running.md
```

Requirements: Ubuntu with Python 3 and numpy, `can-utils`, a SocketCAN USB-CAN adapter; BeagleBone Black
(tested on the 2016 Debian 8 image: Python 3.4.2, numpy 1.8.2, gcc 4.9.2), SN65HVD230 3.3 V transceiver.
All Python code runs on Python 3.4+ with the standard library and numpy only.

## Original contribution

- A deployability-first evaluation of CAN intrusion detection: every detector is measured against the
  per-frame budget of a saturated bus on a low-end ECU-class processor, not only for accuracy.
- A same-split comparison of timing rules, a benign-only autoencoder and a 5.8k-parameter MLP on the
  HCRL Car-Hacking dataset, including false alarms per hour on held-out clean traffic and a threshold sweep.
- A C feature-and-inference pipeline that brings the MLP inside the budget on a Cortex-A8 with bit-identical
  decisions to the Python reference.
- A reproducible physical bench (Ubuntu + USB-CAN + SN65HVD230 + BeagleBone Black) with live replay
  results, including the effect of receive timestamps on timing-based detection.

## Citing

See [`CITATION.cff`](CITATION.cff). A DOI will be added when the first release is archived on Zenodo.

## License

MIT, see [`LICENSE`](LICENSE). The HCRL Car-Hacking dataset is not included and has its own terms.
