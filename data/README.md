# Data

The experiments use the **HCRL Car-Hacking Dataset** (Hacking and Countermeasure Research Lab, Korea University;
Seo, Song and Kim, "GIDS: GAN based Intrusion Detection System for In-Vehicle Network", PST 2018).
It is not redistributed here. Download it from the HCRL datasets page (ocslab.hksecurity.net, "Car-Hacking Dataset")
and accept its terms.

Put these files in `data/raw/` (ignored by git):

| File | Frames | Attack frames |
|---|---|---|
| `normal_run_data.txt` | 988,871 | 0 |
| `DoS_dataset.csv` | 3,665,771 | 587,521 |
| `Fuzzy_dataset.csv` | 3,838,860 | 491,847 |
| `gear_dataset.csv` | 4,443,142 | 597,252 |
| `RPM_dataset.csv` | 4,621,702 | 654,897 |

The frame counts are what `ids/carhacking_to_candump.py` reported on our copy; check yours match.
