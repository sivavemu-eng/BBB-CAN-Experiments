# Running the experiments

`R` is the path of this repository, `D` a working folder with the dataset (e.g. `R/data/raw`).
Python scripts find their helper modules next to themselves, so they can be run from any folder.

## 1. Convert the dataset (Ubuntu)

```
cd $D
python3 $R/ids/carhacking_to_candump.py normal_run_data.txt benign.log
head -n 700000 benign.log > train.log          # first 700k frames train
tail -n +700001 benign.log > benign_test.log   # remaining 288,871 frames: held-out clean traffic
for a in DoS Fuzzy gear RPM; do python3 $R/ids/carhacking_to_candump.py ${a}_dataset.csv $a.log --labels $a.labels; done
```

## 2. Timing-rule baseline (Ubuntu)

```
python3 $R/ids/ids_baseline.py train train.log -o model.json
for a in DoS Fuzzy gear RPM; do python3 $R/ids/ids_baseline.py eval $a.log --labels $a.labels -m model.json; done
python3 $R/ids/ids_baseline.py eval benign_test.log -m model.json
# same test split as the neural model (last 30% of each capture)
for a in DoS Fuzzy gear RPM; do n=$(wc -l < $a.log); s=$((n*7/10)); tail -n +$((s+1)) $a.log > ${a}_test.log; tail -n +$((s+1)) $a.labels > ${a}_test.labels; python3 $R/ids/ids_baseline.py eval ${a}_test.log --labels ${a}_test.labels -m model.json; done
```

## 3. Neural models (Ubuntu, numpy only)

```
A="--attack DoS DoS.log DoS.labels --attack Fuzzy Fuzzy.log Fuzzy.labels --attack Gear gear.log gear.labels --attack RPM RPM.log RPM.labels"
python3 $R/ids/nn_train.py --mode supervised  --base model.json --benign train.log --benign-test benign_test.log $A --out nn_sup.npz
python3 $R/ids/nn_train.py --mode autoencoder --base model.json --benign train.log --benign-test benign_test.log $A --out nn_ae.npz
```
Each prints a results table with a threshold sweep and writes `<out>_results.md`. About 2 minutes of feature
extraction and 1 minute of training on a desktop.

## 4. On the BeagleBone Black

Test slices (100k frames from each test split, starting 1,000 frames before the first attack), copied with the code:
```
for a in DoS Fuzzy gear RPM; do st=$(grep -n -m1 '^1' ${a}_test.labels | cut -d: -f1); st=$((st>1000 ? st-1000 : 1)); tail -n +$st ${a}_test.log | head -n 100000 > ${a}_t100k.log; tail -n +$st ${a}_test.labels | head -n 100000 > ${a}_t100k.labels; done
head -n 100000 benign_test.log > benign_100k.log
scp $R/ids/*.py $R/ids/mlp_kernel.c model.json nn_sup.npz *_t100k.* benign_100k.log root@192.168.100.2:~
```
On the BBB:
```
gcc -O3 -mcpu=cortex-a8 -mfpu=neon -mfloat-abi=hard -ffast-math -shared -fPIC -o mlp_kernel.so mlp_kernel.c -lm
for a in DoS Fuzzy gear RPM; do python3 ids_baseline.py eval ${a}_t100k.log --labels ${a}_t100k.labels -m model.json; done
for a in DoS Fuzzy gear RPM; do python3 nn_eval.py eval ${a}_t100k.log --labels ${a}_t100k.labels -m nn_sup.npz --threshold 4 --cfull mlp_kernel.so; done
python3 nn_eval.py eval gear_t100k.log --labels gear_t100k.labels -m nn_sup.npz --threshold 4              # numpy path, for comparison
```
`nn_eval.py` paths: default numpy "fast" path; `--ckernel mlp_kernel.so` (C network, Python features);
`--cfull mlp_kernel.so` (features and network in C, one call per frame); `--dense` (reference).

## 5. Live on the bus

Start the detector on the BBB first and check it prints `kernel timestamps: True`; make sure no other
`candump` is running (`pkill candump`). Then replay **once** from Ubuntu and wait for the prompt.
```
# BBB
python3 ids_baseline.py live -m model.json --iface can1 --quiet
python3 nn_eval.py live --iface can1 -m nn_sup.npz --threshold 4 --cfull mlp_kernel.so --quiet
# Ubuntu
canplayer -I DoS_t100k.log can0=can0       # or gear_t100k.log for the neural demo
# BBB: Ctrl-C prints frames, alarms, socket drops, per-frame cost
```
