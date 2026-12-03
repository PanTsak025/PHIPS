# Evaluating PHIPS data with Orthrus (via PIDSMaker)

Goal: run Orthrus, unchanged, on data recorded by the PHIPS collector, with a labelled attack, so
its detection can be measured and later compared with our own model on identical input.

```
collector (benign days + 1 attack day)
   -> attack/label_attack.py        ground truth: the attack's nodes
   -> adapters/to_pidsmaker.py      4 Postgres tables + dataset config
   -> PIDSMaker: python pidsmaker/main.py orthrus PHIPS_KALI
```

PIDSMaker (github.com/ubc-provenance/PIDSMaker) is the Orthrus authors' framework: it runs Orthrus
and ~10 other detectors on any dataset stored in its `darpa_tc` database schema.

## 1. Data you need

PIDSMaker splits data by **whole calendar days** (in the timezone you choose):

| Role | Days | Content |
|---|---|---|
| train | as many as possible (Orthrus used 3-7) | normal use only |
| val | 1 | normal use only (sets the alert threshold) |
| test | 1 or more | normal use **plus** the attack |

Keep the collector running every day. Do the attack on a day you will use for testing.

## 2. Play a labelled attack (on a test day)

```bash
attack/run_attack.sh prepare          # once, a day or more before: creates decoy "secrets"
attack/run_attack.sh run run1         # as your normal user, ~2 minutes; keep using the PC normally
sudo python3 attack/label_attack.py ~/phips-attacks/run1/manifest.json /var/lib/phips/*.jsonl.gz
cat ~/phips-attacks/run1/labels.txt   # every line must be something the attack did
```

The attack is local and harmless: a C2 server on 127.0.0.1, a downloaded "update" script that
runs discovery commands, reads the decoy secrets, writes a DISABLED autostart entry, exfiltrates a
tar archive to the C2, beacons 5 times and removes everything it created.

Ground truth rules (same convention as the DARPA labels Orthrus is evaluated with): the attack's
processes, every file/pipe they wrote, files and sockets only they used; nodes that benign
processes also use (libc, /etc/passwd, the DNS resolver) are not labelled.

## 3. Convert to PIDSMaker

```bash
python3 adapters/to_pidsmaker.py /var/lib/phips/*.jsonl.gz --out ~/phips_db \
    --name PHIPS_KALI --timezone Europe/Athens \
    --ground-truth ~/phips-attacks/run1/ground_truth.csv ~/phips-attacks/run1/window.json
```

It prints events per day and the split it chose (test = the attack's day, val = the day before,
train = the rest). Override with `--train`, `--val`, `--test` (dates `YYYY-MM-DD`).
Expect ~1-2 minutes per day of data.

## 4. Load and run

With PIDSMaker's Docker setup (`docker compose -f compose-postgres.yml up -d`, then the pidsmaker
container), or a local Postgres + Python 3.11 environment (see section 5):

```bash
createdb -h localhost -U postgres phips_kali
cd ~/phips_db && psql -h localhost -U postgres -d phips_kali -f load.sql
# add ~/phips_db/dataset_config.py's entry to DATASET_DEFAULT_CONFIG in pidsmaker/config/config.py
cp -r ~/phips_db/Ground_Truth/orthrus/PHIPS_KALI PIDSMaker/Ground_Truth/orthrus/
cd PIDSMaker && python pidsmaker/main.py orthrus PHIPS_KALI --database_host localhost
```

Add `--cpu` without an NVIDIA GPU.

## 5. Without Docker (what was used to test this pipeline)

```bash
uv venv -p python3.11 pmenv && . pmenv/bin/activate
uv pip install torch==2.1.2 torch_geometric==2.6.1 psycopg2-binary tqdm scikit-learn==1.6.1 \
  networkx==3.2.1 xxhash==3.2.0 graphviz==0.20.1 psutil scipy==1.13.1 matplotlib==3.9.4 \
  wandb==0.24.2 chardet==5.2.0 nltk==3.8.1 igraph==0.11.5 gensim==4.4.0 pytz==2024.1 \
  pandas==2.3.3 yacs==0.1.8 numpy==1.26.4 wget==3.2 cairocffi==1.7.0 transformers==4.39.3 \
  gdown==5.2.0 umap-learn==0.5.6 flask==3.0.3
cd PIDSMaker && uv pip install --no-deps -e .
```

## Tested

The whole chain was run on 4 synthetic days (3 short benign captures and 1 with this attack,
moved to separate dates with `tests/shift_capture.py`): the adapter loaded 38,550 events, and
PIDSMaker's Orthrus ran construction, word2vec featurization, training and evaluation to the
end, finding all ground-truth nodes in its graphs ("65 / 65 ground-truth nodes"). The detection
scores of that run mean nothing (6 minutes of training data); real numbers need your benign days.
