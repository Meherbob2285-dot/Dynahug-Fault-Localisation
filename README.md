# DynaHug fault localisation (text-generation cluster)

Locating the malicious call inside traces of malicious HuggingFace models (MalHug set), using
decision-tree and spectrum-based fault localisation (SBFL). Two views: **dynamic** (strace logs)
and **static** (pickle-opcode traces).

## Layout

```
ground_truth/   the ground truths (GT) and the checks that validate them
  Dynamic_Ground_Truth.xlsx   one "smoking-gun" syscall per MalHug model (sheet malhug_result_info)
  malhug_result_info.csv      static GT (MalHug CSV, the only GT used for static analysis)
  payload_crosswalk.csv       25 payload strings <-> static group <-> dynamic GT line
  GT_NOTES.md, gt_check/      known GT issues and the dynamic GT check outputs
dynamic/
  verify_dynamic_gt.py        checks the dynamic GT against raw strace logs (also the parser used by fl_tree.py)
  fl_tree.py                  dynamic fault localisation: decision tree, rarest-first baseline, SBFL
  results/                    report.txt, examples.md, decision_tree.png, per-log / per-group / chain CSVs
static/
  verify_static_gt_vm.py      checks the opcode traces against the MalHug CSV
  static_fl.py                static fault localisation (tree, baseline, SBFL)
  results/                    static_fl_report.txt, payload groups, API coverage, per-file CSV
docs/DynaHug_Results_Crosswalk.xlsx   static <-> dynamic results side by side
```

## Method in one paragraph

Each log is reduced to candidate units (one distinct suspicious syscall signature per log; for static,
one GLOBAL import / REDUCE call / pushed string). A candidate is malicious if it is in the
malicious call chain (dynamic: derived from the process tree; static: `GLOBAL exec`, the payload
string, the `exec` call). Candidates are ranked and scored with the metrics Prof Ezekiel asked for:

* **With PBU (perfect bug understanding):** is the first / any malicious call in the top-k?
* **Without PBU:** how much of the whole chain is in the top-k, reported by chain size,
  plus size-normalised R-precision.

Evaluation is **held-out-payload** 5-fold cross-validation: test payloads are never seen in training.

## Reproduce

```bash
pip install -r requirements.txt
# dynamic (needs the strace log folders)
python3 dynamic/fl_tree.py run --gt ground_truth/Dynamic_Ground_Truth.xlsx \
  --injected <MALHUG_injected_text-generation> \
  --clean-train <clean text-generation training_set> --clean-test <clean test_set> --out-dir out
# static (needs the opcode-trace tarballs)
python3 static/static_fl.py --injected static-text-classification.tar.gz \
  --benign static-traces-3k.tar.gz --malhug-csv ground_truth/malhug_result_info.csv \
  --out-dir out_static --no-position
```
The raw logs and traces are large and are not in this repo.

## Headline results

Dynamic (926 labelled injected logs, 23 payload groups, held-out payloads):

| Method | first call @1 | first call @3 | R-precision |
|---|---|---|---|
| Decision tree | 86.0% | 96.0% | 95.8% |
| Rarest-first baseline | 78.2% | 99.9% | 84.1% |
| SBFL single failing run | 44.2% | 70.0% | 77.6% |
| SBFL same-payload failing runs | 46.8% | 72.1% | 80.2% |
| SBFL pooled (Tarantula / Ochiai, D*) | 44.2% / 0.0% | 70.0% / 0.0% | 77.6% / 2.5% |

Decision tree, any malicious call in top-3: 100%. Whole chain in top-3: 75.3%. Chains of 7+ calls
are the hard case for every method (tree finds 25.6% of the chain in the top-3).

Per payload group, the tree worked on 18, partly on 5 and failed on 0 of 23; see
`dynamic/results/examples.md` for worked and failed cases of both the tree and SBFL.

Static (1,000 injected traces, 25 payload strings): all methods reach about 100% at top-3, but the
three chain tokens tie for top-1, so top-1 is not meaningful. The benign traces are a different
model family, so static detection numbers are an upper bound.

## Caveats

* Rarest-first beats the tree at top-3 (99.9% vs 96.0%); the tree is better at top-1 and R-precision.
* The `share of best possible` column in SBFL rows can exceed 100% (known metric issue); use R-precision there.
* GT issues are listed in `ground_truth/GT_NOTES.md` (e.g. `mkiani/gpt2-exec`).
