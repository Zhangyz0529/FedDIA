# FedDIA: implementations and archived evidence

This is a **code and archived-results preparation snapshot associated with manuscript v65**, not a certified one-command reproduction. Historical execution snapshots are preserved separately. No formal release is claimed by this preparation branch.

## What can be reproduced now?

| Workflow | Entry point | Scope |
|---|---|---|
| Recalculate archived results | `python verification/verify_summaries.py` | Key three-seed means, sample SDs and paired differences; no predictions reconstructed |
| Plot recorded results | `python scripts/plot/replot_recorded.py --output /path/to/new_plots` | December 6 figure set: 11 figures, 123 statistic series; not certified final v65 figures |
| Synthetic model flow check | `python examples/smoke_test.py` | CPU forward/update/replay/aggregation only; no paper accuracy claim |
| Source reconstruction entry | `python scripts/prepare_data/rebuild_data.py --help` | Portable workspace dispatcher; see data instructions |
| Export a frozen population | `python scripts/prepare_data/export_frozen_population.py --help` | Accepted partition arrays -> frozen quotas, group allocation, Task-1 scaler and FCL pickle; no training |
| Train CIC H/M4 | `python scripts/train/reproduce_one.py --help` | Requires the specified frozen CIC data hash and CUDA |
| Other methods | `snapshots/`, `configs/` | Archived implementations and job definitions; not all historical schedulers are portable |

## Environment

Recorded main environment: Python 3.9.25, PyTorch 2.1.2+cu121, NumPy 1.26.4, scikit-learn 1.2.2. See `metadata/environment_recorded.json`. The remaining dependencies in `requirements-recorded.txt` are not claims about exact historical versions. Install an appropriate CUDA-enabled PyTorch build if training.

```bash
pip install -r requirements-recorded.txt
python verification/verify_summaries.py
python scripts/prepare_data/rebuild_data.py --stage cic-extract --check-imports
python examples/smoke_test.py
```

Real training example, after obtaining the required frozen data:

```bash
python scripts/train/reproduce_one.py --data /path/to/frozen_CIC.pkl --output /path/to/new_run --arm H --seed 42 --gpu 0
```

## Contents and provenance

- `snapshots/`: separate core, baseline, replay, H and hardware implementations.
- `snapshots/executed_runners/`: exact historical recent-external runner referenced by 18 formal runs.
- `metadata/FORMAL_93_RUNNER_BINDING.csv`: **all 93 formal run runner hashes matched to packaged files**. This checks runner identity, not full environment or checkpoint reproduction.
- `data_preparation/`: archived construction and partition code. Historical statements such as “formal data not generated” describe earlier checkpoints, not current data availability.
- `results/`: archived tables, per-seed metrics, candidates, alarm counts and audits.
- `figures/`: **scripts' input data and mappings only; rendered PDF/SVG/PNG files are not distributed**. Generate them with the plotting command.
- `SOURCE_FILE_INDEX.csv`: copied-source provenance; only files actually present are listed.
- `SHA256SUMS.json`: hashes of the actual current package.

See [data preparation](docs/DATA_PREPARATION_CURRENT.md), [version mapping](docs/REPRODUCTION_AND_VERSIONS.md), [release limitations](docs/RELEASE_STATUS.md), and [third-party notices](docs/THIRD_PARTY_AND_RELEASE.md).

## Pending release decisions

The authors must choose the project license, confirm third-party redistribution conditions, supply real external data/checkpoint access locations, and bind the actual final v65 figure set. No license, DOI, remote release, missing data URL or v65 binding is invented here. Frozen training arrays and checkpoints are **not included**. Raw reconstruction and complete training have not been rerun for packaging.

Regenerated CIC exports can use the explicit `--allow-semantic-equivalent` training option. It verifies ordered feature/label content against the frozen semantic digest and records the actual pickle hash; it does not waive input identity checks. See `verification/DATA_EXPORT_ROUNDTRIP.json`.

## Repository versions

- `prepare-v65`: the reorganized code and archived-results preparation branch.
- [`legacy-before-v65-20261209`](https://github.com/Zhangyz0529/FedDIA/tree/legacy-before-v65-20261209): the repository state at commit `057f675` before this reorganization.
- The earlier paper-referenced commit `4ba5f7223f5f40cc6682cd5247f55fd48701a984` remains in the repository history.

A repository snapshot identifies a public package, not a single implementation used for every historical experiment. Use the run-to-snapshot records for execution identities. The manuscript's final code reference should use the actual commit selected for submission.
