# Current data preparation and historical records

## Current data vs earlier freeze notes

Formal CIC and USTC data were generated and used in the recorded runs. Their current manifest, frozen per-cell quotas and selected-population isolation records are in `metadata/frozen_data/{CIC_IDS,USTC}/`.
The earlier v2/v3 source documents retain their original stage statements (“training_allowed=False”, “formal_data_generated=False”, etc.). Those fields apply to the stage when the file was written; they are not a statement that the final FCL dataset was never generated. Do not edit frozen historical records to imply a different chronology.

## Portable source entry

The archived `run.py` files retain historical imports and are **not public launch commands**. Use:

```bash
python scripts/prepare_data/rebuild_data.py --help
python scripts/prepare_data/rebuild_data.py --stage cic-extract --check-imports
python scripts/prepare_data/rebuild_data.py --stage ustc-extract --check-imports
python scripts/prepare_data/rebuild_data.py --stage cic-partitions --check-imports
```

The wrapper creates a separate workspace with the original sibling module names. It does not alter archived source, change acceptance rules, train models or modify formal outputs. For real extraction:

```bash
python scripts/prepare_data/rebuild_data.py --stage cic-extract --workspace /path/to/fresh_work -- --data-root /path/to/raw_data --dataset CIC_IDS
python scripts/prepare_data/rebuild_data.py --stage ustc-extract --workspace /path/to/another_fresh_work -- --data-root /path/to/raw_data --dataset USTC
```

`--data-root` must follow the actual source filenames/directories used by `data_preparation/v2/rebuild.py::jobs` and `data_preparation/ustc_boundary/packet_rebuild.py::plan`. Prefix provenance, source-domain registry and calibration rules are retained. Obtaining those raw files and satisfying all source gates remain requirements. An import/CLI check is not evidence of successful full raw reconstruction.

## Frozen FCL population export (no training)

The final formal CIC input used task-role partition arrays, not simply the older generic v3 partition output. `data_preparation/task_role_partitions/` preserves those rules. USTC uses boundary-aware source partitions. These inputs must contain:

- `PARTITION_GATE.json` with PASS_PARTITIONS_AND_EVALUATION_POOLS;
- `group_components.csv` with identities, labels, split/dependency groups and content hashes;
- aligned `stat_raw.npy` and `sequence.npy`.

```bash
python scripts/prepare_data/export_frozen_population.py --dataset CIC_IDS --partitions /path/to/accepted/CIC_IDS --output /path/to/fresh_export
python scripts/prepare_data/export_frozen_population.py --dataset USTC --partitions /path/to/accepted/USTC --output /path/to/fresh_export
```

The export calls the original build function with frozen label-count quotas, without requiring the old diagnostic data pickle. The temporary label-only object supplies counts, never model features. It does not execute the archived main function, which also launches training.

The package does not yet offer an end-to-end, cross-machine, raw-PCAP-to-final-array certification. In particular, the archived task-role and USTC boundary orchestration contains historical source assumptions. No public frozen-data download URL is currently confirmed. This is a remaining release requirement, not a reason to retrain existing results.

## Verified export identity

Both accepted partition exports were executed during packaging: CIC 22,366 samples; USTC 22,319 samples. Sample-manifest SHA256 values match the original formal exports. Ordered labels, feature bytes, shapes and dtypes match the stored semantic identities. Pickle byte SHA256 values differ; the wrappers do not claim byte-for-byte reproduction.

For regenerated CIC files only, explicitly add `--allow-semantic-equivalent` to the H/M4 training command. The wrapper then requires the frozen semantic digest from `metadata/FROZEN_DATA_SEMANTIC_IDENTITY.json` and logs the actual file hash. This flag does not bypass input checking. Results are in `verification/DATA_EXPORT_ROUNDTRIP.json`.

The `cic-role-partitions` import check is also available; this is the task-role implementation relevant to the formal CIC source partitions, distinct from the generic `cic-partitions` stage.

2026-12-09第二轮修复：目标脚本父目录拥有最高搜索优先级；每个阶段在执行前核验依赖模块__file__，通用CIC分区显式检查r指向full_rebuild/run.py并含所需符号。四阶段真实依赖导入检查通过，注入错误run模块时拒绝执行。此前仅导入未报错的检查不足以确认模块身份。没有重跑正式实验。
