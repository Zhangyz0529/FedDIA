# 执行快照与复现范围

## 核心代码定位

- 模型：snapshots/core/fcl_models_v4.py（双分支、门控、Adapter、分类头）。
- 联邦客户端/训练、冻结、缓存、通信：snapshots/core/run_federated_cl_v4.py。
- M0–M6整体比较/批次记录/评价：snapshots/core/run_method_suite.py。
- FIFO和LwF：snapshots/fifo_lwf/run_external_fifo.py。
- Reservoir：snapshots/reservoir/，以目录内实际runner为准。
- 近期FedCLASS/Re-Fed/AF-FCL适配：snapshots/recent_externals/run_recent_external.py。
- Re-Fed实际复用：snapshots/refed_executed_reuse/run_recent_external.py。
- AF-small：snapshots/af_small/。
- H固定日程：snapshots/H_fixed/；H共同预算：snapshots/H_budget/。
- 硬件复核：snapshots/M4_hardware/；seed43原执行runner单独在M4_original中保留。
- 历史Protocol C：snapshots/protocolC/；它不是完整双输入独立外部验证。

core/code最后归档runner与早期已执行runner可能不同，不能把目录名称当作逐运行执行版本的证明。
请结合results/records/formal_run_bindings.csv、H_RUN_BINDINGS.csv、C_followup_run_bindings.csv和SEED43_CODE_CONFIG_AUDIT.json。

## 数据与命令

数据构造见data_preparation/v3及metadata/data_construction。v3优化提取脚本保留相对层级，依赖v2/rebuild.py等历史模块；部分历史入口使用原服务器绝对路径，尚不能声称从任意原始目录自动一键重建。
真实训练wrapper只覆盖CIC H/M4，要求冻结数据SHA256为4eff543c1f8f2da76198662042522f686149978fdf0397388b31b91eb8303b6b。
其他方法代码与job.json已提供，但完整跨机器调度入口仍需根据真实数据路径配置，不直接运行旧prepare/调度器。

验证候选与正式结果分别在results/records/validation_candidates_64.csv、validation_choices.csv、C03_VALIDATION_CANDIDATES.csv等。
H候选不并入原64条。93正式运行不包含所有后续执行，复核不得覆盖原结果。
seed43排查结论仍是根因未唯一确定，不将GPU差异当作已证实原因。

## 文件可追踪性

SOURCE_FILE_INDEX.csv记录复制文件的原始来源和内容哈希；新增便利脚本和修改过的相对路径代码另列GENERATED_FILES.md。
旧论文材料对应表保留在docs/previous_audit，含服务器路径，仅作历史定位。实际可下载内容以本目录文件清单为准。

## 公开入口更新

数据入口使用scripts/prepare_data/rebuild_data.py；冻结人口导出使用export_frozen_population.py，不直接启动历史调度器。18条recent_externals运行已补1845f612...原runner，93条逐运行映射见metadata/FORMAL_93_RUNNER_BINDING.csv。原runner与末次归档runner仅在超预算分支记录的dict构造方式有差异，详见recent_external_executed_vs_archived.diff；两版本均保留，不以该差异替代实际哈希对应。
