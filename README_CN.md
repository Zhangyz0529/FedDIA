# FedDIA 代码与结果整理目录

本目录为与v65稿件关联的代码及归档结果整理版本；整理分支不代表已完成正式Release或v65最终图件绑定。
保留实际执行快照，避免把旧结果、H及复核强行合成一个代码版本。原文件未修改。

## 从这里开始

```bash
# 在本目录执行；建议Python 3.9，主要历史版本见metadata/environment_recorded.json
pip install -r requirements-recorded.txt
python verification/verify_summaries.py
python examples/smoke_test.py
python scripts/train/reproduce_one.py --help
```

真实训练入口（需要另行取得指定哈希的CIC冻结数据，GPU编号按本机调整）：

```bash
python scripts/train/reproduce_one.py --data /path/to/frozen_CIC.pkl --output /path/to/new_output --arm H --seed 42 --gpu 0
# --arm M4 使用归档M4执行版本；不会覆盖已有输出。
```

重绘已归档图组：`python scripts/plot/replot_recorded.py --output /path/to/new_plot_output`。
这是2026-12-06图组，**不是已验收的v65最终图件**；含H的后续共同预算图须按最终工程另行绑定。

## 目录含义

|目录|内容|
|---|---|
|snapshots/|主实验、FIFO/LwF、Reservoir、阶段分配、近期外部方法、优化Re-Fed、AF-small、H、硬件复核和Protocol C各自执行代码|
|data_preparation/|v2/v3会话处理、来源校准、窗口匹配、优化提取和分组划分代码；保留历史版本结构|
|configs/|实际运行job.json，按实验组分别保存，含候选和复核，不全是正式测试运行|
|metadata/|冻结数据规则、已记录环境、选择与执行版本记录|
|results/|93正式运行及H/硬件复核、告警、缓存、候选和专项分析的CSV/JSON|
|scripts/|独立训练入口、绘图入口和历史分析工具|
|verification/|已有汇总结果复算入口|
|figures/|未舍入绘图数据、运行映射；不分发PDF/SVG/PNG成品，可运行脚本生成|
|third_party/|归档第三方运行依赖及已找到的许可；不是原作者官方完整复现包|
|docs/|使用限制、版本与材料对应说明|

结果复算、合成流程检查、真实数据重训是三种不同检查，不应混称已复现全部论文。

完整文件来源与SHA256见SOURCE_FILE_INDEX.csv；全目录完整性见SHA256SUMS.json；实验版本见SNAPSHOT_MAP.json。

## 本轮公开前修复

英文首页见README.md；当前数据准备说明见docs/DATA_PREPARATION_CURRENT.md。新增可移植重建与冻结人口导出入口。18条外部方法缺失runner已补齐，93条正式runner均能逐哈希定位，见metadata/FORMAL_93_RUNNER_BINDING.csv。图片成品不分发；当前文件与哈希清单已同步。项目许可、原始数据公开入口与v65最终绘图绑定仍待确认，不宣称已完成。

旧版仓库通过标签legacy-before-v65-20261209保留；当前整理位于prepare-v65分支。论文引用的旧commit仍保留，最终投稿引用应另行固定。
