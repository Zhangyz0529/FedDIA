# 本轮新增/调整文件

README_CN.md、docs/、requirements-recorded.txt、.gitignore、SHA256SUMS.json和VERIFY_PACKAGE.json为本轮整理文档。
scripts/train/reproduce_one.py来自此前reviewer入口，仅修改实现目录定位，训练算法不变。
verification/verify_summaries.py仅修改CSV相对路径，计算不变。
scripts/plot/replot_recorded.py为原绘图脚本准备小型相对目录输入，不修改统计计算。
examples/smoke_test.py为合成CPU流程检查，不属于正式实验。
SOURCE_FILE_INDEX.csv重复目标仅保留最终复制版本。既有快照不重构、不互相覆盖。

本轮新增可移植data preparation wrapper、冻结人口导出wrapper、英文README、当前数据说明、93运行runner映射；补齐原外部runner。历史快照未修改。图片成品不分发，清单仅含实际文件。

新增verification/dataset_identity.py用于内容等价核验，verify_package.py用于只读目录检查。CIC和USTC已从现有验收分区重导出并逐记录确认内容等价；没有从原始PCAP重新提取。训练wrapper新增显式语义等价选项，仍记录实际文件哈希且不更改训练算法。

2026-12-09第二轮修复：目标脚本父目录拥有最高搜索优先级；每个阶段在执行前核验依赖模块__file__，通用CIC分区显式检查r指向full_rebuild/run.py并含所需符号。四阶段真实依赖导入检查通过，注入错误run模块时拒绝执行。此前仅导入未报错的检查不足以确认模块身份。没有重跑正式实验。

GitHub整理分支：更新中英文README版本说明和CITATION元数据；verify_package.py排除Git内部.git目录，使克隆后的工作区可执行完整性检查。历史实验快照不变。
