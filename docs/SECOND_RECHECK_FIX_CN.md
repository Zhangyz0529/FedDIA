# 第二轮复查修复

复查指出的模块优先级问题成立：此前逐个insert(0)反转了预期搜索顺序，单纯导入成功不足以证明模块身份正确。

已修改scripts/prepare_data/rebuild_data.py：

1. 目标脚本父目录优先，依赖目录按显式顺序添加，不再反向插入。
2. 执行和导入检查均核验模块实际__file__。
3. cic-partitions明确断言r为v3/full_rebuild/run.py，同时检查stable、emit、CLASSES、write、HERE。
4. CIC提取额外核对rebuild及优化window_index；正式角色分区核对common；USTC提取核对rebuild。

在已安装dpkt的服务器环境重新执行四阶段检查，全部通过；还注入错误的预加载run模块，确认入口拒绝执行。具体路径记录见verification/DATA_ENTRY_MODULE_BINDINGS.json。

未修改历史代码快照、结果、数据或第三方依赖。未重训、未重新推理、未重复导出数据。
许可、公开数据入口和v65最终图件绑定仍按原文档列为待确认。服务器改动不会自动同步至移动硬盘副本。
