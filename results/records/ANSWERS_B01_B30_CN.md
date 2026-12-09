# FedDIA v62：B01–B30逐项事实与记录答案

核查日期：2026-12-08。范围：只核查B类事项，不修改论文，不新增训练，不执行C/D/E/F类任务。

**重要限制：本地未找到v62_A_only主文/补充文件。以下是可供该版本修订引用的记录层答案，不是对v62逐页逐表一致性验收。** “记录已确认”表示所列执行/代码/数据记录支持该结论；未核实项目明确保留，不按30/30全部通过处理。

## 优先结论

1. 64候选=27轮次+37参数；17项验证选择，另1项AF资源宽度选择，共18项检查。
2. 9.20%精确值为9.196421460607674%；Protocol A27条预算正式测试与B12条预算执行均满足各自上限。
3. **此前seed123 H/M4同RTX6000的说法错误**：H=RTX6000，M4=P5000；seed43亦跨型号。只有追加seed42明确在RTX6000型号复核；没有历史UUID不能提升为同一物理设备认证。
4. SSH联合预测现可精确报告：M0正确类型50/45/50，但同SSH子集告警99/98/97；大量argmax为BENIGN仍可能触发低阈值二元告警。
5. USTC25维来自实际捕获帧长度，不可套用其他管道同维的IP长度schema。序列不除255，也未清除所有TCP/IP标识。
6. 当前stage allocation前5轮当前batch匹配已确认，但未保存可比较初始模型哈希，不应写严格逐状态共同前缀。
7. Re-Fed5/5/5逐状态等价不自动扩展到所有6/6/10正式运行；跨采集只保留有限验收，外部测试未启动。

## B01｜词表、客户端—任务—类别及再次出现

**核验状态：记录已确认。**

新CIC固定类别编号为BENIGN=0、DDoS=1、DoS=2、FTP-Patator=3、PortScan=4、SSH-Patator=5；USTC为Benign=0、Htbot=1、Miuref=2、Neris=3、Virut=4。词表来自冻结manifest，不由训练seed重新生成。
每个client/task/split/class的真实支持数已导出B01_CLIENT_TASK_CLASS_SUPPORT.csv，旧类当前训练再次出现的client级映射已导出B01_REAPPEARANCE.csv。CIC客户端A的攻击顺序DoS→DDoS→PortScan，B为DDoS→DoS→FTP-Patator，C为PortScan→FTP-Patator→SSH-Patator，正常类持续出现；全局旧攻击类别会在后续其他客户端的当前训练再次出现。因此固定旧任务指标的后续改善不能全部称为纯保持或纯回放收益。

**证据入口：**
- [B01_CLIENT_TASK_CLASS_SUPPORT.csv](/home/zzu/zyz_workspace/TNSM/datasets/V_second_DSTA/Paper4_FCL/supplementary_data/v62_B_record_answers_20261208_v1/B01_CLIENT_TASK_CLASS_SUPPORT.csv)
- [B01_REAPPEARANCE.csv](/home/zzu/zyz_workspace/TNSM/datasets/V_second_DSTA/Paper4_FCL/supplementary_data/v62_B_record_answers_20261208_v1/B01_REAPPEARANCE.csv)
- [data_manifests.json](/home/zzu/zyz_workspace/TNSM/datasets/V_second_DSTA/Paper4_FCL/supplementary_data/session_retraining_20261205_v1/data_manifests.json)

**尚需处理：** 无需新增训练；最终v62表号/原文对应仍待取得v62_A_only后核对。

## B02｜实际组哈希划分和采样

**核验状态：记录已确认。**

实际算法：把字符串session-FCL-v1|<split_group_id>编码后取SHA256，转16进制整数对100取模；<70为train，70–79为val，其余为test。先分配整个依赖组件，才分配client/task样本；不是逐行随机70/10/20。
对每个(split,label)的可选client/task槽位，按SHA256(owner|sample_id)%槽位数分配；每格按SHA256(retain|sample_id)保留最小排名，容量沿用历史client/task/split/class支持模板。不足会产生BLOCKED，不通过换seed补齐。最终人数不必精确70/10/20。训练seed42/43/123不改变数据、评价人口或采样清单。原上游少样本角色分区的60/20/20不能照搬到新FCL。

**证据入口：**
- [prepare_session_retraining.py](/home/zzu/zyz_workspace/TNSM/datasets/V_second_DSTA/Paper4_FCL/prepare_session_retraining.py)
- [FROZEN_BUILD_RULES.json](/home/zzu/zyz_workspace/TNSM/datasets/V_second_DSTA/Paper4_FCL/supplementary_data/session_retraining_20261205_v1/data/CIC_IDS/FROZEN_BUILD_RULES.json)
- [FROZEN_BUILD_RULES.json](/home/zzu/zyz_workspace/TNSM/datasets/V_second_DSTA/Paper4_FCL/supplementary_data/session_retraining_20261205_v1/data/USTC/FROZEN_BUILD_RULES.json)
- [B01_CLIENT_TASK_CLASS_SUPPORT.csv](/home/zzu/zyz_workspace/TNSM/datasets/V_second_DSTA/Paper4_FCL/supplementary_data/v62_B_record_answers_20261208_v1/B01_CLIENT_TASK_CLASS_SUPPORT.csv)

**尚需处理：** 无需新增训练；最终v62表号/原文对应仍待取得v62_A_only后核对。

## B03｜CIC来源域匹配与消歧

**核验状态：记录已确认。**

已读取Monday–Friday五份SOURCE_POLICY.json，域级metric、offset_options_seconds、byte/clock consensus及锚点入口原样导出B03_DOMAIN_POLICIES.json；不是为所有域臆设一个时差。例Tuesday使用payload_len，允许10800/54000秒两种12小时表示，字节口径共识0.999193、时钟共识0.999866；CSV分钟精度是区间，不是微秒级起始时间认证。
同域双向元组内按观察会话构造包窗口，检查总包数、前后向包数/字节、持续时间2微秒数值容差与CSV时钟区间。全部CSV候选参与消歧；唯一窗口、唯一CSV归属且只跨一个观察会话才接受。无窗口、多窗口、多标签/行归属、跨会话、同键无效行、搜索不完整、时间区间触及缺失覆盖等均拒绝。包成员与拒绝原因在各域accepted_packet_membership.jsonl、matching_rejections.jsonl，见完整来源路径。

**证据入口：**
- [B03_DOMAIN_POLICIES.json](/home/zzu/zyz_workspace/TNSM/datasets/V_second_DSTA/Paper4_FCL/supplementary_data/v62_B_record_answers_20261208_v1/B03_DOMAIN_POLICIES.json)
- [rules_v3.py](/home/zzu/zyz_workspace/TNSM/datasets/V_second_DSTA/R1_5_session_rebuild_v3/rules_v3.py)
- [run.py](/home/zzu/zyz_workspace/TNSM/datasets/V_second_DSTA/R1_5_session_rebuild_v3/full_rebuild/run.py)

**尚需处理：** 无需新增训练；最终v62表号/原文对应仍待取得v62_A_only后核对。

## B04｜输入特征、匿名化、序列与标签

**核验状态：记录已确认；须避免套用错误schema。**

CIC77维按原CSV字段顺序读取，完整字段见B04_CIC77_FIELDS.csv；不是重新从包认证全部77个统计公式。USTC25维实际来自legacy FlowTracker，完整有序字段见B04_USTC25_FIELDS.csv：持续时间、方向包数/帧字节、方向/总体帧长均值标准差极值、IAT、包/帧字节率。这里长度是len(pkt_bytes)的捕获帧长度，不是另一个ip_packet_stats25_v1 schema的IP长度。不要因同为25维就套用其他数据管道的schema。
两者512序列取匿名化帧按序拼接前512字节，不足补零；模型加载转换float32，不除255。CIC匿名化清零Ethernet MAC、IPv4地址、TCP/UDP端口并重算校验和；实际函数未清除TCP seq/ack或IPv4 ID。USTC长度保持匿名化清零MAC、IPv4/IPv6地址、端口并重算网络/传输校验和，亦不能宣称清除了所有标识字段。
USTC Benign目录统一Benign，Malware使用来源文件stem标签，最终仅保留冻结五类。方向按端点字符串ip:port字典序，不能写成客户端→服务器的语义方向。

**证据入口：**
- [B04_CIC77_FIELDS.csv](/home/zzu/zyz_workspace/TNSM/datasets/V_second_DSTA/Paper4_FCL/supplementary_data/v62_B_record_answers_20261208_v1/B04_CIC77_FIELDS.csv)
- [B04_USTC25_FIELDS.csv](/home/zzu/zyz_workspace/TNSM/datasets/V_second_DSTA/Paper4_FCL/supplementary_data/v62_B_record_answers_20261208_v1/B04_USTC25_FIELDS.csv)
- [generate_ustc_multimodal.py](/home/zzu/zyz_workspace/TNSM/datasets/V_second_DSTA/USTC/generate_ustc_multimodal.py)
- [packet_rebuild.py](/home/zzu/zyz_workspace/TNSM/datasets/V_second_DSTA/R1_5_ustc_boundary_rebuild_v2/packet_rebuild.py)
- [rebuild.py](/home/zzu/zyz_workspace/TNSM/datasets/V_second_DSTA/R1_5_session_rebuild_v2/rebuild.py)
- [fcl_data_utils.py](/home/zzu/zyz_workspace/TNSM/datasets/V_second_DSTA/Paper4_FCL/supplementary_data/session_retraining_20261205_v1/code/fcl_data_utils.py)

**尚需处理：** 无需新增训练；最终v62表号/原文对应仍待取得v62_A_only后核对。

## B05｜数据、重叠与scaler版本绑定

**核验状态：记录已确认。**

CIC22366条、USTC22319条。数据SHA256分别为4eff543c1f8f2da76198662042522f686149978fdf0397388b31b91eb8303b6b与6d8f05ba907a0bb1b9d3a961d032a4654debff633b89268653fe87a9183a280f。正式运行的data_sha256与对应manifest绑定。
五类检查是session_id、source_group_id、split_group_id、content_hash、raw_record_hash；各自train/val、train/test、val/test交集均为0。原始输入对哈希覆盖全部44685条所选记录，并核对处理数组和标签对应。StandardScaler只拟合Task1训练，CIC5224、USTC5203条；拟合索引、scaler对象和均值方差重算已绑定。不是对原PCAP再做一次全量重建，也不是采集/主机隔离证明。

**证据入口：**
- [POPULATION_AND_PREPROCESSING.json](/home/zzu/zyz_workspace/TNSM/datasets/V_second_DSTA/Paper4_FCL/supplementary_data/session_final_delivery_20261205_v1/verification/POPULATION_AND_PREPROCESSING.json)
- [ARTIFACT_BINDINGS.json](/home/zzu/zyz_workspace/TNSM/datasets/V_second_DSTA/Paper4_FCL/supplementary_data/session_final_delivery_20261205_v1/verification/ARTIFACT_BINDINGS.json)
- [RUN_BINDINGS.csv](/home/zzu/zyz_workspace/TNSM/datasets/V_second_DSTA/Paper4_FCL/supplementary_data/session_final_delivery_20261205_v1/verification/RUN_BINDINGS.csv)

**尚需处理：** 无需新增训练；最终v62表号/原文对应仍待取得v62_A_only后核对。

## B06｜开发历史及外部采集资格

**核验状态：部分确认，完整历史待作者。**

已审阅来源资格范围为正式manifest涉及的CIC五个provenance domains、USTC十四个domains；每域均有当前训练/验证记录，未确认合格未开发外部采集。来源也已进入其他相关研究，但没有一份覆盖全部历史查看/选参行为的完整日志，不能补写具体人员或完整日期线。
可确认的顺序为来源修复→FCL冻结构造→验证候选选择→正式推理→汇总/核验/追加H与设备复核；文件mtime不能证明无测试反馈。新A仅称来源可追踪的组隔离受控评价，不称独立盲测。完整双输入独立跨采集外部测试未启动。

**证据入口：**
- [CAPTURE_ACCEPTANCE.csv](/home/zzu/zyz_workspace/TNSM/datasets/V_second_DSTA/Paper4_FCL/supplementary_data/head_and_capture_followup_20261206_v1/cross_capture_acceptance/CAPTURE_ACCEPTANCE.csv)
- [ACCEPTANCE_DECISION.json](/home/zzu/zyz_workspace/TNSM/datasets/V_second_DSTA/Paper4_FCL/supplementary_data/head_and_capture_followup_20261206_v1/cross_capture_acceptance/ACCEPTANCE_DECISION.json)

**尚需处理：** 完整开发使用历史及是否存在其他真正未开发来源需作者确认；本结论不等于穷尽全球或服务器所有数据。

## B07｜保留的CICDoH历史实验

**核验状态：部分确认：执行可绑定，物理配对未认证。**

历史CICDoH共有22278条，类别Benign/dns2tcp/dnscat2/iodine；数据哈希63e8fc3b7814efc1d75f0686b3f34316377e55376c7ca75f2c22552e94c88142，split_seed42，按owner client/task/class重新分层70/10/20。manifest明确READY_DIAGNOSTIC_ONLY、flow_alignment_validated=false、session_disjoint=false、time_disjoint=false。不能纳入本轮新A的CIC/USTC来源审计。
旧方法套件存在M0/M4/M5各三个CICDoH5/5/5正式运行；新93行没有DoH，其他保留外部DoH运行须依据v62实际表再逐个绑定。已导出B07_DOH_SUPPORT.csv和历史manifest。29维具体统计定义及原始双输入物理对应，不能仅凭pickle维度证明。

**证据入口：**
- [B07_DOH_MANIFEST.json](/home/zzu/zyz_workspace/TNSM/datasets/V_second_DSTA/Paper4_FCL/supplementary_data/v62_B_record_answers_20261208_v1/B07_DOH_MANIFEST.json)
- [B07_DOH_SUPPORT.csv](/home/zzu/zyz_workspace/TNSM/datasets/V_second_DSTA/Paper4_FCL/supplementary_data/v62_B_record_answers_20261208_v1/B07_DOH_SUPPORT.csv)
- [training_result.json](/home/zzu/zyz_workspace/TNSM/datasets/V_second_DSTA/Paper4_FCL/supplementary_data/feddia_method_suite_20261114_v1/runs/CIC_DOH_M0_5-5-5_s42/training_result.json)

**尚需处理：** 待最终v62明确保留的方法集合；历史生成代码仍须与29维原始含义及物理配对证据对应，不能补认证。

## B08｜模型、宽度、冻结与空客户端

**核验状态：部分确认。**

新A的M0：d→256/GN32/ReLU→48统计支路、Conv1d1→16→16/Pool32/Linear512→48序列支路、48维SE、拼接96、融合LN、96→32→96残差变换及加法后LN、scale16/margin0.2余弦头。M4保留相同编码器，无SE/Adapter、融合LN替为Identity、线性头；H只将M4分类规则换为M0余弦头。CIC参数M0=66182，M4=58902，H=58896。
M2/M3在Task1后冻结骨干，仅Adapter与classifier可训；冻结控制仍下载完整状态，上传规则另按实际keys记账。模型宽度和已执行参数完整表已导出B08_EXECUTED_MODEL_COUNTS.csv。新A的较宽对照为128；不能把旧96或统计模型改名并入新A。特定96配置如v62仍使用，必须指定真实运行再确认。
没有当前训练样本的客户端不参加该task聚合；全体无当前数据会抛错，不会仅凭历史回放假装有当前客户端。

**证据入口：**
- [B08_EXECUTED_MODEL_COUNTS.csv](/home/zzu/zyz_workspace/TNSM/datasets/V_second_DSTA/Paper4_FCL/supplementary_data/v62_B_record_answers_20261208_v1/B08_EXECUTED_MODEL_COUNTS.csv)
- [fcl_models_v4.py](/home/zzu/zyz_workspace/TNSM/datasets/V_second_DSTA/Paper4_FCL/supplementary_data/session_retraining_20261205_v1/code/fcl_models_v4.py)
- [run_federated_cl_v4.py](/home/zzu/zyz_workspace/TNSM/datasets/V_second_DSTA/Paper4_FCL/supplementary_data/session_retraining_20261205_v1/code/run_federated_cl_v4.py)
- [IMPLEMENTATION_CHECK.json](/home/zzu/zyz_workspace/TNSM/datasets/V_second_DSTA/Paper4_FCL/supplementary_data/head_and_capture_followup_20261206_v1/IMPLEMENTATION_CHECK.json)

**尚需处理：** 宽度96在v62中的具体执行身份待主文/表格定位；不自动补跑。

## B09｜64候选、17选择及配置绑定

**核验状态：记录已确认。**

64条候选=27个轮次候选+37个参数候选。27=core五方法×3轮次模板15+LwF3+近期外部FedCLASS/ReFed各3共6+优化ReFed3；37=DER++4+LwF系数3+两数据集FedCLASS各6/ReFed各6/AF各3共30。
17项验证选择=core6（DER参数1+预算5）、LwF2、近期外部8（参数6+预算2）、优化ReFed1。现有核验共18项，是额外加上AF-small资源宽度选择1；不能称18项都由验证分数选择。
全部选择seed42：最大终点验证固定任务平均macro-F1，平手较少实际duplex bytes，再按ID。参数先按数据集选择，随后CIC预算选择。候选原始分数、配置、实际字节与selected标记已导出；赢家用于预定42/43/123正式评价，不根据测试改选。

**证据入口：**
- [B09_CANDIDATES.csv](/home/zzu/zyz_workspace/TNSM/datasets/V_second_DSTA/Paper4_FCL/supplementary_data/v62_B_record_answers_20261208_v1/B09_CANDIDATES.csv)
- [VALIDATION_SELECTION_CHECKS.csv](/home/zzu/zyz_workspace/TNSM/datasets/V_second_DSTA/Paper4_FCL/supplementary_data/session_final_delivery_20261205_v1/verification/VALIDATION_SELECTION_CHECKS.csv)
- [selection.json](/home/zzu/zyz_workspace/TNSM/datasets/V_second_DSTA/Paper4_FCL/supplementary_data/session_retraining_20261205_v1/recent_externals/selection.json)
- [selection.json](/home/zzu/zyz_workspace/TNSM/datasets/V_second_DSTA/Paper4_FCL/supplementary_data/session_retraining_20261205_v1/executed_reuse/optimized/selection.json)

**尚需处理：** 无需新增训练；最终v62表号/原文对应仍待取得v62_A_only后核对。

## B10｜93/143与追加4次的关系

**核验状态：记录已确认。**

93是新CIC/USTC选定正式测试运行条目，143是包括候选、审计、续训在内的执行记录，前者为后者子集，不能相加为236。143分命名空间：core58、fifo_lwf13、reservoir3、allocation6、recent_externals52、复用reference1、优化复用7、AFsmall3。
其后新增H三个完整正式运行，以及RTX6000种子42 M4一个设备复核，共追加4次，均不在原93/143。可写原143次执行外追加4次，但不要把设备复核混成新三种子正式配置，亦不要把93自动改成97同口径主表运行。旧DoH、B/C更不属于这93条。

**证据入口：**
- [B10_EXECUTION_INDEX_143.csv](/home/zzu/zyz_workspace/TNSM/datasets/V_second_DSTA/Paper4_FCL/supplementary_data/v62_B_record_answers_20261208_v1/B10_EXECUTION_INDEX_143.csv)
- [RUN_BINDINGS.csv](/home/zzu/zyz_workspace/TNSM/datasets/V_second_DSTA/Paper4_FCL/supplementary_data/session_final_delivery_20261205_v1/verification/RUN_BINDINGS.csv)
- [PLAN.json](/home/zzu/zyz_workspace/TNSM/datasets/V_second_DSTA/Paper4_FCL/supplementary_data/head_and_capture_followup_20261206_v1/PLAN.json)
- [PLAN.json](/home/zzu/zyz_workspace/TNSM/datasets/V_second_DSTA/Paper4_FCL/supplementary_data/same_device_m4_20261206_v1/PLAN.json)

**尚需处理：** 无需新增训练；最终v62表号/原文对应仍待取得v62_A_only后核对。

## B11｜FedCLASS集合、边界及超参数

**核验状态：记录已确认，空旧类仅限本协议。**

代码中past是此前任务所有客户端当前训练类别的并集，current为当前任务并集，S=sorted(past∪current)，O=sorted(past)，N=current−past。蒸馏p=softmax(student[S]/T_new)，z=softmax(student[S]/T_old)，q=softmax(teacher[O]/T_old).detach；目标旧类部分置换为q×(1−sum(p[N]))，新类保留z；执行mean_batch(sum_class(p*log(clamped ratio)))×alpha，不乘T²，目标的新类/质量部分仍有学生梯度。
Task1只CE，不调用蒸馏。task>0才调用损失；本协议旧类集合非空。函数没有独立的通用空old保护，不能宣称任意空旧类情况都已执行核验。两数据集选中lr=.01、alpha=1、T_old=5、T_new=3；SGD momentum.9、weight_decay1e-5，每client-round重新创建；CE默认batch mean，蒸馏也batch mean，末批按实际batch长度计算。

**证据入口：**
- [run_recent_external.py](/home/zzu/zyz_workspace/TNSM/datasets/V_second_DSTA/Paper4_FCL/supplementary_data/session_retraining_20261205_v1/recent_externals/code/run_recent_external.py)
- [B11_B13_EXTERNAL_SELECTION.json](/home/zzu/zyz_workspace/TNSM/datasets/V_second_DSTA/Paper4_FCL/supplementary_data/v62_B_record_answers_20261208_v1/B11_B13_EXTERNAL_SELECTION.json)

**尚需处理：** 无需新增训练；最终v62表号/原文对应仍待取得v62_A_only后核对。

## B12｜Re-Fed PIM重要性及优化器

**核验状态：记录已确认。**

每task尾将旧buffer+当前样本组成pool，PIM以该client最后一轮本地模型初始化，近端锚为task终点全局模型；每个小批更新前计算当前PIM的逐样本CE对全部参数梯度平方范数。跨pass权重为1/(epoch+1)，默认三pass即1、1/2、1/3；不是对梯度范数开方，不是最后线性层梯度。
每步PIM目标CE+q/2×sum_all_params||p−anchor||²，q=(1−lambda)/(2lambda)，因此近端系数为(1−lambda)/(4lambda)。评分本身只含CE梯度，不含近端梯度。微批32、按pool固定顺序，分数降序、平手原pool索引升序，最多240。
主本地优化Adam lr=选中lr、weight_decay1e-4，每client-round重建；PIM为SGD，无额外momentum/weight_decay配置。CIC选lr=.001737670720958496、lambda=.5，USTC同lr、lambda=.2；均PIM3pass。逐样本scores/selected/labels保存selection/task*_client*.npz。

**证据入口：**
- [run_recent_external.py](/home/zzu/zyz_workspace/TNSM/datasets/V_second_DSTA/Paper4_FCL/supplementary_data/session_retraining_20261205_v1/recent_externals/code/run_recent_external.py)
- [run_recent_external.py](/home/zzu/zyz_workspace/TNSM/datasets/V_second_DSTA/Paper4_FCL/supplementary_data/session_retraining_20261205_v1/executed_reuse/optimized/code/run_recent_external.py)
- [B11_B13_EXTERNAL_SELECTION.json](/home/zzu/zyz_workspace/TNSM/datasets/V_second_DSTA/Paper4_FCL/supplementary_data/v62_B_record_answers_20261208_v1/B11_B13_EXTERNAL_SELECTION.json)

**尚需处理：** 无需新增训练；最终v62表号/原文对应仍待取得v62_A_only后核对。

## B13｜AF-FCL实际接口和训练目标

**核验状态：记录已确认（流量表示适配）。**

实际96维融合特征xa进入flow；分类器接口forward(x)返回prob,xa,logits，forward_from_xa经fc2(96→96)、LeakyReLU、fc_classifier得到prob/logits。flow为四层条件affine coupling，hidden512；small保留四层改hidden16。
flow当前目标为−mean(log p(xa|onehot y))；有历史flow时另采同batch数量旧类特征，增加0.4×历史生成特征负loglikelihood。分类生成支路每batch生成B个可用类特征：可信度由当前类xa_u均值/方差对应逐维Gaussian密度平均，当前缺该类则用prob_mean；prob_mean=mean(exp(log_prob/96))+eps，探索系数=.8×prob_mean+.2；加权生成NLL及教师输出蒸馏后乘flow_weight=.1。
真实样本支路为NLL+特征蒸馏(.1)+输出蒸馏(.1)，教师是前task终点global及本轮global，系数均1；输出采用原MultiClassCrossEntropy T=2。生成分支优化fc2，当前分支优化全部classifier，flow单独Adam；lr=flow_lr=.001、weight_decay1e-4，逐client-round重建。数值守卫将类方差下限设1e-6，梯度裁剪10；非浮点flow状态聚合用保留而非加权平均。不能省略这些适配而称原方法忠实原生复现。

**证据入口：**
- [run_recent_external.py](/home/zzu/zyz_workspace/TNSM/datasets/V_second_DSTA/Paper4_FCL/supplementary_data/session_retraining_20261205_v1/recent_externals/code/run_recent_external.py)
- [model.py](/home/zzu/zyz_workspace/TNSM/datasets/V_second_DSTA/Paper4_FCL/supplementary_data/session_retraining_20261205_v1/recent_externals/official/AF-FCL/FLAlgorithms/PreciseFCLNet/model.py)
- [B11_B13_EXTERNAL_SELECTION.json](/home/zzu/zyz_workspace/TNSM/datasets/V_second_DSTA/Paper4_FCL/supplementary_data/v62_B_record_answers_20261208_v1/B11_B13_EXTERNAL_SELECTION.json)

**尚需处理：** 无需新增训练；最终v62表号/原文对应仍待取得v62_A_only后核对。

## B14｜优化Re-Fed的复用与等价性范围

**核验状态：部分确认，不能扩大逐状态等价范围。**

逐状态等价报告针对同一个5/5/5参考和优化执行：15轮global state一致，当前batch/更新/损失一致，task1/2六个client缓存评分与选择一致，六次边界收据复用，终点PIM和无后续用途缓存准备省略。
当前6/6/10正式执行采用相同复用代码，保存reuse_events.json、round_state_hashes.json、communication_messages.json；task1/2尾下载PIM锚状态保存为handoff，下一task首轮直接重用而不再发classifier消息；task3不做无后续用途PIM。可以确认代码、事件和实际账本；没有为6/6/10每个seed再跑一个未优化逐状态对应版本，不能宣称全部当前正式运行与原版逐状态验证等价。

**证据入口：**
- [REFED_EXECUTION_EQUIVALENCE.json](/home/zzu/zyz_workspace/TNSM/datasets/V_second_DSTA/Paper4_FCL/supplementary_data/session_final_delivery_20261205_v1/verification/REFED_EXECUTION_EQUIVALENCE.json)
- [run_recent_external.py](/home/zzu/zyz_workspace/TNSM/datasets/V_second_DSTA/Paper4_FCL/supplementary_data/session_retraining_20261205_v1/executed_reuse/optimized/code/run_recent_external.py)
- [selection.json](/home/zzu/zyz_workspace/TNSM/datasets/V_second_DSTA/Paper4_FCL/supplementary_data/session_retraining_20261205_v1/executed_reuse/optimized/selection.json)

**尚需处理：** 如原文已有过度等价声明应收窄；当前不需要为措辞调整新增训练。

## B15｜AF-small三运行与误差棒

**核验状态：记录已确认。**

新增small为CIC fixed5/5/5三个seed42/43/123，终点F1分别59.542990%、59.451770%、38.677049%；均值52.557270%、样本SD12.020710%。实际duplex均值34.723537763MiB，样本SD约0.000020923MiB。图5误差棒对应三个训练seed，不是三个flow宽度。
资源选择在hidden16/32/64/128/256/512中按保守完整5/5/5字节上限取最大可行宽度16；16的保守界36510032bytes，32即44827922超37208796bytes。没有按测试性能选宽。继承hidden512的lr/flow_lr=.001、flow_weight.1及其余优化设置，仅宽度变化，不称作者推荐small最优点。

**证据入口：**
- [B15_FLOW_SELECTION.json](/home/zzu/zyz_workspace/TNSM/datasets/V_second_DSTA/Paper4_FCL/supplementary_data/v62_B_record_answers_20261208_v1/B15_FLOW_SELECTION.json)
- [main_per_seed.csv](/home/zzu/zyz_workspace/TNSM/datasets/V_second_DSTA/Paper4_FCL/supplementary_data/session_final_delivery_20261205_v1/tables/main_per_seed.csv)
- [FIGURE_CAPTIONS.csv](/home/zzu/zyz_workspace/TNSM/datasets/V_second_DSTA/Paper4_FCL/supplementary_data/figures_revision_20261206_v1/FIGURE_CAPTIONS.csv)

**尚需处理：** 无需新增训练；最终v62表号/原文对应仍待取得v62_A_only后核对。

## B16｜精确9.20%与预算

**核验状态：记录已确认（明确预算组范围）。**

共同预算内M0平均32726347.333333332bytes，优化ReFed平均36040812.333333336bytes；节省100×(1−M0均值/ReFed均值)=9.196421460607674%，显示9.20%。不是从31.21和34.37舍入数重新计算。
新A的27条预算选择正式测试均≤37208796bytes；AF-small三条固定5/5/5也在该上限内。该上限不是要求所有fixed对照都满足，AF512固定日程明显超出，不能假装预算内正式结果。
Protocol B上限24596190bytes，12条实际账本均满足。统计的是完整任务序列序列化消息上/下行字节及已计控制消息，不是实测网络wire bytes；不重复叠加已含元数据。

**证据入口：**
- [B16_EXACT_COMMUNICATION.json](/home/zzu/zyz_workspace/TNSM/datasets/V_second_DSTA/Paper4_FCL/supplementary_data/v62_B_record_answers_20261208_v1/B16_EXACT_COMMUNICATION.json)
- [B16_PROTOCOL_A_BUDGET.csv](/home/zzu/zyz_workspace/TNSM/datasets/V_second_DSTA/Paper4_FCL/supplementary_data/v62_B_record_answers_20261208_v1/B16_PROTOCOL_A_BUDGET.csv)
- [B16_PROTOCOL_B_BUDGET.csv](/home/zzu/zyz_workspace/TNSM/datasets/V_second_DSTA/Paper4_FCL/supplementary_data/v62_B_record_answers_20261208_v1/B16_PROTOCOL_B_BUDGET.csv)
- [VERIFICATION.json](/home/zzu/zyz_workspace/TNSM/datasets/V_second_DSTA/Paper4_FCL/supplementary_data/session_final_delivery_20261205_v1/verification/VERIFICATION.json)

**尚需处理：** 无需新增训练；最终v62表号/原文对应仍待取得v62_A_only后核对。

## B17｜均值、SD、配对及舍入

**核验状态：部分确认：记录可重算，v62全文未绑定。**

93运行绝对指标已从未舍入CSV按同dataset/namespace/arm/role/schedule重算mean与ddof=1样本SD；结果B17_RECOMPUTED_SUMMARY.csv。配对是同seed42/43/123先相减，再求均值、SD、中位数和正向个数；pp为百分数指标之差，不能把比例差误报为百分点。
H三运行和额外M4复核均各自单列，不能把复核替换默认三seed后不说明。显示精度仅在最终格式化做，不先round再求差。
没有v62_A_only主文和补充文件，不能声称摘要、表2–11及S3–S22已逐单元格一致；当前只完成底层记录核验及源汇总重算。

**证据入口：**
- [B17_RECOMPUTED_SUMMARY.csv](/home/zzu/zyz_workspace/TNSM/datasets/V_second_DSTA/Paper4_FCL/supplementary_data/v62_B_record_answers_20261208_v1/B17_RECOMPUTED_SUMMARY.csv)
- [paired_effects.csv](/home/zzu/zyz_workspace/TNSM/datasets/V_second_DSTA/Paper4_FCL/supplementary_data/session_final_delivery_20261205_v1/tables/paired_effects.csv)
- [PAIRED_EFFECTS.csv](/home/zzu/zyz_workspace/TNSM/datasets/V_second_DSTA/Paper4_FCL/supplementary_data/head_and_capture_followup_20261206_v1/PAIRED_EFFECTS.csv)

**尚需处理：** 取得最终v62_A_only后再进行全表/图/摘要绑定；本轮不修改论文。

## B18｜H/M4硬件、批次和同设备措辞

**核验状态：部分确认；发现此前硬件描述错误。**

逐运行真实GPU：seed42 H=RTX6000，原M4=P5000；seed43 H=P5000，原M4=RTX6000；seed123 H=RTX6000，原M4=P5000。此前“seed123原配对两者均为RTX6000”应纠正。三个原配对135个client调用的当前及回放batch哈希均匹配。
追加seed42 M4在GPU index0的RTX6000执行，从Task1开始，终点79.923189%；已有H为94.471175%，H−新M4=14.547986pp。与原M4/H的45次当前和回放批次哈希一致，原结果不覆盖。
现有记录保存GPU型号与启动索引，未保存两次历史执行可比的GPU UUID/序列号。因此可确认同型号/同配置索引复核，不能仅凭这些证明同一物理设备，也不能把seconds用于速度比较。

**证据入口：**
- [B18_HARDWARE.csv](/home/zzu/zyz_workspace/TNSM/datasets/V_second_DSTA/Paper4_FCL/supplementary_data/v62_B_record_answers_20261208_v1/B18_HARDWARE.csv)
- [BATCH_HASH_COMPARISON_135_CALLS.csv](/home/zzu/zyz_workspace/TNSM/datasets/V_second_DSTA/Paper4_FCL/supplementary_data/head_reviewer_entry_20261206_v1/BATCH_HASH_COMPARISON_135_CALLS.csv)
- [VERIFICATION.json](/home/zzu/zyz_workspace/TNSM/datasets/V_second_DSTA/Paper4_FCL/supplementary_data/same_device_m4_20261206_v1/VERIFICATION.json)
- [BATCH_HASH_COMPARISON_45_CALLS.csv](/home/zzu/zyz_workspace/TNSM/datasets/V_second_DSTA/Paper4_FCL/supplementary_data/same_device_m4_20261206_v1/BATCH_HASH_COMPARISON_45_CALLS.csv)

**尚需处理：** 物理GPU身份若必须写实需当时UUID/设备资产日志；不以当前nvidia-smi补造历史证据。

## B19｜M0–M3共享前缀及冻结

**核验状态：记录已确认。**

每seed的M1/M2/M3显式加载M0的Task1检查点，从Task2续训；Task1状态逐张量相等。Task1成本仍计入完整序列，回放缓存从之前训练样本按同规则确定性重建，优化器原本逐client-round重建，不遗漏持久优化器状态。
核验三个seed的全部当前批次哈希一致；ER开启的M0/M2回放抽样哈希一致。M2/M3后续冻结骨干，仅Adapter/classifier可训。不能把有回放与无回放说成同回放曝光，或把这组共享Task1事实套到allocation或H。

**证据入口：**
- [ablation_matching_checks.json](/home/zzu/zyz_workspace/TNSM/datasets/V_second_DSTA/Paper4_FCL/supplementary_data/session_final_delivery_20261205_v1/verification/ablation_matching_checks.json)
- [run_method_suite.py](/home/zzu/zyz_workspace/TNSM/datasets/V_second_DSTA/Paper4_FCL/supplementary_data/session_retraining_20261205_v1/core/code/run_method_suite.py)
- [run_federated_cl_v4.py](/home/zzu/zyz_workspace/TNSM/datasets/V_second_DSTA/Paper4_FCL/supplementary_data/session_retraining_20261205_v1/core/code/run_federated_cl_v4.py)
- [shared_prefix.json](/home/zzu/zyz_workspace/TNSM/datasets/V_second_DSTA/Paper4_FCL/supplementary_data/session_retraining_20261205_v1/core/runs/CIC_IDS_M2_5-5-5_s42/shared_prefix.json)

**尚需处理：** 无需新增训练；最终v62表号/原文对应仍待取得v62_A_only后核对。

## B20｜缓存覆盖、曝光与获取代价

**核验状态：记录已确认；解释限定完整策略。**

分母81=三个seed×三个client×三个task中本地已见类别条目的总数，不是81条记录或格均值。由逐seed实际count==0且seen=True计数，FIFO54/81，M0与Reservoir各0/81；不能从热图均值舍入推缺失。
三策略当前总回放呈现均159360，容量240、权重.5。Task2获取均值M0=88.289567%、FIFO=92.155976%、Reservoir=94.285043%；M0终点对Reservoir平均高1.486236pp，但Task2获取低5.995476pp。说明记忆策略有阶段取舍，不是每指标提升。
FIFO保留冻结输入顺序最近记录，不是真实采集时间认证；与配额策略或Reservoir比较同时含配额和时间/随机保留方式，不能称纯类别均衡因果效应。

**证据入口：**
- [buffer_class_counts.csv](/home/zzu/zyz_workspace/TNSM/datasets/V_second_DSTA/Paper4_FCL/supplementary_data/session_final_delivery_20261205_v1/tables/buffer_class_counts.csv)
- [main_per_seed.csv](/home/zzu/zyz_workspace/TNSM/datasets/V_second_DSTA/Paper4_FCL/supplementary_data/session_final_delivery_20261205_v1/tables/main_per_seed.csv)
- [paired_effects.csv](/home/zzu/zyz_workspace/TNSM/datasets/V_second_DSTA/Paper4_FCL/supplementary_data/session_final_delivery_20261205_v1/tables/paired_effects.csv)
- [reservoir](/home/zzu/zyz_workspace/TNSM/datasets/V_second_DSTA/Paper4_FCL/supplementary_data/session_retraining_20261205_v1/reservoir)

**尚需处理：** 无需新增训练；最终v62表号/原文对应仍待取得v62_A_only后核对。

## B21｜阶段策略前缀、更新和曝光

**核验状态：部分确认：批次与计数确认，初态逐张量缺证。**

9/5/5和5/7/7各三个seed，每次总优化器更新均4731；回放呈现分别159360和223104。总19轮预算接近，但Task1前缀通信及后续回放曝光不同，必须解释为完整策略比较。
本轮直接核对两策略Task1前五轮的15个client调用，三个seed当前batch哈希均一致。然而并没有复用同一Task1完成检查点，未归档可比较的初始模型状态哈希；不同GPU执行时也不能由相同seed推断逐张量/损失严格相同。因此只能确认指定前缀的样本顺序匹配，不能声称所有初始状态及数值执行均严格匹配。

**证据入口：**
- [B21_ALLOCATION_PER_SEED.csv](/home/zzu/zyz_workspace/TNSM/datasets/V_second_DSTA/Paper4_FCL/supplementary_data/v62_B_record_answers_20261208_v1/B21_ALLOCATION_PER_SEED.csv)
- [B21_PREFIX_SCOPE.json](/home/zzu/zyz_workspace/TNSM/datasets/V_second_DSTA/Paper4_FCL/supplementary_data/v62_B_record_answers_20261208_v1/B21_PREFIX_SCOPE.json)
- [runs](/home/zzu/zyz_workspace/TNSM/datasets/V_second_DSTA/Paper4_FCL/supplementary_data/session_retraining_20261205_v1/allocation/runs)

**尚需处理：** 不为补充措辞重训；若要更强逐状态主张须原始初态或明确新实验。

## B22｜告警评分、1674操作点及历史差异

**核验状态：记录已确认；各批次必须分开。**

1674条只属于新93测试运行：run/seed/stage/population/目标FPR/阈值及计数均可定位，不包含追加H、M4复核，也不包含旧DoH或B/C。每模型每阶段按已见单任务及pooled人口，对1%和0.1%两个验证FPR目标校准。概率为float32；新A评分是非正常类别softmax概率求和。
新核心/H评价采用roc_curve(drop_intermediate=False)，候选为实际不同验证分数及首个+inf无告警阈值；满足FPR≤目标后按最大TPR、最小FPR、最大阈值选，测试score≥threshold。旧DoH方法套件代码亦采用该ROC/+inf实现，但具体运行应依保存evaluation逐条绑定，不与B混写。
历史Protocol B和部分旧A使用sklearn1.2.2的max(validation score)+1有限无告警阈值，不可倒改为+inf。已有108条历史规则核验只覆盖指定历史A/B，不代表全部旧运行。

**证据入口：**
- [ALARM_VALIDATION_TEST_INTEGER_COUNTS.csv](/home/zzu/zyz_workspace/TNSM/datasets/V_second_DSTA/Paper4_FCL/supplementary_data/session_revision_handoff_20261205_v1/specialist_evidence/ALARM_VALIDATION_TEST_INTEGER_COUNTS.csv)
- [ALARM_COUNTS_AND_THRESHOLDS.csv](/home/zzu/zyz_workspace/TNSM/datasets/V_second_DSTA/Paper4_FCL/supplementary_data/head_and_capture_followup_20261206_v1/ALARM_COUNTS_AND_THRESHOLDS.csv)
- [run_method_suite.py](/home/zzu/zyz_workspace/TNSM/datasets/V_second_DSTA/Paper4_FCL/supplementary_data/session_retraining_20261205_v1/code/run_method_suite.py)
- [run_method_suite.py](/home/zzu/zyz_workspace/TNSM/datasets/V_second_DSTA/Paper4_FCL/supplementary_data/feddia_method_suite_20261114_v1/code/run_method_suite.py)
- [HISTORICAL_THRESHOLDS_VERIFICATION.json](/home/zzu/zyz_workspace/TNSM/datasets/V_second_DSTA/Paper4_FCL/supplementary_data/v52_evidence_followup_20261204_v1/HISTORICAL_THRESHOLDS_VERIFICATION.json)

**尚需处理：** 无需新增训练；最终v62表号/原文对应仍待取得v62_A_only后核对。

## B23｜SSH同人口联合错误

**核验状态：记录已确认，现已可报告精确计数。**

已在同一终点Task3 SSH人口上，将样本ID、真实标签、argmax类别和终点pooled验证锁定阈值联合核对。M0三个seed支持均100，正确类型数50/45/50，二元告警检出99/98/97；错误类型但仍告警49/53/47，错误且漏警1/2/3。
更具体地，argmax为BENIGN有48/54/48条；其余错误主要为FTP-Patator（1/1/2）及seed42的DoS1条。argmax为BENIGN并不等于阈值告警漏检：本例阈值很低，非正常概率质量即使不足以赢得argmax，仍可触发二元告警。不能再写成所有类型错误都被分成其他攻击类。
逐样本900条结果（M0/M4/H各3seed×100）及9行联合计数已保存。此处二元统计仅SSH子集，不是把全任务TPR99.28%直接套到SSH。

**证据入口：**
- [B23_SSH_JOINT_COUNTS.csv](/home/zzu/zyz_workspace/TNSM/datasets/V_second_DSTA/Paper4_FCL/supplementary_data/v62_B_record_answers_20261208_v1/B23_SSH_JOINT_COUNTS.csv)
- [B23_SSH_SAMPLE_OUTCOMES.csv](/home/zzu/zyz_workspace/TNSM/datasets/V_second_DSTA/Paper4_FCL/supplementary_data/v62_B_record_answers_20261208_v1/B23_SSH_SAMPLE_OUTCOMES.csv)

**尚需处理：** 无需新增训练；最终v62表号/原文对应仍待取得v62_A_only后核对。

## B24｜Protocol B重复候选与任务分配

**核验状态：部分确认：计数算法已确认，逐成员清单待补。**

代码先在候选池计算float32原始77维向量SHA256，隔离跨day出现的向量所有候选成员1957条；随后在剩余候选中按(day,vector hash)检查二元标签冲突，另隔离2条。因此两计数是顺序排除、不重叠的候选成员，不是1957个重复组，也不是最终13200选中记录删除1957条。之后同day同向量按固定priority保留一个。
Protocol B最终train7200、val3000、test3000，总13200；训练Tuesday/Wednesday，验证Friday，测试Thursday；仅统计输入二分类，subtype仅作来源/告警分析。源码按固定priority候选池及预定配额采样，最终样本的client/task/原标签/来源由provenance.parquet与支持CSV绑定。
现有audit_report保留计数及排除规则，未发现一份独立导出的全部1957+2逐成员隔离清单。不能声称本轮逐成员复核完成；重建该清单需按相同源码和原CSV重新生成候选日志，本轮未进行。

**证据入口：**
- [build_stat_source_binary.py](/home/zzu/zyz_workspace/TNSM/datasets/V_second_DSTA/Paper4_FCL/data_pipeline/build_stat_source_binary.py)
- [audit_report.json](/home/zzu/zyz_workspace/TNSM/datasets/V_second_DSTA/Paper4_FCL/supplementary_data/independent_stat_binary_v1_20261110/data/audit_report.json)
- [provenance.parquet](/home/zzu/zyz_workspace/TNSM/datasets/V_second_DSTA/Paper4_FCL/supplementary_data/independent_stat_binary_v1_20261110/data/provenance.parquet)

**尚需处理：** 如审稿确需逐候选隔离成员表，后续可做数据日志重建，不涉及训练；本轮如实保留缺口。

## B25｜Protocol B十二执行阈值与整数计数

**核验状态：记录已确认。**

方法Small5/Small9/FullReplay/FedDIAStat×seed42/43/123共12，三阶段1%目标共36行整数计数已导出，Task1十二条验证/测试均TP=0、FP=0、TN=1500、FN=1500。
Task1有正TPR的最小验证FPR跨运行范围4.2%至100%，没有满足1%且有正TPR的候选。保存的阈值多为大于1的有限max(score)+1；Small9 seed123显示为1（需用完整float而非显示值判断），无一应擅自改成+inf。阈值超过1是历史无告警候选约定，不意味着概率大于1。验证锁定阈值在测试原样使用。

**证据入口：**
- [B25_PROTOCOL_B_INTEGER_COUNTS.csv](/home/zzu/zyz_workspace/TNSM/datasets/V_second_DSTA/Paper4_FCL/supplementary_data/v62_B_record_answers_20261208_v1/B25_PROTOCOL_B_INTEGER_COUNTS.csv)
- [B25_ROC_AND_THRESHOLDS.csv](/home/zzu/zyz_workspace/TNSM/datasets/V_second_DSTA/Paper4_FCL/supplementary_data/v62_B_record_answers_20261208_v1/B25_ROC_AND_THRESHOLDS.csv)
- [verification.json](/home/zzu/zyz_workspace/TNSM/datasets/V_second_DSTA/Paper4_FCL/supplementary_data/independent_stat_binary_v1_20261110/verification.json)

**尚需处理：** 无需新增训练；最终v62表号/原文对应仍待取得v62_A_only后核对。

## B26｜ROC最大值身份与稳定评分

**核验状态：记录已确认。**

原Task1测试最大AUC=0.831106，来自Small5 seed123；经验FPR≤1%的最大测试TPR=0.001333333比例=0.133333%，来自Small9 seed43。这是不同运行的两个最大值，不能合成同一模型性能；测试ROC只作事后诊断，不用于选阈值。
替代分数由1−P(BENIGN)改为正类概率质量，同一保存概率上的有限精度诊断，在原验证人口独立重新校准。Small5 seed43替代后测试TPR仍0，但FPR从0增至0.01，即1500正常记录中的15个额外FP；不是15个额外TP，也不能说替代实现完全不改变校准结果。终点两分数计数相同应仅用于已核验终点批次。
不重训、不回填原冻结主表；替代分析明确标POSTHOC_NUMERICAL_DIAGNOSTIC_NOT_MAIN_PROTOCOL。

**证据入口：**
- [B26_ROC_IDENTITIES.json](/home/zzu/zyz_workspace/TNSM/datasets/V_second_DSTA/Paper4_FCL/supplementary_data/v62_B_record_answers_20261208_v1/B26_ROC_IDENTITIES.json)
- [B26_STABLE_SCORE_DIAGNOSTICS.csv](/home/zzu/zyz_workspace/TNSM/datasets/V_second_DSTA/Paper4_FCL/supplementary_data/v62_B_record_answers_20261208_v1/B26_STABLE_SCORE_DIAGNOSTICS.csv)
- [NUMERICAL_DIAGNOSTIC.md](/home/zzu/zyz_workspace/TNSM/datasets/V_second_DSTA/Paper4_FCL/supplementary_data/manuscript_B_evidence_20261110_v1/stable_score_diagnostics/NUMERICAL_DIAGNOSTIC.md)

**尚需处理：** 无需新增训练；最终v62表号/原文对应仍待取得v62_A_only后核对。

## B27｜Worst subtype指标聚合顺序

**核验状态：记录已确认。**

实际先对每method/seed在终点stage3、验证目标1%锁定的同一测试阈值下，计算每个非BENIGN原始subtype的二元告警召回；该seed取所有subtype最小值，再跨三个seed求均值（及需要时样本SD）。不是先跨seed平均每subtype再取最小值。
原source_subtype_results保存support；它不是正确subtype分类召回，因为模型只有二分类头。SQL Injection支持13，Infiltration支持28，稀疏subtype的极端值必须说明。min遇到平手按已有列表顺序选择名字，不代表只有该类型最低；数值同为0也不能替换聚合定义。

**证据入口：**
- [run_source_stat_core.py](/home/zzu/zyz_workspace/TNSM/datasets/V_second_DSTA/Paper4_FCL/run_source_stat_core.py)
- [report_source_stat_core.py](/home/zzu/zyz_workspace/TNSM/datasets/V_second_DSTA/Paper4_FCL/report_source_stat_core.py)
- [source_subtype_results.csv](/home/zzu/zyz_workspace/TNSM/datasets/V_second_DSTA/Paper4_FCL/supplementary_data/independent_stat_binary_v1_20261110/source_subtype_results.csv)
- [seed_results.csv](/home/zzu/zyz_workspace/TNSM/datasets/V_second_DSTA/Paper4_FCL/supplementary_data/independent_stat_binary_v1_20261110/seed_results.csv)

**尚需处理：** 无需新增训练；最终v62表号/原文对应仍待取得v62_A_only后核对。

## B28｜Protocol C身份与source holdout

**核验状态：记录已确认（区分三批证据）。**

原始C：Rbot/BENIGN统计二分类，capture44训练、45验证、51测试，两日程9/5/5及5/7/7各三个seed。六完整训练×三个task终点=18检查点。protocolC_source_fit后验重推理这18个检查点，43200条源训练预测、0优化步骤、0重新选阈值，不能计作18次新训练。
后续matched-model bridge另有冻结PLAN：5/7/7，FULL复用原三个late，FROZEN从共享Task1续训，PLAIN独立训练，LR为确定性集中参考，C=.1/1/10按验证选，不能计作联邦方法或三seed误差条。其四人口分析不是原两个日程轨迹的同一批实验。
source_unused=1200条，即每task/二元class200条，仍来自capture44；按固定哈希从未用eligible记录挑选，排除所有既有转换输入。DATA_ACCEPTANCE/FINAL_VERIFICATION确认ID和float32向量不交对应训练及已有输入、没有用模型分数筛选、未用于对应模型拟合。但它不是独立capture，也不是整个研究历史未开发盲测。该桥接曾有1次作废开发尝试，正式版本单列。

**证据入口：**
- [VERIFICATION.json](/home/zzu/zyz_workspace/TNSM/datasets/V_second_DSTA/Paper4_FCL/supplementary_data/protocolC_source_fit_20261113_v1/VERIFICATION.json)
- [PLAN.json](/home/zzu/zyz_workspace/TNSM/datasets/V_second_DSTA/Paper4_FCL/supplementary_data/evidence_bridge_20261121_v1/protocolC/PLAN.json)
- [DATA_ACCEPTANCE.json](/home/zzu/zyz_workspace/TNSM/datasets/V_second_DSTA/Paper4_FCL/supplementary_data/evidence_bridge_20261121_v1/protocolC/DATA_ACCEPTANCE.json)
- [FINAL_VERIFICATION.json](/home/zzu/zyz_workspace/TNSM/datasets/V_second_DSTA/Paper4_FCL/supplementary_data/evidence_bridge_20261121_v1/protocolC/FINAL_VERIFICATION.json)

**尚需处理：** 无需新增训练；最终v62表号/原文对应仍待取得v62_A_only后核对。

## B29｜公开版本、附件与访问

**核验状态：本地绑定可确认；外部公开事项未处理。**

实际执行代码SHA256、原快照路径、data/预测/结果入口由RUN_BINDINGS和SOURCE_FILES绑定；本次新增B类答案与计算表单独输出，不修改旧SHA清单。H本地审稿入口有两份快照、diff、运行配置、135调用哈希对照和reproduce_one.py，但未含完整数据与检查点。
沿用用户此前“GitHub公开内容不处理”的范围，本轮没有检查/修改远程commit、release或公开权限，也没有建立外部审稿URL。不能把本地可读、文件哈希或Git仓库当前HEAD当作论文指定公开版本；数据许可和共享条件亦需作者提供确认。

**证据入口：**
- [RUN_BINDINGS.csv](/home/zzu/zyz_workspace/TNSM/datasets/V_second_DSTA/Paper4_FCL/supplementary_data/session_final_delivery_20261205_v1/verification/RUN_BINDINGS.csv)
- [README_CN.md](/home/zzu/zyz_workspace/TNSM/datasets/V_second_DSTA/Paper4_FCL/supplementary_data/head_reviewer_entry_20261206_v1/README_CN.md)
- [SOURCE_FILES.json](/home/zzu/zyz_workspace/TNSM/datasets/V_second_DSTA/Paper4_FCL/supplementary_data/v62_B_record_answers_20261208_v1/SOURCE_FILES.json)

**尚需处理：** 作者确认论文对应commit/release、真实可访问地址和数据共享授权；不自动发布。

## B30｜摘要、Highlights与AI披露

**核验状态：部分事实确认；最终稿待提供。**

本地未找到v62_A_only主文及最终Highlights，故无法给出最终摘要词数、Highlights字符计数或声称与全部正文主张一致。JISA Guide页面本次访问失败，未臆填具体摘要上限。
可确认实际AI参与：OpenAI Codex辅助绘图代码、框架矢量布局、标签及图注整理；结果图通过Matplotlib从真实CSV生成，不是图像模型生成实验数据。框架图为解释性示意，结果图为数据可视化，两者披露位置不能混为一谈。
2026-12-08核对Elsevier官方当前政策：解释性图若AI辅助应在对应图注和一般声明披露；数据可视化须来自真实数据和可复现流程，并在Methods披露工具、版本、开发者。工具可写OpenAI Codex、开发者OpenAI，但确切历史模型/工具版本没有全部记录，不编造。作者是否完成最终人工审核和批准，须由作者确认。

**证据入口：**
- [plot_framework_revision_20261206.py](/home/zzu/zyz_workspace/TNSM/datasets/V_second_DSTA/Paper4_FCL/plot_framework_revision_20261206.py)
- [plot_all_figures_revision_20261206.py](/home/zzu/zyz_workspace/TNSM/datasets/V_second_DSTA/Paper4_FCL/plot_all_figures_revision_20261206.py)
- [VERIFICATION.json](/home/zzu/zyz_workspace/TNSM/datasets/V_second_DSTA/Paper4_FCL/supplementary_data/figures_revision_20261206_v1/VERIFICATION.json)

**尚需处理：** 需最终v62_A_only、Highlights及作者确认的实际AI工具版本/审核声明。官方政策：https://www.elsevier.com/about/policies-and-standards/generative-ai-policies-for-journals；Guide访问失败记录不得写成已查证。

## 材料性质与政策来源

本目录CSV/JSON是新提取/重算的证据视图；SOURCE_FILES.json记录本次实际读取源文件的哈希，不替代原始文件可访问性。现有核验报告的覆盖范围与本次直接计算区分列明；没有从头重建所有PCAP、重新训练或逐张量重验全部旧运行。

AI披露政策：[Elsevier官方政策](https://www.elsevier.com/about/policies-and-standards/generative-ai-policies-for-journals)。论文v62、最终Highlights和GitHub授权访问未纳入本次已确认事实。
