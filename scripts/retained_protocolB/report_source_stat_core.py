"""Independent accounting and reporting for the source-day binary supplement."""
import csv,json,hashlib,statistics,os
from pathlib import Path
import numpy as np
ROOT=Path(__file__).resolve().parent
OUT=ROOT/'supplementary_data/independent_stat_binary_v1_20261110'
def read(p):return json.loads(Path(p).read_text())
def sha(p):return hashlib.sha256(Path(p).read_bytes()).hexdigest()
def save(p,x):Path(p).write_text(json.dumps(x,ensure_ascii=False,indent=2,allow_nan=False)+'\n')
def mean(v):return statistics.mean(v)
def sd(v):return statistics.stdev(v) if len(v)>1 else 0.
def write(p,rows):
 with Path(p).open('w',newline='') as f:
  w=csv.DictWriter(f,fieldnames=list(rows[0]));w.writeheader();w.writerows(rows)

def main():
 import pandas as pd
 from sklearn.metrics import f1_score,confusion_matrix
 plan=read(OUT/'training_plan.json');audit=read(OUT/'data/audit_report.json');rows=list(csv.DictReader((OUT/'seed_results.csv').open()))
 assert len(rows)==12
 checks=[]
 for run in sorted((OUT/'runs').glob('*/seed_*')):
  vr=read(run/'validation_result.json');tr=read(run/'test_result.json');records=read(run/'client_records.json')
  assert vr['cap_satisfied'] and vr['full_duplex_bytes']<=plan['cap_bytes']
  assert vr['full_duplex_bytes']==sum(r['uplink_bytes']+r['downlink_bytes'] for r in records)
  assert (OUT/'validation_complete.json').stat().st_mtime_ns < (run/'test_result.json').stat().st_mtime_ns
  for stage in (1,2,3):
   with np.load(run/f'task_{stage}/test_scores.npz') as a:y=a['y'];p=a['p'];ids=a['sample_id']
   with np.load(OUT/'data/test.npz') as a:assert np.array_equal(a['sample_id'],ids) and np.array_equal(a['y'],y)
   assert np.isfinite(p).all() and np.allclose(p.sum(1),1,atol=1e-6)
   metrics=tr['stages'][stage-1]['test'];score=100*f1_score(y,p.argmax(1),labels=[0,1],average='macro',zero_division=0)
   assert abs(score-metrics['pooled_macro_f1'])<1e-8
   assert confusion_matrix(y,p.argmax(1),labels=[0,1]).tolist()==metrics['confusion_matrix']
   with np.load(run/f'task_{stage}/validation_scores.npz') as a:vy=a['y'];vp=a['p']
   for point,record in zip(vr['stages'][stage-1]['thresholds'],tr['stages'][stage-1]['alarm']):
    t=float('inf') if point['threshold_positive_infinity'] else point['threshold']
    assert point['threshold']==record['threshold'] and point['threshold_positive_infinity']==record['threshold_positive_infinity']
    for yy,pp,c in [(y,p,record['test_counts']),(vy,vp,record['val_counts'])]:
     pos=1-pp[:,0]>=t;truth=yy==1;actual={'TP':int((truth&pos).sum()),'FP':int((~truth&pos).sum()),'TN':int((~truth&~pos).sum()),'FN':int((truth&~pos).sum())}
     assert all(c[k]==v for k,v in actual.items())
    assert record['val_counts']['FPR']<=record['target_val_fpr']
  checks.append({'method':vr['method'],'seed':vr['seed'],'all_stages_predictions_counts_verified':True,'cap_verified':True,'test_follows_validation_complete':True})
 for name,h in read(OUT/'code_manifest.json').items():assert sha(OUT/'code'/name)==h
 for name,h in read(OUT/'data/artifact_manifest.json').items():assert sha(OUT/'data'/name)==h
 assert sha(OUT/'EXPERIMENT_PLAN.md')==plan['source_plan_sha256']
 # Independently verify scaler fit uses Task1 training only.
 with np.load(OUT/'data/train.npz') as a:raw=a['stat_raw'].astype('float64');task=a['task']
 z=np.sign(raw)*np.log1p(np.abs(raw));mu=z[task==0].mean(0);scale=z[task==0].std(0);scale[scale==0]=1
 with np.load(OUT/'data/preprocessing.npz') as a:assert np.array_equal(mu,a['mean']) and np.array_equal(scale,a['scale'])
 prov=pd.read_parquet(OUT/'data/provenance.parquet')
 assert prov.groupby('source_group_id')['split'].nunique().max()==1
 assert len(prov)==len(set(prov['sample_id']))==13200
 assert read(OUT/'normalized_duplicate_check.json')['cross_split_duplicate_groups']==0
 for seed in (42,43,123):
  early=read(OUT/f'runs/Small9/seed_{seed}/validation_result.json')['stages'][0]['thresholds'][0]['val_counts']
  assert early['TPR']==0
 summary=[]
 methods=['Small5','Small9','FullReplay','FedDIAStat']
 for method in methods:
  group=[r for r in rows if r['method']==method]
  item={'method':method,'n_training_seeds':3,'n_test_source_groups':1}
  for key in ['task1_test_alarm_TPR','task1_test_alarm_FPR','task1_argmax_TPR','task1_argmax_FPR','final_pooled_macro_f1','final_test_alarm_TPR','final_test_alarm_FPR','weakest_subtype_alarm_recall','duplex_MiB']:
   v=[float(r[key]) for r in group];item[key+'_mean']=mean(v);item[key+'_sd']=sd(v)
  summary.append(item)
 write(OUT/'method_summary.csv',summary)
 save(OUT/'verification.json',{'runs':checks,'all12_passed':True,'source_groups_disjoint':True,'normalized_model_input_duplicates_across_splits':0,'preprocessing_fit_task1_train_only':True,'frozen_data_code_and_plan_hashes_unchanged':True,'all21_raw_row_recomputations_passed':all(x['row_recomputed'] for x in audit['independent_csv_recomputations']),'training_seeds_not_independent_source_validation':True,'protocol_scope':'binary stat-only capture-day heldout; not original multimodal source certification'})
 # Readable 1-page condensation; the original pretraining plan remains immutable.
 (OUT/'PLAN_ONE_PAGE.md').write_text(f'''# 实验计划阅读版（原冻结计划的简表）

原训练前文件：[EXPERIMENT_PLAN.md](EXPERIMENT_PLAN.md)，其SHA256已锁进training_plan.json。本阅读版仅汇总，不改原计划。

- **范围**：用户授权的CIC-IDS2017正常/攻击二分类、域增量、统计单模态补充；不替代原多类双模态结果。
- **来源**：训练周二/周三7200条，验证周五3000条，测试周四3000条。按采集日整组隔离，同日CSV合并。离线日留出，不是时间前推或新机构测试。
- **追溯**：CSV SHA256、数据行号、原Flow ID/端点/时间/标签、来源组、sample_id；AM/PM不确定性如实保留，不伪造精确UTC或物理会话。不使用字节序列。
- **输入**：77个原CSV统计字段；signed-log后只用Task1训练拟合标准化并冻结；标识、端点、协议、时间、来源均不入模。
- **四配置**：Small48 5/5/5；Small48 9/5/5；Full128+Replay 5/5/5；FedDIA-stat128在Task1后固定冻结骨干+Replay。三模拟客户端，seeds42/43/123，无重新调参。
- **训练**：AdamW lr0.001737670720958496、wd1e-4、batch64、local_epochs3，每客户端轮重启；ER240/client，按二分类最新样本平衡保留，loss=当前CE+0.5回放CE。
- **阈值**：score=1-P(BENIGN)。Task1和终点分别只用当阶段验证预测选阈，经验FPR≤1%内最高TPR，同TPR取低FPR；另报0.1%与argmax。测试阈值不变。早期80%/1%门槛失败照报。
- **通信**：共同上限{plan['cap_bytes']:,}字节（{plan['cap_bytes']/2**20:.4f}MiB），按本数据Full128完整序列参考预先设定。计实际pickle模型下行与上传，含Task1；不是网络抓包字节。
- **主表**：Task1告警TP/FN/FP/TN、TPR/FPR、argmax单列，最终pooled二分类Macro-F1、最弱原始攻击子类型报警召回及支持、全程MiB。按来源和seed报告；三个seed仅是同来源训练波动。
- **测试**：全部12次验证训练结束、代码/数据冻结后一次推理；不据测试改参、改划分或挑版本。DoH/USTC继续暂停。
''')
 text=['# 四配置：采集日隔离统计二分类补充结果','',
       '**已完成12次训练与冻结阈值测试。所有配置均未通过早期80%召回/1%FPR门槛。** 此结果不支持把旧诊断划分上的高分推广到未见采集日与未见攻击族。','',
       '[一页计划阅读版](PLAN_ONE_PAGE.md) · [训练前原冻结计划](EXPERIMENT_PLAN.md) · [输入支持表](data/class_source_split_support.csv) · [逐seed主表](seed_results.csv) · [逐seed/来源/阶段计数](stage_counts_by_source.csv) · [验证记录](verification.json)','',
       '## 数据与范围','',
       '| split | 采集日来源组 | BENIGN | ATTACK |','| --- | --- | ---: | ---: |','| train | Tuesday | 2400 | 2400 |','| train | Wednesday | 1200 | 1200 |','| val | Friday | 1500 | 1500 |','| test | Thursday | 1500 | 1500 |','',
       '共13200条。原始CSV特征和标签同一行，21条选中流记录独立回读复算一致；所有样本保留CSV哈希/行号/Flow ID/原时间/标签。没有字节序列或同包配对主张。日期按原字段验证，未解决AM/PM精确UTC，也未独立核验包级攻击标签。','',
       '训练是FTP→SSH→Wednesday攻击，每任务含正常。验证Friday为DDoS/PortScan/Bot；测试Thursday为Web攻击/Infiltration。只在二分类标签上闭集，同时改变采集日与攻击族；不能分离二者影响，更不能当原攻击子类的跨来源闭集复验。训练/验证/测试按日隔离，但验证日晚于测试日，是离线来源留出而非时间前推部署。','',
       '三客户端在同训练来源内模拟，不是三独立站点；三个seed重复同一批测试流，不是三个独立来源。测试只有一个采集日。Macro-F1基于本版本平衡采样，不代表原始流量自然类别比例。','',
       '## 主结果','',
       f'共同上限 **{plan["cap_bytes"]/2**20:.4f}MiB**，由本统计单模态Full128参考预先计算；12次实际通信全部达标。下表均值±样本SD描述训练波动。Task1告警及终点告警均使用各自验证FPR目标1%的固定阈值；pooled F1采用默认argmax。','',
       '| 配置 | Task1测试告警TPR/FPR(%) | 最终pooled F1(%) | 终点测试告警TPR/FPR(%) | 最弱攻击子类型告警召回均值(%) | 全程双向MiB |','| --- | --- | ---: | --- | ---: | ---: |']
 for r in summary:
  text.append(f'| {r["method"]} | {100*r["task1_test_alarm_TPR_mean"]:.3f}/{100*r["task1_test_alarm_FPR_mean"]:.3f} | {r["final_pooled_macro_f1_mean"]:.3f} ± {r["final_pooled_macro_f1_sd"]:.3f} | {100*r["final_test_alarm_TPR_mean"]:.3f}/{100*r["final_test_alarm_FPR_mean"]:.3f} | {100*r["weakest_subtype_alarm_recall_mean"]:.3f} | {r["duplex_MiB_mean"]:.3f} |')
 text+=['','“最弱攻击子类型”是在二分类报警下按原标签分层，不是模型预测攻击子类型。原始SQL Injection仅13条、Infiltration28条，逐seed仍是同一批样本，不能把支持数乘以3。具体最弱类型、支持数见seed_results.csv；所有类型见source_subtype_results.csv。BENIGN在该旁表中的alarm列表示误报率。','',
        '## 完成了哪些核验','',
        '- 原始流CSV→统计输入的选中行复算；缺标签/数值异常等排除规则及原支持表完整保留。候选跨日相同输入成员1957条、二分类冲突成员2条隔离；最终标准化输入无跨split重复。','- 标准化只拟合Task1训练，源码、输入及预训练计划哈希未改变。','- 四组对应轮次的当前样本、回放样本与实际更新数一致；Small9额外Task1轮次单列。Small5/Small9前5轮批次与训练损失完全相同。','- FullReplay与FedDIAStat每seed Task1权重逐张量相同；FedDIAStat冻结后骨干逐张量不变。','- 全部12次验证结束后才推理测试；阈值直接复用验证阈值，逐阶段混淆计数和pooled F1从保存概率独立重算。','',
        '## 应如何解释','',
        '旧width48 9/5/5工作点在原诊断划分上改善了早期告警，但该现象没有在本采集日/攻击族迁移协议上复现。所有组Task1的低误报验证阈值均得到0%攻击召回，测试也为0%；这不是低误报检测成功，而是该工作点未检出攻击。终点阈值在测试上的实际FPR并不保证继续≤1%，已如实列出。','',
        '本次不据失败结果重选日期、攻击类型、轮次或标准化方案。任务标签、输入模态、预处理和来源分布均与旧诊断版本不同，不能把差值归因于其中任一项。不能把这些数值并入旧多类双模态主表；可独立作为统计单模态域迁移边界实验。尚未证明原双模态方法在全新来源上有效，DoH/USTC仍暂停。']
 fit_path=OUT/'training_fit_diagnostics.csv'
 if fit_path.exists():
  fit=list(csv.DictReader(fit_path.open()))
  text+=['','## 训练拟合只读诊断','', '| 方法 | Task1训练集Macro-F1均值(%) |','| --- | ---: |']
  for method in methods:
   values=[float(x['train_probe_macro_f1']) for x in fit if x['method']==method and x['checkpoint_task']=='1']
   text.append(f'| {method} | {mean(values):.3f} |')
  text+=['','训练拟合约99.8%–99.9%，但固定低误报工作点在验证/测试均未检出初始攻击。此诊断未改参数、阈值或切分，只说明能拟合训练来源；不能据此把失败单独归因于冻结、回放、某个特征或某一种来源差异。详细训练阶段拟合见training_fit_diagnostics.csv。']
 (OUT/'REPORT.md').write_text('\n'.join(text)+'\n')
 os.environ.setdefault('MPLCONFIGDIR','/tmp/stat_source_core_matplotlib')
 import matplotlib
 matplotlib.use('Agg')
 import matplotlib.pyplot as plt
 fig,ax=plt.subplots(figsize=(7,4))
 for method in methods:
  xs=[];ys=[]
  for task in (1,2,3):
   values=[read(OUT/f'runs/{method}/seed_{s}/test_result.json')['stages'][task-1] for s in (42,43,123)]
   xs.append(mean([v['cumulative_duplex_bytes']/2**20 for v in values]));ys.append(100*mean([next(a['test_counts']['TPR'] for a in v['alarm'] if a['target_val_fpr']==.01) for v in values]))
  ax.plot(xs,ys,'o-',label=method)
 ax.set(xlabel='Cumulative duplex model communication (MiB)',ylabel='Held-out Thursday alarm recall (%)');ax.grid(alpha=.2);ax.legend(fontsize=8);fig.tight_layout()
 for ext in ('png','pdf'):fig.savefig(OUT/f'stage_alarm_vs_communication.{ext}',dpi=200)
 plt.close(fig)
 save(OUT/'completion.json',{'training_runs':12,'test_models':12,'independent_test_source_groups':1,'all_verification_passed':True,'early_acceptance_passed':False,'scope':audit['status'],'original_experiments_untouched':True})
 print(json.dumps(summary,ensure_ascii=False))
if __name__=='__main__':main()
