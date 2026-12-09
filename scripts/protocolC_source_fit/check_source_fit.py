"""Infer existing Protocol C checkpoints on their source training populations.

No optimization, new split, new threshold, or manuscript overwrite. Source fit
means performance on already trained records; it is not an independent test of
generalization within capture44. All original artifacts remain read-only.
"""
import argparse
import csv
import hashlib
import importlib.util
import json
import platform
import sys
from pathlib import Path
from statistics import mean,stdev

import numpy as np
import torch
from sklearn.metrics import f1_score,recall_score


def sha(p):
 h=hashlib.sha256()
 with Path(p).open('rb') as f:
  for b in iter(lambda:f.read(1<<20),b''):h.update(b)
 return h.hexdigest()


def read(p):return json.loads(Path(p).read_text())
def save(p,x):Path(p).write_text(json.dumps(x,ensure_ascii=False,indent=2,allow_nan=False)+'\n')
def write(p,rs):
 with Path(p).open('w',newline='') as f:
  w=csv.DictWriter(f,fieldnames=list(rs[0]));w.writeheader();w.writerows(rs)


def metrics(y,p,t):
 pred=p.argmax(1);truth=y==1;alarm=p[:,1:].astype(np.float64).sum(1)>=t
 count=lambda pos:dict(TP=int((truth&pos).sum()),FP=int((~truth&pos).sum()),TN=int((~truth&~pos).sum()),FN=int((truth&~pos).sum()))
 arg=count(pred==1);al=count(alarm);rec=100*recall_score(y,pred,labels=[0,1],average=None,zero_division=0)
 return dict(n=len(y),normal=int((y==0).sum()),attack=int(truth.sum()),
     macro_f1_percent=100*float(f1_score(y,pred,labels=[0,1],average='macro',zero_division=0)),
     benign_correct_recall_percent=float(rec[0]),rbot_correct_recall_percent=float(rec[1]),
     **{'argmax_'+k:v for k,v in arg.items()},
     argmax_FPR_percent=100*arg['FP']/(arg['FP']+arg['TN']),
     **{'locked_alarm_'+k:v for k,v in al.items()},
     locked_alarm_TPR_percent=100*al['TP']/(al['TP']+al['FN']),
     locked_alarm_FPR_percent=100*al['FP']/(al['FP']+al['TN']),
     threshold=t)


def main(source,out):
 out.mkdir(parents=True,exist_ok=True);pred_dir=out/'source_predictions';pred_dir.mkdir(exist_ok=True)
 plan=read(source/'FROZEN_PLAN.json');inventory=read(source/'OUTPUT_SHA256.json')
 refs={}
 def bind(p):
  p=Path(p);digest=sha(p);relative=str(p.relative_to(source))
  if relative in inventory:assert digest==inventory[relative],relative
  refs[relative]=digest;return p
 for relative,h in {**plan['artifact_hashes'],**plan['code_hashes']}.items():assert sha(source/relative)==h
 for p in ['FROZEN_PLAN.json','TEST_COMPLETE.json','data/train.npz','code/fcl_models_v4.py']:bind(source/p)
 model_path=source/'code/fcl_models_v4.py'
 spec=importlib.util.spec_from_file_location('protocol_c_frozen_model',model_path)
 frozen=importlib.util.module_from_spec(spec);spec.loader.exec_module(frozen)
 with np.load(source/'data/train.npz') as z:data={k:z[k] for k in z.files}
 torch.set_num_threads(2);torch.use_deterministic_algorithms(True)
 all_rows=[];comparisons=[];checks=[]
 for arm in ['front','late']:
  for seed in [42,43,123]:
   for stage in [1,2,3]:
    run=source/'runs'/arm/f'seed_{seed}'/f'task_{stage}'
    v=read(bind(run/'validation.json'));test=read(bind(run/'test.json'))
    checkpoint=bind(run/'model.pth')
    net=frozen.V4DualBackbone(stat_dim=4,hidden_dim=48,num_classes=2,use_stat=True,use_seq=False,
        use_adapter=True,use_se=True,use_cosface=True,use_logit_adj=False,class_counts=[1,1])
    state=torch.load(checkpoint,map_location='cpu',weights_only=True);net.load_state_dict(state,strict=True);net.eval()
    mask=data['task']<=stage;x=data['x'][mask];y=data['y'][mask];tasks=data['task'][mask]
    logits=[]
    with torch.no_grad():
     for i in range(0,len(x),256):logits.append(net(torch.from_numpy(x[i:i+256])))
    logits=torch.cat(logits);p=logits.softmax(1).numpy();t=v['threshold']
    assert np.isfinite(p).all() and np.allclose(p.sum(1),1,atol=1e-6)
    result=metrics(y,p,t)
    assert abs(result['macro_f1_percent']-v['train_fit']['macro_f1_percent'])<1e-10
    assert abs(result['rbot_correct_recall_percent']-v['train_fit']['class_recalls_percent'][1])<1e-10
    assert all(result['argmax_'+k]==v['train_fit']['argmax'][k] for k in ['TP','FP','TN','FN'])
    np.savez_compressed(pred_dir/f'{arm}_seed{seed}_stage{stage}.npz',sample_id=data['sample_id'][mask],
          y=y,task=tasks,logits=logits.numpy(),p=p,pred=p.argmax(1),
          locked_score=p[:,1:].astype(np.float64).sum(1),locked_alarm=p[:,1:].astype(np.float64).sum(1)>=t,threshold=t)
    base=dict(arm=arm,schedule='/'.join(map(str,plan['schedules'][arm])),seed=seed,checkpoint=stage)
    all_rows.append(dict(**base,population='seen_source_training',fixed_task=0,**result))
    for task in range(1,stage+1):
     member=tasks==task
     all_rows.append(dict(**base,population='fixed_source_training_task',fixed_task=task,**metrics(y[member],p[member],t)))
    for domain,m,al in [('source_train',v['train_fit'],result),('validation_capture45',v['validation'],None),('test_capture51',test,None)]:
     if domain=='source_train':
      alarm_TPR=result['locked_alarm_TPR_percent'];alarm_FPR=result['locked_alarm_FPR_percent']
     elif domain.startswith('validation'):
      alarm_TPR=v['validation_alarm']['TPR_percent'];alarm_FPR=v['validation_alarm']['FPR_percent']
     else:
      alarm_TPR=test['alarm']['TPR_percent'];alarm_FPR=test['alarm']['FPR_percent']
     comparisons.append(dict(**base,domain=domain,macro_f1_percent=m['macro_f1_percent'],
          rbot_correct_recall_percent=m['class_recalls_percent'][1],
          locked_alarm_TPR_percent=alarm_TPR,locked_alarm_FPR_percent=alarm_FPR,threshold=t))
    checks.append(dict(**base,source_rows=len(y),checkpoint_sha256=sha(checkpoint),
         archived_train_fit_reproduced=True,archived_train_counts_reproduced=True))
 write(out/'source_fit_per_seed.csv',all_rows);write(out/'source_val_test_comparison.csv',comparisons)
 write(out/'checkpoint_verification.csv',checks)
 summaries=[]
 for arm in ['front','late']:
  for stage in [1,2,3]:
   for domain in ['source_train','validation_capture45','test_capture51']:
    rr=[r for r in comparisons if r['arm']==arm and r['checkpoint']==stage and r['domain']==domain]
    for metric in ['macro_f1_percent','rbot_correct_recall_percent','locked_alarm_TPR_percent','locked_alarm_FPR_percent']:
     a=[r[metric] for r in rr];summaries.append(dict(arm=arm,checkpoint=stage,domain=domain,metric=metric,
        mean=mean(a),sample_sd=stdev(a),minimum=min(a),maximum=max(a),n_seeds=3))
 write(out/'domain_summary.csv',summaries)
 current=[]
 for arm in ['front','late']:
  for stage in [1,2,3]:
   for task in range(1,stage+1):
    rr=[r for r in all_rows if r['arm']==arm and r['checkpoint']==stage and r['population']=='fixed_source_training_task' and r['fixed_task']==task]
    current.append(dict(arm=arm,checkpoint=stage,fixed_task=task,is_current=task==stage,
         macro_f1_mean=mean(r['macro_f1_percent'] for r in rr),macro_f1_sd=stdev(r['macro_f1_percent'] for r in rr),
         rbot_recall_mean=mean(r['rbot_correct_recall_percent'] for r in rr),
         locked_alarm_TPR_mean=mean(r['locked_alarm_TPR_percent'] for r in rr),locked_alarm_FPR_mean=mean(r['locked_alarm_FPR_percent'] for r in rr)))
 write(out/'fixed_source_task_summary.csv',current)
 save(out/'source_hashes.json',refs)
 for p,digest in refs.items():assert sha(source/p)==digest
 save(out/'VERIFICATION.json',dict(status='PASS_SOURCE_CHECKPOINT_REINFERENCE',checkpoints=18,
    all_archived_source_fit_metrics_reproduced=True,source_prediction_records=sum(r['source_rows'] for r in checks),
    optimization_steps=0,thresholds_refitted=0,source_inputs='existing training records only',
    original_inputs_and_checkpoints_unchanged=True,source_directory=str(source)))
 save(out/'environment.json',dict(python=sys.version,torch=torch.__version__,numpy=np.__version__,device='cpu',threads=2,platform=platform.platform()))
 avg=lambda arm,stage,domain,metric:next(r['mean'] for r in summaries if r['arm']==arm and r['checkpoint']==stage and r['domain']==domain and r['metric']==metric)
 table=['| 日程 | 阶段 | 源训练F1/% | 源Rbot正确召回/% | 验证F1/% | 测试F1/% |','|---|---|---:|---:|---:|---:|']
 alarm=['| 日程 | 阶段 | 源训练TPR/FPR/% | 验证TPR/FPR/% | 测试TPR/FPR/% |','|---|---|---|---|---|']
 for arm,name in [('front','9/5/5'),('late','5/7/7')]:
  for stage in [1,2,3]:
   table.append(f"| {name} | Task{stage}后 | {avg(arm,stage,'source_train','macro_f1_percent'):.3f} | {avg(arm,stage,'source_train','rbot_correct_recall_percent'):.3f} | {avg(arm,stage,'validation_capture45','macro_f1_percent'):.3f} | {avg(arm,stage,'test_capture51','macro_f1_percent'):.3f} |")
   cells=[f"{avg(arm,stage,d,'locked_alarm_TPR_percent'):.3f}/{avg(arm,stage,d,'locked_alarm_FPR_percent'):.3f}" for d in ['source_train','validation_capture45','test_capture51']]
   alarm.append(f'| {name} | Task{stage}后 | '+' | '.join(cells)+' |')
 report='''# Protocol C：已有检查点的源域拟合诊断

本轮只加载18个已有检查点，在其实际训练记录上重新推理。新训练0次、选阈0次；原协议数据、检查点、预测及正文均未修改。输出位于独立目录。

## 首先回答：源域是否学会

以下为三个训练seed均值，F1来自不加训练margin的完整argmax，Rbot正确召回与二分类argmax攻击召回在本二类协议中相同。

'''+ '\n'.join(table)+'''

这些结果支持模型已充分拟合源训练人口，不能把跨capture失效解释成模型整体没有学会训练集或完全无法优化。它不证明学到的规律能够迁移，也不证明对capture44未见记录有同样表现。

## 固定验证阈值是否还能在源训练集检出

同一检查点在三个人口上使用同一个原验证阈值；没有用源训练标签重新选阈。如下为TPR/FPR均值。

'''+ '\n'.join(alarm)+'''

阈值告警与argmax分类须分开解释。如果源训练argmax良好而固定阈值的源TPR下降，这反映此工作点的分数尺度/操作点限制，不能反推训练类别识别没有学会。跨来源差异也不能仅凭本表单独归因为冻结、回放、某个特征、标签错误或概念漂移。

## 当前可以作出的判断及下一步

源训练分类拟合与迁移表现之间存在显著落差；Protocol C首先表现为跨采集泛化/工作点失效，未支持“多给Task1轮次即可解决”的解释。两种日程的后续轮次都没有恢复测试端有效告警，不能把这种状态称作成功的获取—追赶。

当前不需要为了验证“有没有学会训练集”新增训练。若继续追查原因，下一步只做事后描述性的分数分布与四个输入的跨capture差异，明确其不能单独证明因果；不据这些测试诊断重新挑来源、改阈值或调参后仍称原确认性实验。对源域未见记录的泛化需要另外定义同capture内部保留评价，当前训练记录上的拟合不能替代。

## 文件

- source_fit_per_seed.csv：已见源训练池与各固定源任务的逐seed分类、阈值、整数计数。
- fixed_source_task_summary.csv：固定源任务保持与当前任务拟合，区分任务变化和汇总变化。
- source_val_test_comparison.csv / domain_summary.csv：同检查点、同阈值的源/验证/测试对照及样本SD。
- source_predictions/：本轮源训练推理的样本ID、logits、概率、预测与固定阈值告警。
- checkpoint_verification.csv / VERIFICATION.json：重新推理与原train_fit/计数的一致性及原文件哈希核验。

复算：在原zyz_env运行本目录code/check_source_fit.py，--source指定原Protocol C输出目录，--output指定新的诊断目录。数据和模型使用冻结版本，不导入当前可变的顶层训练器。
'''
 (out/'REPORT.md').write_text(report)
 save(out/'OUTPUT_SHA256.json',{str(p.relative_to(out)):sha(p) for p in out.rglob('*') if p.is_file() and p.name!='OUTPUT_SHA256.json' and p.suffix!='.pyc'})
 print(json.dumps(read(out/'VERIFICATION.json'),ensure_ascii=False,indent=2));print('\n'.join(table));print('\n'.join(alarm))


if __name__=='__main__':
 p=argparse.ArgumentParser(description=__doc__);root=Path(__file__).resolve().parents[3]
 p.add_argument('--source',type=Path,default=root/'supplementary_data/independent_schedule_20261113_v1')
 p.add_argument('--output',type=Path,default=Path(__file__).resolve().parents[1]);a=p.parse_args();main(a.source.resolve(),a.output.resolve())
