"""C01/C02 descriptive contrasts and final C03/C07 audit; no formal C06 tests."""
import argparse,hashlib,json
from pathlib import Path
import pandas as pd,numpy as np
from sklearn.metrics import f1_score,roc_curve
P=argparse.ArgumentParser();P.add_argument('--project',type=Path,default=Path(__file__).resolve().parent);a=P.parse_args();root=a.project.resolve();s=root/'supplementary_data';out=s/'v62_C_results_20261208_v1';out.mkdir(exist_ok=True)
def read(p):return json.loads(Path(p).read_text())
def save(p,x):Path(p).write_text(json.dumps(x,ensure_ascii=False,indent=2,default=lambda x:x.item() if hasattr(x,'item') else str(x))+'\n')
def sha(p):return hashlib.sha256(Path(p).read_bytes()).hexdigest()
base=pd.read_csv(s/'session_final_delivery_20261205_v1/tables/main_per_seed.csv');m=base[(base.namespace=='core')&(base.dataset=='CIC_IDS')&(base.role=='fixed')&base.arm.isin(['M0','M1','M2','M3'])]
metrics=['task1_acquisition','task2_acquisition','task3_acquisition','final_task1','final_task2','pooled_f1_percent','task_average_f1_percent'];contrasts=[];inter=[]
values={k:m[m.arm==k].sort_values('seed') for k in ['M0','M1','M2','M3']}
for k,v in values.items():assert v.seed.tolist()==[42,43,123]
for left,right,meaning in [('M0','M1','replay_given_full'),('M2','M3','replay_given_frozen'),('M0','M2','full_given_replay'),('M1','M3','full_given_no_replay')]:
 for key in metrics:
  d=values[left][key].to_numpy()-values[right][key].to_numpy();contrasts.append(dict(comparison=left+' minus '+right,condition=meaning,metric=key,seed42=d[0],seed43=d[1],seed123=d[2],mean_pp=d.mean(),sample_sd_pp=d.std(ddof=1),median_pp=np.median(d),positive_seeds=int((d>0).sum())))
for key in metrics:
 d=(values['M0'][key].to_numpy()-values['M1'][key].to_numpy())-(values['M2'][key].to_numpy()-values['M3'][key].to_numpy());inter.append(dict(definition='(M0-M1)-(M2-M3)',metric=key,seed42=d[0],seed43=d[1],seed123=d[2],mean_pp=d.mean(),sample_sd_pp=d.std(ddof=1),median_pp=np.median(d),positive_seeds=int((d>0).sum()),inference='DESCRIPTIVE_ONLY_NO_SIGNIFICANCE_CLAIM'))
pd.DataFrame(contrasts).to_csv(out/'C01_CONDITIONAL_CONTRASTS.csv',index=False);pd.DataFrame(inter).to_csv(out/'C02_DESCRIPTIVE_INTERACTIONS.csv',index=False)
checks=read(s/'session_final_delivery_20261205_v1/verification/ablation_matching_checks.json');assert all(all(r[k] for k in ['task1_state_tensor_equal','all_current_batches_equal','er_draws_equal']) for r in checks)
save(out/'C01_C02_INPUT_BINDINGS.json',dict(input=str(s/'session_final_delivery_20261205_v1/tables/main_per_seed.csv'),input_sha256=sha(s/'session_final_delivery_20261205_v1/tables/main_per_seed.csv'),shared_checkpoint_verification=checks,formal_statistical_tests=False,training_seed_uncertainty_only=True))
print('C01 pooled',pd.DataFrame(contrasts).query("metric=='pooled_f1_percent'").to_string(index=False));print('C02 pooled',pd.DataFrame(inter).query("metric=='pooled_f1_percent'").to_string(index=False))
if not (out/'STATUS.json').exists():print('C03/C07 still running; C01/C02 saved');raise SystemExit(0)
# Inspect all selected new predictions, integer counts and ledger byte totals.
rows=[];tra=[];alerts=[];bindings=[]
for ns in ['C03_H_budget','C07_M4_hardware']:
 d=out/ns
 for j in read(d/'selected_runs.json'):
  rd=d/'runs'/j['id'];t=read(rd/'training_result.json');e=read(rd/'evaluation.json');labels=t.get('label_map',t['metrics'].get('label_map'));normal=labels['BENIGN'];stagef={}
  for stage in [1,2,3]:
   allv=[];allt=[]
   for task in range(1,stage+1):
    with np.load(rd/f'stage{stage}_task{task}_test.npz') as z:yy=z['y'];pp=z['probabilities'];ids=z['id'];all_iter=(yy,pp)
    v=100*f1_score(yy,pp.argmax(1),labels=np.unique(yy),average='macro',zero_division=0);stagef[stage,task]=v
    ref=s/'session_retraining_20261205_v1/core/runs'/f'CIC_IDS_M0_5-5-5_s{j["seed"]}'/f'stage{stage}_task{task}_test.npz'
    with np.load(ref) as z:assert np.array_equal(z['id'],ids) and np.array_equal(z['y'],yy)
    with np.load(rd/f'stage{stage}_task{task}_val.npz') as z:allv.append((z['y'],z['probabilities']))
    allt.append(all_iter);tra.append(dict(namespace=ns,run=j['id'],arm=j['arm'],seed=j['seed'],stage=stage,task=task,macro_f1_percent=v))
   vy=np.concatenate([z[0] for z in allv]);vp=np.concatenate([z[1] for z in allv]);ty=np.concatenate([z[0] for z in allt]);tp=np.concatenate([z[1] for z in allt]);vs=vp[:,[i for i in labels.values() if i!=normal]].sum(1);ts=tp[:,[i for i in labels.values() if i!=normal]].sum(1)
   fpr,tpr,thresholds=roc_curve(vy!=normal,vs,drop_intermediate=False);thresholds[0]=np.inf
   for cap in [.01,.001]:
    idx=min(np.flatnonzero(fpr<=cap),key=lambda i:(-tpr[i],fpr[i],-thresholds[i]));threshold=thresholds[idx];reported=next(x for x in e['alerts'] if x['stage']==stage and x['population']=='pooled' and x['target_fpr']==cap);assert (reported.get('threshold_positive_infinity') and np.isinf(threshold)) or reported['threshold']==threshold
    ar=dict(namespace=ns,run=j['id'],arm=j['arm'],seed=j['seed'],stage=stage,population='pooled',validation_target_fpr=cap,threshold='inf' if np.isinf(threshold) else float(threshold),score_dtype=str(vs.dtype))
    for split,(yy,ss) in [('val',(vy,vs)),('test',(ty,ts))]:
     pos=ss>=threshold;truth=yy!=normal;c=dict(TP=int((pos&truth).sum()),FP=int((pos&~truth).sum()),TN=int((~pos&~truth).sum()),FN=int((~pos&truth).sum()));ar.update({split+'_'+k:v for k,v in c.items()})
     if split=='test':assert all(reported[k]==v for k,v in c.items())
    alerts.append(ar)
   if stage==3:
    pooled=100*f1_score(ty,tp.argmax(1),labels=np.unique(ty),average='macro',zero_division=0);assert abs(pooled-e['final_pooled_f1_percent'])<1e-8;mask=ty==labels['SSH-Patator'];ssh_support=int(mask.sum());ssh_correct=int((tp.argmax(1)[mask]==ty[mask]).sum())
  rec=read(rd/'client_records.json');up=sum(x['upload_serialized_state_bytes'] for x in rec);down=sum(x['downlink_full_state_bytes'] for x in rec);assert up+down==t['duplex_bytes'];assert not j.get('cap_bytes') or up+down<=j['cap_bytes']
  row=dict(namespace=ns,run=j['id'],arm=j['arm'],seed=j['seed'],schedule='/'.join(map(str,j['schedule'])),pooled_f1_percent=pooled,task_average_f1_percent=e['final_task_average_f1_percent'],task1_acquisition=stagef[1,1],task2_acquisition=stagef[2,2],task3_acquisition=stagef[3,3],final_task1=stagef[3,1],final_task2=stagef[3,2],SSH_support=ssh_support,SSH_correct=ssh_correct,SSH_recall_percent=100*ssh_correct/ssh_support,upload_bytes=up,download_bytes=down,duplex_bytes=up+down,communication_MiB=(up+down)/2**20,parameter_count=t['parameter_count'],main_optimizer_updates=sum(x['optimizer_updates'] for x in rec),raw_replay_presentations=sum(x['replay_samples'] for x in rec),gpu=t['gpu'])
  for prefix,stage in [('initial',1),('terminal',3)]:
   ar=next(x for x in alerts if x['run']==j['id'] and x['stage']==stage and x['validation_target_fpr']==.01);row[prefix+'_TPR_percent']=100*ar['test_TP']/(ar['test_TP']+ar['test_FN']);row[prefix+'_FPR_percent']=100*ar['test_FP']/(ar['test_FP']+ar['test_TN'])
  rows.append(row);bindings.append(dict(namespace=ns,run=j['id'],seed=j['seed'],job_path=str(rd/'job.json'),data_sha256=t['data_sha256'],code_sha256=t['code_sha256'],code_path=str(d/'code/run_method_suite.py'),hardware_path=str(rd/'HARDWARE.json'),checkpoint_root=str(rd/'task_checkpoints'),prediction_pattern=str(rd/'stage{stage}_task{task}_{val,test}.npz'),evaluation_path=str(rd/'evaluation.json'),evaluation_sha256=sha(rd/'evaluation.json'),communication_ledger=str(rd/'client_records.json')))
newdf=pd.DataFrame(rows);newdf.to_csv(out/'NEW_SELECTED_PER_SEED.csv',index=False);pd.DataFrame(tra).to_csv(out/'NEW_FIXED_TASK_TRAJECTORIES.csv',index=False);pd.DataFrame(alerts).to_csv(out/'NEW_ALARM_INTEGER_COUNTS.csv',index=False);pd.DataFrame(bindings).to_csv(out/'RUN_BINDINGS.csv',index=False)
# C03 reference comparisons, actual paired seeds. No test-driven schedule changes.
hb=newdf[newdf.namespace=='C03_H_budget'].sort_values('seed');effects=[]
for k,ns in [('M0','core'),('M4','core'),('FedCLASS','recent_externals'),('ReFed','executed_reuse/optimized')]:
 ref=base[(base.namespace==ns)&(base.dataset=='CIC_IDS')&(base.arm==k)&(base.role=='budget_final')].sort_values('seed');assert len(ref)==3
 for key in ['pooled_f1_percent','task_average_f1_percent','task1_acquisition','task2_acquisition','task3_acquisition','final_task1','final_task2','communication_MiB','terminal_TPR_percent','terminal_FPR_percent']:
  diff=hb[key].to_numpy()-ref[key].to_numpy();effects.append(dict(comparison='H minus '+ns+'/'+k,metric=key,seed42=diff[0],seed43=diff[1],seed123=diff[2],mean=diff.mean(),sample_sd=diff.std(ddof=1),median=np.median(diff),positive_seeds=int((diff>0).sum())))
pd.DataFrame(effects).to_csv(out/'C03_PAIRED_EFFECTS.csv',index=False);csel=read(out/'C03_H_budget/selection.json');pd.DataFrame([dict(run=x['job']['id'],schedule='/'.join(map(str,x['job']['schedule'])),policy=x['job']['policy'],validation_F1=x['val_macro_f1'],actual_duplex_bytes=x['duplex_bytes'],selected=x['job']['id']==csel['winner']['id']) for x in csel['candidates']]).to_csv(out/'C03_VALIDATION_CANDIDATES.csv',index=False)
losers=[x['job']['id'] for x in csel['candidates'] if x['job']['id']!=csel['winner']['id']];assert all(not (out/'C03_H_budget/runs'/x/'evaluation.json').exists() for x in losers)
# C07 compare new M4 reference against archived H & original M4 by exact batch hashes.
hold=pd.read_csv(s/'head_and_capture_followup_20261206_v1/MAIN_PER_SEED.csv');hardware=[];batch_checks=[]
for _,r in newdf[newdf.namespace=='C07_M4_hardware'].iterrows():
 seed=int(r.seed);hroot=s/'head_and_capture_followup_20261206_v1/runs'/f'CIC_IDS_H_5-5-5_s{seed}';oldroot=s/'session_retraining_20261205_v1/core/runs'/f'CIC_IDS_M4_5-5-5_s{seed}';newroot=out/'C07_M4_hardware/runs'/r.run;cr={k:read(p/'client_records.json') for k,p in [('H',hroot),('M4_original',oldroot),('M4_new',newroot)]}
 for i in range(45):
  q=dict(seed=seed,call=i+1)
  for key in ['current_batches_sha256','replay_batches_sha256']:
   q[key+'_equal']=len({v[i][key] for v in cr.values()})==1
  assert q['current_batches_sha256_equal'] and q['replay_batches_sha256_equal'];batch_checks.append(q)
 ht=read(hroot/'training_result.json');assert ht['gpu']==r.gpu
 hv=hold[(hold.arm=='H')&(hold.seed==seed)].pooled_f1_percent.item();ov=hold[(hold.arm=='M4')&(hold.seed==seed)].pooled_f1_percent.item();hardware.append(dict(seed=seed,H_gpu=ht['gpu'],new_M4_gpu=r.gpu,H_F1=hv,new_M4_F1=r.pooled_f1_percent,original_M4_F1=ov,H_minus_new_M4_pp=hv-r.pooled_f1_percent,H_minus_original_M4_pp=hv-ov,claim='same model; historical H physical UUID unavailable'))
pd.DataFrame(hardware).to_csv(out/'C07_HARDWARE_RESULTS.csv',index=False);pd.DataFrame(batch_checks).to_csv(out/'C07_BATCH_MATCHING_90_CALLS.csv',index=False)
# Include prior42 hardware check in a clearly separate three-seed sensitivity view.
prior=pd.read_csv(s/'same_device_m4_20261206_v1/SAME_DEVICE_RESULTS.csv');p42=prior[prior.configuration=='M4_RTX6000'].pooled_f1_percent.item();h42=hold[(hold.arm=='H')&(hold.seed==42)].pooled_f1_percent.item();series=[dict(seed=42,H_F1=h42,M4_same_model_F1=p42,difference_pp=h42-p42,reference='prior20261206 verification')]+[dict(seed=x['seed'],H_F1=x['H_F1'],M4_same_model_F1=x['new_M4_F1'],difference_pp=x['H_minus_new_M4_pp'],reference='new20261208 verification') for x in hardware];pd.DataFrame(series).to_csv(out/'C07_THREE_SEED_SENSITIVITY_SEPARATE.csv',index=False)
report=['# C01/C02/C03/C07结果报告','本轮用户明确选择启动推荐分析与实验；此前execution_plan目录是启动前决策快照，实际结果以本目录为准。没有修改v62论文。','## C01：四分支条件性差异','单位为百分点，均值±三个seed样本SD；详细获取/保持见CSV。']
for x in contrasts:
 if x['metric']=='pooled_f1_percent':report.append(f"{x['comparison']}: {x['mean_pp']:+.6f}±{x['sample_sd_pp']:.6f}; 正向{x['positive_seeds']}/3")
report.append('## C02：描述性交互')
for x in inter:
 if x['metric']=='pooled_f1_percent':report.append(f"I=(M0−M1)−(M2−M3)={x['mean_pp']:+.6f}±{x['sample_sd_pp']:.6f}pp；seed42/43/123={x['seed42']:+.6f}/{x['seed43']:+.6f}/{x['seed123']:+.6f}。仅描述性，不报告显著协同。")
report+=['## C03：共同预算H',f"验证选择日程{'/'.join(map(str,csel['winner']['schedule']))}；三候选分数、选择规则与实际字节见C03_VALIDATION_CANDIDATES.csv。seed42赢家复用，43/123新增，先冻结选择再测试。",f"H终点pooled F1={hb.pooled_f1_percent.mean():.6f}±{hb.pooled_f1_percent.std(ddof=1):.6f}%；实际通信均值{hb.communication_MiB.mean():.6f}MiB，三seed均满足37208796bytes。"]
for x in effects:
 if x['metric']=='pooled_f1_percent':report.append(f"{x['comparison']}: {x['mean']:+.6f}±{x['sample_sd']:.6f}pp；seed方向{x['positive_seeds']}/3为正。")
report+=['H的预算机会匹配了原三模板，不代表最优全局搜索；测试已用于研究分析，仍是开发性受控证据，不是独立盲测。','## C07：剩余同型号硬件复核']
for x in hardware:report.append(f"seed{x['seed']}，H与新M4均{x['H_gpu']}，H={x['H_F1']:.6f}%，新M4={x['new_M4_F1']:.6f}%，H−新M4={x['H_minus_new_M4_pp']:+.6f}pp。")
report+=['两新复核共90次client调用的当前/回放batch哈希与原M4/H全部相同。原三seed主表不被覆盖；已有seed42复核另合成敏感性视图。记录新运行GPU UUID，但无法补造历史H的UUID，只称同型号，不声称历史同一物理设备。seconds不用于速度比较。','## 本轮范围','新增训练7次：H三候选+两新增正式seed=5，M4硬件复核2。新测试5个选中运行；seed42 H候选胜者复用，不重复计训练。C01/C02无训练，C06未开展正式检验。C04尚无合格独立采集，C05/C08/C09/C10暂缓。', '## 验证边界','新测试人口ID/标签与原冻结人口一致；新F1、阈值/整数计数、上下载账本重算。候选落选者未测试。未从头重建全部PCAP，也未修改历史结果或论文；最终稿表号与正文绑定另需v62_A_only。']
(out/'RESULTS_REPORT_CN.md').write_text('\n\n'.join(report)+'\n');save(out/'VERIFICATION.json',dict(status='PASS',new_training_executions=7,new_selected_tests=5,candidate42_reused=True,candidate_losers_not_tested=True,new_test_IDs_labels_match=True,pooled_F1_recomputed=True,one_percent_and_point_one_percent_pooled_thresholds_and_counts_recomputed=True,communication_ledgers_recomputed=True,all_H_budget_runs_within_cap=True,hardware_batch_matching_90_calls=True,historical_H_UUID_known=False,formal_statistical_inference=False,new_external_capture_test=False))
save(out/'STATUS.json',dict(status='COMPLETE',completed_tasks=['C01','C02','C03','C07'],C04='NOT_STARTED_NO_QUALIFIED_CAPTURE',deferred=['C05','C06','C08','C09','C10'],new_trainings=7,new_selected_tests=5))
manifest={str(p.relative_to(out)):sha(p) for p in out.rglob('*') if p.is_file() and '__pycache__' not in p.parts and p.name!='SHA256SUMS.json'};save(out/'SHA256SUMS.json',manifest);print('\n'.join(report))
