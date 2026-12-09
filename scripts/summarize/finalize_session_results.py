"""Recompute frozen new-cohort results, bind evidence and render scientific figures.

No training or selection changes. All inference populations and thresholds are
read from completed runs; figures use recomputed per-seed observations only.
"""
import argparse,csv,json,hashlib,pickle,sys,datetime,platform,collections,math,shutil
from pathlib import Path
import numpy as np
import sklearn
from sklearn.metrics import f1_score,confusion_matrix,roc_curve,recall_score

NAMESPACES=['core','fifo_lwf','reservoir','allocation','recent_externals','executed_reuse/reference','executed_reuse/optimized','executed_reuse/af_small']
def read(p):return json.loads(p.read_text())
def save(p,x):p.write_text(json.dumps(x,ensure_ascii=False,indent=2,allow_nan=False)+'\n')
def csvout(p,rows):
 if not rows:return
 with p.open('w',newline='') as f:
  w=csv.DictWriter(f,fieldnames=list(dict.fromkeys(k for r in rows for k in r)));w.writeheader();w.writerows({k:json.dumps(v,ensure_ascii=False) if isinstance(v,(dict,list)) else v for k,v in r.items()} for r in rows)
def sha(p):
 h=hashlib.sha256()
 with p.open('rb') as f:
  for s in iter(lambda:f.read(1<<20),b''):h.update(s)
 return h.hexdigest()
def arrays(p):
 with np.load(p,allow_pickle=False) as a:return {k:a[k].copy() for k in a.files}
def macro(y,p):return float(100*f1_score(y,p,labels=np.unique(y),average='macro',zero_division=0))
def check(cond,label):
 if not cond:raise AssertionError(label)
def summarize(rows,keys,metrics):
 result=[]
 for group in sorted({tuple(r[k] for k in keys) for r in rows}):
  rs=[r for r in rows if tuple(r[k] for k in keys)==group];d=dict(zip(keys,group));d['n']=len(rs)
  check(sorted(r['seed'] for r in rs)==[42,43,123],('seed support',group))
  for m in metrics:d[m+'_mean']=float(np.mean([r[m] for r in rs]));d[m+'_sd']=float(np.std([r[m] for r in rs],ddof=1))
  result.append(d)
 return result

def main():
 ap=argparse.ArgumentParser();ap.add_argument('--source',type=Path,required=True);ap.add_argument('--output',type=Path,required=True);a=ap.parse_args();src=a.source.resolve();out=a.output.resolve();out.mkdir(parents=True,exist_ok=True)
 for n in ['tables','verification','figures','code']: (out/n).mkdir(exist_ok=True)
 shutil.copy2(__file__,out/'code'/Path(__file__).name)
 evidence={};bindings=[];per=[];traj=[];alarms=[];perclass=[];populations={};job_inventory=[];payloads=0;npz_count=0;checks_alerts=0;source_hashes={};population_checks=[];payload_files=set()
 def bind(p,role):
  p=p.resolve();name=str(p.relative_to(src)) if p.is_relative_to(src) else str(p)
  if name not in evidence:evidence[name]={'path':str(p),'sha256':sha(p),'bytes':p.stat().st_size,'role':role}
  return evidence[name]['sha256']
 manifests=read(src/'data_manifests.json')
 for ds,m in manifests.items():
  check(sha(Path(m['data_path']))==m['data_sha256'],('datahash',ds));bind(Path(m['data_path']),'new frozen processed population');bind(src/'data'/ds/'sample_manifest.csv','physical-source-to-new-input mapping');bind(src/'data'/ds/'manifest.json','data manifest');bind(src/'data'/ds/'scaler.joblib','train-only preprocessing');bind(src/'data'/ds/'scaler_fit_source_indices.npy','fit population');bind(src/'data'/ds/'ISOLATION_GATE.json','new selected-population isolation check')
 # Independently confirm selected input correspondence and training-only scaler.
 import joblib
 for ds,m in manifests.items():
  data=pickle.load(open(m['data_path'],'rb'));dd=src/'data'/ds;source=Path(m['source_root']);raw=np.load(source/'stat_raw.npy',mmap_mode='r');seq=np.load(source/'sequence.npy',mmap_mode='r');scaler=joblib.load(dd/'scaler.joblib')
  with (dd/'sample_manifest.csv').open(newline='') as f: rr=list(csv.DictReader(f))
  fit=np.load(dd/'scaler_fit_source_indices.npy');expected=np.array([int(r['source_array_index']) for r in rr if r['task']=='Task_1' and r['split']=='train']);check(np.array_equal(fit,expected),('scaler fit IDs',ds));check(np.allclose(scaler.mean_,np.asarray(raw[fit]).mean(0,dtype='float64'),atol=1e-9,rtol=1e-12),('scaler mean',ds));check(np.allclose(scaler.var_,np.asarray(raw[fit],dtype='float64').var(0),atol=1e-8,rtol=1e-10),('scaler variance',ds))
  fields=['session_id','source_group_id','split_group_id','content_hash','raw_record_hash'];sets={field:{sp:set() for sp in ['train','val','test']} for field in fields};ids=set()
  for r in rr:
   i=int(r['source_array_index']);x=data[r['client']][r['task']][r['split']][int(r['position'])];st=np.asarray(raw[i],dtype='<f4');q=np.asarray(seq[i],dtype=np.uint8);check(hashlib.sha256(st.tobytes()+q.tobytes()).hexdigest()==r['content_hash'],('input/source content',ds,r['sample_id']));check(np.array_equal(x['seq_feature'],q.astype('float32')),('sequence pairing',ds,r['sample_id']));scaled=scaler.transform(st[None,:])[0].astype('float32');check(np.array_equal(x['stat_raw'],scaled) and x['label']==r['label'],('stat/label pairing',ds,r['sample_id']));check(r['sample_id'] not in ids,('duplicate selected ID',ds));ids.add(r['sample_id'])
   for field in fields:sets[field][r['split']].add(r[field])
  intersections={field+':'+a+'-'+b:len(sets[field][a]&sets[field][b]) for field in fields for a,b in [('train','val'),('train','test'),('val','test')]};check(not any(intersections.values()),('selected dependency isolation',ds));population_checks.append(dict(dataset=ds,samples=len(rr),raw_pair_content_hashes_verified=len(rr),processed_input_label_correspondence=True,scaler_fit_records=len(fit),scaler_mean_variance_recomputed=True,intersections=intersections))
 save(out/'verification/POPULATION_AND_PREPROCESSING.json',population_checks)
 # Index all source snapshots, including scheduler/repair versions, by content.
 for p in src.rglob('*.py'):
  h=sha(p);source_hashes.setdefault(h,[]).append(str(p))
 for ns in NAMESPACES:
  d=src/ns
  for n in ['plan.json','PLAN.json','selection.json','parameter_selection.json','FLOW_SELECTION.json','TEST_GATE.json','selected_runs.json','code_manifest.json']:
   if (d/n).exists():bind(d/n,'configuration/selection/gate')
  for f in sorted(d.glob('runs/*/training_result.json')):
   t=read(f);job=t['job'];check(t['data_sha256']==manifests[job['dataset']]['data_sha256'],('training input',f));jhash=t.get('code_sha256');matches=source_hashes.get(jhash,[])
   check(bool(matches),('unresolved executed-code hash',str(f),jhash));bind(Path(matches[0]),'recorded executed source snapshot');bind(f,'training execution record')
   # Check candidate and execution-audit byte totals as well as selected runs.
   run=f.parent;calls=read(run/'client_records.json');mf=run/'communication_messages.json'
   if mf.exists():
    bind(mf,'all-job serialized message ledger');messages=read(mf);ledger_total=sum(x['serialized_bytes'] for x in messages)
    for item in messages:
     if 'payload_path' in item:
      pp=run/item['payload_path'];check(pp.stat().st_size==item['serialized_bytes'] and sha(pp)==item['payload_sha256'],('all-job payload',pp));payload_files.add(str(pp))
   else:ledger_total=sum(x['upload_serialized_state_bytes']+x['downlink_full_state_bytes'] for x in calls)
   bind(run/'client_records.json','all-job client work ledger');check(ledger_total==t['duplex_bytes'],('all-job byte sum',f))
   job_inventory.append(dict(namespace=ns,run=f.parent.name,role=job['role'],dataset=job['dataset'],arm=job['arm'],seed=job['seed'],schedule='/'.join(map(str,job['schedule'])),code_sha256=jhash,resolved_code=matches[0],data_sha256=t['data_sha256'],seconds=t['seconds'],selected_for_test=(f.parent/'evaluation.json').exists()))
  selected=read(d/'selected_runs.json') if (d/'selected_runs.json').exists() else []
  for j in selected:
   r=d/'runs'/j['id'];t=read(r/'training_result.json');e=read(r/'evaluation.json');bind(r/'evaluation.json','formal evaluation');labels=t['label_map'];normal=labels[manifests[j['dataset']]['normal_label']];check(normal==0,('normal column',r));c={};stagef={}
   for stage in [1,2,3]:
    ck=r/f'task_checkpoints/task_{stage}.pth';check(ck.exists(),('checkpoint missing',ck));bind(ck,'formal stage checkpoint')
    for task in range(1,stage+1):
     for split in ['val','test']:
      p=r/f'stage{stage}_task{task}_{split}.npz';z=arrays(p);bind(p,'frozen per-sample prediction');npz_count+=1
      check(np.isfinite(z['logits']).all() and np.isfinite(z['probabilities']).all(),('nonfinite prediction',p));check(np.array_equal(z['prediction'],z['probabilities'].argmax(1)),('argmax',p));check(np.max(abs(z['probabilities'].sum(1)-1))<1e-5,('probabilities',p))
      # Every method/stage must use the exact same IDs and true labels.
      key=j['dataset'],task,split
      if key not in populations:populations[key]=(z['id'],z['y'])
      check(np.array_equal(populations[key][0],z['id']) and np.array_equal(populations[key][1],z['y']),('population changed',p));c[stage,task,split]=z
     z=c[stage,task,'test'];f=macro(z['y'],z['prediction']);er=next(x for x in e['trajectory'] if x['stage']==stage and x['task']==task);check(abs(f-er['macro_f1_percent'])<1e-9,('taskf1',r,stage,task));cm=confusion_matrix(z['y'],z['prediction'],labels=range(len(labels)));check(np.array_equal(cm,er['confusion_matrix']),('confusion',r,stage,task));stagef[stage,task]=f
     traj.append(dict(namespace=ns,run=j['id'],dataset=j['dataset'],arm=j['arm'],role=j['role'],seed=j['seed'],schedule='/'.join(map(str,j['schedule'])),stage=stage,task=task,macro_f1_percent=f,support=len(z['y'])))
   for x in e['alerts']:
    stage=x['stage'];tasks=range(1,stage+1) if x['population']=='pooled' else [int(x['population'])];pool={split:(np.concatenate([c[stage,k,split]['y'] for k in tasks]),np.concatenate([c[stage,k,split]['probabilities'] for k in tasks])) for split in ['val','test']};yv,pv=pool['val'];yt,pt=pool['test'];sv=pv[:,1:].sum(1);st=pt[:,1:].sum(1);fp,tp,ts=roc_curve(yv!=normal,sv,drop_intermediate=False);ts[0]=np.inf;idx=min(np.flatnonzero(fp<=x['target_fpr']),key=lambda i:(-tp[i],fp[i],-ts[i]));expected=np.inf if x['threshold_positive_infinity'] else x['threshold'];check(ts[idx]==expected,('threshold',r,x));pred=st>=ts[idx];attack=yt!=normal;ct=dict(TP=int((pred&attack).sum()),FP=int((pred&~attack).sum()),TN=int((~pred&~attack).sum()),FN=int((~pred&attack).sum()));check(all(ct[k]==x[k] for k in ct),('alarm counts',r,x));checks_alerts+=1
    alarms.append(dict(namespace=ns,run=j['id'],dataset=j['dataset'],arm=j['arm'],role=j['role'],seed=j['seed'],schedule='/'.join(map(str,j['schedule'])),stage=stage,population=x['population'],target_fpr=x['target_fpr'],threshold='inf' if np.isinf(ts[idx]) else float(ts[idx]),**ct,TPR_percent=100*ct['TP']/(ct['TP']+ct['FN']),FPR_percent=100*ct['FP']/(ct['FP']+ct['TN'])))
   yy=np.concatenate([c[3,k,'test']['y'] for k in [1,2,3]]);pp=np.concatenate([c[3,k,'test']['prediction'] for k in [1,2,3]]);pooled=macro(yy,pp);check(abs(pooled-e['final_pooled_f1_percent'])<1e-9,('pooledf1',r));avg=float(np.mean([stagef[3,k] for k in [1,2,3]]));check(abs(avg-e['final_task_average_f1_percent'])<1e-9,('taskavg',r))
   # Rebuild byte totals from actual ledger, with no extra metadata added twice.
   bind(r/'client_records.json','client work ledger');calls=read(r/'client_records.json')
   messages=r/'communication_messages.json'
   if messages.exists():
    bind(messages,'serialized message ledger');ms=read(messages);up=sum(x['serialized_bytes'] for x in ms if x['direction']=='upload');down=sum(x['serialized_bytes'] for x in ms if x['direction']=='download');prefix=sum(x['serialized_bytes'] for x in ms if x['task']==1)
    for x in ms:
     if 'payload_path' in x:
      file=r/x['payload_path'];check(file.stat().st_size==x['serialized_bytes'] and sha(file)==x['payload_sha256'],('serialized payload',file));payload_files.add(str(file))
   else:
    up=sum(x['upload_serialized_state_bytes'] for x in calls);down=sum(x['downlink_full_state_bytes'] for x in calls);prefix=sum(x['upload_serialized_state_bytes']+x['downlink_full_state_bytes'] for x in calls if x['task']==1)
   check(up+down==t['duplex_bytes'],('byte ledger',r));check(j['role'] not in ['budget_final','external_budget'] or up+down<=37208796,('cap exceeded',r))
   row=dict(namespace=ns,run=j['id'],dataset=j['dataset'],arm=j['arm'],role=j['role'],seed=j['seed'],schedule='/'.join(map(str,j['schedule'])),pooled_f1_percent=pooled,task_average_f1_percent=avg,task1_acquisition=stagef[1,1],task2_acquisition=stagef[2,2],task3_acquisition=stagef[3,3],final_task1=stagef[3,1],final_task2=stagef[3,2],upload_bytes=up,download_bytes=down,duplex_bytes=up+down,communication_MiB=(up+down)/2**20,task1_MiB=prefix/2**20,parameter_count=t['parameter_count'],raw_replay_presentations=sum(x.get('replay_samples',x.get('raw_replay_presentations',0)) for x in calls),main_optimizer_updates=sum(x.get('optimizer_updates',x.get('main_optimizer_updates',0)) for x in calls))
   for stage,name in [(1,'initial'),(3,'terminal')]:
    ar=next(x for x in alarms if x['namespace']==ns and x['run']==j['id'] and x['stage']==stage and x['population']=='pooled' and x['target_fpr']==.01);row[name+'_TPR_percent']=ar['TPR_percent'];row[name+'_FPR_percent']=ar['FPR_percent']
   per.append(row)
   # Attack type recall on fixed old Tasks1--2 only; do not include Task3 current rows.
   oldy=np.concatenate([c[3,k,'test']['y'] for k in [1,2]]);oldp=np.concatenate([c[3,k,'test']['prediction'] for k in [1,2]])
   for name,i in labels.items():
    mask=oldy==i
    if mask.any():perclass.append(dict(namespace=ns,run=j['id'],dataset=j['dataset'],arm=j['arm'],role=j['role'],seed=j['seed'],class_name=name,support=int(mask.sum()),correct=int((oldp[mask]==i).sum()),recall_percent=float(100*(oldp[mask]==i).mean())))
   bindings.append(dict(namespace=ns,run=j['id'],dataset=j['dataset'],arm=j['arm'],role=j['role'],seed=j['seed'],data_sha256=t['data_sha256'],evaluation_path=str(r/'evaluation.json'),evaluation_sha256=sha(r/'evaluation.json'),checkpoint_root=str(r/'task_checkpoints'),prediction_pattern=str(r/'stage{stage}_task{task}_{val,test}.npz'),communication_ledger=str(messages if messages.exists() else r/'client_records.json'),code_sha256=t['code_sha256'],resolved_code=source_hashes[t['code_sha256']][0],validation_selection=str(d/'selection.json') if (d/'selection.json').exists() else 'predeclared fixed schedules / no selection',verified=True))
 print('RECOMPUTED',len(per),'formal tests;',len(job_inventory),'training executions;',checks_alerts,'alarm points',flush=True)
 metrics=['pooled_f1_percent','task_average_f1_percent','task1_acquisition','task2_acquisition','task3_acquisition','final_task1','final_task2','communication_MiB','task1_MiB','initial_TPR_percent','initial_FPR_percent','terminal_TPR_percent','terminal_FPR_percent']
 summaries=summarize(per,['namespace','dataset','arm','role','schedule'],metrics)
 csvout(out/'tables/main_per_seed.csv',per);csvout(out/'tables/three_seed_summary.csv',summaries);csvout(out/'tables/fixed_task_trajectories.csv',traj);csvout(out/'tables/alarm_counts_and_thresholds.csv',alarms);csvout(out/'tables/old_task_attack_recall.csv',perclass);csvout(out/'verification/RUN_BINDINGS.csv',bindings);csvout(out/'verification/TRAINING_EXECUTIONS.csv',job_inventory)
 effects=[]
 for row in summaries:
  if row['arm']=='M0':continue
  ds=row['dataset'];budget=row['role'] in ['budget_final','external_budget'];base_role='budget_final' if budget else ('fixed' if ds=='CIC_IDS' else 'cross_dataset')
  bs={r['seed']:r for r in per if r['namespace']=='core' and r['dataset']==ds and r['arm']=='M0' and r['role']==base_role};cs={r['seed']:r for r in per if all(r[k]==row[k] for k in ['namespace','dataset','arm','role','schedule'])}
  if len(bs)!=3 or len(cs)!=3:continue
  for m in ['pooled_f1_percent','task2_acquisition','task3_acquisition','final_task1','final_task2','terminal_TPR_percent','terminal_FPR_percent','communication_MiB']:
   dif=[bs[s][m]-cs[s][m] for s in [42,43,123]];effects.append(dict(dataset=ds,setting='common_cap' if budget else 'fixed',baseline='M0',comparison_namespace=row['namespace'],comparison_arm=row['arm'],comparison_role=row['role'],metric=m,seed42=dif[0],seed43=dif[1],seed123=dif[2],mean=float(np.mean(dif)),sample_sd=float(np.std(dif,ddof=1)),median=float(np.median(dif)),positive_seeds=sum(v>0 for v in dif)))
 csvout(out/'tables/paired_effects.csv',effects)
 # Exact buffer count/seen-class reconstruction; never reuse old heatmap data.
 import torch
 data=pickle.load(open(manifests['CIC_IDS']['data_path'],'rb'));taxonomy=manifests['CIC_IDS']['taxonomy'];buffers=[]
 for ns,arm,pattern in [('core','M0','CIC_IDS_M0_5-5-5_s{seed}'),('fifo_lwf','FIFO','FIFO_5-5-5_s{seed}'),('reservoir','RESERVOIR','RESERVOIR_5-5-5_s{seed}')]:
  for seed in [42,43,123]:
   r=src/ns/'runs'/pattern.format(seed=seed)
   for task in [1,2,3]:
    for client in [0,1,2]:
     f=r/'buffers'/f'task{task}_client{client}.pth';bind(f,'actual retained buffer');b=torch.load(f,map_location='cpu')['buffer'];counts=collections.Counter(int(x[2]) for x in b);seen={s['label'] for t in range(1,task+1) for s in data[f'Client_{chr(65+client)}'][f'Task_{t}']['train']}
     check(len(b)<=240,('buffer capacity',f))
     for i,name in enumerate(taxonomy):buffers.append(dict(arm=arm,seed=seed,task=task,client=client,class_name=name,count=counts[i],seen=name in seen,total=len(b),fraction=counts[i]/len(b) if len(b) else 0))
 csvout(out/'tables/buffer_class_counts.csv',buffers)
 eqsrc=src/'executed_reuse';ref=eqsrc/'reference/runs/execution_equivalence_s42';opt=eqsrc/'optimized/runs/execution_equivalence_s42';check(read(ref/'round_state_hashes.json')==read(opt/'round_state_hashes.json'),'ReFed15 global round-state hashes');check(read(ref/'client_records.json')==read(opt/'client_records.json'),'ReFed work equivalence')
 for file in [eqsrc/'REFED_EXECUTION_EQUIVALENCE.json',src/'core/ablation_matching_checks.json',src/'fifo_lwf/fifo_matching_checks.json',src/'final_verification/GPU_CHECKPOINT_AUDIT.json']:
  bind(file,'bounded implementation verification');shutil.copy2(file,out/'verification'/file.name)
 # Validate selection winner and frozen candidates against their actual new scores.
 selection_checks=[]
 for ns in ['core','fifo_lwf','recent_externals']:
  d=src/ns;plan=read(d/'plan.json');sel=read(d/'selection.json')
  candidates=[]
  if ns=='core':
   candidates.append(('DER++',sel['derpp'],[j for j in plan['jobs'] if j['role']=='der_candidate']))
   for arm,j in sel['budget'].items():candidates.append(('budget '+arm,j,[r for r in plan['budget_candidates'] if r['arm']==arm]))
  elif ns=='recent_externals':
   for name,j in read(d/'parameter_selection.json').items():candidates.append(('parameters '+name,j,[r for r in plan['jobs'] if r['dataset']==j['dataset'] and r['arm']==j['arm']]))
   feas=read(d/'budget_feasibility.json')
   for j in sel['budget']:
    if j['seed']==42:candidates.append(('budget '+j['arm'],j,[r for r in feas['candidates'] if r['arm']==j['arm']]))
  else:
   candidates.append(('LWF lambda',sel['lambda_selection'],[j for j in plan['jobs'] if j['arm']=='LWF']))
   w=sel['budget_selection'];candidates.append(('LWF budget',w,[dict(id='LWF_budget_'+'-'.join(map(str,s))+'_s42') for s in plan['budget_candidates']]))
  for tag,w,js in candidates:
   rs=[(read(d/'runs'/j['id']/'training_result.json'),j) for j in js];best=min(rs,key=lambda z:(-z[0]['metrics']['val_macro_f1'],z[0]['duplex_bytes'],z[1]['id']))[1];check(best['id']==w['id'],('selection',ns,tag,best['id'],w['id']));selection_checks.append(dict(namespace=ns,selection=tag,winner=best['id'],candidates=len(js),status='PASS'))
 d=src/'executed_reuse/optimized';sel=read(d/'selection.json');rs=[(read(d/'runs'/j['id']/'training_result.json'),j) for j in sel['candidates']];best=min(rs,key=lambda z:(-z[0]['metrics']['val_macro_f1'],z[0]['duplex_bytes'],z[1]['id']))[1];check(best['id']==sel['winner']['id'],'optimized ReFed selected schedule');selection_checks.append(dict(namespace='executed_reuse/optimized',selection='budget schedule',winner=best['id'],candidates=len(rs),status='PASS'))
 flow=read(src/'executed_reuse/af_small/FLOW_SELECTION.json');largest=max(x['hidden'] for x in flow['sizes'] if x['feasible']);check(flow['selected']['hidden']==largest,'AF resource-only width');selection_checks.append(dict(namespace='executed_reuse/af_small',selection='resource-only width',winner=str(largest),candidates=len(flow['sizes']),status='PASS'))
 csvout(out/'verification/VALIDATION_SELECTION_CHECKS.csv',selection_checks)
 save(out/'verification/ARTIFACT_BINDINGS.json',evidence)
 save(out/'verification/VERIFICATION.json',dict(status='PASS',formal_test_runs=len(per),training_execution_records=len(job_inventory),prediction_files=npz_count,alarm_operating_points=checks_alerts,payload_files_verified=len(payload_files),source_snapshot_hashes_resolved=len(job_inventory),same_population_ids_and_labels=True,all_task_confusions_and_F1_recomputed=True,all_validation_thresholds_and_test_counts_recomputed=True,all_communication_totals_recomputed=True,selection_winners_checked=len(selection_checks),original_raw_pcap_reconstruction_repeated=False,full_independent_retraining_repeated=False,actual_network_wire_measurement=False))
 save(out/'ENVIRONMENT.json',dict(python=platform.python_version(),numpy=np.__version__,sklearn=sklearn.__version__,torch=torch.__version__,timestamp=datetime.datetime.now(datetime.timezone(datetime.timedelta(hours=8))).isoformat()))
 plot(out,per,summaries,traj,buffers,perclass)
 report(out,src,summaries,effects,buffers)
 final={str(p.relative_to(out)):sha(p) for p in out.rglob('*') if p.is_file() and p.name!='SHA256SUMS.json' and '__pycache__' not in p.parts};save(out/'SHA256SUMS.json',final)
 print('FINAL_OUTPUT',out,flush=True)

# Plot/report definitions follow below.
def plot(out,per,summary,traj,buffers,recalls):
 import matplotlib
 matplotlib.use('Agg')
 import matplotlib.pyplot as plt
 from matplotlib.lines import Line2D
 from matplotlib.patches import Rectangle
 plt.rcParams.update({'font.family':'DejaVu Sans','font.size':9,'axes.labelsize':10,'axes.titlesize':10,'legend.fontsize':8,'pdf.fonttype':42,'ps.fonttype':42,'svg.fonttype':'none','axes.spines.top':False,'axes.spines.right':False,'savefig.dpi':400})
 colors={'M0':'#0072B2','M1':'#D55E00','M2':'#56B4E9','M3':'#CC79A7','M4':'#009E73','M5':'#E69F00','M6':'#333333','FIFO':'#882255','LWF':'#AA4499','RESERVOIR':'#44AA99','FedCLASS':'#332288','ReFed':'#999933','AFFCL':'#AA3377','ReFed_opt':'#117733','AFsmall':'#CC6677'}
 names={'M0':'FedDIA (Ours)','M1':'No replay (M1)','M2':'Frozen + ER (M2)','M3':'Frozen, no ER (M3)','M4':'Plain + ER (M4)','M5':'Adapted DER++ (M5)','M6':'Width128 + ER (M6)','FIFO':'FIFO ER','LWF':'Fed-LwF','RESERVOIR':'Reservoir ER','FedCLASS':'FedCLASS adapted','ReFed':'Re-Fed original','AFFCL':'AF-FCL hidden512','ReFed_opt':'Re-Fed executed reuse','AFsmall':'AF-FCL small'}
 captions=[]
 def finish(fig,stem,caption,inputs):
  for ext in ['pdf','svg','png']:fig.savefig(out/'figures'/f'{stem}.{ext}',bbox_inches='tight',facecolor='white')
  captions.append(dict(figure=stem,caption=caption,data_files=inputs,formats='PDF;SVG;PNG'));plt.close(fig)
 def group(ns,ds,arm,roles):return [r for r in per if r['namespace']==ns and r['dataset']==ds and r['arm']==arm and r['role'] in roles]
 def point(ax,rs,label):
  if len(rs)!=3:return
  x=[r['communication_MiB'] for r in rs];y=[r['pooled_f1_percent'] for r in rs];co=colors[label]
  ax.scatter(x,y,s=17,color=co,alpha=.35,zorder=2);ax.errorbar(np.mean(x),np.mean(y),yerr=np.std(y,ddof=1),fmt='o' if label=='M0' else 's',color=co,capsize=3,markersize=7 if label=='M0' else 5,label=names[label],zorder=3)
 def grid(ax):ax.grid(axis='y',alpha=.2,linewidth=.6);ax.set_axisbelow(True)
 fig,ax=plt.subplots(figsize=(8.5,5.5))
 for arm in ['M0','M1','M2','M3','M4','M5','M6']:point(ax,group('core','CIC_IDS',arm,['fixed']),arm)
 for arm,ns,role in [('FIFO','fifo_lwf','fifo'),('LWF','fifo_lwf','external_fixed'),('RESERVOIR','reservoir','reservoir'),('FedCLASS','recent_externals','fixed'),('ReFed','recent_externals','fixed')]:point(ax,group(ns,'CIC_IDS',arm,[role]),arm)
 ax.set(xlabel='Executed duplex communication (MiB)',ylabel='Terminal pooled macro-F1 (%)',xlim=(14.5,52),ylim=(30,101),title='CIC-IDS2017 · fixed 5/5/5 schedule');grid(ax);ax.legend(loc='upper center',bbox_to_anchor=(.5,-.19),ncol=4,frameon=False);fig.subplots_adjust(bottom=.28)
 finish(fig,'fig01_fixed_schedule_tradeoff','New session-group protocol, CIC fixed 5/5/5. Solid markers and bars: three-seed mean and sample SD; translucent points: individual seeds at actual bytes. AF-FCL hidden512 is omitted from the axis range and shown in Figure 8. No estimated reuse points or jittered byte values are used.','tables/main_per_seed.csv')
 fig,ax=plt.subplots(figsize=(8,4.6))
 for arm in ['M0','M2','M4','M5','M6']:point(ax,group('core','CIC_IDS',arm,['budget_final']),arm)
 for arm in ['FedCLASS','ReFed']:point(ax,group('recent_externals','CIC_IDS',arm,['budget_final']),arm)
 point(ax,group('executed_reuse/optimized','CIC_IDS','ReFed',['budget_final']),'ReFed_opt')
 ax.axvline(37208796/2**20,ls='--',lw=1,color='#555555');ax.text(37208796/2**20-.12,80.5,'Cap 35.485 MiB',rotation=90,ha='right',va='bottom',fontsize=8);ax.set(xlabel='Executed duplex communication (MiB)',ylabel='Terminal pooled macro-F1 (%)',xlim=(25.5,36.2),ylim=(80,100),title='CIC-IDS2017 · validation-selected policies');grid(ax);ax.legend(loc='upper center',bbox_to_anchor=(.5,-.19),ncol=3,frameon=False);fig.subplots_adjust(bottom=.29)
 finish(fig,'fig02_common_cap_tradeoff','Validation-selected high-F1 subset under 37,208,796 bytes. All points use actual executed ledgers, including executed Re-Fed reuse. Mean/sample SD over three seeds, individual-seed points retained. Axis is explicitly restricted to 80–100%; Fed-LwF and AF-small are retained in the complete tables and AF resource figure, not concealed as budget-infeasible.','tables/main_per_seed.csv; tables/three_seed_summary.csv')
 fig,axes=plt.subplots(1,3,figsize=(11.5,3.7))
 for arm in ['M0','M1','M2','M3']:
  rs=[r for r in traj if r['namespace']=='core' and r['dataset']=='CIC_IDS' and r['role']=='fixed' and r['arm']==arm]
  for ax,task in zip(axes[:2],[1,2]):
   stages=range(task,4);vals=[[r['macro_f1_percent'] for r in rs if r['stage']==s and r['task']==task] for s in stages];ax.errorbar(list(stages),[np.mean(v) for v in vals],yerr=[np.std(v,ddof=1) for v in vals],color=colors[arm],marker='s' if arm in ['M2','M3'] else 'o',ls='--' if arm in ['M2','M3'] else '-',capsize=3,label=names[arm])
  off={'M0':-.12,'M1':-.04,'M2':.04,'M3':.12}[arm];vals=[[r['macro_f1_percent'] for r in rs if r['stage']==s and r['task']==s] for s in [1,2,3]];axes[2].errorbar(np.array([1,2,3])+off,[np.mean(v) for v in vals],yerr=[np.std(v,ddof=1) for v in vals],marker='s' if arm in ['M2','M3'] else 'o',ls='none',color=colors[arm],capsize=3)
 for i,ax in enumerate(axes):grid(ax);ax.set_ylim(20,103);ax.set_ylabel('Macro-F1 (%)');ax.set_xticks([1,2,3] if i!=1 else [2,3]);ax.set_xlabel('Checkpoint after task' if i<2 else 'Task at first completion')
 for ax,title in zip(axes,['(a) Fixed Task 1','(b) Fixed Task 2','(c) Initial Task Acquisition']):ax.set_title(title)
 h,l=axes[0].get_legend_handles_labels();fig.legend(h,l,loc='lower center',ncol=4,frameon=False);fig.subplots_adjust(bottom=.25,wspace=.3)
 finish(fig,'fig03_update_replay_trajectories','Fixed CIC 5/5/5 populations. Panels (a,b) retain fixed Task1/2 populations; panel(c) uses each task at first completion. Means/sample SD over three seeds. Offsets in (c) separate methods. M0–M3 shared Task1 states and matched current batches/ER draws are checked in the supplied verification. Recurring classes remain part of later training.','tables/fixed_task_trajectories.csv; verification/ablation_matching_checks.json')
 fig,axes=plt.subplots(1,3,figsize=(11,5),sharey=True)
 classes=['BENIGN','DDoS','DoS','FTP-Patator','PortScan','SSH-Patator'];last=None
 for ax,arm in zip(axes,['M0','FIFO','RESERVOIR']):
  matrix=np.zeros((9,6));seen=np.zeros((9,6),bool)
  for t in [1,2,3]:
   for c in [0,1,2]:
    for k,label in enumerate(classes):
     rs=[r for r in buffers if r['arm']==arm and r['task']==t and r['client']==c and r['class_name']==label];matrix[(t-1)*3+c,k]=np.mean([r['count'] for r in rs]);seen[(t-1)*3+c,k]=rs[0]['seen']
  last=ax.imshow(np.ma.masked_where(~seen,matrix),vmin=0,vmax=240,cmap='Blues',aspect='auto');ax.set_facecolor('#eeeeee');ax.set_title(names[arm]);ax.set_xticks(range(6));ax.set_xticklabels(['Benign','DDoS','DoS','FTP','PortScan','SSH'],rotation=45,ha='right');ax.set_yticks(range(9));ax.set_yticklabels([f'T{t} · Client {chr(65+c)}' for t in [1,2,3] for c in [0,1,2]])
  for r in range(9):
   for k in range(6):
    text='–' if not seen[r,k] else (str(int(matrix[r,k])) if matrix[r,k].is_integer() else f'{matrix[r,k]:.1f}');box=dict(boxstyle='square,pad=.12',fc='none',ec='#333333',lw=.7) if seen[r,k] and matrix[r,k]==0 else None
    ax.text(k,r,text,ha='center',va='center',fontsize=7.3,color='white' if matrix[r,k]>125 else '#222222',bbox=box)
 fig.subplots_adjust(left=.1,right=.9,bottom=.19,wspace=.16);cb=fig.colorbar(last,ax=axes,fraction=.025,pad=.025);cb.set_label('Mean retained records')
 finish(fig,'fig04_buffer_class_coverage','Actual task-end buffers under CIC 5/5/5, three-seed mean counts. Rows identify task and client. Gray/dash: locally unseen class; boxed zero: seen class absent from all displayed-seed buffers at that cell. Per-seed missing entries are counted from the accompanying CSV, not rounded means. Record order is frozen input order, not authenticated traffic chronology.','tables/buffer_class_counts.csv')
 fig,axes=plt.subplots(1,4,figsize=(11.5,3.6),sharey=True);methods=['M1','LWF','FIFO','RESERVOIR','M0']
 for ax,cl in zip(axes,['DDoS','DoS','FTP-Patator','PortScan']):
  for i,arm in enumerate(methods):
   rs=[r for r in recalls if r['dataset']=='CIC_IDS' and r['arm']==arm and r['role'] in ['fixed','external_fixed','fifo','reservoir'] and r['namespace'] in ['core','fifo_lwf','reservoir'] and r['class_name']==cl];v=[r['recall_percent'] for r in rs]
   if len(v)!=3:continue
   ax.scatter(i+np.array([-.08,0,.08]),v,color=colors[arm],alpha=.3,s=13);ax.errorbar(i,np.mean(v),yerr=np.std(v,ddof=1),color=colors[arm],marker='o',capsize=3,ls='none')
  ax.set_title(cl);ax.set_xticks([]);ax.set_ylim(-3,104);grid(ax)
 axes[0].set_ylabel('Correct attack-type recall (%)');fig.legend([Line2D([0],[0],marker='o',color=colors[m],ls='none') for m in methods],[names[m] for m in methods],loc='lower center',ncol=5,frameon=False);fig.subplots_adjust(bottom=.2,wspace=.12)
 finish(fig,'fig05_old_attack_type_recall','Terminal correct multiclass attack-type recall on fixed Tasks1–2 only, CIC 5/5/5. Task3 current samples excluded. Panels distinguish four old attack labels. Means/sample SD and translucent individual-seed points; horizontal offsets are categorical display offsets. Shared FTP ceiling values remain visible.','tables/old_task_attack_recall.csv')
 fig,axes=plt.subplots(1,2,figsize=(8,3.6))
 for sched,color in [('9/5/5','#0072B2'),('5/7/7','#D55E00')]:
  rs=[r for r in traj if r['namespace']=='allocation' and r['schedule']==sched and r['task']==1];v=[[r['macro_f1_percent'] for r in rs if r['stage']==s] for s in [1,2,3]];axes[0].errorbar([1,2,3],[np.mean(x) for x in v],yerr=[np.std(x,ddof=1) for x in v],label=sched,color=color,marker='o',capsize=3)
  rs=[r for r in per if r['namespace']=='allocation' and r['schedule']==sched];i=0 if sched=='9/5/5' else 1;y=[r['pooled_f1_percent'] for r in rs];axes[1].scatter(i+np.array([-.05,0,.05]),y,color=color,alpha=.4,s=19);axes[1].errorbar(i,np.mean(y),yerr=np.std(y,ddof=1),fmt='o',color=color,capsize=4)
 axes[0].set(title='(a) Fixed Task 1 trajectory',xlabel='Checkpoint after task',ylabel='Macro-F1 (%)',xticks=[1,2,3],ylim=(35,103));axes[0].legend(frameon=False);axes[1].set(title='(b) Terminal pooled classification',ylabel='Pooled macro-F1 (%)',xticks=[0,1],xticklabels=['9/5/5','5/7/7'],ylim=(85,100))
 for ax in axes:grid(ax)
 fig.tight_layout();finish(fig,'fig06_allocation_acquisition_catchup','Predeclared 19-round allocations on the same new CIC population. (a) fixed Task1 after each checkpoint; (b) terminal pooled F1, displayed on 85–100% axis. Means/sample SD across three paired training seeds. Total bytes approximately29.65MiB each; different prefix bytes and replay exposure are reported in tables. Terminal similarity is descriptive, not an equivalence test.','tables/main_per_seed.csv; tables/fixed_task_trajectories.csv')
 fig,axes=plt.subplots(1,2,figsize=(10,4.1),sharey=True);order=['M0','M4','M5','FedCLASS','ReFed','AFFCL']
 for ax,ds in zip(axes,['CIC_IDS','USTC']):
  for i,arm in enumerate(order):
   ns='core' if arm.startswith('M') else 'recent_externals';roles=['fixed'] if ds=='CIC_IDS' else ['cross_dataset','fixed'];rs=group(ns,ds,arm,roles);y=[r['pooled_f1_percent'] for r in rs]
   if len(y)==3:ax.scatter(i+np.array([-.07,0,.07]),y,color=colors[arm],alpha=.3,s=13);ax.errorbar(i,np.mean(y),yerr=np.std(y,ddof=1),color=colors[arm],fmt='o',capsize=3)
  ax.set(title=ds,xticks=range(6),xticklabels=['FedDIA\n(Ours)','Plain\n+ ER','DER++','FedCLASS','Re-Fed','AF-FCL\n512'],ylim=(20,101));grid(ax)
 axes[0].set_ylabel('Terminal pooled macro-F1 (%)');fig.tight_layout();finish(fig,'fig07_external_fixed_schedule','Fixed5/5/5 comparisons on two new source-traceable session-group datasets. Main and external traffic-domain adaptations share frozen evaluation IDs. Means/sample SD and individual seeds; external names denote adaptations, not native image-domain reproductions. Communication differences appear in the complete tables and Figure8.','tables/main_per_seed.csv')
 fig,axes=plt.subplots(1,2,figsize=(9,4));configs=[('core','M0','fixed','FedDIA'),('recent_externals','AFFCL','fixed','AF-FCL 512'),('executed_reuse/af_small','AFFCL','fixed','AF-FCL small')];ys=[]
 for i,(ns,arm,role,label) in enumerate(configs):
  rs=group(ns,'CIC_IDS',arm,[role]);v=[r['pooled_f1_percent'] for r in rs];cost=[r['communication_MiB'] for r in rs];axes[0].errorbar(i,np.mean(v),yerr=np.std(v,ddof=1),fmt='o',capsize=4,color='#0072B2' if i==0 else '#AA3377');axes[1].barh(i,np.mean(cost),color='#0072B2' if i==0 else '#AA3377',height=.5);axes[1].text(np.mean(cost)*1.07,i,f'{np.mean(cost):.2f}',va='center',fontsize=8)
 axes[0].set(xticks=range(3),xticklabels=[x[3] for x in configs],ylabel='Terminal pooled macro-F1 (%)',ylim=(0,101),title='(a) Fixed-schedule classification');axes[1].set_yticks(range(3));axes[1].set_yticklabels([x[3] for x in configs]);axes[1].set_xscale('log');axes[1].set(xlabel='Executed duplex communication (MiB, log)',xlim=(10,4000),title='(b) Serialized communication');axes[1].axvline(37208796/2**20,color='#555555',ls='--',lw=1);grid(axes[0]);fig.tight_layout();finish(fig,'fig08_af_resource_sensitivity','CIC fixed5/5/5 only. AF-small uses resource-only width selection with preserved coupling depth, not a test-selected width. (a) three-seed mean/sampleSD; (b) actual duplex MiB on an explicitly logarithmic axis, dashed line is35.485MiB. This tests the implemented configurations, not universal feasibility of the AF-FCL method family.','tables/main_per_seed.csv; source executed_reuse/af_small/FLOW_SELECTION.json')
 csvout(out/'FIGURE_CAPTIONS.csv',captions)

def report(out,src,summaries,effects,buffers):
 lines=['新会话组隔离数据：最终汇总与核验','', '本交付覆盖CIC_IDS与修复版USTC；采用已完成的新运行，不以历史结果补入。未修改论文。','数值：百分数，均值±样本标准差，n=3；通信MiB=字节/2^20。差值统一为M0减对照；阶段日程差值另行报告。','', '一、全部正式配置测试结果']
 for r in summaries:lines.append(f"{r['dataset']} | {r['namespace']} | {r['arm']} | {r['role']} | {r['schedule']} | pooled={r['pooled_f1_percent_mean']:.4f}±{r['pooled_f1_percent_sd']:.4f}% | taskavg={r['task_average_f1_percent_mean']:.4f}±{r['task_average_f1_percent_sd']:.4f}% | MiB={r['communication_MiB_mean']:.4f}")
 lines+=['','二、关键配对差（M0减对照，终点pooled F1百分点）']
 for r in effects:
  if r['metric']=='pooled_f1_percent':lines.append(f"{r['dataset']} {r['setting']} vs {r['comparison_namespace']}/{r['comparison_arm']}: {r['mean']:+.4f}±{r['sample_sd']:.4f}; median={r['median']:+.4f}; seeds42/43/123={r['seed42']:+.4f}/{r['seed43']:+.4f}/{r['seed123']:+.4f}; positive={r['positive_seeds']}/3")
 lines+=['','三、缓存覆盖（逐seed逐客户端逐任务逐已见类别计数，不从均值热图推断）']
 for arm in ['M0','FIFO','RESERVOIR']:
  rs=[r for r in buffers if r['arm']==arm and r['seen']];missing=sum(r['count']==0 for r in rs);lines.append(f'{arm}: missing seen-class entries={missing}/{len(rs)}')
 lines+=['','四、解释与边界','1. 固定日程M0不是所有模型性能最高；结合宽模型通信与分类结果解释紧凑化，不宣称全面占优。','2. M0-M4是完整架构对照，仍同时改变门控、Adapter、融合归一化及分类训练规则，不能分配组件贡献。','3. 回放对历史识别的收益与获取代价应分别报告；缓存策略不等同纯类别均衡因素。','4. 所有共同预算结论仅对预定候选空间及实际验证选择有效；不得根据测试结果改选日程或方法。','5. 源记录可追踪、观察会话/保守依赖组隔离，不等于采集文件/主机隔离；新构造未认证为未经开发盲测。','6. 旧新数据构造、划分和Task1训练拟合预处理同时改变，不把分数下降单独归因于消除泄漏。','7. 外部方法均为统一流量表示下的适配；AF-small为资源配置敏感性，不代表原方法家族普遍无效。','8. 数据/预测/表值/账本等已进行有限独立重算；未从头重建全部原始PCAP，未再次重训143次，也未测实际网络线速、能耗或设备峰值。','9. CIC_DOH仍缺合格替换；原B/C统计来源留出协议不能悄然变成双输入协议。本交付未重画原B/C为新结果。','10. 图件均由本目录代码从真实产物重算；不使用AI生成数据。PDF/SVG/PNG分别输出，无ZIP。','', '五、核验与重现入口','verification/VERIFICATION.json：独立重算覆盖范围；RUN_BINDINGS.csv逐正式运行映射；ARTIFACT_BINDINGS.json逐材料路径和SHA256；TRAINING_EXECUTIONS.csv区分候选/正式/审计/续训。','FIGURE_CAPTIONS.csv：每张图的评价对象、统计口径与源表。SHA256SUMS.json：本交付文件校验；源材料另在ARTIFACT_BINDINGS.json。',f'命令：python code/finalize_session_results.py --source {src} --output <新的输出目录>','最小核验材料均在服务器本地。没有建立外部审稿托管地址，也未处理GitHub。']
 (out/'RESULTS_ANALYSIS_CN.txt').write_text('\n'.join(lines)+'\n')
 (out/'README.txt').write_text('本目录为新会话数据最终汇总交付。\nRESULTS_ANALYSIS_CN.txt为完整结果与范围；tables/为可重建表格；figures/为8图各PDF/SVG/PNG；verification/为逐运行与逐材料绑定和检查。\n旧图及旧结果未覆盖。CIC_DOH/B/C未冒充完成。\n')

if __name__=='__main__':main()
