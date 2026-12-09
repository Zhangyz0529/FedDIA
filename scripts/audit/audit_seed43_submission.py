"""Read-only seed43 forensic comparison and manuscript binding inventory."""
import argparse,ast,csv,difflib,hashlib,json,os,subprocess,sys
from pathlib import Path
import numpy as np,pandas as pd,torch
from sklearn.metrics import f1_score
P=argparse.ArgumentParser();P.add_argument('--project',type=Path,default=Path(__file__).resolve().parent);a=P.parse_args();root=a.project.resolve();s=root/'supplementary_data';out=s/'submission_consistency_seed43_v1';out.mkdir(exist_ok=True)
old=s/'session_retraining_20261205_v1/core/runs/CIC_IDS_M4_5-5-5_s43';new=s/'v62_C_results_20261208_v1/C07_M4_hardware/runs/CIC_IDS_M4_5-5-5_s43_P5000';oldcode=s/'session_retraining_20261205_v1/scheduling_history/d7671ab30b814b71e4faef52a32b11d9f2fab805a73e1993ac7caa2dde888761_run_method_suite.py';newcode=s/'v62_C_results_20261208_v1/C07_M4_hardware/code/run_method_suite.py'
def read(p):return json.loads(Path(p).read_text())
def sha(p):return hashlib.sha256(Path(p).read_bytes()).hexdigest()
def save(n,x):(out/n).write_text(json.dumps(x,ensure_ascii=False,indent=2,default=lambda v:v.item() if hasattr(v,'item') else str(v))+'\n')
(out/'SEED43_RUNNER.diff').write_text(''.join(difflib.unified_diff(oldcode.read_text().splitlines(True),newcode.read_text().splitlines(True),fromfile=str(oldcode),tofile=str(newcode))))
def functions(p):
 t=ast.parse(p.read_text());return {n.name:ast.dump(n,include_attributes=False) for n in t.body if isinstance(n,(ast.FunctionDef,ast.AsyncFunctionDef))}
f1,f2=functions(oldcode),functions(newcode);functionchecks={k:f1[k]==f2[k] for k in ['environment','model_setup','worker','evaluate']};assert all(functionchecks.values())
helper=[]
for name in ['run_federated_cl_v4.py','review_repair_experiments.py','fcl_models_v4.py','fcl_data_utils.py','fcl_protocol.py','config.py']:
 p=s/'session_retraining_20261205_v1/core/code'/name;q=newcode.parent/name;helper.append(dict(module=name,original_available_snapshot_sha256=sha(p),new_snapshot_sha256=sha(q),same=sha(p)==sha(q)))
assert all(x['same'] for x in helper)
configs=[]
ot,nt=read(old/'training_result.json'),read(new/'training_result.json')
for k in ['data_sha256','parameter_count']:
 configs.append(dict(field=k,old=ot[k],new=nt[k],equal=ot[k]==nt[k]))
for k in ['components','label_map','prior_mode','freeze_backbone','start_task','initial_checkpoint','replay_method','rounds_schedule','hidden_dim','fixed_updates','frozen_trainable']:
 configs.append(dict(field=k,old=ot['metrics'][k],new=nt['metrics'][k],equal=ot['metrics'][k]==nt['metrics'][k]))
assert all(x['equal'] for x in configs)
records={'original':read(old/'client_records.json'),'rerun':read(new/'client_records.json')};calls=[]
for i,(x,y) in enumerate(zip(records['original'],records['rerun'])):
 r=dict(call=i+1,task=x['task'],client=x['client'],round=x['round'])
 for k in ['current_batches_sha256','replay_batches_sha256','current_sample_presentations','optimizer_updates','replay_samples','replay_batches','replay_class_presentations']:
  r[k+'_same']=x[k]==y[k];assert r[k+'_same']
 for k in ['train_ce_calls_mean','train_joint_loss_mean']:
  r['original_'+k]=x[k];r['rerun_'+k]=y[k];r[k+'_delta']=y[k]-x[k]
 calls.append(r)
pd.DataFrame(calls).to_csv(out/'SEED43_CALL_TRAJECTORY_45.csv',index=False)
# Canonical digest compares tensor content, not pickle container metadata.
def digest_obj(x,h=None):
 if h is None:h=hashlib.sha256()
 if isinstance(x,torch.Tensor):v=x.detach().cpu().contiguous().numpy();h.update(str((v.shape,str(v.dtype))).encode());h.update(v.tobytes())
 elif isinstance(x,np.ndarray):h.update(str((x.shape,str(x.dtype))).encode());h.update(x.tobytes())
 elif isinstance(x,dict):
  for k in sorted(x,key=str):h.update(str(k).encode());digest_obj(x[k],h)
 elif isinstance(x,(tuple,list)):
  h.update(type(x).__name__.encode())
  for v in x:digest_obj(v,h)
 else:h.update(repr(x).encode())
 return h.hexdigest()
bufs=[]
for p in sorted((old/'buffers').glob('*.pth')):
 q=new/'buffers'/p.name;x=torch.load(p,map_location='cpu');y=torch.load(q,map_location='cpu');hx=digest_obj(x);hy=digest_obj(y);bufs.append(dict(file=p.name,old_content_sha256=hx,new_content_sha256=hy,same=hx==hy))
assert all(x['same'] for x in bufs)
ck=[]
for task in [1,2,3]:
 x=torch.load(old/f'task_checkpoints/task_{task}.pth',map_location='cpu');y=torch.load(new/f'task_checkpoints/task_{task}.pth',map_location='cpu');assert x.keys()==y.keys()
 for module in sorted({k.split('.')[0] for k in x}):
  keys=[k for k in x if k.split('.')[0]==module];aa=torch.cat([x[k].reshape(-1).double() for k in keys]);bb=torch.cat([y[k].reshape(-1).double() for k in keys]);delta=bb-aa;ck.append(dict(task=task,module=module,n_values=aa.numel(),equal=torch.equal(aa,bb),max_abs_difference=delta.abs().max().item(),l2_difference=delta.norm().item(),relative_l2=delta.norm().item()/max(aa.norm().item(),1e-30)))
pd.DataFrame(ck).to_csv(out/'SEED43_CHECKPOINT_MODULE_DIFFERENCES.csv',index=False)
tra=[];classes=[];idchecks=[];outputs={}
for tag,rd in [('original',old),('rerun',new)]:
 e=read(rd/'evaluation.json');tr=read(rd/'training_result.json');lm=tr['label_map'];all_y=[];all_pred=[]
 for stage in [1,2,3]:
  for task in range(1,stage+1):
   for split in ['val','test']:
    with np.load(rd/f'stage{stage}_task{task}_{split}.npz') as z,np.load(old/f'stage{stage}_task{task}_{split}.npz') as ref:
     assert np.array_equal(z['id'],ref['id']) and np.array_equal(z['y'],ref['y'])
     y=z['y'];pred=z['probabilities'].argmax(1);val=100*f1_score(y,pred,labels=np.unique(y),average='macro',zero_division=0);tra.append(dict(run=tag,stage=stage,task=task,split=split,macro_F1_percent=val,support=len(y)))
     if stage==3 and split=='test':all_y.append(y);all_pred.append(pred)
 y=np.concatenate(all_y);pred=np.concatenate(all_pred);classf=100*f1_score(y,pred,labels=list(range(len(lm))),average=None,zero_division=0);outputs[tag]=100*f1_score(y,pred,labels=np.unique(y),average='macro',zero_division=0);assert abs(outputs[tag]-e['final_pooled_f1_percent'])<1e-8
 for label,idx in lm.items():
  mask=y==idx;classes.append(dict(run=tag,class_name=label,support=int(mask.sum()),correct=int((pred[mask]==idx).sum()),recall_percent=100*float((pred[mask]==idx).mean()),F1_percent=classf[idx]))
pd.DataFrame(tra).to_csv(out/'SEED43_STAGE_POPULATION_METRICS.csv',index=False);cl=pd.DataFrame(classes);cl.to_csv(out/'SEED43_TERMINAL_CLASS_METRICS.csv',index=False);c=cl.pivot(index='class_name',columns='run',values='F1_percent');c['new_minus_old_F1_pp']=c.rerun-c.original;c['contribution_to_pooled_F1_gap_pp']=c.new_minus_old_F1_pp/len(c);c.to_csv(out/'SEED43_CLASS_GAP_DECOMPOSITION.csv')
# Reconstruct declared CPU initialization from each available runner. This is
# compatibility evidence only: no historical step-zero state was saved.
program='''import sys,importlib.util,torch,hashlib,json
from pathlib import Path
helper=Path(sys.argv[1]);runner=Path(sys.argv[2]);sys.path.insert(0,str(helper))
spec=importlib.util.spec_from_file_location('tested_runner',runner);m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
m.environment('CIC_IDS',m.ARMS['M4'],[5,5,5])
import run_federated_cl_v4 as v
m.model_setup(v,m.ARMS['M4']);a=v.V4Args()
for k,value in m.COMMON.items():setattr(a,k,value)
a.hidden_dim=48;v.set_seed(43)
labels={'BENIGN':0,'DDoS':1,'DoS':2,'FTP-Patator':3,'PortScan':4,'SSH-Patator':5}
model=v.build_model(a,labels,[1]*6,v.component_flags(),torch.device('cpu'));h=hashlib.sha256()
for k,x in model.state_dict().items():
 arr=x.detach().cpu().contiguous().numpy();h.update(k.encode());h.update(str((arr.shape,str(arr.dtype))).encode());h.update(arr.tobytes())
print(json.dumps(dict(reconstructed_initial_state_sha256=h.hexdigest(),parameter_count=sum(p.numel() for p in model.parameters()),common=m.COMMON,torch_version=torch.__version__)))
'''
initial=[]
for tag,helper_dir,runner in [('original',s/'session_retraining_20261205_v1/core/code',oldcode),('rerun',newcode.parent,newcode)]:
 env=dict(os.environ,CUDA_VISIBLE_DEVICES='',OMP_NUM_THREADS='2',MKL_NUM_THREADS='2',PYTHONDONTWRITEBYTECODE='1');r=subprocess.run([sys.executable,'-c',program,str(helper_dir),str(runner)],env=env,text=True,capture_output=True,check=True);initial.append(dict(run=tag,**json.loads(r.stdout)))
assert initial[0]['reconstructed_initial_state_sha256']==initial[1]['reconstructed_initial_state_sha256']
save('SEED43_INITIALIZATION_RECONSTRUCTION.json',dict(declared_initialization_reconstructs_same=True,historical_actual_initial_state_saved=False,scope='CPU reconstruction now from declared code/seed; not a proof of historical realized step-zero tensor equality',runs=initial))
save('SEED43_CODE_CONFIG_AUDIT.json',dict(function_AST_equal=functionchecks,helper_modules=helper,config_comparison=configs,old_runner_sha256=sha(oldcode),rerun_runner_sha256=sha(newcode),runner_diff_scope='save temporary filename and batch() scheduler only; worker invoked directly in both',historical_per_run_driver_cudnn_tf32_environment_complete=False,old_GPU=ot['gpu'],rerun_GPU=nt['gpu'],cuda_deterministic_setting='cudnn.deterministic=True, benchmark=False; cross-device equality not guaranteed; TF32/CUBLAS settings not explicitly recorded',buffer_checks=bufs))
save('SEED43_FINDING.json',dict(status='NO_CONFIG_OR_WORKER_IMPLEMENTATION_ERROR_FOUND_IN_AVAILABLE_RECORDS_ROOT_CAUSE_NOT_PROVEN',original_pooled_F1=outputs['original'],rerun_pooled_F1=outputs['rerun'],difference_pp=outputs['rerun']-outputs['original'],same_batch_and_exposure=True,first_round_first_client_CE_delta=calls[0]['train_ce_calls_mean_delta'],first_observed_divergence='first archived client-call average loss differs at about1e-8; this is a call-average, not first-step tensor trace',interpretation='gradually diverging numerical optimization trajectories are consistent with available logs; not a causal identification of GPU model',no_result_replacement=True,no_training_executed=True))
print('gap',outputs['rerun']-outputs['original']);print(c.to_string());print('initial reconstruction hashes',initial)
