"""Frozen C03 H-budget and C07 remaining hardware checks; C01/C02 use archives.

--project/--output permit explicit paths. No old result is overwritten.
Candidate losers never receive test inference; seed42 winner is reused.
"""
import argparse,concurrent.futures,hashlib,json,os,pickle,shutil,subprocess,sys,time
from pathlib import Path

def read(p):return json.loads(Path(p).read_text())
def save(p,x):
 p=Path(p);p.parent.mkdir(parents=True,exist_ok=True);t=p.with_name(p.name+'.tmp');t.write_text(json.dumps(x,ensure_ascii=False,indent=2)+'\n');t.replace(p)
def sha(p):return hashlib.sha256(Path(p).read_bytes()).hexdigest()
def prepare(root,out):
 if (out/'PLAN.json').exists():return
 out.mkdir(parents=True,exist_ok=True);h=root/'supplementary_data/head_and_capture_followup_20261206_v1';old=root/'supplementary_data/session_retraining_20261205_v1'
 for ns,source in [('C03_H_budget',h/'code'),('C07_M4_hardware',old/'core/code')]:
  d=out/ns;d.mkdir();shutil.copytree(source,d/'code',ignore=shutil.ignore_patterns('__pycache__','result'))
  save(d/'code_manifest.json',{str(p.relative_to(d/'code')):sha(p) for p in (d/'code').rglob('*.py')});shutil.copy2(old/'data_manifests.json',d/'data_manifests.json')
 # Same model construction and conservative budget formula as the old core plan.
 sys.path.insert(0,str(out/'C03_H_budget/code'));import run_method_suite as suite
 suite.environment('CIC_IDS',suite.ARMS['H'],[5,5,5])
 import torch,run_federated_cl_v4 as v4
 suite.model_setup(v4,suite.ARMS['H']);args=v4.V4Args();args.hidden_dim=48
 labels={n:i for i,n in enumerate(read(h/'data_manifests.json')['CIC_IDS']['taxonomy'])};m=v4.build_model(args,labels,[1]*len(labels),v4.component_flags(),torch.device('cpu'));full=len(pickle.dumps(m.state_dict()));cap=37208796
 def cost(s):return 3*sum(n*(2*full+2048) for n in s)
 candidates=[]
 for policy,ratio in [('balanced',(1,1,1)),('front',(2,1,1)),('back',(1,1,2))]:
  n=1
  while cost([r*(n+1) for r in ratio])<=cap:n+=1
  schedule=[r*n for r in ratio];assert min(schedule)>=2
  j=dict(id=f'CIC_IDS_H_{"-".join(map(str,schedule))}_s42',dataset='CIC_IDS',arm='H',seed=42,schedule=schedule,role='budget_candidate',policy=policy,cap_bytes=cap)
  candidates.append(dict(job=j,conservative_bytes=cost(schedule)))
 hardware=[dict(id=f'CIC_IDS_M4_5-5-5_s{seed}_{tag}',dataset='CIC_IDS',arm='M4',seed=seed,schedule=[5,5,5],role='same_model_hardware_check',gpu_index=gpu,expected_gpu_name=name) for seed,gpu,name,tag in [(43,1,'Quadro P5000','P5000'),(123,0,'Quadro RTX 6000','RTX6000')]]
 save(out/'PLAN.json',dict(frozen_before_new_training=True,authorization='User selected starting recommended analyses and experiments on2026-12-08',tasks=['C01','C02','C03','C07'],not_executed=['C04: no qualified capture','C05','C06 formal inference','C08','C09','C10'],C03=dict(candidates=candidates,full_state_cost_bytes=full,parameter_count=sum(p.numel() for p in m.parameters()),cap_bytes=cap,selection='seed42 maximum final validation fixed-task-average macro F1; tie fewer actual duplex bytes then lexicographic id',seed42_winner_reused=True,formal_seeds=[42,43,123],data_sha256=read(h/'data_manifests.json')['CIC_IDS']['data_sha256']),C07=dict(jobs=hardware,prior_seed42_not_repeated=True,hardware_claim='same GPU model, not retrospective UUID proof for archived H'),resource_policy='up to3 concurrent processesGPU0 and2GPU1; 2thread each; no speed comparison'))
 for d,jobs in [(out/'C03_H_budget',[x['job'] for x in candidates]),(out/'C07_M4_hardware',hardware)]:
  for j in jobs:save(d/'runs'/j['id']/'job.json',j)
 shutil.copy2(__file__,out/Path(__file__).name)
def call_worker(d,j,gpu,inventory):
 rd=d/'runs'/j['id'];save(rd/'job.json',j);save(rd/'HARDWARE.json',dict(gpu_index=gpu,hardware=inventory[gpu],CUDA_VISIBLE_DEVICES=str(gpu),not_a_historical_identity_proof=True))
 env=dict(os.environ,CUDA_VISIBLE_DEVICES=str(gpu),OMP_NUM_THREADS='2',MKL_NUM_THREADS='2',PYTHONDONTWRITEBYTECODE='1')
 print('START',gpu,j['id'],flush=True)
 with (rd/'console.log').open('a') as f:subprocess.run([sys.executable,'-B',str(d/'code/run_method_suite.py'),'worker','--output',str(d),'--job',str(rd/'job.json')],cwd=d/'code',env=env,stdout=f,stderr=subprocess.STDOUT,check=True)
 print('DONE',gpu,j['id'],flush=True)
def evaluate(d,gpu):
 env=dict(os.environ,CUDA_VISIBLE_DEVICES=str(gpu),OMP_NUM_THREADS='2',MKL_NUM_THREADS='2',PYTHONDONTWRITEBYTECODE='1')
 with (d/'evaluation_console.log').open('a') as f:subprocess.run([sys.executable,'-B',str(d/'code/run_method_suite.py'),'evaluate','--output',str(d),'--dataset','CIC_IDS'],env=env,cwd=d/'code',stdout=f,stderr=subprocess.STDOUT,check=True)
def run(root,out):
 import torch
 assert torch.cuda.device_count()>=2
 raw=subprocess.check_output(['nvidia-smi','--query-gpu=index,name,uuid','--format=csv,noheader'],text=True);inventory={}
 for line in raw.strip().splitlines():
  idx,name,uuid=[v.strip() for v in line.split(',')];inventory[int(idx)]=dict(name=name,uuid=uuid)
 assert inventory[0]['name']=='Quadro RTX 6000' and inventory[1]['name']=='Quadro P5000'
 save(out/'HARDWARE_INVENTORY.json',inventory);p=read(out/'PLAN.json');c=out/'C03_H_budget';hw=out/'C07_M4_hardware';jobs=[x['job'] for x in p['C03']['candidates']]
 first=[(c,j,g) for j,g in zip(jobs,[0,1,0])]+[(hw,j,j['gpu_index']) for j in p['C07']['jobs']]
 with concurrent.futures.ThreadPoolExecutor(max_workers=5) as ex:
  fs=[ex.submit(call_worker,d,j,g,inventory) for d,j,g in first]
  for f in concurrent.futures.as_completed(fs):f.result()
 vals=[read(c/'runs'/j['id']/'training_result.json') for j in jobs];assert all(v['duplex_bytes']<=p['C03']['cap_bytes'] for v in vals)
 best=min(vals,key=lambda v:(-v['metrics']['val_macro_f1'],v['duplex_bytes'],v['job']['id']));winner=best['job'];save(c/'selection.json',dict(rule=p['C03']['selection'],candidates=[dict(job=v['job'],val_macro_f1=v['metrics']['val_macro_f1'],duplex_bytes=v['duplex_bytes']) for v in vals],winner=winner,no_candidate_loser_test=True))
 # New physical training only for43 and123. Candidate42 wins before any test opens.
 selected=[dict(winner,role='budget_final')]
 for seed in [43,123]:selected.append(dict(winner,id=winner['id'].rsplit('_s',1)[0]+f'_s{seed}',seed=seed,role='budget_final'))
 save(c/'selected_runs.json',selected)
 with concurrent.futures.ThreadPoolExecutor(max_workers=2) as ex:
  fs=[ex.submit(call_worker,c,j,g,inventory) for j,g in zip(selected[1:],[1,0])]
  for f in fs:f.result()
 save(c/'TEST_GATE.json',dict(status='OPEN',all_selected_validation_complete=True,selection_sha256=sha(c/'selection.json'),plan_sha256=sha(out/'PLAN.json')))
 save(hw/'selected_runs.json',p['C07']['jobs']);save(hw/'TEST_GATE.json',dict(status='OPEN',reason='predeclared fixed hardware checks, no selection'))
 with concurrent.futures.ThreadPoolExecutor(max_workers=2) as ex:
  fs=[ex.submit(evaluate,c,0),ex.submit(evaluate,hw,1)]
  for f in fs:f.result()
 save(out/'STATUS.json',dict(status='TRAINING_AND_TEST_COMPLETE_ANALYSIS_PENDING',new_training_executions=7,C03_candidates=3,C03_formal_selected=3,C03_candidate42_reused=True,C07_new_checks=2))
if __name__=='__main__':
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('action',choices=['prepare','run']);p.add_argument('--project',type=Path,default=Path(__file__).resolve().parent);p.add_argument('--output',type=Path);a=p.parse_args();root=a.project.resolve();out=(a.output or root/'supplementary_data/v62_C_results_20261208_v1').resolve();prepare(root,out)
 if a.action=='run':run(root,out)
