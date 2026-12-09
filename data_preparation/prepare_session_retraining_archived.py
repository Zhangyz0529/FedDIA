"""Build a new group-isolated FCL population and run the existing method suite.

All split and sampling decisions use IDs/labels only, never model scores. Original
sample counts and class recurrence define the task design, not sample identity.
"""
import argparse,csv,hashlib,heapq,json,pickle,sys,shutil,os,subprocess,time
from pathlib import Path
import numpy as np
from sklearn.preprocessing import StandardScaler
import joblib

def save(p,x):
 p.parent.mkdir(parents=True,exist_ok=True);q=p.with_suffix(p.suffix+'.tmp');q.write_text(json.dumps(x,indent=2,ensure_ascii=False)+'\n');q.replace(p)
def sha(p):
 h=hashlib.sha256()
 with p.open('rb') as f:
  for chunk in iter(lambda:f.read(1<<20),b''):h.update(chunk)
 return h.hexdigest()
def key(s):return int(hashlib.sha256(s.encode()).hexdigest(),16)
def build(project,out,dataset,root,old):
 dest=out/'data'/dataset;dest.mkdir(parents=True,exist_ok=True)
 if (dest/'manifest.json').exists():return json.loads((dest/'manifest.json').read_text())
 gate=json.loads((root/'PARTITION_GATE.json').read_text());assert gate['status']=='PASS_PARTITIONS_AND_EVALUATION_POOLS'
 history=pickle.load(open(old['data_path'],'rb'));quotas={};eligible={}
 for client,tasks in history.items():
  for task,splits in tasks.items():
   for split,records in splits.items():
    if split not in ('train','val','test'):continue
    counts={}
    for r in records:counts[r['label']]=counts.get(r['label'],0)+1
    for label,n in counts.items():quotas[client,task,split,label]=n;eligible.setdefault((split,label),[]).append((client,task))
 save(dest/'FROZEN_BUILD_RULES.json',{'source_gate_sha256':sha(root/'PARTITION_GATE.json'),'sample_unit':'accepted CSV-matched observed-session window or packet-rebuilt observed session','split':'SHA256(session-FCL-v1|split_group_id) modulo100: train<70, val<80, else test','allocation':'independent sample-id hash into eligible client/task slots; top deterministic hashes per cell','sample_counts':{'/'.join(k):v for k,v in quotas.items()},'preprocessing':'StandardScaler fitted on pooled Task1 train only; frozen; byte sequence unchanged','development_status':'source-related new construction; not certified untouched or external blind evaluation'})
 heaps={k:[] for k in quotas};csv.field_size_limit(2**30)
 with (root/'group_components.csv').open(newline='') as f:
  for i,row in enumerate(csv.DictReader(f)):
   label=row['label'];splitnum=key('session-FCL-v1|'+row['split_group_id'])%100;split='train' if splitnum<70 else 'val' if splitnum<80 else 'test';slots=eligible.get((split,label),[])
   if not slots:continue
   client,task=slots[key('owner|'+row['sample_id'])%len(slots)];cell=client,task,split,label;rank=key('retain|'+row['sample_id']);h=heaps[cell];item=(-rank,i,row)
   if len(h)<quotas[cell]:heapq.heappush(h,item)
   elif rank < -h[0][0]:heapq.heapreplace(h,item)
 shortage={'/'.join(k):{'required':quotas[k],'available':len(v)} for k,v in heaps.items() if len(v)<quotas[k]}
 save(dest/'SUPPORT_GATE.json',{'status':'BLOCKED' if shortage else 'PASS','shortages':shortage})
 if shortage:raise RuntimeError(str(shortage))
 stat=np.load(root/'stat_raw.npy',mmap_mode='r');seq=np.load(root/'sequence.npy',mmap_mode='r');selected=[];data={c:{t:{s:[] for s in ('train','val','test')} for t in history[c]} for c in history}
 for cell,heap in sorted(heaps.items()):
  for _,i,row in sorted(heap,reverse=True):selected.append((cell,i,row))
 ids=[r['sample_id'] for _,_,r in selected];assert len(ids)==len(set(ids));checks={}
 for field in ['session_id','source_group_id','split_group_id','content_hash','raw_record_hash']:
  sets={s:{r[field] for cell,_,r in selected if cell[2]==s} for s in ('train','val','test')}
  for a,b in [('train','val'),('train','test'),('val','test')]:
   n=len(sets[a]&sets[b]);checks[field+':'+a+'-'+b]=n;assert n==0,(field,a,b,n)
 fit=np.array([i for cell,i,r in selected if cell[1]=='Task_1' and cell[2]=='train']);scaler=StandardScaler().fit(np.asarray(stat[fit]));joblib.dump(scaler,dest/'scaler.joblib');np.save(dest/'scaler_fit_source_indices.npy',fit)
 provenance=[]
 for cell,i,row in selected:
  client,task,split,label=cell;raw=np.asarray(stat[i],dtype='<f4');q=np.asarray(seq[i],dtype=np.uint8);assert hashlib.sha256(raw.tobytes()+q.tobytes()).hexdigest()==row['content_hash']
  sample=dict(stat_raw=scaler.transform(raw[None,:])[0].astype(np.float32),seq_feature=q.astype(np.float32),label=label)
  pos=len(data[client][task][split]);data[client][task][split].append(sample);provenance.append(dict(row,client=client,task=task,split=split,position=pos,source_array_index=i))
 with (dest/'sample_manifest.csv').open('w',newline='') as f:
  w=csv.DictWriter(f,fieldnames=list(provenance[0]));w.writeheader();w.writerows(provenance)
 with (dest/'dataset.pkl').open('wb') as f:pickle.dump(data,f,protocol=4)
 save(dest/'ISOLATION_GATE.json',{'status':'PASS','samples':len(selected),'raw_joint_input_hashes_verified':len(selected),'cross_split_intersections':checks,'scope':'selected full inputs and inherited accepted-source metadata; no new complete PCAP re-extraction','capture_or_host_independence':False})
 manifest=dict(dataset=dataset,status='READY_SESSION_GROUP_ISOLATED_NEW_PROTOCOL',data_path=str(dest/'dataset.pkl'),data_sha256=sha(dest/'dataset.pkl'),taxonomy=old['taxonomy'],normal_label=old['normal_label'],source_root=str(root),source_gate_sha256=sha(root/'PARTITION_GATE.json'),session_disjoint=True,flow_alignment_validated='accepted-source correspondence; see source policy, not full application-session certification',samples=len(selected),sample_manifest_sha256=sha(dest/'sample_manifest.csv'),development_status='NOT_CERTIFIED_UNTOUCHED; new group-isolated reconstruction from previously studied datasets')
 save(dest/'manifest.json',manifest);return manifest

def main():
 p=argparse.ArgumentParser();p.add_argument('--project',type=Path,default=Path(__file__).resolve().parent);p.add_argument('--output',type=Path,required=True);a=p.parse_args();project=a.project.resolve();out=a.output.resolve();out.mkdir(parents=True,exist_ok=True)
 save(out/'STATUS.json',{'status':'PREPARING_NEW_DATA','pid':os.getpid(),'new_training_complete':False})
 old=json.loads((project/'supplementary_data/feddia_method_suite_20261114_v1/data_manifests.json').read_text());base=project.parent
 manifests={}
 for ds,rel in [('CIC_IDS','R1_5_task_role_partitions_v1/partitions/CIC_IDS'),('USTC','R1_5_ustc_boundary_rebuild_v2/partitions/USTC')]:
  manifests[ds]=build(project,out,ds,base/rel,old[ds]);save(out/'data_manifests.json',manifests)
 core=out/'core';sys.path.insert(0,str(project));import run_method_suite as suite
 if not (core/'plan.json').exists():suite.prepare(core,project)
 save(core/'data_manifests.json',manifests)
 f=core/'code/run_method_suite.py';s=f.read_text().replace("assert torch.cuda.is_available(), 'GPU unavailable; rerun outside sandbox'","assert torch.cuda.is_available(), 'GPU required for formal training'")
 s=s.replace("assert torch.cuda.is_available(), 'GPU required for formal training'","assert torch.cuda.is_available(), 'GPU required for formal training'")
 s=s.replace("for dataset in ('USTC','CIC_DOH'):","for dataset in ('USTC',):").replace("for dataset in ('CIC_IDS','USTC','CIC_DOH'):","for dataset in ('CIC_IDS','USTC'):")
 f.write_text(s)
 save(core/'code_manifest.json',{str(f.relative_to(core/'code')):sha(f) for f in (core/'code').rglob('*.py')})
 plan=json.loads((core/'plan.json').read_text());plan['cross_dataset']['datasets']=['USTC'];plan['limitations']='New dependency-group-isolated source-traceable protocol; development independence not certified; task1-only scaler; GPU required; no CPU fallback';plan['data_manifests_sha256']=sha(core/'data_manifests.json');save(core/'plan.json',plan)
 save(out/'STATUS.json',{'status':'CORE_TRAINING_RUNNING','pid':os.getpid(),'new_training_complete':False,'scope':'core M0-M6 fixed, DER++ validation candidates, shared cap candidates, USTC key methods','not_yet_executed':['FIFO/LwF/reservoir','recent external adaptations','allocation schedules','statistical B/C new-protocol design'],'blocked':['CIC_DOH: no accepted replacement dual-input dataset'],'github':'excluded'})
 rc=subprocess.call([sys.executable,'-B',str(f),'run','--output',str(core)],cwd=core/'code')
 save(out/'STATUS.json',{'status':'CORE_COMPLETE_REMAINING_PENDING' if rc==0 else 'CORE_FAILED','returncode':rc,'new_training_complete':rc==0,'all_paper_experiments_complete':False,'remaining':'external/FIFO/LwF/reservoir/allocation; B/C scope decision; DoH blocked'})
 if rc:raise SystemExit(rc)
if __name__=='__main__':main()
