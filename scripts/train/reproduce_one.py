"""Train/evaluate one predeclared H or M4 seed on the frozen input pickle."""
import argparse,json,hashlib,os,shutil,subprocess,sys
from pathlib import Path
p=argparse.ArgumentParser();p.add_argument('--data',type=Path,required=True);p.add_argument('--output',type=Path,required=True);p.add_argument('--arm',choices=['H','M4'],required=True);p.add_argument('--seed',type=int,choices=[42,43,123],required=True);p.add_argument('--gpu',type=int,default=0);p.add_argument('--allow-semantic-equivalent',action='store_true',help='Accept regenerated data only if every ordered feature/label record matches the frozen semantic digest');a=p.parse_args()
expected='4eff543c1f8f2da76198662042522f686149978fdf0397388b31b91eb8303b6b'
actual=hashlib.sha256(a.data.read_bytes()).hexdigest()
if actual!=expected:
 assert a.allow_semantic_equivalent,'Wrong frozen dataset byte hash. Regenerated data requires explicit --allow-semantic-equivalent and semantic verification.'
 root=Path(__file__).resolve().parents[2];sys.path.insert(0,str(root/'verification'))
 from dataset_identity import digest
 identity=digest(a.data);reference=json.loads((root/'metadata/FROZEN_DATA_SEMANTIC_IDENTITY.json').read_text())['CIC_IDS']
 assert identity==reference,'Regenerated dataset content/order/dtype differs from frozen input'

o=a.output.resolve();assert not o.exists(),'Choose a fresh output directory';o.mkdir(parents=True)
source=Path(__file__).resolve().parents[2]/'snapshots'/('H_fixed' if a.arm=='H' else 'M4_original');shutil.copytree(source,o/'code')
def save(p,x):p.write_text(json.dumps(x,indent=2))
save(o/'DATA_IDENTITY_CHECK.json',dict(expected_original_byte_sha256=expected,actual_byte_sha256=actual,semantic_equivalence_requested=a.allow_semantic_equivalent,accepted=True))
save(o/'code_manifest.json',{str(p.relative_to(o/'code')):hashlib.sha256(p.read_bytes()).hexdigest() for p in (o/'code').rglob('*.py')})
save(o/'data_manifests.json',{'CIC_IDS':dict(data_path=str(a.data.resolve()),data_sha256=actual,taxonomy=['BENIGN','DDoS','DoS','FTP-Patator','PortScan','SSH-Patator'],normal_label='BENIGN')})
j=dict(id=f'CIC_IDS_{a.arm}_5-5-5_s{a.seed}',dataset='CIC_IDS',arm=a.arm,seed=a.seed,schedule=[5,5,5],role='reviewer_fixed_replication');r=o/'runs'/j['id'];r.mkdir(parents=True);save(r/'job.json',j);save(o/'selected_runs.json',[j])
env=dict(os.environ,CUDA_VISIBLE_DEVICES=str(a.gpu),OMP_NUM_THREADS='2',MKL_NUM_THREADS='2',PYTHONDONTWRITEBYTECODE='1')
cmd=[sys.executable,'-B',str(o/'code/run_method_suite.py')]
subprocess.run(cmd+['worker','--output',str(o),'--job',str(r/'job.json')],cwd=o/'code',env=env,check=True)
save(o/'TEST_GATE.json',dict(status='OPEN',reason='fixed predeclared replication; no test-based selection'))
subprocess.run(cmd+['evaluate','--output',str(o),'--dataset','CIC_IDS'],cwd=o/'code',env=env,check=True)
