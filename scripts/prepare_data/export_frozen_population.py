"""Export frozen FCL inputs from accepted source partitions, without training.
Uses archived deterministic build() and frozen per-cell quotas, not legacy data.
The legacy-label placeholder is only a quota container and is never a model input.
"""
import argparse,importlib.util,json,pickle,tempfile
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2]
def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--dataset',choices=['CIC_IDS','USTC'],required=True);p.add_argument('--partitions',type=Path,required=True);p.add_argument('--output',type=Path,required=True);a=p.parse_args()
 if a.output.exists():p.error('Choose a fresh output directory')
 rules=json.loads((ROOT/'metadata/frozen_data'/a.dataset/'FROZEN_BUILD_RULES.json').read_text());history={}
 for cell,count in rules['sample_counts'].items():
  client,task,split,label=cell.split('/');history.setdefault(client,{}).setdefault(task,{})[split]=history.setdefault(client,{}).setdefault(task,{}).get(split,[])+[{'label':label} for _ in range(count)]
 with tempfile.TemporaryDirectory(prefix='feddia-quota-') as t:
  path=Path(t)/'quota_labels.pkl'
  with path.open('wb') as f:pickle.dump(history,f,protocol=4)
  source=ROOT/'data_preparation/prepare_session_retraining_archived.py';spec=importlib.util.spec_from_file_location('frozen_population_export',source);m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
  result=m.build(ROOT,a.output.resolve(),a.dataset,a.partitions.resolve(),dict(json.loads((ROOT/'metadata/frozen_data'/a.dataset/'manifest.json').read_text()),data_path=str(path)))
  print(json.dumps(result,indent=2))
if __name__=='__main__':main()
