"""Recompute key mean/sample-SD/paired differences from copied CSVs only."""
import csv,json,statistics
from pathlib import Path
p=Path(__file__).resolve().parents[1]/'results/records'
def read(n):return list(csv.DictReader((p/n).open()))
def stats(v):return dict(n=len(v),mean=statistics.mean(v),sample_SD=statistics.stdev(v))
a=read('formal_runs_93.csv');h=read('H_fixed_and_references.csv');c=read('NEW_SELECTED_PER_SEED.csv')
m0=sorted([r for r in a if r['namespace']=='core' and r['dataset']=='CIC_IDS' and r['arm']=='M0' and r['role']=='budget_final'],key=lambda r:int(r['seed']))
hb=sorted([r for r in c if r['namespace']=='C03_H_budget'],key=lambda r:int(r['seed']))
assert len(a)==93 and len(m0)==len(hb)==3
results={}
for name,rr in [('M0_budget',m0),('H_budget',hb)]:results[name]=stats([float(r['pooled_f1_percent']) for r in rr])
results['M0_minus_H_budget_pp']=stats([float(x['pooled_f1_percent'])-float(y['pooled_f1_percent']) for x,y in zip(m0,hb)])
print(json.dumps(results,indent=2));print('Descriptive training-seed variation only; not a significance test or proof of underlying predictions.')
