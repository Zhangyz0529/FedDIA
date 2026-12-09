"""Read-only training-fit diagnostics after the frozen independent-day test."""
from pathlib import Path
import json,csv
import numpy as np
import torch
import run_source_stat_core as core
OUT=core.DEFAULT

def main():
 torch.set_num_threads(2);device=torch.device('cpu');train=core.load_data(OUT,'train');plan=core.read(OUT/'training_plan.json');rows=[]
 for method,(width,_,_) in core.METHODS.items():
  for seed in core.SEEDS:
   net=core.model(width,plan['feature_dim'])
   for end in (1,3):
    net.load_state_dict(torch.load(OUT/f'runs/{method}/seed_{seed}/task_{end}/model.pth',map_location='cpu',weights_only=False))
    for t in range(end):
     mask=train['task']==t;p=core.predict(net,train['x'][mask],device);m=core.metrics(train['y'][mask],p)
     rows.append({'method':method,'seed':seed,'checkpoint_task':end,'training_task_evaluated':t+1,'train_probe_macro_f1':m['pooled_macro_f1'],'train_probe_attack_recall':m['argmax']['TPR'],'train_probe_fpr':m['argmax']['FPR'],'samples':int(mask.sum()),'use':'in-sample fit diagnosis only; not generalization or model selection','backend':'CPU'})
 core.csvout(OUT/'training_fit_diagnostics.csv',rows)
 with np.load(OUT/'data/preprocessing.npz') as a:mu=a['mean'];scale=a['scale']
 raw=train['stat_raw'].astype('float64');z=np.sign(raw)*np.log1p(np.abs(raw));sd=z[train['task']==0].std(0)
 core.save(OUT/'feature_shift_diagnostics.json',{'task1_constant_feature_indices':np.flatnonzero(sd==0).tolist(),'diagnostic_only':True,'no_retraining_or_test_based_changes':True})
 print('Training-fit diagnostics:',len(rows),'rows')
if __name__=='__main__':main()
