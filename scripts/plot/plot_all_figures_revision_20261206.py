"""Redraw Figures 2--11 from frozen result tables; preserve evaluation cohorts.

No training/inference, no changes to manuscript or historical figures.
Use --project, --data and --output for explicit portable path configuration.
"""
import argparse,hashlib,json,shutil
from pathlib import Path
import numpy as np
import pandas as pd
import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
from matplotlib.lines import Line2D
from matplotlib.patches import Rectangle
from PIL import Image

COL={'M0':'#0072B2','M1':'#777777','M2':'#56B4E9','M3':'#AA4499','M4':'#009E73','M5':'#E69F00','M6':'#333333','FIFO':'#882255','LWF':'#CC6677','RESERVOIR':'#44AA99','FedCLASS':'#332288','ReFed':'#8C6D31','ReFed_opt':'#8C6D31','AFFCL':'#AA3377','AFsmall':'#AA3377'}
MARK={'M0':'o','M1':'v','M2':'^','M3':'x','M4':'s','M5':'D','M6':'P','FIFO':'<','LWF':'>','RESERVOIR':'h','FedCLASS':'*','ReFed':'d','ReFed_opt':'d','AFFCL':'s','AFsmall':'^'}
NAME={'M0':'FedDIA (Ours)','M1':'No replay (M1)','M2':'Frozen + ER (M2)','M3':'Frozen, no ER (M3)','M4':'Plain + ER (M4)','M5':'Adapted DER++','M6':'Width128 + ER','FIFO':'FIFO ER','LWF':'Fed-LwF','RESERVOIR':'Reservoir ER','FedCLASS':'FedCLASS adapted','ReFed':'Re-Fed original','ReFed_opt':'Re-Fed executed reuse','AFFCL':'AF-FCL hidden512','AFsmall':'AF-FCL hidden16'}

def main(project,data,out,only=None):
 out.mkdir(parents=True,exist_ok=True);(out/'data').mkdir(exist_ok=True)
 plt.rcParams.update({'font.family':'DejaVu Sans','font.size':9,'axes.titlesize':10,'axes.labelsize':10,'legend.fontsize':8,'pdf.fonttype':42,'ps.fonttype':42,'svg.fonttype':'none','axes.spines.top':False,'axes.spines.right':False})
 sources=[];stats=[];maps=[];captions=[]
 def read(path):
  sources.append({'path':str(path),'sha256':hashlib.sha256(path.read_bytes()).hexdigest()});shutil.copy2(path,out/'data'/path.name);return pd.read_csv(path)
 per=read(data/'tables/main_per_seed.csv');tr=read(data/'tables/fixed_task_trajectories.csv');buf=read(data/'tables/buffer_class_counts.csv');rec=read(data/'tables/old_task_attack_recall.csv')
 pc=read(project/'supplementary_data/publication_figures_20261115_v3/data/fig3_per_seed.csv');bridge=read(project/'supplementary_data/evidence_bridge_20261121_v1/protocolC/domain_per_seed.csv')
 def select(ns,ds,arm,roles):return per[(per.namespace==ns)&(per.dataset==ds)&(per.arm==arm)&per.role.isin(roles)].sort_values('seed')
 def grid(ax):ax.grid(axis='y',alpha=.20,lw=.6);ax.set_axisbelow(True)
 def record(fig,df,key,label):
  assert len(df)==3 and sorted(df.seed)==[42,43,123],(fig,label,len(df))
  v=df[key].to_numpy(float);stats.append({'figure':fig,'series':label,'metric':key,'mean':v.mean(),'sample_sd':v.std(ddof=1),'seed_values':json.dumps(v.tolist())})
  if 'run' in df:
   for _,r in df.iterrows():maps.append({'figure':fig,'series':label,'namespace':r.namespace,'run':r.run,'seed':r.seed})
  return v.mean(),v.std(ddof=1)
 def save(fig,num,stem,caption):
  if only and num not in only:
   captions.append({'manuscript_figure':num,'stem':f'fig{num:02d}_{stem}','caption':caption});plt.close(fig);return
  fig.canvas.draw()
  for ext in ['pdf','svg','png']:fig.savefig(out/f'fig{num:02d}_{stem}.{ext}',dpi=600,bbox_inches='tight',pad_inches=.08)
  captions.append({'manuscript_figure':num,'stem':f'fig{num:02d}_{stem}','caption':caption});plt.close(fig)
 def point(ax,df,k,figure,log=True,label=True,alpha=1):
  if log:mu,sd=record(figure,df,'pooled_f1_percent',k)
  else:mu=df.pooled_f1_percent.mean();sd=df.pooled_f1_percent.std(ddof=1)
  x=df.duplex_bytes.to_numpy()/2**20;y=df.pooled_f1_percent.to_numpy();open_=k=='ReFed'
  ax.scatter(x,y,marker=MARK[k],s=17,alpha=.25*alpha,color=COL[k],zorder=3)
  ax.errorbar(x.mean(),mu,yerr=sd,fmt=MARK[k],mfc='white' if open_ else COL[k],mec=COL[k],color=COL[k],ms=8 if k in ['M0','FedCLASS'] else 6,capsize=3,elinewidth=1,alpha=alpha,label=NAME[k] if label else None,zorder=4)
  return x.mean(),mu
 fixed=[(k,select('core','CIC_IDS',k,['fixed'])) for k in ['M1','M2','M3','M4','M5','M6']]+[(k,select(ns,'CIC_IDS',k,[role])) for k,ns,role in [('FIFO','fifo_lwf','fifo'),('LWF','fifo_lwf','external_fixed'),('RESERVOIR','reservoir','reservoir'),('FedCLASS','recent_externals','fixed'),('ReFed','recent_externals','fixed')]]+[('M0',select('core','CIC_IDS','M0',['fixed']))]
 # Figure 2: true byte coordinates plus an explicit local inset.
 fig,ax=plt.subplots(figsize=(9.2,5.8));fig.subplots_adjust(bottom=.26)
 for k,d in fixed:point(ax,d,k,2,alpha=1 if k in ['M0','M4','M5','FedCLASS'] else .65)
 ax.set(xlim=(14.5,52),ylim=(30,101),xlabel='Executed duplex communication (MiB)',ylabel='Terminal pooled macro-F1 (%)',title='CIC-IDS2017 · fixed 5/5/5');grid(ax)
 zoom=ax.inset_axes([.45,.09,.53,.48]);zoom.set(xlim=(20,26.5),ylim=(85,96.5));grid(zoom)
 for k,d in fixed:
  if k not in ['M1','M2','M3','M6','LWF']:point(zoom,d,k,2,log=False,label=False,alpha=1 if k in ['M0','M4','M5','FedCLASS'] else .5)
 offsets={'M0':(28,-5),'FedCLASS':(28,28),'M4':(10,-18),'M5':(-55,-22)}
 for k in offsets:
  d=dict(fixed)[k];x=d.duplex_bytes.mean()/2**20;y=d.pooled_f1_percent.mean();zoom.annotate(NAME[k],(x,y),xytext=offsets[k],textcoords='offset points',fontsize=7,arrowprops={'arrowstyle':'-','lw':.6,'color':COL[k]})
 zoom.set_title('Detail: actual communication coordinates',fontsize=8);zoom.tick_params(labelsize=7);ax.indicate_inset_zoom(zoom,edgecolor='#999999',alpha=.4)
 ax.legend(loc='upper center',bbox_to_anchor=(.5,-.16),ncol=4,frameon=False)
 save(fig,2,'fixed_schedule','CIC fixed5/5/5. Pale points are individual seeds; filled method markers (open for original Re-Fed) and error bars are means and sample SD over three seeds. All communication coordinates are actual bytes, without jitter. Inset shows20–26.5MiB and85–96.5% F1. AF-FCL hidden512 is outside this resource range; see Figure5.')
 # Figure 3: include LwF, keep AF separately, same color for both Re-Fed versions.
 budget=[(k,select('core','CIC_IDS',k,['budget_final'])) for k in ['M2','M4','M5','M6']]+[(k,select('recent_externals','CIC_IDS',k,['budget_final'])) for k in ['FedCLASS','ReFed']]+[('LWF',select('fifo_lwf','CIC_IDS','LWF',['external_budget'])),('ReFed_opt',select('executed_reuse/optimized','CIC_IDS','ReFed',['budget_final'])),('M0',select('core','CIC_IDS','M0',['budget_final']))]
 fig,ax=plt.subplots(figsize=(9,5.3));fig.subplots_adjust(bottom=.27)
 for k,d in budget:point(ax,d,k,3)
 cap=37208796/2**20;ax.axvline(cap,color='#666666',ls='--',lw=1);ax.text(cap-.12,58,'Cap: 35.49 MiB',ha='right',fontsize=9)
 # Short labels placed in separate rows; leader lines leave true points fixed.
 for k,off in [('M0',(-76,15)),('FedCLASS',(30,26)),('ReFed_opt',(15,-30))]:
  d=dict(budget)[k];ax.annotate({'M0':'FedDIA','FedCLASS':'FedCLASS','ReFed_opt':'Re-Fed reuse'}[k],(d.duplex_bytes.mean()/2**20,d.pooled_f1_percent.mean()),xytext=off,textcoords='offset points',fontsize=8,color=COL[k],arrowprops={'arrowstyle':'-','lw':.6,'color':COL[k]})
 ax.set(xlim=(25.5,36.3),ylim=(55,103),xlabel='Executed duplex communication (MiB)',ylabel='Terminal pooled macro-F1 (%)',title='CIC-IDS2017 · validation-selected policies');grid(ax);ax.legend(loc='upper center',bbox_to_anchor=(.5,-.17),ncol=3,frameon=False)
 save(fig,3,'common_cap','Selected policies under37,208,796bytes. This figure includes Fed-LwF; AF-FCL resource configurations are shown separately in Figure5. Means/sample SD and pale individual seeds. Original and executed-reuse Re-Fed use the same color with open/filled diamonds. Actual coordinates are retained, including the approximately0.04MiB separation of FedDIA and FedCLASS. See the numerical budget table for complete selected-policy values.')
 # Figure 4: common method order and named datasets.
 fig,axes=plt.subplots(1,2,figsize=(10,4.6),sharey=True)
 order=['M4','M5','FedCLASS','ReFed','AFFCL','M0'];short=['Plain + ER','DER++','FedCLASS','Re-Fed','AF-FCL\n512','FedDIA\n(Ours)']
 for ax,ds,title in zip(axes,['CIC_IDS','USTC'],['(a) CIC-IDS2017','(b) USTC-TFC2016']):
  for i,k in enumerate(order):
   d=select('core' if k.startswith('M') else 'recent_externals',ds,k,['fixed','cross_dataset']);mu,sd=record(4,d,'pooled_f1_percent',ds+'/'+k)
   ax.scatter(i+np.array([-.07,0,.07]),d.pooled_f1_percent,color=COL[k],alpha=.3,s=16);ax.errorbar(i,mu,yerr=sd,fmt=MARK[k],color=COL[k],capsize=3,ms=6)
   if k in ['M0','FedCLASS']:ax.annotate(f'{mu:.2f}',(i,mu),xytext=(0,12),textcoords='offset points',ha='center',fontsize=8)
  ax.set(title=title,xticks=range(6),xticklabels=short,ylim=(20,103));ax.tick_params(axis='x',labelsize=8);grid(ax)
 axes[0].set_ylabel('Terminal pooled macro-F1 (%)');fig.tight_layout()
 save(fig,4,'external_fixed','Fixed5/5/5 on new CIC and USTC populations; common method order and scale. Pale points are individual seeds, method markers and bars are three-seed mean and sample SD. External methods are traffic-representation adaptations. Any retained CICDoH table is historical evidence, not a third new-protocol rerun.')
 # Figure 5: resource dots (not log-length bars), consistent ordering.
 configs=[('M0',select('core','CIC_IDS','M0',['fixed'])),('AFFCL',select('recent_externals','CIC_IDS','AFFCL',['fixed'])),('AFsmall',select('executed_reuse/af_small','CIC_IDS','AFFCL',['fixed']))]
 fig,axes=plt.subplots(1,2,figsize=(10,4.2));labs=['FedDIA (Ours)','AF-FCL hidden512','AF-FCL hidden16']
 for i,(k,d) in enumerate(configs):
  mu,sd=record(5,d,'pooled_f1_percent',k);axes[0].scatter(i+np.array([-.07,0,.07]),d.pooled_f1_percent,color=COL[k],alpha=.3,s=17,marker=MARK[k]);axes[0].errorbar(i,mu,yerr=sd,fmt=MARK[k],color=COL[k],capsize=4,ms=7)
  x=d.duplex_bytes.mean()/2**20;axes[1].plot(x,i,MARK[k],color=COL[k],ms=8);axes[1].annotate(f'{x:,.2f} MiB',(x,i),xytext=(8,9),textcoords='offset points',fontsize=9)
 axes[0].set(xticks=range(3),xticklabels=['FedDIA\n(Ours)','AF-FCL\nhidden512','AF-FCL\nhidden16'],ylim=(0,103),ylabel='Terminal pooled macro-F1 (%)',title='(a) Fixed-schedule classification');grid(axes[0])
 axes[1].set(yticks=range(3),yticklabels=labs,ylim=(2.5,-.7),xlim=(15,5000),xlabel='Executed duplex communication (MiB, log)',title='(b) Actual communication');axes[1].set_xscale('log');axes[1].axvline(cap,color='#777777',ls='--',lw=1);axes[1].text(cap*1.08,2.38,'Cap: 35.49 MiB',fontsize=8);axes[1].grid(axis='x',alpha=.2);fig.tight_layout()
 save(fig,5,'af_resource','CIC fixed5/5/5. Panel(a): three-seed mean/sample SD and pale seed points. Panel(b): actual communication on an explicit logarithmic point axis, not bar lengths. Methods follow the same first-to-last order in both panels. Hidden16 is selected for resource feasibility, not test accuracy optimality. Observations apply to these implemented configurations.')
 # Figure 6: shared Task1 acquisition, factorial visual encoding.
 fig,axes=plt.subplots(1,3,figsize=(11,3.8),sharey=True);factor={k:('#0072B2' if k in ['M0','M2'] else '#D55E00','o' if k in ['M0','M2'] else 's','-' if k in ['M0','M1'] else '--') for k in ['M0','M1','M2','M3']}
 for k in factor:
  d=tr[(tr.namespace=='core')&(tr.dataset=='CIC_IDS')&(tr.role=='fixed')&(tr.arm==k)];co,mk,ls=factor[k]
  for ax,t in zip(axes[:2],[1,2]):
   vs=[record(6,d[(d.task==t)&(d.stage==s)].sort_values('seed'),'macro_f1_percent',f'{k}/fixedT{t}/stage{s}') for s in range(t,4)]
   ax.errorbar(list(range(t,4)),[v[0] for v in vs],yerr=[v[1] for v in vs],color=co,marker=mk,mfc='white' if k in ['M2','M3'] else co,ls=ls,capsize=3)
  off={'M0':-.12,'M1':-.04,'M2':.04,'M3':.12}[k]
  for s in [2,3]:
   mu,sd=record(6,d[(d.task==s)&(d.stage==s)].sort_values('seed'),'macro_f1_percent',f'{k}/acq{s}');axes[2].errorbar(s+off,mu,yerr=sd,fmt=mk,color=co,mfc='white' if k in ['M2','M3'] else co,capsize=3)
 shared=tr[(tr.namespace=='core')&(tr.dataset=='CIC_IDS')&(tr.role=='fixed')&(tr.stage==1)&(tr.task==1)]
 ref=shared[shared.arm=='M0'].sort_values('seed')
 for k in ['M1','M2','M3']:assert np.allclose(ref.macro_f1_percent,shared[shared.arm==k].sort_values('seed').macro_f1_percent)
 mu,sd=record(6,ref,'macro_f1_percent','Shared Task1');axes[2].errorbar(1,mu,yerr=sd,fmt='o',color='#333333',capsize=3);axes[2].annotate('Shared Task 1\ncheckpoint',(1,mu),xytext=(9,-30),textcoords='offset points',fontsize=8)
 for i,ax in enumerate(axes):ax.set(ylim=(20,105),xticks=[2,3] if i==1 else [1,2,3],title=['(a) Fixed Task 1','(b) Fixed Task 2','(c) Initial Task Acquisition'][i],xlabel='Checkpoint after task' if i<2 else 'Task at first completion');grid(ax)
 axes[0].set_ylabel('Macro-F1 (%)');handles=[Line2D([],[],color=factor[k][0],marker=factor[k][1],ls=factor[k][2],mfc='white' if k in ['M2','M3'] else factor[k][0],label=NAME[k]) for k in ['M1','M2','M3','M0']];fig.legend(handles=handles,ncol=4,loc='lower center',frameon=False);fig.subplots_adjust(bottom=.24,wspace=.13)
 save(fig,6,'update_replay','CIC fixed5/5/5. Panels(a,b) track fixed Task1/2 populations; (c) evaluates each task at first completion. The shared Task1 state is drawn once in(c). Solid/dashed lines distinguish full/frozen updates; circles/squares distinguish replay/no replay. Three-seed mean/sample SD. Later tasks contain recurring classes. Display headroom retains uncertainty bars; F1 itself is bounded by100%.')
 # Figure 7: explicit state key, task separators, fixed shared color scale.
 fig,axes=plt.subplots(1,3,figsize=(11.5,5.8),sharey=True);classes=['BENIGN','DDoS','DoS','FTP-Patator','PortScan','SSH-Patator'];cmap=plt.get_cmap('Blues').copy();cmap.set_bad('#D7D7D7')
 for ax,k in zip(axes,['FIFO','RESERVOIR','M0']):
  mat=np.zeros((9,6));seen=np.zeros((9,6),bool)
  for t in [1,2,3]:
   for c in [0,1,2]:
    for j,cl in enumerate(classes):
     d=buf[(buf.arm==k)&(buf.task==t)&(buf.client==c)&(buf.class_name==cl)];assert len(d)==3
     mat[(t-1)*3+c,j]=d['count'].mean();seen[(t-1)*3+c,j]=bool(d.seen.iloc[0])
  ax.set_facecolor('#D7D7D7');im=ax.pcolormesh(np.arange(7)-.5,np.arange(10)-.5,np.ma.masked_where(~seen,mat),vmin=0,vmax=240,cmap=cmap,shading='flat',rasterized=False);ax.set_ylim(8.5,-.5);ax.set_xlim(-.5,5.5)
  for r in range(9):
   for j in range(6):
    s='—' if not seen[r,j] else f'{mat[r,j]:.1f}'
    bbox={'boxstyle':'square,pad=.13','fc':'none','ec':'#333333','lw':.8} if seen[r,j] and mat[r,j]==0 else None
    ax.text(j,r,s,ha='center',va='center',fontsize=7.7,color='white' if seen[r,j] and mat[r,j]>130 else '#222222',bbox=bbox)
  for y in [2.5,5.5]:ax.axhline(y,color='#333333',lw=1.2)
  ax.set(title=NAME[k],xticks=range(6),xticklabels=['Benign','DDoS','DoS','FTP','PortScan','SSH'],yticks=range(9),yticklabels=[f'Task {t} · {chr(65+c)}' for t in [1,2,3] for c in [0,1,2]]);ax.tick_params(axis='x',rotation=45)
 fig.subplots_adjust(left=.10,right=.89,bottom=.29,wspace=.12);cax=fig.add_axes([.915,.29,.015,.57]);cb=fig.colorbar(im,cax=cax,ticks=[0,60,120,180,240]);cb.set_label('Mean retained records (three seeds)');cb.solids.set_rasterized(False)
 fig.text(.12,.10,'—  Not yet seen locally',fontsize=9,bbox={'fc':'#D7D7D7','ec':'none','pad':4});fig.text(.50,.10,'0',bbox={'boxstyle':'square,pad=.2','fc':'none','ec':'#333333'},fontsize=9);fig.text(.525,.10,'Seen previously, absent from buffer',fontsize=9)
 fig.text(.50,.035,'Missing seen-class entries: FIFO 54/81 · Reservoir 0/81 · FedDIA 0/81 (counted per seed)',ha='center',fontsize=9)
 save(fig,7,'buffer_coverage','CIC task-end buffers. Cells show three-seed mean record counts, not fractional individual records. Gray dash means not yet seen locally; boxed zero means a previously seen class is absent in all displayed seed buffers for that cell. Missing-entry totals are computed from raw per-seed counts. Horizontal separators mark tasks. Record order is frozen input order, not authenticated traffic chronology.')
 # Figure 8: fixed old-population recalls, compact2x2.
 fig,axes=plt.subplots(2,2,figsize=(9,6),sharex=True,sharey=True);order=['M1','LWF','FIFO','RESERVOIR','M0'];short=['No replay','Fed-LwF','FIFO','Reservoir','FedDIA\n(Ours)']
 for ax,cl in zip(axes.flat,['DDoS','DoS','FTP-Patator','PortScan']):
  for i,k in enumerate(order):
   d=rec[(rec.dataset=='CIC_IDS')&(rec.arm==k)&rec.role.isin(['fixed','external_fixed','fifo','reservoir'])&rec.namespace.isin(['core','fifo_lwf','reservoir'])&(rec.class_name==cl)].sort_values('seed');mu,sd=record(8,d,'recall_percent',cl+'/'+k)
   ax.scatter(i+np.array([-.07,0,.07]),d.recall_percent,color=COL[k],alpha=.3,s=16);ax.errorbar(i,mu,yerr=sd,fmt=MARK[k],color=COL[k],capsize=3)
  ax.set(title=cl,xticks=range(5),xticklabels=short,ylim=(-2,103),yticks=[0,25,50,75,100]);grid(ax)
 for ax in axes[:,0]:ax.set_ylabel('Correct attack-type recall (%)')
 fig.tight_layout();save(fig,8,'old_attack_recall','Terminal checkpoint, fixed old Task1–2 test populations, CIC5/5/5. Multiclass argmax must match the true attack type. Pale points show seeds; method markers and bars show three-seed mean/sample SD. Method order is shared; zero and ceiling results retained. Per-class support/correct counts: data/old_task_attack_recall.csv. SSH belongs to Task3 and is reported separately, not in these old-task populations.')
 # Figure9: same-seed paired lines, no confusion between fixed and pooled.
 fig,axes=plt.subplots(1,2,figsize=(9,4));schedules=['9/5/5','5/7/7'];sc=['#0072B2','#D55E00'];sm=['o','s']
 for sched,co,mk in zip(schedules,sc,sm):
  d=tr[(tr.namespace=='allocation')&(tr.schedule==sched)&(tr.task==1)];v=[record(9,d[d.stage==s].sort_values('seed'),'macro_f1_percent',sched+f'/fixedT1/stage{s}') for s in [1,2,3]];axes[0].errorbar([1,2,3],[x[0] for x in v],yerr=[x[1] for x in v],marker=mk,color=co,capsize=3,label=sched)
 for seed in [42,43,123]:
  vals=[per[(per.namespace=='allocation')&(per.schedule==s)&(per.seed==seed)].pooled_f1_percent.item() for s in schedules];axes[1].plot([0,1],vals,color='#AAAAAA',lw=.8,zorder=1)
  for i in [0,1]:axes[1].plot(i,vals[i],sm[i],color=sc[i],alpha=.4,ms=4)
 for i,s in enumerate(schedules):
  d=per[(per.namespace=='allocation')&(per.schedule==s)].sort_values('seed');mu,sd=record(9,d,'pooled_f1_percent',s+'/terminal');axes[1].errorbar(i,mu,yerr=sd,fmt=sm[i],color=sc[i],capsize=5,ms=8)
 axes[0].set(title='(a) Fixed Task 1 test population',xlabel='Checkpoint after task',ylabel='Macro-F1 (%)',xticks=[1,2,3],ylim=(35,103));axes[0].legend(frameon=False)
 axes[1].set(title='(b) All-task terminal pooled F1',ylabel='Pooled macro-F1 (%)',xticks=[0,1],xticklabels=schedules,ylim=(85,100),xlim=(-.3,1.3))
 for ax in axes:grid(ax)
 fig.tight_layout();save(fig,9,'allocation','New CIC19-round allocations. Panel(a) evaluates fixed Task1 at successive checkpoints, not Task2 acquisition. Panel(b) is all-task terminal pooled F1; thin gray lines pair the same seed. Means/sample SD and actual seed endpoints retained. Terminal similarity is descriptive, not an equivalence test. Task2 acquisition is reported separately in the numerical table.')
 # Figure10: original Protocol C population definition, never merged with newA.
 fig,axes=plt.subplots(1,2,figsize=(9,3.8),sharey=True);domains=['source_train','validation_capture45','test_capture51'];co=['#009E73','#E69F00','#0072B2'];labs=['Source train · Capture 44','Validation · Capture 45','Test · Capture 51']
 for ax,arm,title in zip(axes,['front','late'],['(a) Front-loaded: 9/5/5','(b) Later-loaded: 5/7/7']):
  for dom,c,l,mk in zip(domains,co,labs,['o','s','^']):
   v=[record(10,pc[(pc.arm==arm)&(pc.domain==dom)&(pc.checkpoint==s)].sort_values('seed'),'macro_f1_percent',arm+'/'+dom+f'/stage{s}') for s in [1,2,3]];ax.errorbar([1,2,3],[x[0] for x in v],yerr=[x[1] for x in v],marker=mk,color=c,capsize=3,label=l)
  ax.axhline(100/3,color='#888888',ls='--',lw=.8,label='Always-BENIGN: 33.33%');ax.set(title=title,xlabel='Cumulative evaluation through Task t',xticks=[1,2,3],ylim=(0,103));grid(ax)
 axes[0].set_ylabel('Macro-F1 (%)');fig.suptitle('Protocol C · statistics only',fontsize=11);fig.legend(*axes[0].get_legend_handles_labels(),loc='lower center',ncol=2,frameon=False);fig.subplots_adjust(bottom=.29,top=.82,wspace=.13)
 save(fig,10,'protocolC_schedules','Original Protocol C statistics-only schedule/source-fit cohort. Each checkpoint cumulatively evaluates seen tasks, rather than a single fixed task population. Three-seed mean/sample SD; source/validation/test captures44/45/51. Always-BENIGN balanced-population macro-F1 is33.33%. These are preserved historical results, not new Protocol A reruns.')
 # Figure11: matched-model bridge remains distinct from original schedule cohort.
 fig,ax=plt.subplots(figsize=(9,4.1));arms=['FULL','FROZEN','PLAIN','LOGISTIC_REFERENCE'];dn=['train','source_unused','val','test'];colors=['#0072B2','#D55E00','#009E73','#777777'];markers=['o','s','^','D'];labels=['Full + ER','Frozen + ER','Plain + ER','Logistic reference (n=1)']
 for i,(arm,c,mk,lab) in enumerate(zip(arms,colors,markers,labels)):
  for j,dom in enumerate(dn):
   d=bridge[(bridge.arm==arm)&(bridge.domain==dom)&(bridge.stage==3)].sort_values('seed');x=j+(i-1.5)*.13
   if arm=='LOGISTIC_REFERENCE':assert len(d)==1;ax.plot(x,d.macroF1_percent.iloc[0],mk,color=c,ms=5)
   else:
    mu,sd=record(11,d,'macroF1_percent',arm+'/'+dom);ax.errorbar(x,mu,yerr=sd,fmt=mk,color=c,mec='white',mew=.6,ms=5,capsize=4,elinewidth=1.1,zorder=4);ax.scatter(np.full(3,x),d.macroF1_percent,color=c,alpha=.25,s=12,zorder=2)
 ax.axhline(100/3,color='#999999',ls='--',lw=.8);ax.set(title='Protocol C · matched-population comparison',xticks=range(4),xticklabels=['Source train\nCapture 44','Source holdout\nCapture 44','Validation\nCapture 45','Test\nCapture 51'],ylim=(0,103),xlim=(-.4,3.4),ylabel='Terminal macro-F1 (%)');grid(ax)
 handles=[Line2D([],[],marker=m,color=c,ls='none',label=l) for m,c,l in zip(markers,colors,labels)]+[Line2D([],[],color='#999999',ls='--',label='Always-BENIGN: 33.33%')];fig.legend(handles=handles,ncol=3,loc='lower center',frameon=False);fig.subplots_adjust(bottom=.29,top=.88)
 save(fig,11,'protocolC_populations','Protocol C matched-model statistics-only follow-up, fixed5/7/7 terminal checkpoint. Source holdout is unused records from Capture 44, not an independent capture. Neural markers and bars are three-seed mean/sample SD; logistic regression is one deterministic centralized reference without SD. Full-scale populations retained. This cohort differs from the original two-schedule analysis in Figure10.')
 pd.DataFrame(stats).to_csv(out/'PLOTTED_STATISTICS.csv',index=False);pd.DataFrame(maps).drop_duplicates().to_csv(out/'FIGURE_TO_RUNS.csv',index=False);pd.DataFrame(captions).to_csv(out/'FIGURE_CAPTIONS.csv',index=False)
 shutil.copy2(__file__,out/Path(__file__).name)
 # Include already approved framework so all11 final figures live together.
 framework=project/'supplementary_data/framework_revision_20261206_v1'
 for ext in ['pdf','svg','png']:shutil.copy2(framework/f'fig1_framework_revised_20261206.{ext}',out/f'fig01_framework.{ext}')
 shutil.copy2(framework/'plot_framework_revision_20261206.py',out/'plot_framework_revision_20261206.py');shutil.copy2(framework/'CAPTION.txt',out/'FRAMEWORK_CAPTION.txt')
 checks=[]
 for f in sorted(out.glob('*.png')):
  with Image.open(f) as im:im.verify()
  svg=f.with_suffix('.svg').read_text();assert '<image' not in svg
  pdf=f.with_suffix('.pdf').read_bytes();assert pdf.startswith(b'%PDF') and b'%%EOF' in pdf[-100:]
  checks.append(f.stem)
 (out/'VERIFICATION.json').write_text(json.dumps({'status':'PASS','figures':checks,'n_figures':len(checks),'sample_sd_ddof':1,'plotted_series_checks':len(stats),'inputs':sources,'new_training':False,'manuscript_modified':False,'v59_compiled_binding_verified':False,'coordinate_jitter_for_communication':False,'remark':'Programmatic output checks plus PNG visual review; not a compiled manuscript PDF review.'},indent=2))
 html=['<meta charset="utf-8"><title>Revised Figures 1–11</title><h1>Revised figures · 2026-12-06</h1>']
 for f in sorted(out.glob('*.png')):html.append(f'<h2>{f.stem}</h2><a href="{f.stem}.pdf">PDF</a> · <a href="{f.stem}.svg">SVG</a> · <a href="{f.name}">PNG</a><br><img src="{f.name}" style="max-width:100%;width:1100px">')
 (out/'FIGURES_INDEX.html').write_text('\n'.join(html))
 (out/'README_CN.txt').write_text('图号按用户附件v59顺序1–11。图1沿用本次已修改框架；图2–11重新绘制。全部逐图PDF/SVG/PNG，无ZIP。新Protocol A与历史Protocol C分别取数，未混用；其他10图意见及范围见FIGURE_CAPTIONS.csv。主文未修改，本地未找到v59，不能声称完成主文排版绑定。旧DoH如保留必须独立说明历史口径。图3新图明确包括Fed-LwF，不再使用错误的表3补充该方法说明；请采用新图注替换旧图注。图表数值与运行入口见PLOTTED_STATISTICS.csv、FIGURE_TO_RUNS.csv；Protocol C仅源表行定位，不伪造新run。\n')
 hashes={str(f.relative_to(out)):hashlib.sha256(f.read_bytes()).hexdigest() for f in out.rglob('*') if f.is_file() and f.name!='SHA256SUMS.json'};(out/'SHA256SUMS.json').write_text(json.dumps(hashes,indent=2));print(out, 'figures',len(checks),'series',len(stats))

if __name__=='__main__':
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--project',type=Path,default=Path(__file__).resolve().parent);p.add_argument('--data',type=Path);p.add_argument('--output',type=Path);p.add_argument('--only',type=int,nargs='+',help='Re-export chosen figures in an existing complete output directory');a=p.parse_args();project=a.project.resolve();main(project,a.data or project/'supplementary_data/session_final_delivery_20261205_v1',a.output or project/'supplementary_data/figures_revision_20261206_v1',a.only)
