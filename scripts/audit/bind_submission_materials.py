"""Bind available v63 text to local evidence, without claiming absent v64/assets."""
import argparse,csv,difflib,hashlib,json,re,shutil,subprocess,sys
from pathlib import Path
import numpy as np,pandas as pd
P=argparse.ArgumentParser();P.add_argument('--project',type=Path,default=Path(__file__).resolve().parent);a=P.parse_args();root=a.project.resolve();s=root/'supplementary_data';out=s/'submission_consistency_seed43_v1';out.mkdir(exist_ok=True);bundle=out/'review_materials';(bundle/'data').mkdir(parents=True,exist_ok=True)
def sha(p):return hashlib.sha256(Path(p).read_bytes()).hexdigest()
def save(p,x):Path(p).write_text(json.dumps(x,ensure_ascii=False,indent=2)+'\n')
def cp(src,name=None):
 src=Path(src);dest=bundle/'data'/(name or src.name);shutil.copy2(src,dest);return str(dest.relative_to(bundle))
# Actual supplied manuscript files, not a reconstructed v64.
texdir=s/'tex';main=texdir/'FedDIA_JISA_main_v63.tex';supp=texdir/'FedDIA_JISA_supplement_v63.tex';text=main.read_text();versions=[]
for p in sorted(texdir.iterdir()):versions.append(dict(file=str(p),sha256=sha(p),bytes=p.stat().st_size))
save(out/'MANUSCRIPT_VERSION_BINDING.json',dict(available_files=versions,requested_v64_available=False,source_figures_present_in_tex_directory=False,compiled_PDF_reverified=False,original_manuscript_modified=False))
commit=re.search(r'\\nolinkurl\{([0-9a-f]{40})\}',text).group(1)
save(out/'PUBLIC_VERSION_STATUS.json',dict(declared_repository='https://github.com/Zhangyz0529/FedDIA',declared_commit=commit,source=str(main),repository_mutated=False,remote_commit_page_access='attempted via web tool; page not accessible; identity/content/anonymous access not independently confirmed',external_reviewer_attachment_URL='NOT_PROVIDED',local_review_materials=str(bundle),local_package_is_not_full_experiment_replication=True))
# Copy existing reusable evidence, only compact metadata and code as requested.
paths={
 'formal':cp(s/'session_final_delivery_20261205_v1/tables/main_per_seed.csv','formal_runs_93.csv'),
 'run_bindings':cp(s/'session_final_delivery_20261205_v1/verification/RUN_BINDINGS.csv','formal_run_bindings.csv'),
 'candidates':cp(s/'v62_B_record_answers_20261208_v1/B09_CANDIDATES.csv','validation_candidates_64.csv'),
 'choice':cp(s/'session_final_delivery_20261205_v1/verification/VALIDATION_SELECTION_CHECKS.csv','validation_choices.csv'),
 'Banswers':cp(s/'v62_B_record_answers_20261208_v1/ANSWERS_B01_B30_CN.md'),
 'data_support':cp(s/'v62_B_record_answers_20261208_v1/B01_CLIENT_TASK_CLASS_SUPPORT.csv'),
 'recurrence':cp(s/'v62_B_record_answers_20261208_v1/B01_REAPPEARANCE.csv'),
 'CICfields':cp(s/'v62_B_record_answers_20261208_v1/B04_CIC77_FIELDS.csv'),
 'USTCfields':cp(s/'v62_B_record_answers_20261208_v1/B04_USTC25_FIELDS.csv'),
 'dataaudit':cp(s/'session_final_delivery_20261205_v1/verification/POPULATION_AND_PREPROCESSING.json'),
 'data_artifacts':cp(s/'session_final_delivery_20261205_v1/verification/ARTIFACT_BINDINGS.json'),
 'isolationCIC':cp(s/'session_retraining_20261205_v1/data/CIC_IDS/ISOLATION_GATE.json','CIC_ISOLATION_GATE.json'),
 'isolationUSTC':cp(s/'session_retraining_20261205_v1/data/USTC/ISOLATION_GATE.json','USTC_ISOLATION_GATE.json'),
 'rulesCIC':cp(s/'session_retraining_20261205_v1/data/CIC_IDS/FROZEN_BUILD_RULES.json','CIC_FROZEN_BUILD_RULES.json'),
 'rulesUSTC':cp(s/'session_retraining_20261205_v1/data/USTC/FROZEN_BUILD_RULES.json','USTC_FROZEN_BUILD_RULES.json'),
 'trajectories':cp(s/'session_final_delivery_20261205_v1/tables/fixed_task_trajectories.csv'),
 'alarm':cp(s/'session_revision_handoff_20261205_v1/specialist_evidence/ALARM_VALIDATION_TEST_INTEGER_COUNTS.csv'),
 'recall':cp(s/'session_final_delivery_20261205_v1/tables/old_task_attack_recall.csv'),
 'buffer':cp(s/'session_final_delivery_20261205_v1/tables/buffer_class_counts.csv'),
 'allocation':cp(s/'v62_B_record_answers_20261208_v1/B21_ALLOCATION_PER_SEED.csv'),
 'H':cp(s/'head_and_capture_followup_20261206_v1/MAIN_PER_SEED.csv','H_fixed_and_references.csv'),
 'Hplan':cp(s/'head_and_capture_followup_20261206_v1/PLAN.json','H_fixed_PLAN.json'),
 'Hdiff':cp(s/'head_reviewer_entry_20261206_v1/H_VS_M4_RUNNER.diff'),
 'Hbatch':cp(s/'head_reviewer_entry_20261206_v1/BATCH_HASH_COMPARISON_135_CALLS.csv'),
 'Hcheck':cp(s/'head_and_capture_followup_20261206_v1/IMPLEMENTATION_CHECK.json'),
 'Hbindings':cp(s/'head_reviewer_entry_20261206_v1/H_RUN_BINDINGS.csv'),
 'C01':cp(s/'v62_C_results_20261208_v1/C01_CONDITIONAL_CONTRASTS.csv'),
 'C02':cp(s/'v62_C_results_20261208_v1/C02_DESCRIPTIVE_INTERACTIONS.csv'),
 'C03':cp(s/'v62_C_results_20261208_v1/NEW_SELECTED_PER_SEED.csv'),
 'C03candidate':cp(s/'v62_C_results_20261208_v1/C03_VALIDATION_CANDIDATES.csv'),
 'C03choice':cp(s/'v62_C_results_20261208_v1/C03_H_budget/selection.json','H_budget_selection.json'),
 'C07':cp(s/'v62_C_results_20261208_v1/C07_HARDWARE_RESULTS.csv'),
 'C07batch':cp(s/'v62_C_results_20261208_v1/C07_BATCH_MATCHING_90_CALLS.csv'),
 'Cbindings':cp(s/'v62_C_results_20261208_v1/RUN_BINDINGS.csv','C_followup_run_bindings.csv'),
 'SSHjoint':cp(s/'v62_B_record_answers_20261208_v1/B23_SSH_JOINT_COUNTS.csv'),
 'Csource':cp(s/'publication_figures_20261115_v3/data/fig3_per_seed.csv','ProtocolC_original_schedule_sourcefit.csv'),
 'Cbridge':cp(s/'evidence_bridge_20261121_v1/protocolC/domain_per_seed.csv','ProtocolC_matched_populations.csv'),
 'Bstat':cp(s/'independent_stat_binary_v1_20261110/seed_results.csv','ProtocolB_seed_results.csv'),
 'Bthreshold':cp(s/'v62_B_record_answers_20261208_v1/B25_PROTOCOL_B_INTEGER_COUNTS.csv'),
}
for f in out.glob('SEED43_*'):
 if f.is_file():cp(f)
cp(s/'same_device_m4_20261206_v1/SAME_DEVICE_RESULTS.csv','seed42_hardware_reference.csv')
# Material class to paper labels; same label works across versions only after verification.
mapdefs=[
 ('数据构造与隔离',['tab:pairing-scope','tab:task-map'],['data_support','recurrence','CICfields','USTCfields','dataaudit','rulesCIC','rulesUSTC','data_artifacts']),
 ('验证选择',['tab:session-selection','tab:h-budget-candidates'],['candidates','choice','C03candidate','C03choice']),
 ('主要结果',['tab:new-fixed','tab:new-budget','tab:new-cross','tab:recent-main','tab:session-operating-points'],['formal','run_bindings','C03','Cbindings']),
 ('阶段控制',['tab:absolute-stage','tab:session-effects','tab:interaction-followup'],['trajectories','C01','C02']),
 ('分类头与硬件',['tab:head-control','tab:head-paired','tab:hardware-followup'],['H','Hplan','Hdiff','Hbatch','Hcheck','Hbindings','C07','C07batch']),
 ('缓存与类型召回',['fig:buffers','fig:old-recall','tab:session-ssh','tab:ssh-joint'],['buffer','recall','SSHjoint']),
 ('分配策略',['tab:allocation','tab:session-allocation-seeds','fig:allocation'],['allocation','trajectories']),
 ('统计输入ProtocolB',['tab:holdout','tab:stable-score'],['Bstat','Bthreshold']),
 ('统计输入ProtocolC',['tab:rbot-main','tab:bridge-domains','tab:sourcefit','fig:sourcefit','fig:fourdomains'],['Csource','Cbridge']),
]
# Inventory actual table and figure numbering from supplied v63 TeX.
entities=[];figs=[]
for doc,prefix in [(main,''),(supp,'S')]:
 t=doc.read_text()
 for env in ['table','figure']:
  for i,mt in enumerate(re.finditer(r'\\begin\{'+env+r'\*?\}.*?\\end\{'+env+r'\*?\}',t,re.S),1):
   frag=mt.group();lab=re.search(r'\\label\{([^}]+)\}',frag);label=lab.group(1) if lab else '';asset=re.search(r'\\includegraphics(?:\[[^]]*\])?\{([^}]+)\}',frag)
   row=dict(document=doc.name,kind=env,number=prefix+str(i),label=label,line=t[:mt.start()].count('\n')+1,asset=asset.group(1) if asset else '')
   entities.append(row)
   if env=='figure':figs.append(row)
pd.DataFrame(entities).to_csv(out/'V63_ACTUAL_TABLE_FIGURE_INDEX.csv',index=False)
index=[]
for category,labels,keys in mapdefs:
 for label in labels:
  matches=[e for e in entities if e['label']==label]
  for m in matches:
   index.append(dict(paper_content=category,document=m['document'],kind=m['kind'],number=m['number'],label=label,source_line=m['line'],relative_material_files=';'.join(paths[k] for k in keys),binding_scope='available_v63_TEX_only; v64 and final artifact-byte binding pending'))
pd.DataFrame(index).to_csv(bundle/'PAPER_TO_MATERIALS.csv',index=False);shutil.copy2(bundle/'PAPER_TO_MATERIALS.csv',out/'PAPER_TO_MATERIALS.csv')
# Verify stored plotting series against their actual unrounded seed values.
plotroot=s/'figures_revision_20261206_v1';st=pd.read_csv(plotroot/'PLOTTED_STATISTICS.csv');series=[]
for _,r in st.iterrows():
 v=np.asarray(json.loads(r.seed_values));assert len(v)==3
 mean=float(v.mean());sd=float(v.std(ddof=1));ok=np.isclose(mean,r['mean'],atol=1e-12) and np.isclose(sd,r.sample_sd,atol=1e-12);assert ok
 series.append(dict(figure=int(r.figure),series=r.series,metric=r.metric,n=3,mean_recomputed=mean,sample_SD_recomputed=sd,saved_SD=float(r.sample_sd),matches=bool(ok),not_standard_error=True))
pd.DataFrame(series).to_csv(out/'FIGURE_SERIES_SD_CHECKS_123.csv',index=False);cp(out/'FIGURE_SERIES_SD_CHECKS_123.csv')
cp(plotroot/'FIGURE_CAPTIONS.csv','reviewed_figure_captions.csv');cp(plotroot/'PLOTTED_STATISTICS.csv')
# Confirm mean-buffer matrix cells and missing-entry statistics from raw counts.
buf=pd.read_csv(s/'session_final_delivery_20261205_v1/tables/buffer_class_counts.csv');coverage=[]
for arm,g in buf.groupby('arm'):
 seen=g.seen.astype(str).str.lower().isin(['true','1']);coverage.append(dict(arm=arm,missing_seen=int((seen&(g['count']==0)).sum()),seen_entries=int(seen.sum()),cells_are_three_seed_means=True))
save(out/'HEATMAP_MEAN_COUNT_CHECK.json',coverage)
allfiles=subprocess.check_output(['rg','--files','-g','*.pdf','-g','*.svg','-g','*.png'],cwd=root,text=True).splitlines();byname={}
for f in allfiles:byname.setdefault(Path(f).name,[]).append(str(root/f))
num_to_stem={1:'fig01_framework',2:'fig02_fixed_schedule',3:'fig03_common_cap',4:'fig04_external_fixed',5:'fig05_af_resource',6:'fig06_update_replay',7:'fig07_buffer_coverage',8:'fig08_old_attack_recall',9:'fig09_allocation',10:'fig10_protocolC_schedules',11:'fig11_protocolC_populations'}
related={1:'Table1',2:'Table2/Table5',3:'Table3 (H absent in older reviewed plot; subset needs explicit caption)',4:'Table4/Table5 (CIC/USTC only)',5:'AF configuration rows /Table3 feasibility scope',6:'Table6/TableS5',7:'buffer CSV /retention subsection',8:'fixed old Tasks1–2; SSH separate TableS4/S26',9:'Table8/TableS6',10:'Table9/TableS21 (original C)',11:'Table10 (matched-model C)'}
figaudit=[]
for row in figs:
 n=int(row['number']);nseries=int((st.figure==n).sum());asset=texdir/row['asset'];candidates=byname.get(row['asset'],[])
 figaudit.append(dict(manuscript_figure=n,label=row['label'],requested_asset=row['asset'],asset_in_supplied_tex_directory=asset.exists(),available_same_basename_candidates=';'.join(candidates),reviewed_source_asset=str(plotroot/(num_to_stem[n]+'.pdf')),reviewed_source_sha256=sha(plotroot/(num_to_stem[n]+'.pdf')),checked_seed_series=nseries,error_definition='not applicable: architecture' if n==1 else ('no error bars: three-seed mean retained record count' if n==7 else 'sample SD ddof1 across3training seeds; logistic reference in11 has n1 and no SD'),matching_population=related[n],embedded_final_PDF_asset_identity_verified=False,status='source statistics checked; exact final submitted image identity unresolved'))
pd.DataFrame(figaudit).to_csv(out/'FIGURE_STATISTICS_AND_BINDING_AUDIT.csv',index=False)
# Do not silently substitute new pictures into an asset-incomplete manuscript.
# Suggested captions state verified statistics without claiming unseen markers.
caption_add={
 'fig:tradeoff':'Vertical error bars show sample standard deviations across the three training seeds on the fixed evaluation population.',
 'fig:external-fixed':'Vertical error bars show sample standard deviations across the three training seeds.',
 'fig:af-resource':'In panel (a), markers and vertical error bars summarize the three-seed mean and sample standard deviation, respectively.',
 'fig:factorial':'Error bars show sample standard deviations across the three training seeds; the population definition differs between fixed-task panels and acquisition panel (c).',
 'fig:old-recall':'Vertical error bars show sample standard deviations across the three training seeds, computed separately for each attack type on the fixed old-task population.',
 'fig:allocation':'Markers and error bars show three-seed means and sample standard deviations for the corresponding panel population.',
}
suggestions=[]
for label,add in caption_add.items():suggestions.append('\\paragraph{'+label+'}\n'+add+'\n')
suggestions.append('\\paragraph{fig:commoncap}\nPlotted method identities are given in the legend. Complete selected-policy values, including classifier-matched H, are reported in Table~\\ref{tab:new-budget}; AF-FCL resource configurations are shown separately in Figure~\\ref{fig:af-resource}. All plotted error bars are sample standard deviations across the three seeds.\n')
(out/'CAPTION_STATISTICS_SUGGESTIONS.tex').write_text('% Proposed additions only; apply after binding final figure bytes. Original TeX unchanged.\n'+'\n'.join(suggestions))
# An executable summary check requires only standard library and copied CSVs.
(bundle/'verify_summaries.py').write_text('''"""Recompute key mean/sample-SD/paired differences from copied CSVs only."""
import csv,json,statistics
from pathlib import Path
p=Path(__file__).resolve().parent/'data'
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
''')
(bundle/'INDEX.md').write_text(f'''# Reviewer evidence entry (local package)

**Manuscript actually supplied:** FedDIA_JISA_main_v63.tex and supplement_v63.tex. No v64 source/assets supplied. Paper table/figure mapping: [PAPER_TO_MATERIALS.csv](PAPER_TO_MATERIALS.csv).

## Read in order

1. `data/ANSWERS_B01_B30_CN.md`: detailed B facts and remaining limitations.
2. `data/formal_runs_93.csv`, `data/formal_run_bindings.csv`: original selected cohort and exact source paths.
3. `data/validation_candidates_64.csv`, `data/validation_choices.csv`, `data/H_budget_selection.json`: candidate membership, validation results and selection rules.
4. `data/H_VS_M4_RUNNER.diff`, `data/BATCH_HASH_COMPARISON_135_CALLS.csv`, `data/C07_BATCH_MATCHING_90_CALLS.csv`: classifier and hardware controls.
5. `data/SEED43_FINDING.json`, call/checkpoint/class-difference CSVs: seed43 investigation.

Recompute principal budget means and paired differences: `python verify_summaries.py`. This requires only the Python standard library.

## Versions and access limits

The manuscript declares public commit `{commit}` at https://github.com/Zhangyz0529/FedDIA. Its remote page could not be accessed by the audit tool; this package does not certify that this commit contains current experimental snapshots. No repository was modified.

This is a **local, upload-ready metadata package**, not an externally hosted reviewer URL. Complete raw data, source sample manifests, checkpoints and probability arrays are not copied; their local paths/hashes are indexed. A reviewer on another machine still requires actual files/access to rerun inference or training. Provider redistribution permission and the external access location require author confirmation. This package permits numerical summary checks, not full experimental replication.

The checked plotting source uses sample SD (`ddof=1`) across3seeds. Buffer cells are means, not SD; logistic reference is one deterministic run. Final embedded figure identities cannot be confirmed without the corresponding source image files. No new training was performed for this audit.
''')
cp(out/'PUBLIC_VERSION_STATUS.json');cp(out/'MANUSCRIPT_VERSION_BINDING.json')
# Source code/method snapshots and existing implementation entry, no new execution.
shutil.copytree(s/'head_reviewer_entry_20261206_v1/implementations',bundle/'implementations',dirs_exist_ok=True,ignore=shutil.ignore_patterns('__pycache__','result'))
shutil.copy2(s/'head_reviewer_entry_20261206_v1/reproduce_one.py',bundle/'reproduce_one.py');shutil.copy2(s/'head_reviewer_entry_20261206_v1/ENVIRONMENT.txt',bundle/'ENVIRONMENT.txt')
subprocess.run([sys.executable,str(bundle/'verify_summaries.py')],check=True,stdout=(out/'REVIEWER_SUMMARY_CHECK.txt').open('w'))
save(out/'MATERIAL_BINDING_STATUS.json',dict(local_package_ready=True,materials_indexed=len(index),supplied_main_tables=sum(x['document']==main.name and x['kind']=='table' for x in entities),supplied_supp_tables=sum(x['document']==supp.name and x['kind']=='table' for x in entities),source_plot_series_checked=len(series),exact_v64_binding_complete=False,source_image_files_supplied=False,public_commit_remotely_confirmed=False,external_reviewer_URL_provided=False,new_training=False))
print(out,'index rows',len(index),'figures',len(figaudit),'series',len(series))
