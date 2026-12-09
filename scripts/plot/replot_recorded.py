"""Rebuild December 6 recorded figures, not a certified v65 final-image set."""
import argparse,subprocess,sys,shutil
from pathlib import Path
p=argparse.ArgumentParser();p.add_argument('--output',type=Path,required=True);a=p.parse_args()
root=Path(__file__).resolve().parents[2];out=a.output.resolve();out.mkdir(parents=True,exist_ok=True)
project=out/'input_contract';s=project/'supplementary_data'
for rel,name in [('publication_figures_20261115_v3/data','fig3_per_seed.csv'),('evidence_bridge_20261121_v1/protocolC','domain_per_seed.csv')]:
 d=s/rel;d.mkdir(parents=True,exist_ok=True);shutil.copy2(root/'figures/plotting_data'/name,d/name)
f=s/'framework_revision_20261206_v1';f.mkdir(parents=True,exist_ok=True)
subprocess.run([sys.executable,str(root/'scripts/plot/plot_framework_revision_20261206.py'),'--output',str(f)],check=True)
subprocess.run([sys.executable,str(root/'scripts/plot/plot_all_figures_revision_20261206.py'),'--project',str(project),'--data',str(root/'results'),'--output',str(out/'figures')],check=True)
