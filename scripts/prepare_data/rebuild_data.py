"""Portable dispatch for archived source reconstruction. No training.

--help checks only CLI parsing; --check-imports exercises the actual selected
module imports. Raw rebuilds require --workspace and the original raw sources.
"""
import argparse,importlib.util,json,runpy,shutil,sys,tempfile
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2]
STAGES={'cic-extract':('R1_5_session_rebuild_v3/full_rebuild_v4_optimized/run.py'),
'cic-partitions':'R1_5_session_rebuild_v3/full_rebuild/prepare_partitions.py',
'cic-role-partitions':'R1_5_task_role_partitions_v1/prepare.py',
'ustc-extract':'R1_5_ustc_boundary_rebuild_v2/packet_rebuild.py'}
def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--stage',choices=STAGES,default='cic-extract');p.add_argument('--workspace',type=Path);p.add_argument('--check-imports',action='store_true');a,forward=p.parse_known_args()
 if forward[:1]==['--']:forward=forward[1:]
 if not a.check_imports and not a.workspace:p.error('--workspace is required for execution; use a fresh external directory')
 temp=tempfile.TemporaryDirectory(prefix='feddia-import-') if a.check_imports else None
 work=Path(temp.name) if temp else a.workspace.resolve()
 if not a.check_imports and work.exists():p.error('Choose a fresh workspace; existing outputs are never overwritten')
 work.mkdir(parents=True,exist_ok=True)
 for src,dest in [('v2','R1_5_session_rebuild_v2'),('v3','R1_5_session_rebuild_v3'),('ustc_boundary','R1_5_ustc_boundary_rebuild_v2'),('task_role_partitions','R1_5_task_role_partitions_v1')]:
  shutil.copytree(ROOT/'data_preparation'/src,work/dest)
 target=work/STAGES[a.stage]
 # Preserve dependency order explicitly: repeated insert(0) reverses it and can
 # resolve the generic import `run` to an unrelated USTC orchestration module.
 dependencies=[target.parent,work/'R1_5_session_rebuild_v2',work/'R1_5_session_rebuild_v3',work/'R1_5_session_rebuild_v3/full_rebuild',work/'R1_5_ustc_boundary_rebuild_v2',work/'R1_5_task_role_partitions_v1']
 ordered=list(dict.fromkeys(str(path) for path in dependencies))
 sys.path[:]=ordered+[path for path in sys.path if path not in ordered]
 spec=importlib.util.spec_from_file_location('portable_rebuild_check',target)
 m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
 bindings={}
 def verify(module,relative,required=()):
  actual=Path(module.__file__).resolve();expected=(work/relative).resolve()
  if actual!=expected:raise RuntimeError('Wrong imported module: '+str(actual)+'; expected '+str(expected))
  missing=[name for name in required if not hasattr(module,name)]
  if missing:raise RuntimeError('Imported module lacks required symbols: '+str(missing))
  bindings[relative]=str(actual.relative_to(work))
 if a.stage=='cic-partitions':
  verify(m.r,'R1_5_session_rebuild_v3/full_rebuild/run.py',('stable','emit','CLASSES','write','HERE'))
 elif a.stage=='cic-role-partitions':
  verify(m.r,'R1_5_task_role_partitions_v1/common.py',('stable','emit','CLASSES','write','HERE'))
 if a.stage in ('cic-extract','ustc-extract','cic-partitions'):
  verify(sys.modules['rebuild'],'R1_5_session_rebuild_v2/rebuild.py',('H','jobs'))
 if a.stage=='cic-extract':
  verify(sys.modules['window_index'],'R1_5_session_rebuild_v3/full_rebuild_v4_optimized/window_index.py',('WindowIndex',))
 if a.check_imports:
  print(json.dumps({'status':'PASS','stage':a.stage,'module_imported':str(target.relative_to(work)),'verified_module_bindings':bindings,'raw_reconstruction_executed':False}));temp.cleanup();return
 sys.argv=[str(target)]+forward;runpy.run_path(str(target),run_name='__main__')
if __name__=='__main__':main()
