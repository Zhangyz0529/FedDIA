from pathlib import Path
import run_method_suite as b
b.ARMS['RESERVOIR']=dict(width=48,freeze=False,replay=True)
b.evaluate(Path('/home/zzu/zyz_workspace/TNSM/datasets/V_second_DSTA/Paper4_FCL/supplementary_data/session_retraining_20261205_v1/reservoir'),'CIC_IDS')
