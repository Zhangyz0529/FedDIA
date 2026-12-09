"""Draw a code-native, two-column FedDIA schematic; no experiment is executed.

Run with --output DIR. Historical plots and manuscript sources are not modified.
The residual path mirrors TaskAdapter.forward; buffer read/update are distinct.
"""
import argparse
import hashlib
import json
import shutil
from pathlib import Path
import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch, FancyArrowPatch, Circle

BLUE='#0072B2'; INK='#243746'; EDGE='#557285'; GREEN='#EDF5E8'; PALE='#EDF4FA'

def draw(output):
    output.mkdir(parents=True,exist_ok=True)
    plt.rcParams.update({'font.family':'DejaVu Sans','font.size':10,'pdf.fonttype':42,'ps.fonttype':42,'svg.fonttype':'none'})
    fig=plt.figure(figsize=(14,8.6),facecolor='white')
    ax=fig.add_axes([.015,.025,.97,.95]);ax.set(xlim=(0,14),ylim=(0,8.3));ax.axis('off')
    texts=[]
    def text(x,y,s,size=10,**kw):
        t=ax.text(x,y,s,fontsize=size,color=INK,ha=kw.pop('ha','center'),va=kw.pop('va','center'),**kw);texts.append(t);return t
    def box(x,y,w,h,s,fill=PALE,size=10,bold=False):
        ax.add_patch(FancyBboxPatch((x,y),w,h,boxstyle='round,pad=0.015,rounding_size=0.08',fc=fill,ec=EDGE,lw=1))
        text(x+w/2,y+h/2,s,size,fontweight='bold' if bold else 'normal')
    def arrow(points,dashed=False,color=EDGE):
        for i,(a,b) in enumerate(zip(points,points[1:])):
            ax.add_patch(FancyArrowPatch(a,b,arrowstyle='-|>' if i==len(points)-2 else '-',mutation_scale=12,lw=1.2,color=color,linestyle='--' if dashed else '-',shrinkA=0,shrinkB=0))
    text(.18,8.08,'(a) FedDIA (Ours): width-48 dual-input model',13,ha='left',fontweight='bold')
    text(7.58,8.08,'(b) Federated training and local replay',13,ha='left',fontweight='bold')
    ax.plot([7.2,7.2],[.2,7.9],color='#D7E1E8',lw=1)
    # Two inputs and two independent encoders.
    box(.18,6.85,3.15,.68,'Traffic statistics, d features',size=10.5)
    box(3.68,6.85,3.15,.68,'Anonymized byte sequence\n512 values',size=10.5)
    box(.18,5.62,3.15,.87,'Statistical encoder\nLinear d → 256 → GN(32) → ReLU\nLinear 256 → 48 → ReLU',size=9.5)
    box(3.68,5.62,3.15,.87,'Sequence encoder\nConv1d 1 → 16 → 16; ReLU\nPool(32) → Flatten(512) → Linear → 48',size=9.3)
    arrow([(1.755,6.85),(1.755,6.49)]);arrow([(5.255,6.85),(5.255,6.49)])
    box(.18,4.60,3.15,.65,'Statistical channel gate\n48 → 6 → 48; sigmoid; u ⊙ g(u)',size=9.5)
    arrow([(1.755,5.62),(1.755,5.25)])
    box(2.02,3.78,3.0,.58,'Concatenate: 48 + 48 → 96',size=10.5)
    arrow([(1.755,4.60),(1.755,4.08),(2.02,4.08)])
    arrow([(5.255,5.62),(5.255,4.08),(5.02,4.08)])
    box(2.02,2.93,3.0,.49,'Fusion LayerNorm (96)',size=10.5)
    arrow([(3.52,3.78),(3.52,3.42)])
    # Keep transformation, identity skip, addition and normalization explicit.
    box(1.15,1.91,4.30,.66,'Post-fusion bottleneck transform\n96 → 32 → ReLU → 96; zero-initialized up-projection',GREEN,size=9.4)
    arrow([(3.52,2.93),(3.52,2.57)])
    ax.add_patch(Circle((3.52,1.57),.17,fc='white',ec=EDGE,lw=1.2));text(3.52,1.57,'+',14)
    arrow([(3.52,1.91),(3.52,1.74)])
    arrow([(3.52,2.75),(6.12,2.75),(6.12,1.57),(3.69,1.57)])
    text(6.18,2.17,'Identity\nskip',9,ha='left')
    box(1.80,.80,3.44,.46,'Post-addition LayerNorm (96)',GREEN,size=10)
    arrow([(3.52,1.40),(3.52,1.26)])
    box(1.15,.02,4.30,.51,'Cosine classifier → C classes\nScale 16; target margin 0.20 during training only',GREEN,size=9.3)
    arrow([(3.52,.80),(3.52,.53)])
    # Right: identical client logic, shown once to avoid repeating dense buffers.
    box(8.08,6.83,5.25,.68,'Server: weighted model-state aggregation\nWeights = current-task sample counts',size=10.5)
    box(8.08,4.60,5.25,.91,'Client k ∈ {A, B, C}\nFull-parameter local training\nMean CE(current) + 0.5 mean CE(replay)',size=10.5)
    arrow([(9.20,6.83),(9.20,5.51)])
    arrow([(12.05,5.51),(12.05,6.83)])
    text(9.10,6.17,'Download\nfull model state',9.8,ha='right')
    text(12.15,6.17,'Upload\nfull model state',9.8,ha='left')
    box(8.08,2.37,5.25,1.05,'Local class-quota replay buffer\n≤240 records/client\nRecent records within each class',GREEN,size=11,bold=True)
    arrow([(9.15,3.42),(9.15,4.60)])
    text(9.02,4.02,'Read replay\nduring training',9.8,ha='right')
    arrow([(12.04,4.60),(12.04,3.42)],dashed=True)
    text(12.16,4.02,'Buffer update after\ntask completion',9.8,ha='left')
    text(10.70,1.88,'Task 1: current data only\nTasks 2–3: current data + historical replay',10.2)
    text(10.70,1.14,'Raw replay records and optimizer state remain local.\nOptimizer is recreated at each client-round call.',9.7)
    text(10.70,.36,'M0 updates all model parameters.\nFrozen controls after Task 1 train only the green model modules.',9.5)
    # Geometry checks catch obvious text escaping the canvas; visual review remains needed.
    fig.canvas.draw();renderer=fig.canvas.get_renderer();bounds=ax.get_window_extent(renderer)
    outside=[]
    for t in texts:
        b=t.get_window_extent(renderer)
        if b.x0<bounds.x0-2 or b.x1>bounds.x1+2 or b.y0<bounds.y0-2 or b.y1>bounds.y1+2:outside.append(t.get_text())
    assert not outside, outside
    stem='fig1_framework_revised_20261206'
    for ext in ['pdf','svg','png']:fig.savefig(output/f'{stem}.{ext}',dpi=600,bbox_inches='tight',pad_inches=.1)
    plt.close(fig)
    shutil.copy2(__file__,output/Path(__file__).name)
    caption='FedDIA (Ours): compact dual-input architecture and federated replay cycle. (a) Two 48-dimensional branches are concatenated and normalized before a post-fusion bottleneck transform, residual addition and a separate post-addition LayerNorm. The cosine classifier uses a target margin during training only; d and C denote dataset-specific feature and class counts. (b) Clients exchange full model states, while raw replay and optimizer states remain local. Solid arrows distinguish communication and replay reads; the dashed arrow denotes buffer update after task completion. Replay starts at Task 2, with at most 240 records per client. Green model modules remain trainable in frozen controls after Task 1; M0 updates all parameters.'
    (output/'CAPTION.txt').write_text(caption+'\n')
    (output/'CHANGES_CN.txt').write_text('按附件图1意见修改：两栏；泛化d/C；明确匿名化序列512 values；保留48+48→96及两个LayerNorm；瓶颈变换、恒等旁路和加号分开；客户端逻辑以一个共享Client k框示意三个客户端；短上传/下载箭头旁分别标注；缓存突出≤240 records/client；实线向上读回放、虚线向下任务结束更新。未修改论文或其他10图。未找到本地v59，故不声称完成v59编译绑定。\n')
    (output/'VERIFICATION.json').write_text(json.dumps({'status':'PASS','all_text_inside_canvas':True,'new_training':False,'manuscript_modified':False,'v59_binding_verified':False,'source_model':str(Path(__file__).resolve().parent/'fcl_models_v4.py'),'source_model_sha256':hashlib.sha256((Path(__file__).resolve().parent/'fcl_models_v4.py').read_bytes()).hexdigest(),'formats':['PDF','SVG','PNG'],'png_dpi':600},indent=2))
    hashes={f.name:hashlib.sha256(f.read_bytes()).hexdigest() for f in output.iterdir() if f.is_file() and f.name!='SHA256SUMS.json'}
    (output/'SHA256SUMS.json').write_text(json.dumps(hashes,indent=2))
    print(output)

if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output',type=Path,default=Path(__file__).resolve().parent/'supplementary_data/framework_revision_20261206_v1')
    draw(parser.parse_args().output.resolve())
