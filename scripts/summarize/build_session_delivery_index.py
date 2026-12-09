"""Build the final reading guide and standalone LaTeX tables from verified CSVs."""
import argparse,csv,json,hashlib,html
from pathlib import Path

def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def main():
 ap=argparse.ArgumentParser();ap.add_argument('--delivery',type=Path,required=True);a=ap.parse_args();d=a.delivery.resolve()
 with (d/'tables/three_seed_summary.csv').open() as f:s=list(csv.DictReader(f))
 with (d/'tables/paired_effects.csv').open() as f:e=list(csv.DictReader(f))
 def row(ns,ds,arm,role):return next(r for r in s if (r['namespace'],r['dataset'],r['arm'],r['role'])==(ns,ds,arm,role))
 def effect(ns,ds,arm,setting):return next(r for r in e if (r['comparison_namespace'],r['dataset'],r['comparison_arm'],r['setting'],r['metric'])==(ns,ds,arm,setting,'pooled_f1_percent'))
 m=row('core','CIC_IDS','M0','fixed');fc=row('recent_externals','CIC_IDS','FedCLASS','fixed');b=row('core','CIC_IDS','M0','budget_final');opt=row('executed_reuse/optimized','CIC_IDS','ReFed','budget_final');be=effect('executed_reuse/optimized','CIC_IDS','ReFed','common_cap');fce=effect('recent_externals','CIC_IDS','FedCLASS','common_cap');bf=row('recent_externals','CIC_IDS','FedCLASS','budget_final');saving=100*(1-float(b['communication_MiB_mean'])/float(opt['communication_MiB_mean']))
 text=f'''最终结论导读（只依据本批次新测试）

1. 固定CIC日程并未显示FedDIA普遍领先外部方法：M0 pooled F1为{float(m['pooled_f1_percent_mean']):.3f}±{float(m['pooled_f1_percent_sd']):.3f}%，FedCLASS为{float(fc['pooled_f1_percent_mean']):.3f}±{float(fc['pooled_f1_percent_sd']):.3f}%。M0-FedCLASS配对均值-0.054点，只有1/3为正；应写表现接近，不宣称统计等效或方法稳定优越。
2. 共同预算下M0={float(b['pooled_f1_percent_mean']):.3f}±{float(b['pooled_f1_percent_sd']):.3f}%、{float(b['communication_MiB_mean']):.3f}MiB；执行复用ReFed选6/6/10，F1={float(opt['pooled_f1_percent_mean']):.3f}±{float(opt['pooled_f1_percent_sd']):.3f}%、{float(opt['communication_MiB_mean']):.3f}MiB。配对差{float(be['mean']):+.3f}±{float(be['sample_sd']):.3f}点，3/3正，M0通信少{saving:.2f}%。这是当前候选空间内更明确的竞争性证据。
3. FedCLASS共同预算F1={float(bf['pooled_f1_percent_mean']):.3f}±{float(bf['pooled_f1_percent_sd']):.3f}%，M0配对优势只有{float(fce['mean']):+.3f}±{float(fce['sample_sd']):.3f}点、2/3正，二者通信差仅约0.036MiB。不能用ReFed比较替代对最接近竞争者FedCLASS的讨论。
4. USTC固定日程M0对FedCLASS、ReFed均值分别高0.337与1.106点，但各只有2/3正；不主张跨数据集稳定全面领先。
5. AF-small在资源上可行，F1=52.557±12.021%，隐藏宽512为39.737±13.182%；仍仅解释该实现和资源配置，不否定AF-FCL家族。它不承担主要竞争性证据。
6. 更新×回放的主要作用、相对reservoir终点收益和前期获取/后续追赶保持；FIFO优势减弱，Task2获取存在回放保留策略的取舍。完整表见RESULTS_ANALYSIS_CN.txt。
7. 新FIFO缺失已见类记录54/81，M0与reservoir为0/81；不是旧27条。旧热图/图注不得复用。新图均来自逐项计数。
8. 旧稿与新稿不能只替换数字：原99%终点与SSH99%不能移植，CIC固定日程M0 SSH正确类型召回为48.33±2.89%，要保留告警与类型识别的区别。

交付与核验：
verification/VERIFICATION.json为有界重算报告，verification/RUN_BINDINGS.csv定位93个正式测试运行，verification/TRAINING_EXECUTIONS.csv区分143次训练执行。
verification/POPULATION_AND_PREPROCESSING.json复核两套新人口、44,685个输入对应、组交集和仅Task1训练拟合的scaler。
图件8幅×PDF/SVG/PNG共24文件，已逐图检查面板、图例、坐标和对应caption。FIGURES_INDEX.html提供单独文件入口，不提供ZIP。
TABLES_FOR_REVIEW.tex是独立表格块，没有写入原论文；表格表值与CSV、绑定运行一致，不声称当前旧TeX已更新。
SHA256SUMS.json覆盖本交付文件，源预测/检查点等另由verification/ARTIFACT_BINDINGS.json绑定；本目录不是脱离服务器全部源材料的独立审稿包。

仍未覆盖：CIC_DOH没有合格新双输入替换；B/C统计采集留出协议不被重命名为新双输入结果；未重复全部PCAP抽取、143次从头训练或真实网络部署测量；未建立外部托管地址、未处理GitHub。
'''
 (d/'FINAL_CONCLUSIONS_CN.txt').write_text(text)
 # Standalone table blocks: exact values rounded once for display.
 names={'M0':'FedDIA (Ours)','M1':'No replay (M1)','M2':'Frozen + ER (M2)','M3':'Frozen, no ER (M3)','M4':'Plain + ER (M4)','M5':'Adapted DER++','M6':'Width128 + ER','FIFO':'FIFO ER','LWF':'Fed-LwF','RESERVOIR':'Reservoir ER','FedCLASS':'FedCLASS adapted','ReFed':'Re-Fed','AFFCL':'AF-FCL hidden512'}
 def name(r):return 'Re-Fed executed reuse' if r['namespace']=='executed_reuse/optimized' else ('AF-FCL small' if r['namespace']=='executed_reuse/af_small' else names[r['arm']])
 tex=['% Standalone new-cohort tables; requires booktabs. Not inserted into manuscript.','% All F1: percent, mean +/- sample SD across paired seeds 42,43,123.','% Duplex communication: actual serialized bytes / 2^20; includes all tasks.']
 groups=[('New session-group CIC, fixed 5/5/5.',[r for r in s if r['dataset']=='CIC_IDS' and r['role'] in ['fixed','external_fixed','fifo','reservoir']]),('New session-group CIC, validation-selected common cap.',[r for r in s if r['dataset']=='CIC_IDS' and r['role'] in ['budget_final','external_budget']]),('New session-group USTC, fixed 5/5/5.',[r for r in s if r['dataset']=='USTC']),('New CIC predeclared stage allocations.',[r for r in s if r['namespace']=='allocation'])]
 for cap,rs in groups:
  tex+=['\\begin{table}[htbp]','\\centering\\small','\\caption{'+cap+' F1 in percent, mean $\\pm$ sample SD over three seeds; communication is actual duplex MiB.}','\\begin{tabular}{lcrr}','\\toprule','Method & Schedule & Pooled macro-F1 & MiB \\\\','\\midrule']
  for r in rs:tex.append(f"{name(r)} & ${r['schedule']}$ & ${float(r['pooled_f1_percent_mean']):.2f}\\pm{float(r['pooled_f1_percent_sd']):.2f}$ & {float(r['communication_MiB_mean']):.2f} \\\\")
  tex+=['\\bottomrule','\\end{tabular}','\\end{table}','']
 (d/'TABLES_FOR_REVIEW.tex').write_text('\n'.join(tex)+'\n')
 with (d/'FIGURE_CAPTIONS.csv').open() as f:figs=list(csv.DictReader(f))
 labels=['固定日程性能—通信','共同预算性能—通信','更新×回放阶段轨迹','缓存类别覆盖','固定旧任务攻击类型召回','初期获取与后续追赶','外部方法固定日程','AF资源敏感性']
 page=['<!doctype html><html lang="zh"><meta charset="utf-8"><title>新会话数据图件</title><style>body{max-width:1080px;margin:32px auto;font:16px sans-serif;color:#222}article{margin-bottom:40px}img{max-width:100%}a{margin-right:18px}p{line-height:1.6}</style><h1>新会话数据：8幅结果图</h1><p>每幅分别提供PDF、SVG、PNG。评价对象与完整说明见各图下方；不包含新Protocol B/C图。</p>']
 for label,r in zip(labels,figs):
  stem=r['figure'];page.append('<article><h2>'+html.escape(label)+'</h2>');page.append(''.join(f'<a href="figures/{stem}.{ext}">{ext.upper()}</a>' for ext in ['pdf','svg','png']));page.append(f'<p>{html.escape(r["caption"])}</p><img src="figures/{stem}.png" alt="{html.escape(label)}"></article>')
 page.append('</html>');(d/'FIGURES_INDEX.html').write_text('\n'.join(page))
 # Preserve a stable local source/re-run guide.
 original=Path(__file__).resolve();target=d/'code'/original.name
 if original!=target:target.write_bytes(original.read_bytes())
 (d/'README.txt').write_text('新会话数据最终交付：先读FINAL_CONCLUSIONS_CN.txt，再读RESULTS_ANALYSIS_CN.txt。\n图件单独入口为FIGURES_INDEX.html，所有PDF/SVG/PNG在figures/，无ZIP。独立表格为TABLES_FOR_REVIEW.tex；原论文未改。\n核验范围见verification/VERIFICATION.json；本交付与源材料分别由SHA256SUMS.json和verification/ARTIFACT_BINDINGS.json固定。\n重建：\npython code/finalize_session_results.py --source <session_retraining_20261205_v1绝对目录> --output <新输出目录>\npython code/build_session_delivery_index.py --delivery <同一新输出目录>\n本地绑定不代替实际源文件可访问性；没有提供新的外部审稿托管地址。\n')
 files={str(p.relative_to(d)):sha(p) for p in d.rglob('*') if p.is_file() and p.name!='SHA256SUMS.json' and '__pycache__' not in p.parts};(d/'SHA256SUMS.json').write_text(json.dumps(files,indent=2)+'\n');print('DELIVERY_FILES',len(files))
if __name__=='__main__':main()
