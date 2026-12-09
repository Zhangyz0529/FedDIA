"""Synthetic CPU flow check only; does not reproduce paper accuracy."""
import sys,copy,json
from pathlib import Path
import torch
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'snapshots/core'))
from fcl_models_v4 import V4DualBackbone
torch.manual_seed(42);torch.set_num_threads(2)
net=V4DualBackbone(stat_dim=77,hidden_dim=48,num_classes=6,use_adapter=True,use_se=True,use_cosface=True)
x=torch.randn(8,77);seq=torch.randn(8,512);y=torch.arange(8)%6
initial=copy.deepcopy(net.state_dict());states=[]
for client in range(2):
 local=copy.deepcopy(net);opt=torch.optim.AdamW(local.parameters(),lr=.001)
 current=torch.nn.functional.cross_entropy(local(x,seq,targets=y),y)
 replay=torch.nn.functional.cross_entropy(local(x[:4],seq[:4],targets=y[:4]),y[:4])
 loss=current+.5*replay;opt.zero_grad();loss.backward();opt.step();states.append(local.state_dict())
aggregate={k:(sum(z[k] for z in states)/2 if initial[k].is_floating_point() else states[0][k]) for k in initial}
net.load_state_dict(aggregate);net.eval()
with torch.no_grad():logits=net(x,seq)
assert logits.shape==(8,6) and torch.isfinite(logits).all()
assert any(not torch.equal(initial[k],aggregate[k]) for k in initial)
import io
b=io.BytesIO();torch.save(aggregate,b)
print(json.dumps(dict(status='PASS',synthetic=True,clients=2,replay_examples=4,parameter_count=sum(p.numel() for p in net.parameters()),example_serialized_state_bytes=len(b.getvalue()))))
