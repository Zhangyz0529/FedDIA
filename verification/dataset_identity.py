"""Semantic identity of trusted FCL pickle records, independent of pickle aliasing.

Dictionary order is ignored; record order, labels, shapes, dtype and array bytes
are preserved. This is an input-content check, not a provenance certificate.
Never load pickle files from untrusted sources.
"""
import hashlib,json,pickle
from pathlib import Path
import numpy as np

def digest(path):
    with Path(path).open('rb') as f:data=pickle.load(f)
    h=hashlib.sha256();n=0
    def token(x):
        b=json.dumps(x,ensure_ascii=False,separators=(',',':')).encode();h.update(len(b).to_bytes(8,'big'));h.update(b)
    for client in sorted(data):
        for task in sorted(data[client]):
            for split in sorted(data[client][task]):
                records=data[client][task][split];token([client,task,split,len(records)])
                for record in records:
                    token(record['label'])
                    for key in ['stat_raw','seq_feature']:
                        a=np.ascontiguousarray(record[key]);token([key,a.dtype.str,list(a.shape)]);h.update(a.tobytes())
                    n+=1
    return dict(semantic_sha256=h.hexdigest(),samples=n)
