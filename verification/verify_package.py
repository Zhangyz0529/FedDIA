"""Read-only package integrity, JSON/syntax and exact formal runner check."""
from pathlib import Path
import ast,csv,hashlib,json,sys
ROOT=Path(__file__).resolve().parents[1]
def main():
 hashes=json.loads((ROOT/'SHA256SUMS.json').read_text());errors=[]
 for name,h in hashes.items():
  f=ROOT/name
  if not f.is_file():errors.append('missing: '+name)
  elif hashlib.sha256(f.read_bytes()).hexdigest()!=h:errors.append('hash mismatch: '+name)
 actual={str(f.relative_to(ROOT)) for f in ROOT.rglob('*') if f.is_file() and '.git' not in f.relative_to(ROOT).parts and '__pycache__' not in f.parts and f.name!='SHA256SUMS.json'}
 errors+=['unlisted: '+x for x in sorted(actual-set(hashes))]
 for f in ROOT.rglob('*.json'):
  try:json.loads(f.read_text())
  except Exception as e:errors.append(str(f.relative_to(ROOT))+': '+str(e))
 for f in ROOT.rglob('*.py'):
  try:ast.parse(f.read_text(encoding='utf-8-sig'),filename=str(f))
  except Exception as e:errors.append(str(f.relative_to(ROOT))+': '+str(e))
 rows=list(csv.DictReader((ROOT/'metadata/FORMAL_93_RUNNER_BINDING.csv').open()))
 for r in rows:
  f=ROOT/r['packaged_runner']
  if not f.exists() or hashlib.sha256(f.read_bytes()).hexdigest()!=r['runner_sha256']:errors.append('runner mismatch: '+r['run'])
 assert len(rows)==93
 print(json.dumps(dict(status='FAIL' if errors else 'PASS',listed_files=len(hashes),formal_runner_bindings=len(rows),errors=errors),indent=2))
 return bool(errors)
if __name__=='__main__':sys.exit(main())
