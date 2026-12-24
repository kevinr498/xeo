#!/usr/bin/env python3
"""Independent finite-model postcondition, evidence and counterexample checks."""
import argparse,hashlib,json,pathlib,struct,subprocess,tempfile
p=argparse.ArgumentParser();p.add_argument('--compiler',type=pathlib.Path,required=True);p.add_argument('--report',type=pathlib.Path,required=True)
a=p.parse_args();cli=a.compiler.resolve();results=[]
def cmd(*args):return subprocess.run([str(x) for x in args],capture_output=True,timeout=20)
def rec(name,ok,detail=None):
 results.append(dict(test=name,passed=bool(ok),detail=detail));print('PASS' if ok else 'FAIL',name)
def setup(root,name,source):
 d=root/name;d.mkdir();f=d/'main.xeo';f.write_text(source);return d,f,d/'build/main'
def func(name,params,ret,post,body):
 return f'fn {name}({params}) -> {ret} ensures {post} {{ return {body} }}\n'
main='fn main(){}\n'
with tempfile.TemporaryDirectory(prefix='xeo-proof-') as td:
 root=pathlib.Path(td)
 funcs=[
 ('zero','', 'Bool','result','true',1),
 ('flag','a: Bool','Bool','result == !a','!a',2),
 ('signed','a: Int8','Int8','result == a','a',256),
 ('unsigned','a: UInt8','UInt8','result <= a','a/2',256),
 ('two','a: UInt8,b: UInt8','Bool','result == (UInt16(a) < UInt16(b))','a < b',65536),
 ('mixed','a: Bool,b: UInt8','Bool','result == (a && b == 255)','a && b == 255',512),
 ]
 source='import std.io\n'+''.join(func(*f[:5]) for f in funcs)+'fn main(){io.println(unsigned(UInt8(255)))\nio.println(two(UInt8(4),UInt8(5)))}\n'
 d,f,e=setup(root,'model',source);b=cmd(cli,'build',f);rec('build-checked-model',b.returncode==0 and e.is_file())
 data=e.read_bytes();v=json.loads((d/'build/main.verification.json').read_text());pro=json.loads((d/'build/main.provenance.json').read_text());rows=v['proven_properties'];counts={x['function']:x['valuations'] for x in rows}
 rec('complete-cartesian-counts',counts=={x[0]:x[5] for x in funcs} and v['obligation_count']==6 and v['total_valuations']==sum(x[5] for x in funcs))
 rec('truthful-scope',v['formal_verification']=='finite_exhaustive_typed_ir' and any('not independently proven' in x for x in v['assumptions']) and all(x['evaluated_nodes']<=x['expression_nodes']*x['valuations'] for x in rows))
 srcsha=hashlib.sha256(f.read_bytes()).hexdigest();canon=(f'xeo-finite-model-v1\nsource.sha256={srcsha}\nmodel=checked-typed-ir\n'+''.join(f"{x['function']}\t"+','.join(f"{p['name']}:{p['type']}" for p in x['parameters'])+f"\t{x['return_type']}\t{x['valuations']}\t{x['expression_nodes']}\t{x['evaluated_nodes']}\n" for x in rows)).encode();digest=hashlib.sha256(canon).hexdigest()
 needle=b'XEO_FINITE_PROOF_V1\0'+canon+b'\0'+digest.encode()+b'\0';off=data.find(needle);phoff=struct.unpack_from('<Q',data,32)[0];n=struct.unpack_from('<H',data,56)[0];readonly=False
 for i in range(n):
  ty,flags,o,_,_,size,_,_=struct.unpack_from('<IIQQQQQQ',data,phoff+56*i)
  if ty==1 and flags==4 and off>=o and off+len(needle)<=o+size:readonly=True
 rec('source-and-executable-bound-readonly-proof',readonly and v['source_sha256']==srcsha and v['executable_sha256']==hashlib.sha256(data).hexdigest() and v['proof_evidence_sha256']==digest and pro['finite_proof_evidence_sha256']==digest)
 rec('native-execution-agrees',cmd(e).stdout==b'127\ntrue\n' and cmd(e).returncode==0)
 rec('verify-actual-obligations',cmd(cli,'verify',f).returncode==0 and b'6 finite postcondition' in cmd(cli,'verify',f).stdout)
 rec('deterministic-proof-elf',cmd(cli,'build',f).returncode==0 and e.read_bytes()==data)
 f.write_text(source.replace('result <= a','result <= a && result <= 127'));rec('contract-only-change-new-evidence',cmd(cli,'build',f).returncode==0 and e.read_bytes()!=data and json.loads((d/'build/main.verification.json').read_text())['proof_evidence_sha256']!=digest and cmd(e).stdout==b'127\ntrue\n')
 before=e.read_bytes();f.write_text(source.replace('result <= a','a != 255'))
 for label,argv in [('check',(cli,'check',f)),('verify',(cli,'verify',f)),('build',(cli,'build',f)),('run',(cli,'run',f)),('xeoc',(cli.with_name('xeoc'),f))]:
  r=cmd(*argv);rec('counterexample-all-entrypoints-'+label,r.returncode==1 and b'VERIFY-002' in r.stderr and b'255' in r.stderr and not r.stdout and e.read_bytes()==before,r.stderr.decode()[:180])
 neg=[
 ('last-pair',func('f','a: UInt8,b: UInt8','Bool','a != 255 || b != 255','true'),'VERIFY-002'),
 ('body-overflow',func('f','a: UInt8','UInt8','true','a+1'),'VERIFY-002'),
 ('division-zero',func('f','a: UInt8','UInt8','true','1/a'),'VERIFY-002'),
 ('signed-min-div',func('f','a: Int8','Int8','true','a / -1'),'VERIFY-002'),
 ('signed-min-rem',func('f','a: Int8','Int8','true','a % -1'),'VERIFY-002'),
 ('predicate-trap',func('f','a: UInt8','UInt8','a+1 > a','a'),'VERIFY-002'),
 ('narrow-cast-trap',func('f','a: Int8','UInt8','true','UInt8(a)'),'VERIFY-002'),
 ('too-wide-parameter',func('f','a: UInt16','UInt8','true','UInt8(1)'),'VERIFY-001'),
 ('too-wide-result',func('f','a: UInt8','UInt16','true','UInt16(a)'),'VERIFY-001'),
 ('too-many-params',func('f','a: Bool,b: Bool,c: Bool','Bool','true','a'),'VERIFY-001'),
 ('result-shadow',func('f','result: UInt8','UInt8','true','result'),'VERIFY-001'),
 ('ordinary-call-dead',func('f','a: UInt8','Bool','true || helper()','true')+'fn helper()->Bool{return true}\n','VERIFY-001'),
 ('loop-body','fn f(a:UInt8)->UInt8 ensures true { while false {} return a }\n','VERIFY-001'),
 ('unannotated-no-proof','fn f(a:UInt8)->UInt8{return a}\n','VERIFY-001'),
 ]
 for name,s,err in neg:
  _,f,e=setup(root,name,s+main);r=cmd(cli,'verify',f);rec(name,r.returncode!=0 and err.encode() in r.stderr and not e.exists(),r.stderr.decode()[:180])
 # Ensure full model, with short circuit allowing only mathematically non-trapping terms.
 d,f,e=setup(root,'short-circuit',func('f','a: UInt8','Bool','result == (a == 0 || 1/a > 0)','a == 0 || 1/a > 0')+main)
 rec('short-circuit-safe',cmd(cli,'build',f).returncode==0 and json.loads((d/'build/main.verification.json').read_text())['total_valuations']==256)
 d,f,e=setup(root,'proof-count-cap',''.join(func(f'f{i}','','Bool','result','true') for i in range(33))+main);r=cmd(cli,'verify',f);rec('obligation-cap',r.returncode!=0 and b'VERIFY-003' in r.stderr)
 f.write_text(main);rec('ordinary-rebuild-no-false-proof',cmd(cli,'build',f).returncode==0 and json.loads((d/'build/main.verification.json').read_text())['formal_verification']=='unsupported' and b'XEO_FINITE_PROOF_V1' not in e.read_bytes())
summary=dict(total=len(results),passed=sum(x['passed'] for x in results),results=results);a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps(summary,indent=2));print(summary['passed'],'/',summary['total']);raise SystemExit(summary['passed']!=summary['total'])
