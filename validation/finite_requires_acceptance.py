#!/usr/bin/env python3
"""Independent total requires, conditional proof, actual call-entry gates."""
import argparse,hashlib,json,pathlib,struct,subprocess,tempfile
p=argparse.ArgumentParser();p.add_argument('--compiler',type=pathlib.Path,required=True);p.add_argument('--report',type=pathlib.Path,required=True)
a=p.parse_args();cli=a.compiler.resolve();results=[]
def cmd(*args):return subprocess.run([str(x) for x in args],capture_output=True,timeout=20)
def rec(name,ok,detail=None):
 results.append(dict(test=name,passed=bool(ok),detail=detail));print('PASS' if ok else 'FAIL',name)
def setup(root,name,source):
 d=root/name;d.mkdir();f=d/'main.xeo';f.write_text(source);return d,f,d/'build/main'
def fn(name,params,ret,pre,post,body):
 return f'fn {name}({params})->{ret} '+(f'requires {pre} ' if pre is not None else '')+f'ensures {post}{{return {body}}}\n'
main='fn main(){}\n'
inc=fn('inc','a:UInt8','UInt8','a<255','UInt16(result)==UInt16(a)+1','a+1')
div=fn('divide','a:UInt8,b:UInt8','UInt8','b!=0','result<=a','a/b')
neg=fn('negate','a:Int8','Int8','a!=-128','Int16(result)== -Int16(a)','-a')
identity=fn('identity','a:Bool','Bool',None,'result==a','a')
with tempfile.TemporaryDirectory(prefix='xeo-requires-') as td:
 root=pathlib.Path(td)
 source='import std.io\n'+inc+div+neg+identity+'fn main(){io.println(inc(UInt8(254)))\nio.println(divide(UInt8(42),UInt8(2)))\nio.println(negate(Int8(-127)))}\n'
 d,f,e=setup(root,'good',source);b=cmd(cli,'build',f);rec('guarded-build',b.returncode==0 and e.is_file());data=e.read_bytes();v=json.loads((d/'build/main.verification.json').read_text());rows=v['proven_properties']
 expected={'inc':(256,255,1),'divide':(65536,65280,256),'negate':(256,255,1),'identity':(2,2,0)}
 rec('exact-admitted-excluded-counts',{r['function']:(r['valuations'],r['admitted'],r['excluded']) for r in rows}==expected and v['total_valuations']==66050 and v['total_admitted']==65792 and v['total_excluded']==258)
 rec('truthful-conditional-proof',v['precondition_failure_exit']==78 and all(r['admitted']+r['excluded']==r['valuations'] and r['evaluated_nodes']<=r['expression_nodes']*r['valuations'] for r in rows) and rows[-1]['requires_evaluated_nodes']==0)
 srcsha=hashlib.sha256(f.read_bytes()).hexdigest();canon=(f'xeo-finite-model-v2\nsource.sha256={srcsha}\nmodel=checked-typed-ir\n'+''.join(f"{r['function']}\t"+','.join(f"{p['name']}:{p['type']}" for p in r['parameters'])+f"\t{r['return_type']}\t{str(r['has_requires']).lower()}\t{r['valuations']}\t{r['admitted']}\t{r['excluded']}\t{r['requires_evaluated_nodes']}\t{r['expression_nodes']}\t{r['evaluated_nodes']}\n" for r in rows)).encode();sha=hashlib.sha256(canon).hexdigest()
 needle=b'XEO_FINITE_PROOF_V2\0'+canon+b'\0'+sha.encode()+b'\0';off=data.find(needle);phoff=struct.unpack_from('<Q',data,32)[0];n=struct.unpack_from('<H',data,56)[0];readonly=False
 for i in range(n):
  ty,flags,o,_,_,sz,_,_=struct.unpack_from('<IIQQQQQQ',data,phoff+56*i)
  if ty==1 and flags==4 and off>=o and off+len(needle)<=o+sz:readonly=True
 rec('read-only-conditional-evidence',readonly and v['source_sha256']==srcsha and v['proof_evidence_sha256']==sha and v['executable_sha256']==hashlib.sha256(data).hexdigest())
 rec('admitted-native-execution',cmd(e).returncode==0 and cmd(e).stdout==b'255\n21\n127\n')
 rec('reproducible-v2',cmd(cli,'build',f).returncode==0 and e.read_bytes()==data)
 for label,decl,body in [
 ('direct-overflow',inc,'let x=inc(UInt8(255))'),
 ('direct-divzero',div,'let x=divide(UInt8(0),UInt8(0))'),
 ('signed-neg-overflow',neg,'let x=negate(Int8(-128))'),
 ('relay',inc+'fn relay(x:UInt8)->UInt8{return inc(x)}\n','let x=relay(UInt8(255))'),
 ]:
  d,f,e=setup(root,label,decl+'fn main(){'+body+'}\n');v0=cmd(cli,'verify',f);b=cmd(cli,'build',f);run=cmd(e) if b.returncode==0 else None
  rec(label,v0.returncode==0 and run is not None and run.returncode==78 and not run.stdout)
 for label,decl,err in [
 ('precondition-trap-final-input',fn('f','a:UInt8','UInt8','a+1>0','true','a'),'VERIFY-002'),
 ('vacuous',fn('f','a:UInt8','UInt8','a>255','true','a'),'VERIFY-002'),
 ('vacuous-zero-param',fn('f','','Bool','false','true','true'),'VERIFY-002'),
 ('admit-overflow',fn('f','a:UInt8','UInt8','a<=255','true','a+1'),'VERIFY-002'),
 ('admit-false-post',fn('f','a:UInt8','UInt8','a>0','result==0','a'),'VERIFY-002'),
 ('post-trap-admitted',fn('f','a:UInt8','UInt8','a>0','a+1>0','a'),'VERIFY-002'),
 ('precondition-divzero-excluded',fn('f','a:UInt8','UInt8','1/a>0','true','a'),'VERIFY-002'),
 ('requires-result-out-of-scope',fn('f','a:UInt8','UInt8','result>0','true','a'),None),
 ('bare-requires','fn f(a:UInt8)->UInt8 requires a>0 {return a}\n','VERIFY-001'),
 ('reordered','fn f(a:UInt8)->UInt8 ensures true requires a>0{return a}\n',None),
 ('duplicate','fn f(a:UInt8)->UInt8 requires true requires true ensures true{return a}\n',None),
 ('unsupported-precondition-call',fn('f','a:UInt8','UInt8','true||helper()','true','a')+'fn helper()->Bool{return true}\n','VERIFY-001'),
 ]:
  _,f,e=setup(root,label,decl+main);r=cmd(cli,'verify',f);rec(label,r.returncode!=0 and (err is None or err.encode() in r.stderr) and not e.exists(),r.stderr.decode()[:160])
 # Excluded zero must still have total predicate and not evaluate body/post.
 d,f,e=setup(root,'short-circuit-admission',fn('f','a:UInt8','UInt8','a!=0&&1/a>0','result>0','1/a')+main)
 rec('short-circuit-and-excluded-body',cmd(cli,'build',f).returncode==0 and json.loads((d/'build/main.verification.json').read_text())['total_admitted']==1)
 d,f,e=setup(root,'ordinary-v1',identity+main);rec('v1-backward-compatible',cmd(cli,'build',f).returncode==0 and b'XEO_FINITE_PROOF_V1\0' in e.read_bytes() and b'XEO_FINITE_PROOF_V2\0' not in e.read_bytes())
 # All CLI paths must reject broadened predicate, without stale artifact.
 d,f,e=setup(root,'broadened',inc+main);rec('valid-before-broaden',cmd(cli,'build',f).returncode==0);before=e.read_bytes()
 f.write_text(inc.replace('a<255','true')+main)
 for label,argv in [('check',(cli,'check',f)),('verify',(cli,'verify',f)),('build',(cli,'build',f)),('run',(cli,'run',f)),('xeoc',(cli.with_name('xeoc'),f))]:
  r=cmd(*argv);rec('broadened-'+label,r.returncode==1 and b'VERIFY-002' in r.stderr and not r.stdout and e.read_bytes()==before)
summary=dict(total=len(results),passed=sum(x['passed'] for x in results),results=results);a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps(summary,indent=2));print(summary['passed'],'/',summary['total']);raise SystemExit(summary['passed']!=summary['total'])
