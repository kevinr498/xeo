#!/usr/bin/env python3
import argparse,hashlib,json,pathlib,random,subprocess,tempfile
p=argparse.ArgumentParser();p.add_argument('--compiler',type=pathlib.Path,required=True);p.add_argument('--report',type=pathlib.Path,required=True);a=p.parse_args();cli=a.compiler.resolve();results=[]
def run(cmd):
 r=subprocess.run([str(x) for x in cmd],capture_output=True,timeout=30)
 return {'code':r.returncode,'out':r.stdout.decode(errors='replace'),'err':r.stderr.decode(errors='replace')}
def case(name,body,want='',status=0,pages=1,negative=False,defs='',full=None,manifest=True,meta=None,diag=None):
 with tempfile.TemporaryDirectory(prefix='xeo-typed-gc-') as d:
  d=pathlib.Path(d);src=d/'main.xeo';src.write_text(full or 'import std.io\nimport std.gc\n'+defs+'\nfn main(){\n'+body+'\n}\n')
  if manifest:(d/'xeo.toml').write_text('[security]\ndefault="deny"\n[console]\nstdout=true\n[memory.gc]\npages='+str(pages)+'\n')
  out=d/'native';b=run([cli,'build',src,'-o',out]);e=None;info=None
  if negative:ok=b['code']!=0 and not out.exists() and (not diag or diag in b['err']+b['out'])
  else:
   if b['code']==0 and out.exists() and out.read_bytes()[:4]==b'\x7fELF':
    e=run([out]);info=json.loads(out.with_suffix('.security.json').read_text())
   ok=e is not None and e['code']==status and e['out']==want
   if ok and meta:
    expected_types,expected_roots=meta
    ok=info['profile']=='console-typed-managed-graph-v1' and [(q['name'],q['representation']) for q in info['gc_type_table']]==expected_types and info['gc_root_type_ids']==expected_roots+[0]*(64-len(expected_roots)) and info['gc_mapping_executable']==False and info['gc_mapping_bytes']==pages*4096
  results.append({'test':name,'passed':bool(ok),'build':b,'execution':e,'profile':info.get('profile') if info else None})
  print('PASS' if ok else 'FAIL',name,flush=True)
  if not ok:print(b,e,'expected',status,want,'metadata',info,flush=True)
for tp,lo,hi in [('Int8',-128,127),('Int16',-32768,32767),('Int32',-2147483648,2147483647),('Int',-9223372036854775808,9223372036854775807),('UInt8',0,255),('UInt16',0,65535),('UInt32',0,4294967295),('UInt64',0,18446744073709551615)]:
 case('native-boundaries-'+tp,f'let a:Gc<{tp}>=gc.node({tp}({lo}))\nlet b:Gc<{tp}>=gc.node({tp}({hi}))\ngc.setRight(a,b) gc.collect() let c:Gc<{tp}>=gc.right(a) io.println(gc.value(a)) io.println(gc.value(c))',str(lo)+'\n'+str(hi)+'\n',meta=([(tp,tp)],[1,1,1]))
case('native-Bool-exact-values','let a:Gc<Bool>=gc.node(false) let b:Gc<Bool>=gc.node(true) gc.setLeft(a,b) gc.collect() let c:Gc<Bool>=gc.left(a) io.println(gc.value(a)) io.println(gc.value(c))','false\ntrue\n',meta=([('Bool','Bool')],[1,1,1]))
case('Int64-canonical-type-alias','let a:Gc<Int64>=gc.node(Int64(-42)) let b:Gc<Int>=a gc.collect() io.println(gc.value(b))','-42\n',meta=([('Int','Int')],[1,1]))
case('two-same-representation-nominals-and-Bool','let a:Gc<Zed>=gc.node(Zed(244)) let b:Gc<Alpha>=gc.node(Alpha(199)) let c:Gc<Bool>=gc.node(true) gc.collect() io.println(unwrap(gc.value(a))) io.println(unwrap(gc.value(b))) io.println(gc.value(c))','244\n199\ntrue\n',defs='type Zed=distinct UInt8\ntype Alpha=distinct UInt8',meta=([('Alpha','UInt8'),('Bool','Bool'),('Zed','UInt8')],[3,1,2]))
case('nominal-Bool','let a:Gc<Verified>=gc.node(Verified(true)) gc.collect() io.println(unwrap(gc.value(a)))','true\n',defs='type Verified=distinct Bool',meta=([('Verified','Bool')],[1]))
case('nominal-only-homogeneous-edge','let a:Gc<RefA>=gc.node(RefA(103)) if true{let b:Gc<RefA>=gc.node(RefA(104)) gc.setLeft(a,b) gc.setRight(b,a)} let n:Gc<RefB>=gc.node(RefB(7)) gc.collect() let c:Gc<RefA>=gc.left(a) let d:Gc<RefA>=gc.right(c) io.println(unwrap(gc.value(c))) io.println(unwrap(gc.value(d))) io.println(unwrap(gc.value(n)))','104\n103\n7\n',defs='type RefA=distinct UInt16\ntype RefB=distinct UInt16',meta=([('RefA','UInt16'),('RefB','UInt16')],[1,1,2,1,1]))
# Mixed-type deterministic independent graph models; separate edges per dimension.
groups=[('A',lambda v:'A('+str(v%256)+')',lambda v:str(v%256),True),('B',lambda v:'B('+str(v%256)+')',lambda v:str(v%256),True),('Int8',lambda v:'Int8('+str((v%256)-128)+')',lambda v:str((v%256)-128),False),('Bool',lambda v:"true" if v%2 else "false",lambda v:"true" if v%2 else "false",False)]
for seed in range(8):
 rng=random.Random(7500+seed);nodes={};roots=list(range(8));statements=[];expected=[];nxt=8
 for i in range(8):
  tp,encode,fmt,nom=groups[i//2];nodes[i]=[i//2,seed*100+i,None,None];statements.append(f'var r{i}: Gc<{tp}>=gc.node({encode(seed*100+i)})')
 def reachable():
  seen=set();todo=list(roots)
  while todo:
   h=todo.pop()
   if h in seen:continue
   seen.add(h);todo.extend(x for x in nodes[h][2:] if x is not None)
  return seen
 for step in range(108):
  i=rng.randrange(8);j=(i//2*2)+rng.randrange(2);op=rng.randrange(7);h=roots[i];tp,encode,fmt,nom=groups[i//2]
  if op==0:
   value=seed*1000+step+10
   if len(nodes)>=64:
    keep=reachable();nodes={k:v for k,v in nodes.items() if k in keep};assert len(nodes)<64
   roots[i]=nxt;nodes[nxt]=[i//2,value,None,None];nxt+=1;statements.append(f'r{i}=gc.node({encode(value)})')
  elif op==1:roots[i]=roots[j];statements.append(f'r{i}=r{j}')
  elif op in (2,3):nodes[h][op]=roots[j];statements.append(f'gc.set{"Left" if op==2 else "Right"}(r{i},r{j})')
  elif op==4:
   side=rng.randrange(2,4);nodes[h][side]=None;statements.append(f'gc.clear{"Left" if side==2 else "Right"}(r{i})')
  elif op==5:
   side=rng.randrange(2,4);child=nodes[h][side]
   if child is not None:roots[j]=child;statements.append(f'r{j}=gc.{"left" if side==2 else "right"}(r{i})')
   else:statements.append(f'io.println(gc.has{"Left" if side==2 else "Right"}(r{i}))');expected.append('false\n')
  else:
   keep=reachable();nodes={k:v for k,v in nodes.items() if k in keep};statements.append('gc.collect()')
  if step%9==0:
   v=f'gc.value(r{i})';v=f'unwrap({v})' if nom else v;statements.append(f'io.println({v})');expected.append(fmt(nodes[roots[i]][1])+'\n')
 statements.append('gc.collect()')
 for i in range(8):
  tp,encode,fmt,nom=groups[i//2];v=f'gc.value(r{i})';v=f'unwrap({v})' if nom else v;statements.append(f'io.println({v})');expected.append(fmt(nodes[roots[i]][1])+'\n')
 case(f'differential-mixed-type-{seed}','\n'.join(statements),''.join(expected),defs='type A=distinct UInt8\ntype B=distinct UInt8')
case('mixed-type-cyclic-pressure','var i:UInt64=0 while i<1000{let a:Gc<UInt8>=gc.node(UInt8(1)) let b:Gc<UInt8>=gc.node(UInt8(2)) gc.setLeft(a,b) gc.setRight(b,a) let c:Gc<Bool>=gc.node(true) let d:Gc<Bool>=gc.node(false) gc.setLeft(c,d) gc.setRight(d,c) i+=1} gc.collect() let end:Gc<UInt64>=gc.node(i) io.println(gc.value(end))','1000\n')
case('typed-all-live-pressure-trap','var a:Gc<UInt64>=gc.node(UInt64(0)) var i:UInt64=1 while i<65{let b:Gc<UInt64>=gc.node(i) gc.setLeft(b,a) a=b i+=1}',status=100)
case('typed-absent-child-trap','let a:Gc<Bool>=gc.node(true) io.println("before") let b:Gc<Bool>=gc.left(a)',want='before\n',status=99)
case('legacy-profile-preserved','let a=gc.node(UInt64(7)) gc.collect() io.println(gc.value(a))','7\n')
D='type Alpha=distinct UInt8\ntype Beta=distinct UInt8'
for label,body,defs in [
 ('cross-tag-edge','let a:Gc<Alpha>=gc.node(Alpha(2)) let b:Gc<Beta>=gc.node(Beta(3)) gc.setLeft(a,b)',D),
 ('cross-tag-alias','let a:Gc<Alpha>=gc.node(Alpha(2)) let b:Gc<Beta>=a',D),
 ('cross-tag-child','let a:Gc<Alpha>=gc.node(Alpha(2)) let b:Gc<Beta>=gc.left(a)',D),
 ('cross-tag-rebind','var a:Gc<Alpha>=gc.node(Alpha(2)) let b:Gc<Beta>=gc.node(Beta(3)) a=b',D),
 ('cross-tag-create','let a:Gc<Alpha>=gc.node(Beta(2))',D),
 ('primitive-nominal-cross','let a:Gc<Alpha>=gc.node(Alpha(2)) let b:Gc<UInt8>=gc.node(UInt8(3)) gc.setRight(a,b)',D),
 ('primitive-width-mismatch','let a:Gc<UInt16>=gc.node(UInt8(3))',''),
 ('Bool-not-integer','let a:Gc<Bool>=gc.node(UInt8(1))',''),
 ('signed-not-unsigned','let a:Gc<Int8>=gc.node(UInt8(3))',''),
 ('UInt8-overflow','let a:Gc<UInt8>=gc.node(UInt8(256))',''),
 ('signed-underflow','let a:Gc<Int8>=gc.node(Int8(-129))',''),
 ('legacy-mixed-typed','let a:Gc<Bool>=gc.node(true) let b=gc.node(UInt64(2))',''),
 ('typed-mixed-legacy','let a=gc.node(UInt64(2)) let b:Gc<Bool>=gc.node(true)',''),
 ('alias-without-annotation','let a:Gc<Bool>=gc.node(true) let b=a',''),
 ('GcString-unsupported','let a:Gc<String>=gc.node("abc")',''),
 ('GcOptional-unsupported','let a:Gc<Optional<UInt8>>=gc.node(UInt8(1))',''),
 ('GcOwner-unsupported','let a:Gc<Owned<UInt8>>=gc.node(own(UInt8(1)))',''),
 ('managed-escape','let a:Gc<Bool>=gc.node(true) return a',''),
 ('managed-borrow','let a:Gc<Bool>=gc.node(true) let b=&a',''),
 ('handle-as-scalar','let a:Gc<Bool>=gc.node(true) let b:Bool=a',''),
 ('nominal-implicit-conversion','let a:Gc<Alpha>=gc.node(UInt8(2))',D),
 ('root-type-value-mismatch','let a:Gc<Alpha>=gc.node(Alpha(2)) let b:Beta=gc.value(a)',D),
 ('private-function-label','$gc_value_1(UInt64(0))','')]:
 case(label,body,negative=True,defs=defs)
case('typed-manifest-missing','let a:Gc<UInt8>=gc.node(UInt8(7))',manifest=False,negative=True)
summ={'total':len(results),'passed':sum(q['passed'] for q in results),'compiler_sha256':hashlib.sha256(cli.read_bytes()).hexdigest(),'results':results};a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps(summ,indent=2)+'\n');print(json.dumps({k:v for k,v in summ.items() if k!='results'}));raise SystemExit(summ['total']!=summ['passed'])
