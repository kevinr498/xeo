#!/usr/bin/env python3
import argparse,hashlib,json,pathlib,random,subprocess,tempfile
p=argparse.ArgumentParser();p.add_argument('--compiler',type=pathlib.Path,required=True);p.add_argument('--report',type=pathlib.Path,required=True);a=p.parse_args();cli=a.compiler.resolve();results=[]
def run(cmd):
 r=subprocess.run([str(x) for x in cmd],capture_output=True,timeout=30)
 return {'code':r.returncode,'out':r.stdout.decode(errors='replace'),'err':r.stderr.decode(errors='replace')}
def case(name,body,want='',status=0,pages=1,negative=False,full=None,manifest=True,diag=None):
 with tempfile.TemporaryDirectory(prefix='xeo-managed-') as d:
  d=pathlib.Path(d);src=d/'main.xeo';src.write_text(full or 'import std.io\nimport std.gc\nfn main(){\n'+body+'\n}\n')
  if manifest:(d/'xeo.toml').write_text('[security]\ndefault="deny"\n[console]\nstdout=true\n[memory.gc]\npages='+str(pages)+'\n')
  out=d/'native'; b=run([cli,'build',src,'-o',out]);e=None
  if negative:ok=b['code']!=0 and not out.exists() and (not diag or diag in b['err']+b['out'])
  else:
   if b['code']==0 and out.exists() and out.read_bytes()[:4]==b'\x7fELF': e=run([out])
   ok=e is not None and e['code']==status and e['out']==want
  results.append({'test':name,'passed':bool(ok),'build':b,'execution':e})
  print('PASS' if ok else 'FAIL',name,flush=True)
  if not ok:print(b,e,'expected',status,want,flush=True)
case('both edges retain branching descendants','let a=gc.node(UInt64(100))\nif true{let b=gc.node(UInt64(200)) let c=gc.node(UInt64(300)) gc.setLeft(a,b) gc.setRight(a,c) gc.setRight(b,c) gc.setLeft(c,a)}\ngc.collect()\nlet l=gc.left(a) let r=gc.right(a) let x=gc.right(l) let y=gc.left(r)\nio.println(gc.value(l)) io.println(gc.value(x)) io.println(gc.value(y))','200\n300\n100\n')
case('unreachable cycles and self cycles pressure','var i:UInt64=0 while i<500{let a=gc.node(i) let b=gc.node(i) let c=gc.node(i) gc.setLeft(a,a) gc.setRight(a,b) gc.setLeft(b,c) gc.setRight(c,a) i+=1} gc.collect() let last=gc.node(i) io.println(gc.value(last))','500\n')
case('nested scope branch lexical roots','var i:UInt64=0 var root=gc.node(UInt64(7)) while i<500{if i<250{let left=gc.node(i) gc.setLeft(root,left)}else{let right=gc.node(i) gc.setRight(root,right)} gc.collect() i+=1} let l=gc.left(root) let r=gc.right(root) io.println(gc.value(l)) io.println(gc.value(r))','249\n499\n')
case('alias rebinding and clear edge survival','var x=gc.node(UInt64(4)) let anchor=x if true{let y=gc.node(UInt64(5)) gc.setLeft(x,y)} gc.collect() let child=gc.left(anchor) gc.clearLeft(anchor) x=gc.node(UInt64(6)) gc.collect() io.println(gc.hasLeft(anchor)) io.println(gc.value(child)) io.println(gc.value(x))','false\n5\n6\n')
case('right absent trap','let a=gc.node(UInt64(1)) io.println("before") let b=gc.right(a) io.println("unreachable")','before\n',99)
case('pressure conservative rebind all reachable chain','var x=gc.node(UInt64(0)) var i:UInt64=1 while i<64{let y=gc.node(i) gc.setLeft(y,x) x=y i+=1} io.println(gc.value(x)) x=gc.node(UInt64(999)) io.println("unreachable")','63\n',100)
case('max 16 page chain exact 1024','var a=gc.node(UInt64(0)) var i:UInt64=1 while i<1024{let b=gc.node(i) gc.setRight(b,a) a=b i+=1} gc.collect() let child=gc.right(a) io.println(gc.value(a)) io.println(gc.value(child))','1023\n1022\n',pages=16)
case('max 16 page pressure failure','var a=gc.node(UInt64(0)) var i:UInt64=1 while i<1025{let b=gc.node(i) gc.setLeft(b,a) a=b i+=1}',status=100,pages=16)
case('max lexical roots exact',' '.join(f'let g{i}=gc.node(UInt64({i}))' for i in range(64))+' gc.collect() io.println(gc.value(g0)) io.println(gc.value(g63))','0\n63\n')
case('max lexical roots one too many',' '.join(f'let g{i}=gc.node(UInt64({i}))' for i in range(65)),negative=True,diag='GC-001')
case('unused std.gc allowed with no map','io.println(UInt64(42))','42\n')
# Independent differential graph semantics: deterministic random alias/copy,
# edge mutation, deref and collection under pressure across six rooted locals.
for seed in range(8):
 rng=random.Random(7400+seed);nodes={};roots=list(range(6));statements=[];expected=[];nxt=6
 for i in range(6):nodes[i]=[seed*100+i,None,None];statements.append(f'var r{i}=gc.node(UInt64({seed*100+i}))')
 def reachable():
  seen=set();todo=list(roots)
  while todo:
   h=todo.pop()
   if h in seen:continue
   seen.add(h);todo.extend(x for x in nodes[h][1:] if x is not None)
  return seen
 for step in range(85):
  i=rng.randrange(6);j=rng.randrange(6);op=rng.randrange(7);h=roots[i]
  if op==0:
   value=seed*10000+step+100
   # Preserve old destination while collection occurs; choose safe test cases.
   if len(nodes)>=64:
    keep=reachable();nodes={k:v for k,v in nodes.items() if k in keep}
    assert len(nodes)<64
   roots[i]=nxt;nodes[nxt]=[value,None,None];nxt+=1;statements.append(f'r{i}=gc.node(UInt64({value}))')
  elif op==1:roots[i]=roots[j];statements.append(f'r{i}=r{j}')
  elif op in (2,3):
   side=op-1;nodes[h][side]=roots[j];statements.append(f'gc.set{"Left" if side==1 else "Right"}(r{i},r{j})')
  elif op==4:
   side=rng.randrange(1,3);nodes[h][side]=None;statements.append(f'gc.clear{"Left" if side==1 else "Right"}(r{i})')
  elif op==5:
   side=rng.randrange(1,3);child=nodes[h][side]
   if child is not None:
    roots[j]=child;statements.append(f'r{j}=gc.{"left" if side==1 else "right"}(r{i})')
   else:
    statements.append(f'io.println(gc.has{"Left" if side==1 else "Right"}(r{i}))');expected.append('false\n')
  else:
   keep=reachable();nodes={k:v for k,v in nodes.items() if k in keep};statements.append('gc.collect()')
  if step%7==0:
   statements.append(f'io.println(gc.value(r{i}))');expected.append(str(nodes[roots[i]][0])+'\n')
 statements.append('gc.collect()')
 for i in range(6):
  statements.append(f'io.println(gc.value(r{i}))');expected.append(str(nodes[roots[i]][0])+'\n')
 case(f'differential-graph-{seed}','\n'.join(statements),''.join(expected))
for label,body in [
 ('unapproved-authority','gc.collect()'),('handle-to-scalar','let a=gc.node(UInt64(1)) let v:UInt64=a'),('handle-print','let a=gc.node(UInt64(1)) io.println(a)'),('handle-compare','let a=gc.node(UInt64(1)) let b=a io.println(a==b)'),('handle-reborrow','let a=gc.node(UInt64(1)) let ref=&a'),('handle-cross-scope','if true{let a=gc.node(UInt64(1))} gc.value(a)'),('ordinary-own-forbidden','let a=gc.node(UInt64(2)) let b=own(1)'),('arena-forbidden','let a=allocate(1)'),('node-literal-bool','let a=gc.node(true)'),('node-literal-signed','let a=gc.node(Int64(42))'),('handle-nested-allocation','let a=gc.node(UInt64(1)) gc.setLeft(a,gc.node(UInt64(2)))'),('handle-return','let a=gc.node(UInt64(1)) return a'),('handle-string','let a=gc.node("a")'),('immutable-rebind','let a=gc.node(UInt64(1)) a=gc.node(UInt64(2))'),('root-shadow','let a=gc.node(UInt64(1)) if true{let a=gc.node(UInt64(2))}'),('missing-import','gc.collect()'),('private-runtime-spelling','$gc_create(UInt64(0),UInt64(42))'),('heap-mixed','let a=heap.box(UInt64(1))'),('try-forbidden','try{}finally{}')]:
 if label=='unapproved-authority':case(label,body,negative=True,manifest=False)
 elif label=='missing-import':case(label,body,negative=True,full='fn main(){gc.collect()}')
 else:case(label,body,negative=True)
summary={'total':len(results),'passed':sum(x['passed'] for x in results),'compiler_sha256':hashlib.sha256(cli.read_bytes()).hexdigest(),'results':results};a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps(summary,indent=2)+'\n');print(json.dumps({k:v for k,v in summary.items() if k!='results'}));raise SystemExit(summary['passed']!=summary['total'])
