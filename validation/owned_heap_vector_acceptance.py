#!/usr/bin/env python3
"""Independent actual native CLI acceptance for bounded affine scalar vectors."""
import argparse,hashlib,json,pathlib,random,subprocess,tempfile
p=argparse.ArgumentParser();p.add_argument('--compiler',type=pathlib.Path,required=True);p.add_argument('--report',type=pathlib.Path,required=True);a=p.parse_args();cli=a.compiler.resolve();results=[]
def run(argv):
 r=subprocess.run([str(x) for x in argv],capture_output=True,timeout=30)
 return {'code':r.returncode,'out':r.stdout.decode(errors='replace'),'err':r.stderr.decode(errors='replace')}
def case(name,body,defs='',want='',status=0,negative=False,pages=1,imports='import std.io\nimport std.heap\n'):
 with tempfile.TemporaryDirectory(prefix='xeo-vector-') as td:
  d=pathlib.Path(td);f=d/'main.xeo';f.write_text(imports+defs+'\nfn main(){\n'+body+'\n}\n')
  m='[security]\ndefault="deny"\n[console]\nstdout=true\n'
  if pages is not None:m+=f'[memory.heap]\npages={pages}\n'
  (d/'xeo.toml').write_text(m);o=d/'native';b=run([cli,'build',f,'-o',o]);e=None;info=None
  if negative:ok=b['code']!=0 and not o.exists()
  else:
   if b['code']==0 and o.is_file() and o.read_bytes()[:4]==b'\x7fELF':
    e=run([o]);info=json.loads(o.with_suffix('.security.json').read_text())
   ok=e is not None and e['code']==status and e['out']==want
   if ok:
    raw=o.read_bytes();ok=(info['profile']=='console-owned-heap-vector-v1' and info['heap_vector_max_capacity']==61 and info['heap_vector_bounds_exit']==101 and info['heap_vector_reallocates'] is False and info['heap_pages_effective']==pages and info['heap_mapping_bytes']==pages*4096 and info['heap_mapping_executable'] is False and info['post_startup_syscalls']==['write(fd=1)','exit'] and info['executable_sha256']==hashlib.sha256(raw).hexdigest() and b'memory.heap.vector=bounded-scalar-v1' in raw)
  print('PASS' if ok else 'FAIL',name,flush=True)
  if not ok:print(b,e,'expected',status,want,'metadata',info,flush=True)
  results.append({'test':name,'passed':bool(ok),'build':b,'execution':e,'profile':info.get('profile') if info else None})
for tp,lo,hi in [('Int8',-128,127),('Int16',-32768,32767),('Int32',-2147483648,2147483647),('Int',-9223372036854775808,9223372036854775807),('UInt8',0,255),('UInt16',0,65535),('UInt32',0,4294967295),('UInt64',0,18446744073709551615)]:
 case('boundary-'+tp,f'var v:HeapVec<{tp}>=heap.vec(2) heap.push(v,{tp}({lo})) heap.push(v,{tp}({hi})) io.println(heap.at(v,UInt64(0))) io.println(heap.pop(v)) heap.set(v,UInt64(0),{tp}({hi})) io.println(heap.pop(v)) io.println(heap.len(v))',want=f'{lo}\n{hi}\n{hi}\n0\n')
case('Bool-vector','var v:HeapVec<Bool>=heap.vec(2) heap.push(v,false) heap.push(v,true) let a=heap.at(v,UInt64(0)) heap.set(v,UInt64(0),true) io.println(a) io.println(heap.pop(v)) io.println(heap.pop(v))',want='false\ntrue\ntrue\n')
case('nominal-vector','var a:HeapVec<AccountId>=heap.vec(2) heap.push(a,AccountId(77)) heap.push(a,AccountId(88)) io.println(unwrap(heap.pop(a))) heap.set(a,UInt64(0),AccountId(42)) io.println(unwrap(heap.at(a,UInt64(0))))','type AccountId=distinct UInt64',want='88\n42\n')
case('nominal-Bool-vector','var a:HeapVec<Flag>=heap.vec(1) heap.push(a,Flag(true)) io.println(unwrap(heap.pop(a)))','type Flag=distinct Bool',want='true\n')
case('capacity-and-length-empty','let a:HeapVec<UInt8>=heap.vec(61) io.println(heap.capacity(a)) io.println(heap.len(a))',want='61\n0\n')
case('max-capacity-61-and-reuse','var a:HeapVec<UInt64>=heap.vec(61) var n:UInt64=0 while n<61{heap.push(a,n) n+=1} io.println(heap.capacity(a)) io.println(heap.len(a)) io.println(heap.pop(a)) heap.push(a,UInt64(77)) io.println(heap.at(a,UInt64(60))) io.println(heap.len(a))',want='61\n61\n60\n77\n61\n')
case('capacity-full-push-fails-before-access','var a:HeapVec<UInt8>=heap.vec(1) heap.push(a,1) io.println(heap.len(a)) heap.push(a,2)',want='1\n',status=101)
case('empty-pop-bounds','var a:HeapVec<UInt8>=heap.vec(1) io.println(heap.len(a)) io.println(heap.pop(a))',want='0\n',status=101)
case('empty-at-bounds','let a:HeapVec<UInt8>=heap.vec(61) io.println(heap.capacity(a)) io.println(heap.at(a,UInt64(0)))',want='61\n',status=101)
case('max-index-bounds','var a:HeapVec<UInt8>=heap.vec(61) heap.push(a,4) io.println(heap.at(a,UInt64(18446744073709551615)))',status=101)
case('max-index-set-bounds','var a:HeapVec<UInt8>=heap.vec(61) heap.push(a,4) heap.set(a,UInt64(18446744073709551615),2)',status=101)
case('nested-pop-before-at-check','var a:HeapVec<UInt64>=heap.vec(2) heap.push(a,UInt64(7)) heap.push(a,UInt64(1)) io.println(heap.at(a,heap.pop(a)))',status=101)
case('nested-pop-and-push-at-full','var a:HeapVec<UInt64>=heap.vec(1) heap.push(a,UInt64(23)) heap.push(a,heap.pop(a)+UInt64(3)) io.println(heap.pop(a))',want='26\n')
case('nested-pop-index-and-value-order','var a:HeapVec<UInt64>=heap.vec(3) heap.push(a,UInt64(99)) heap.push(a,UInt64(40)) heap.push(a,UInt64(0)) heap.set(a,heap.pop(a),heap.pop(a)) io.println(heap.len(a)) io.println(heap.at(a,UInt64(0)))',want='1\n40\n')
case('rhs-evaluate-index-then-value-once','var a:HeapVec<UInt64>=heap.vec(1) heap.push(a,UInt64(0)) heap.set(a,index(),value()) io.println(heap.pop(a))','fn index()->UInt64{io.println("index") return 0} fn value()->UInt64{io.println("value") return 42}',want='index\nvalue\n42\n')
case('affine-move-and-reinit','var a:HeapVec<UInt64>=heap.vec(2) heap.push(a,UInt64(42)) var b=a io.println(heap.pop(b)) a=heap.vec(3) heap.push(a,UInt64(68)) io.println(heap.capacity(a)) io.println(heap.pop(a))',want='42\n3\n68\n')
case('one-block-mixed-owner-lifetime-1000','var n:UInt64=0 while n<1000{var a:HeapVec<UInt64>=heap.vec(1) heap.push(a,n) let b=heap.box(heap.pop(a)) let value=heap.unbox(b) n=value+1} io.println(n)',want='1000\n')
case('full-four-blocks-and-no-realloc','var a:HeapVec<UInt64>=heap.vec(1) var b:HeapVec<UInt64>=heap.vec(2) var c:HeapVec<UInt64>=heap.vec(3) var d:HeapVec<UInt64>=heap.vec(4) heap.push(a,UInt64(1)) heap.push(b,UInt64(2)) heap.push(c,UInt64(3)) heap.push(d,UInt64(4)) io.println(heap.pop(a)) io.println(heap.pop(b)) io.println(heap.pop(c)) io.println(heap.pop(d))',want='1\n2\n3\n4\n')
case('heap-mapping-exhaustion-distinct98','let a:HeapVec<UInt8>=heap.vec(1) let b:HeapVec<UInt8>=heap.vec(1) let c:HeapVec<UInt8>=heap.vec(1) let d:HeapVec<UInt8>=heap.vec(1) io.println(heap.capacity(d)) let e:HeapVec<UInt8>=heap.vec(1)',want='1\n',status=98)
for seed in range(8):
 rng=random.Random(7800+seed); caps=[1,3,8,61];hist=[[] for _ in caps];stm=[f'var v{i}:HeapVec<UInt64>=heap.vec({cap})' for i,cap in enumerate(caps)];exp=[]
 for step in range(100):
  i=rng.randrange(4);v=hist[i];k=rng.randrange(5);n=rng.randrange(1,100000)
  if k==0 and len(v)<caps[i]:stm.append(f'heap.push(v{i},UInt64({n}))');v.append(n)
  elif k==1 and v:stm.append(f'io.println(heap.pop(v{i}))');exp.append(str(v.pop())+'\n')
  elif k==2 and v:j=rng.randrange(len(v));stm.append(f'heap.set(v{i},UInt64({j}),UInt64({n}))');v[j]=n
  elif k==3 and v:j=rng.randrange(len(v));stm.append(f'io.println(heap.at(v{i},UInt64({j})))');exp.append(str(v[j])+'\n')
  else:stm.append(f'io.println(heap.len(v{i}))');exp.append(str(len(v))+'\n')
 for i,v in enumerate(hist):
  stm.append(f'io.println(heap.capacity(v{i}))');exp.append(str(caps[i])+'\n')
  for _ in range(len(v)):stm.append(f'io.println(heap.pop(v{i}))');exp.append(str(v.pop())+'\n')
 case('differential-vector-'+str(seed),'\n'.join(stm),want=''.join(exp))
for name,body,defs in [
 ('zero-capacity','let a:HeapVec<UInt8>=heap.vec(0)',''),
 ('capacity-too-large','let a:HeapVec<UInt8>=heap.vec(62)',''),
 ('noncanonical-capacity','let a:HeapVec<UInt8>=heap.vec(01)',''),
 ('variable-capacity','let n=4 let a:HeapVec<UInt8>=heap.vec(n)',''),
 ('expression-capacity','let a:HeapVec<UInt8>=heap.vec(2+2)',''),
 ('inferred-context-missing','let a=heap.vec(3)',''),
 ('String-payload','let a:HeapVec<String>=heap.vec(3)',''),
 ('owner-payload','let a:HeapVec<HeapBox<UInt8>>=heap.vec(3)',''),
 ('array-payload','let a:HeapVec<[UInt8;2]>=heap.vec(3)',''),
 ('wrong-width-push','var a:HeapVec<UInt8>=heap.vec(3) heap.push(a,UInt16(1))',''),
 ('wrong-nominal-push','var a:HeapVec<A>=heap.vec(3) heap.push(a,B(1))','type A=distinct UInt8 type B=distinct UInt8'),
 ('wrong-index-type','var a:HeapVec<UInt8>=heap.vec(3) heap.push(a,1) io.println(heap.at(a,UInt8(0)))',''),
 ('immutable-push','let a:HeapVec<UInt8>=heap.vec(1) heap.push(a,1)',''),
 ('immutable-set','let a:HeapVec<UInt8>=heap.vec(1) heap.set(a,UInt64(0),1)',''),
 ('immutable-pop','let a:HeapVec<UInt8>=heap.vec(1) io.println(heap.pop(a))',''),
 ('moved-read','let a:HeapVec<UInt8>=heap.vec(1) let b=a io.println(heap.len(a))',''),
 ('moved-mutation','var a:HeapVec<UInt8>=heap.vec(1) let b=a heap.push(a,1)',''),
 ('box-as-vector','let a=heap.box(UInt8(2)) io.println(heap.len(a))',''),
 ('vector-as-box','let a:HeapVec<UInt8>=heap.vec(1) io.println(heap.peek(a))',''),
 ('vector-unbox','let a:HeapVec<UInt8>=heap.vec(1) let b=heap.unbox(a)',''),
 ('vector-parameter','let a:HeapVec<UInt8>=heap.vec(1) take(a)','fn take(a:HeapVec<UInt8>){}'),
 ('vector-return','let a=make()','fn make()->HeapVec<UInt8>{let a:HeapVec<UInt8>=heap.vec(1) return a}'),
 ('vector-generic','let a:HeapVec<UInt8>=heap.vec(1) let b=take::<HeapVec<UInt8>>(a)','fn take<T>(a:T)->T{return a}'),
 ('vector-reference','let a:HeapVec<UInt8>=heap.vec(1) let b=&a',''),
 ('vector-aggregation','let a:HeapVec<UInt8>=heap.vec(1) let b=A(value:a)','struct A{value:HeapVec<UInt8>}'),
 ('vector-exception','let a:HeapVec<UInt8>=heap.vec(1) try{io.println(heap.len(a))}finally{}',''),
 ('push-not-return','f()','fn f(){var a:HeapVec<UInt8>=heap.vec(1) return heap.push(a,1)}'),
 ('set-not-return','f()','fn f(){var a:HeapVec<UInt8>=heap.vec(1) return heap.set(a,UInt64(0),1)}'),
 ]:case(name,body,defs,negative=True)
case('missing-explicit-heap-grant','let a:HeapVec<UInt8>=heap.vec(1)',pages=None,negative=True)
case('missing-heap-import','let a:HeapVec<UInt8>=heap.vec(1)',imports='import std.io\n',negative=True)
summary={'total':len(results),'passed':sum(x['passed'] for x in results),'results':results,'compiler_sha256':hashlib.sha256(cli.read_bytes()).hexdigest()};a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps(summary,indent=2)+'\n');print(f"{summary['passed']}/{summary['total']} bounded scalar vector checks passed");raise SystemExit(summary['total']!=summary['passed'])
