#!/usr/bin/env python3
"""Independent native CLI oracle for bounded, nonconsuming whole heap payload access."""
import argparse,hashlib,json,pathlib,random,subprocess,tempfile
p=argparse.ArgumentParser();p.add_argument('--compiler',type=pathlib.Path,required=True);p.add_argument('--report',type=pathlib.Path,required=True);a=p.parse_args();cli=a.compiler.resolve();results=[]
def run(argv):
 r=subprocess.run([str(x) for x in argv],capture_output=True,timeout=30)
 return {'code':r.returncode,'out':r.stdout.decode(errors='replace'),'err':r.stderr.decode(errors='replace')}
def case(name,body,defs='',want='',status=0,negative=False,pages=1,imports='import std.io\nimport std.heap\n',transfer=False,diag=None):
 with tempfile.TemporaryDirectory(prefix='xeo-heap-access-') as td:
  d=pathlib.Path(td);f=d/'main.xeo';f.write_text(imports+defs+'\nfn main(){\n'+body+'\n}\n')
  m='[security]\ndefault="deny"\n[console]\nstdout=true\n'
  if pages is not None:m+=f'[memory.heap]\npages={pages}\n'
  (d/'xeo.toml').write_text(m);o=d/'native';b=run([cli,'build',f,'-o',o]);e=None;info=None
  if negative:ok=b['code']!=0 and not o.exists() and (diag is None or diag in b['err']+b['out'])
  else:
   if b['code']==0 and o.is_file() and o.read_bytes()[:4]==b'\x7fELF':
    e=run([o]);info=json.loads(o.with_suffix('.security.json').read_text())
   ok=e is not None and e['code']==status and e['out']==want
   if ok:
    raw=o.read_bytes();ok=(info['profile']=='console-owned-heap-access-v1' and info['heap_copy_peek_whole_replace'] is True and bool(info.get('heap_affine_function_transfer',False))==transfer and info['heap_pages_effective']==pages and info['heap_mapping_bytes']==pages*4096 and info['heap_mapping_executable'] is False and info['post_startup_syscalls']==['write(fd=1)','exit'] and info['executable_sha256']==hashlib.sha256(raw).hexdigest() and b'memory.heap.access=copy-peek-whole-replace-v1' in raw)
  print('PASS' if ok else 'FAIL',name,flush=True)
  if not ok: print(b,e,'expected',status,want,'metadata',info,flush=True)
  results.append({'test':name,'passed':bool(ok),'build':b,'execution':e,'profile':info.get('profile') if info else None})
for tp,lo,hi in [('Int8',-128,127),('Int16',-32768,32767),('Int32',-2147483648,2147483647),('Int',-9223372036854775808,9223372036854775807),('UInt8',0,255),('UInt16',0,65535),('UInt32',0,4294967295),('UInt64',0,18446744073709551615)]:
 case('boundary-'+tp,f'var h=heap.box({tp}({lo})) let before=heap.peek(h) heap.replace(h,{tp}({hi})) io.println(before) io.println(heap.peek(h)) io.println(heap.unbox(h))',want=f'{lo}\n{hi}\n{hi}\n')
case('Bool-copy','var h=heap.box(false) let before=heap.peek(h) heap.replace(h,true) io.println(before) io.println(heap.peek(h)) io.println(heap.unbox(h))',want='false\ntrue\ntrue\n')
case('nominal-copy','var h=heap.box(Key(42)) let before=heap.peek(h) heap.replace(h,Key(68)) io.println(unwrap(before)) io.println(unwrap(heap.peek(h))) io.println(unwrap(heap.unbox(h)))','type Key=distinct UInt64',want='42\n68\n68\n')
case('immutable-parameter-peek','let a=heap.box(UInt64(24)) io.println(read(a))','fn read(b:HeapBox<UInt64>)->UInt64{return heap.peek(b)}',want='24\n',transfer=True)
case('moved-parameter-mutable-local','let a=heap.box(UInt64(11)) let b=change(a) io.println(heap.peek(b)) io.println(heap.unbox(b))','fn change(p:HeapBox<UInt64>)->HeapBox<UInt64>{var b=p heap.replace(b,heap.peek(b)+UInt64(5)) return b}',want='16\n16\n',transfer=True)
case('snapshot-and-full-fixed-width-array','var a=heap.box(make(UInt64(1))) let saved=heap.peek(a) heap.replace(a,make(UInt64(9))) let after=heap.peek(a) let final=heap.unbox(a) io.println(saved[UInt64(15)].d) io.println(after[UInt64(15)].d) io.println(final[UInt64(0)].a)','struct Quad{a:UInt64 b:UInt64 c:UInt64 d:UInt64} fn make(n:UInt64)->[Quad;16]{return ['+','.join(f'Quad(a:n+UInt64({i}),b:n+UInt64({i+1}),c:n+UInt64({i+2}),d:n+UInt64({i+3}))' for i in range(16))+']}',want='19\n27\n9\n')
case('array-contextual-replace','let initial:[UInt64;3]=[1,2,3] var h=heap.box(initial) let saved=heap.peek(h) heap.replace(h,[4,5,6]) io.println(saved[UInt64(2)]) io.println(heap.peek(h)[UInt64(2)]) io.println(heap.unbox(h)[UInt64(0)])',want='3\n6\n4\n')
case('self-peek-rhs','var h=heap.box(UInt64(10)) heap.replace(h,heap.peek(h)+heap.peek(h)+UInt64(1)) io.println(heap.peek(h))',want='21\n')
case('rhs-consumes-other-owner','var a=heap.box(UInt64(10)) let b=heap.box(UInt64(20)) heap.replace(a,heap.peek(a)+heap.unbox(b)) io.println(heap.peek(a))',want='30\n')
case('rhs-evaluated-exactly-once','var a=heap.box(UInt64(4)) heap.replace(a,next(heap.peek(a))) io.println(heap.peek(a))','fn next(v:UInt64)->UInt64{io.println("rhs") return v+1}',want='rhs\n5\n')
case('full-capacity-1000-replacements','var a=heap.box(UInt64(1)) var b=heap.box(UInt64(2)) var c=heap.box(UInt64(3)) var d=heap.box(UInt64(4)) var n:UInt64=0 while n<1000{heap.replace(a,heap.peek(a)+UInt64(1)) heap.replace(b,heap.peek(b)+UInt64(2)) heap.replace(c,heap.peek(c)+UInt64(3)) heap.replace(d,heap.peek(d)+UInt64(4)) n+=1} io.println(heap.peek(a)) io.println(heap.peek(b)) io.println(heap.peek(c)) io.println(heap.peek(d))',want='1001\n2002\n3003\n4004\n')
case('secondary-heap-copy-survives-owner-drop','var h=heap.box(UInt64(77)) let copy=heap.peek(h) let consumed=heap.unbox(h) let fresh=heap.box(UInt64(9)) io.println(copy) io.println(consumed) io.println(heap.unbox(fresh))',want='77\n77\n9\n')
case('peek-leaves-owner-live-exact-capacity','let a=heap.box(UInt64(1)) let b=heap.box(UInt64(2)) let c=heap.box(UInt64(3)) let d=heap.box(UInt64(4)) io.println(heap.peek(a)) let extra=heap.box(UInt64(5))',want='1\n',status=98)
for seed in range(8):
 rng=random.Random(7700+seed); vals=[10,20,30,40];stm=[f'var b{i}=heap.box(UInt64({v}))' for i,v in enumerate(vals)];exp=[];snapshots=[]
 for step in range(90):
  i,j=rng.randrange(4),rng.randrange(4);v=rng.randrange(1,10000);op=rng.randrange(4)
  if op==0:stm.append(f'heap.replace(b{i},UInt64({v}))');vals[i]=v
  elif op==1:stm.append(f'heap.replace(b{i},heap.peek(b{j})+UInt64({v}))');vals[i]=vals[j]+v
  elif op==2:stm.append(f'let s{step}=heap.peek(b{i})');snapshots.append((step,vals[i]))
  else:stm.append(f'io.println(heap.peek(b{i}))');exp.append(str(vals[i])+'\n')
 for step,v in snapshots:stm.append(f'io.println(s{step})');exp.append(str(v)+'\n')
 for i,v in enumerate(vals):stm.append(f'io.println(heap.unbox(b{i}))');exp.append(str(v)+'\n')
 case('differential-copy-replace-'+str(seed),'\n'.join(stm),want=''.join(exp))
for name,body,defs in [
 ('peek-after-move','let a=heap.box(UInt64(1)) let b=a io.println(heap.peek(a))',''),
 ('peek-after-unbox','let a=heap.box(UInt64(1)) let b=heap.unbox(a) io.println(heap.peek(a))',''),
 ('replace-after-move','var a=heap.box(UInt64(1)) let b=a heap.replace(a,UInt64(2))',''),
 ('replace-immutable','let a=heap.box(UInt64(1)) heap.replace(a,UInt64(2))',''),
 ('replace-immutable-param','let a=heap.box(UInt64(1)) change(a)','fn change(b:HeapBox<UInt64>){heap.replace(b,UInt64(2))}'),
 ('replace-moves-target-itself','var a=heap.box(UInt64(1)) heap.replace(a,heap.unbox(a))',''),
 ('replace-nested-consume-target','var a=heap.box(UInt64(1)) heap.replace(a,take(a))','fn take(b:HeapBox<UInt64>)->UInt64{return heap.unbox(b)}'),
 ('replace-conditionally-moves-target','var a=heap.box(true) heap.replace(a,true || heap.unbox(a))',''),
 ('replace-wrong-primitive-width','var a=heap.box(UInt64(1)) heap.replace(a,UInt8(2))',''),
 ('replace-wrong-nominal','var a=heap.box(A(1)) heap.replace(a,B(2))','type A=distinct UInt8 type B=distinct UInt8'),
 ('replace-wrong-array-size','let v:[UInt64;2]=[1,2] var a=heap.box(v) heap.replace(a,[1,2,3])',''),
 ('replace-wrong-array-type','let v:[UInt64;2]=[1,2] var a=heap.box(v) heap.replace(a,[UInt8(1),UInt8(2)])',''),
 ('peek-temp-owner','io.println(heap.peek(heap.box(UInt64(1))))',''),
 ('replace-temp-owner','heap.replace(heap.box(UInt64(1)),UInt64(2))',''),
 ('peek-non-owner','let a=UInt64(1) io.println(heap.peek(a))',''),
 ('replace-non-owner','var a=UInt64(1) heap.replace(a,UInt64(2))',''),
 ('peek-reference','let a=heap.box(UInt64(1)) let r=&a io.println(heap.peek(r))',''),
 ('peek-exception-mode','let a=heap.box(UInt64(1)) try{io.println(heap.peek(a))}finally{}',''),
 ('replace-exception-mode','var a=heap.box(UInt64(1)) try{heap.replace(a,UInt64(2))}finally{}',''),
 ('generic-owner-access','let a=heap.box(UInt64(1)) io.println(read::<UInt64>(a))','fn read<T>(a:HeapBox<T>)->T{return heap.peek(a)}'),
 ]:case(name,body,defs,negative=True)
case('replace-not-return-expression','let a=heap.box(UInt64(1)) change(a)','fn change(b:HeapBox<UInt64>){var a=b return heap.replace(a,UInt64(2))}',negative=True)
case('missing-explicit-heap-grant','var a=heap.box(UInt64(1)) heap.replace(a,UInt64(2))',pages=None,negative=True)
case('missing-heap-import','let a=heap.box(UInt64(1)) io.println(heap.peek(a))',imports='import std.io\n',negative=True)
summary={'total':len(results),'passed':sum(x['passed'] for x in results),'results':results,'compiler_sha256':hashlib.sha256(cli.read_bytes()).hexdigest()};a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps(summary,indent=2)+'\n');print(f"{summary['passed']}/{summary['total']} owned heap copy/access checks passed");raise SystemExit(summary['total']!=summary['passed'])
