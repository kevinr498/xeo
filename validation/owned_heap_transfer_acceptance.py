#!/usr/bin/env python3
"""Independent native CLI acceptance of affine by-value owned heap transfer."""
import argparse,hashlib,json,pathlib,random,subprocess,tempfile
p=argparse.ArgumentParser()
p.add_argument('--compiler',type=pathlib.Path,required=True)
p.add_argument('--report',type=pathlib.Path,required=True)
a=p.parse_args(); cli=a.compiler.resolve(); results=[]
def run(argv):
 r=subprocess.run([str(x) for x in argv],capture_output=True,timeout=30)
 return {'code':r.returncode,'out':r.stdout.decode(errors='replace'),'err':r.stderr.decode(errors='replace')}
def case(name,body,defs='',want='',status=0,negative=False,pages=1,imports='import std.io\nimport std.heap\n',diag=None,meta=True):
 with tempfile.TemporaryDirectory(prefix='xeo-owner-transfer-') as td:
  d=pathlib.Path(td); f=d/'main.xeo'; f.write_text(imports+defs+'\nfn main(){\n'+body+'\n}\n')
  manifest='[security]\ndefault="deny"\n[console]\nstdout=true\n'
  if pages is not None:manifest+=f'[memory.heap]\npages={pages}\n'
  (d/'xeo.toml').write_text(manifest)
  out=d/'native'; b=run([cli,'build',f,'-o',out]); e=None; info=None
  if negative: ok=b['code']!=0 and not out.exists() and (diag is None or diag in b['err']+b['out'])
  else:
   if b['code']==0 and out.is_file() and out.read_bytes()[:4]==b'\x7fELF':
    e=run([out]); info=json.loads(out.with_suffix('.security.json').read_text())
   ok=e is not None and e['code']==status and e['out']==want
   if ok and meta:
    raw=out.read_bytes()
    ok=(info['profile']=='console-owned-heap-transfer-v1' and info['heap_affine_function_transfer'] is True and info['heap_pages_effective']==pages and info['heap_mapping_bytes']==pages*4096 and info['heap_mapping_executable'] is False and info['post_startup_syscalls']==['write(fd=1)','exit'] and info['executable_sha256']==hashlib.sha256(raw).hexdigest() and b'memory.heap.ownership=affine-by-value-functions-v1' in raw)
  print('PASS' if ok else 'FAIL',name,flush=True)
  if not ok: print(b,e,'expected',status,want, 'metadata',info,flush=True)
  results.append({'test':name,'passed':bool(ok),'build':b,'execution':e,'profile':info.get('profile') if info else None})
for tp,lo,hi in [('Int8',-128,127),('Int16',-32768,32767),('Int32',-2147483648,2147483647),('Int',-9223372036854775808,9223372036854775807),('UInt8',0,255),('UInt16',0,65535),('UInt32',0,4294967295),('UInt64',0,18446744073709551615)]:
 defs=f'fn make(n:{tp})->HeapBox<{tp}>{{return heap.box(n)}} fn pass(b:HeapBox<{tp}>)->HeapBox<{tp}>{{let other=heap.box(true) return b}} fn read(b:HeapBox<{tp}>)->{tp}{{return heap.unbox(b)}}'
 case('boundary-'+tp,f'let first=pass(make({tp}({lo}))) let second=pass(make({tp}({hi}))) io.println(read(first)) io.println(read(second))',defs,want=f'{lo}\n{hi}\n')
D='fn make(n:UInt64)->HeapBox<UInt64>{return heap.box(n)} fn pass(b:HeapBox<UInt64>)->HeapBox<UInt64>{return b} fn read(b:HeapBox<UInt64>)->UInt64{return heap.unbox(b)} fn discard(b:HeapBox<UInt64>){}'
case('Bool-transfer','let a=make(true) let b=make(false) io.println(read(a)) io.println(read(b))','fn make(n:Bool)->HeapBox<Bool>{return heap.box(n)} fn read(b:HeapBox<Bool>)->Bool{return heap.unbox(b)}',want='true\nfalse\n')
case('nominal-exact-transfer','io.println(unwrap(read(make(AccountId(1234)))))','type AccountId=distinct UInt64 fn make(n:AccountId)->HeapBox<AccountId>{return heap.box(n)} fn read(b:HeapBox<AccountId>)->AccountId{return heap.unbox(b)}',want='1234\n')
# Independent randomized oracle: repeated any of three live owning bindings,
# RHS-before-drop has fourth block available, nested consume then re-initialize.
for seed in range(8):
 rng=random.Random(7600+seed); vals=[10,20,30]; stm=[f'var b{i}=make(UInt64({v}))' for i,v in enumerate(vals)]; exp=[]
 for step in range(75):
  i=rng.randrange(3); val=rng.randrange(1,100000); op=rng.randrange(4)
  if op==0:stm.append(f'b{i}=pass(make(UInt64({val})))'); vals[i]=val
  elif op==1:stm.append(f'b{i}=pass(b{i})')
  elif op==2:
   stm.append(f'io.println(read(b{i})) b{i}=make(UInt64({val}))'); exp.append(str(vals[i])+'\n');vals[i]=val
  else:
   stm.append(f'discard(b{i}) b{i}=pass(make(UInt64({val})))'); vals[i]=val
 for i,v in enumerate(vals):stm.append(f'io.println(read(b{i}))');exp.append(str(v)+'\n')
 case(f'differential-affine-reuse-{seed}','\n'.join(stm),D,want=''.join(exp))
case('affine-swap-live-owners','var a=make(UInt64(19)) var b=make(UInt64(37)) let move=a a=pass(b) b=pass(move) io.println(read(a)) io.println(read(b))',D,want='37\n19\n')
case('unused-return-bind-and-parameter-1000','var n:UInt64=0 while n<1000 {discard(make(n)) let unused=pass(make(n)) n+=1} io.println(n)',D,want='1000\n')
case('returned-owner-protected-after-3-other-drops','let a=keeper(make(UInt64(8))) io.println(read(a)) let b=keeper(make(UInt64(9))) io.println(read(b))',D+' fn keeper(b:HeapBox<UInt64>)->HeapBox<UInt64>{let a=heap.box(UInt8(1)) let c=heap.box(true) let d=heap.box(UInt8(2)) return b}',want='8\n9\n')
case('all-six-register-positions','io.println(six(make(UInt64(1)),UInt64(2),make(UInt64(3)),UInt64(4),make(UInt64(5)),UInt64(6)))',D+' fn six(a:HeapBox<UInt64>,b:UInt64,c:HeapBox<UInt64>,d:UInt64,e:HeapBox<UInt64>,f:UInt64)->UInt64{return read(a)*100000+b*10000+read(c)*1000+d*100+read(e)*10+f}',want='123456\n')
case('aggregate-return-hidden-argument','let a=combine(UInt64(7),make(UInt64(9)),UInt64(11),make(UInt64(13)),UInt64(15)) io.println(a.x) io.println(a.y)',D+' struct Pair{x:UInt64 y:UInt64} fn combine(a:UInt64,b:HeapBox<UInt64>,c:UInt64,d:HeapBox<UInt64>,e:UInt64)->Pair{return Pair(x:a+read(b)+c,y:read(d)+e)}',want='27\n28\n')
case('returned-box-with-aggregate','let b=pass(make(Pair(x:UInt64(28),y:UInt64(15)))) let a=read(b) io.println(a.x+a.y)','struct Pair{x:UInt64 y:UInt64} fn make(v:Pair)->HeapBox<Pair>{return heap.box(v)} fn pass(b:HeapBox<Pair>)->HeapBox<Pair>{let extra=heap.box(true) return b} fn read(b:HeapBox<Pair>)->Pair{return heap.unbox(b)}',want='43\n')
case('branch-move-in-each-return','let a=choose(make(UInt64(23)),true) io.println(read(a)) let b=choose(make(UInt64(24)),false) io.println(read(b))',D+' fn choose(b:HeapBox<UInt64>,flag:Bool)->HeapBox<UInt64>{if flag{return pass(b)}else{return b}}',want='23\n24\n')
case('recursive-transfer-capacity','let a=recurse(make(UInt64(51)),UInt64(3)) io.println(read(a))',D+' fn recurse(b:HeapBox<UInt64>,depth:UInt64)->HeapBox<UInt64>{if depth==0{return b}else{let x=heap.box(depth) return recurse(b,depth-1)}}',want='51\n')
case('recursive-exhaustion','io.println("before") let a=recurse(make(UInt64(51)),UInt64(4))',D+' fn recurse(b:HeapBox<UInt64>,depth:UInt64)->HeapBox<UInt64>{if depth==0{return b}else{let x=heap.box(depth) return recurse(b,depth-1)}}',want='before\n',status=98)
case('full-RHS-before-release','var a=make(UInt64(1)) let b=make(UInt64(2)) let c=make(UInt64(3)) let d=make(UInt64(4)) a=make(UInt64(5))',D,status=98)
case('full-transfer-no-new-allocation','var a=make(UInt64(1)) let b=make(UInt64(2)) let c=make(UInt64(3)) let d=make(UInt64(4)) a=pass(a) io.println(read(a)) io.println(read(b)) io.println(read(c)) io.println(read(d))',D,want='1\n2\n3\n4\n')
for name,body,defs in [
 ('same-owner-twice','let a=make(UInt64(1)) discard(a) discard(a)',D),
 ('duplicate-in-single-call','let a=make(UInt64(1)) both(a,a)',D+' fn both(a:HeapBox<UInt64>,b:HeapBox<UInt64>){}'),
 ('duplicate-after-nested-move','let a=make(UInt64(1)) both(pass(a),a)',D+' fn both(a:HeapBox<UInt64>,b:HeapBox<UInt64>){}'),
 ('branch-conditional-consumed','let a=make(UInt64(1)) if true{discard(a)} discard(a)',D),
 ('loop-repeated-consume','let a=make(UInt64(1)) while true{discard(a)}',D),
 ('nominal-cross','discard(heap.box(B(4)))','type A=distinct UInt8 type B=distinct UInt8 fn discard(b:HeapBox<A>){}'),
 ('mismatched-width','discard(heap.box(UInt8(1)))',D),
 ('returned-value-ignored','make(UInt64(1))',D),
 ('owner-reference-escaped','let a=make(UInt64(1)) let r=&a',D),
 ('owning-parameter-reference','let a=heap.box(UInt64(1)) borrow(&a)','fn borrow(a:&HeapBox<UInt64>){}'),
 ('generic-owner-escape','let a=heap.box(UInt64(1)) let b=pass::<HeapBox<UInt64>>(a)','fn pass<T>(b:T)->T{return b}'),
 ('generic-producing-heap','let a=make::<UInt64>(UInt64(1))','fn make<T>(v:T)->HeapBox<T>{return heap.box(v)}'),
 ('owner-in-array','let a:[HeapBox<UInt64>;1]=[make(UInt64(1))]',D),
 ('owner-in-struct','let a=Bad(x:make(UInt64(1)))',D+' struct Bad{x:HeapBox<UInt64>}'),
 ('recoverable-exception-mixed','try{let a=make(UInt64(1))}finally{}',D),
 ('unallocated-owning-signature','','fn consume(b:HeapBox<UInt64>){}'),
 ('unallocated-owning-return','','fn pass(b:HeapBox<UInt64>)->HeapBox<UInt64>{return b}'),
 ('wrong-return-type','let a=heap.box(UInt64(1)) let b=bad(a)','fn bad(b:HeapBox<UInt64>)->UInt64{return b}'),
 ]:case(name,body,defs,negative=True)
case('missing-explicit-heap-grant','let a=make(UInt64(1))',D,pages=None,negative=True)
case('missing-heap-import','let a=make(UInt64(1))',D,imports='import std.io\n',negative=True)
summary={'total':len(results),'passed':sum(r['passed'] for r in results),'results':results,'compiler_sha256':hashlib.sha256(cli.read_bytes()).hexdigest()}
a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps(summary,indent=2)+'\n')
print(f"{summary['passed']}/{summary['total']} owned heap transfer native checks passed")
raise SystemExit(summary['passed']!=summary['total'])
