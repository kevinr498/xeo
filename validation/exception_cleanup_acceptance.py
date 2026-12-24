#!/usr/bin/env python3
"""Independent native resource unwind tests and static combination rejections."""
import argparse,json,pathlib,subprocess,tempfile,hashlib
p=argparse.ArgumentParser();p.add_argument('--compiler',type=pathlib.Path,required=True);p.add_argument('--report',type=pathlib.Path,required=True);a=p.parse_args();cli=a.compiler.resolve();results=[]
def run(cmd):
 r=subprocess.run([str(x) for x in cmd],capture_output=True,timeout=15);return r.returncode,r.stdout.decode(errors='replace'),r.stderr.decode(errors='replace')
def case(root,name,body,defs='',want=None,status=None,repro=False):
 d=root/name;d.mkdir();f=d/'t.xeo';f.write_text('import std.io\n'+defs+'\nfn main(){\n'+body+'\n}\n');e=d/'build/t';b=run([cli,'build',f]);ex=run([e]) if b[0]==0 and e.is_file() else None
 if status is not None:ok=ex is not None and ex[0]==status and ex[1]==(want or '')
 elif want is None:ok=b[0]!=0 and not e.exists()
 else:ok=ex is not None and ex[0]==0 and ex[1]==want
 if repro and ok:
  before=hashlib.sha256(e.read_bytes()).hexdigest();e.unlink();b2=run([cli,'build',f]);ok=b2[0]==0 and hashlib.sha256(e.read_bytes()).hexdigest()==before
 results.append({'test':name,'passed':bool(ok),'build':b,'execution':ex});print('PASS' if ok else 'FAIL',name)
E='type Failure=distinct Int';F=E+'\nfn fail() throws Failure{let t=allocate(123) throw Failure(9)}'
with tempfile.TemporaryDirectory() as td:
 root=pathlib.Path(td)
 case(root,'caught-local-reuse','var i=0\nwhile i<1000{try{let n=allocate(i) throw Failure(1)}catch Failure{} i+=1}\nio.println(i)',E,'1000\n',repro=True)
 case(root,'propagated-function-local','var i=0\nwhile i<1000{try{fail()}catch Failure{} i+=1}\nio.println(i)',F,'1000\n')
 case(root,'ordinary-throwing-success','try{io.println(ok())}catch Failure{io.println("wrong")}',E+' fn ok()->Int throws Failure{let t=allocate(1) return 42}','42\n')
 case(root,'unit-throwing-success','try{ok() io.println("ok")}catch Failure{io.println("wrong")}',E+' fn ok() throws Failure{let t=allocate(1)}','ok\n')
 case(root,'success-finalizer-owner','try{io.println(ok())}catch Failure{io.println("wrong")}',E+' fn ok()->Int throws Failure{let outer=allocate(1) try{return 7}finally{let t=allocate(2)}}','7\n')
 case(root,'retained-owner','let a=allocate("held")\ntry{let b=allocate(1) fail()}catch Failure{}\nio.println(extract(a))',F,'held\n')
 case(root,'retained-maybe-moved','var a=allocate(1)\nif false{drop(a)}\ntry{fail()}catch Failure{}\na=allocate(2)\nio.println(extract(a))',F,'2\n')
 case(root,'handler-also-cleans','var i=0\nwhile i<1000{try{fail()}catch Failure{let c=allocate(i)} i+=1}\nio.println(i)',F,'1000\n')
 case(root,'nested-finally-reuse','var i=0\nwhile i<1000{try{try{let a=allocate(i) fail()}finally{let b=allocate(i)}}catch Failure{let c=allocate(i)}finally{let d=allocate(i)} i+=1}\nio.println(i)',F,'1000\n')
 case(root,'catch-rethrow','var i=0\nwhile i<1000{try{try{fail()}catch Failure as e{let a=allocate(i) throw e}}catch Failure{} i+=1}\nio.println(i)',F,'1000\n')
 case(root,'return-through-finally','var i=0\nwhile i<1000{let v=f() i+=1}\nio.println(f())','fn f()->Int{try{let a=allocate(8) return 8}finally{let b=allocate(9)}}','8\n')
 case(root,'explicit-throw-extract','try{let a=allocate(17) throw Failure(extract(a))}catch Failure as e{io.println(unwrap(e))}',E,'17\n')
 case(root,'branch-moved-sentinel','var i=0\nwhile i<1000{try{let a=allocate(i) if i%2==0{drop(a)} throw Failure(i)}catch Failure{} i+=1}\nio.println(i)',E,'1000\n')
 case(root,'recursive-error-unwinds','var i=0\nwhile i<100{try{f(10)}catch Failure{} i+=1}\nio.println(i)',E+' fn f(n:Int) throws Failure{let local=allocate(n) if n==0{throw Failure(n)} f(n-1)}','100\n')
 case(root,'ordinary-copy-expression-failure','try{let a=allocate(1) sink(mark(1),f(),mark(3))}catch Failure as e{io.println(unwrap(e))}',E+' fn mark(n:Int)->Int{io.println(n) return n} fn f()->Int throws Failure{throw Failure(2)} fn sink(a:Int,b:Int,c:Int){}','1\n2\n')
 live='\n'.join(f'let n{i}=allocate({i})' for i in range(127))
 case(root,'release-before-handler','let keep=allocate(77)\ntry{'+live+'\nthrow Failure(1)}catch Failure{let new=allocate(98) io.println(extract(new))}\nio.println(extract(keep))',E,'98\n77\n')
 case(root,'release-before-finally','let keep=allocate(77)\ntry{try{'+live+'\nthrow Failure(1)}finally{let new=allocate(98) io.println(extract(new))}}catch Failure{}\nio.println(extract(keep))',E,'98\n77\n')
 for name,body,defs in [
  ('outer-move','let a=allocate(1)\ntry{drop(a)}finally{}',''),
  ('outer-rebind','var a=allocate(1)\ntry{a=allocate(2)}finally{}',''),
  ('outer-owned','let a=own(1)\ntry{let b=take(a)}finally{}',''),
  ('catch-outer','let a=allocate(1)\ntry{throw Failure(1)}catch Failure{drop(a)}',E),
  ('finally-outer','let a=allocate(1)\ntry{}finally{drop(a)}',''),
  ('nested-floor','try{let a=allocate(1) try{drop(a)}finally{}}finally{}',''),
  ('mixed-allocate','try{let a=allocate(f())}catch Failure{}',E+' fn f()->Int throws Failure{throw Failure(1)}'),
  ('mixed-take','try{let a=own(1) let b=take(a)+f()}catch Failure{}',E+' fn f()->Int throws Failure{throw Failure(1)}'),
  ('mixed-extract','try{let a=allocate(1) let b=extract(a)+f()}catch Failure{}',E+' fn f()->Int throws Failure{throw Failure(1)}'),
  ('mixed-args','try{let a=allocate(1) sink(extract(a),f())}catch Failure{}',E+' fn f()->Int throws Failure{throw Failure(1)} fn sink(a:Int,b:Int){}'),
  ('mixed-throw-payload','try{let a=allocate(1) throw Failure(extract(a)+f())}catch Failure{}',E+' fn f()->Int throws Failure{throw Failure(1)}'),
  ('mixed-short-circuit','try{let a=own(true) let n=take(a)&&f()}catch Failure{}',E+' fn f()->Bool throws Failure{throw Failure(1)}'),
  ('affine-parameter','try{}finally{}','fn f(a:ArenaBox<Int>){}'),
  ('affine-return','try{}finally{}','fn f()->ArenaBox<Int>{return allocate(1)}'),
  ('owned-signature','try{}finally{}','fn f(a:Owned<Int>){}'),
  ('ref-signature','try{}finally{}','fn f(a:&Int){}'),
 ]:case(root,name,body,defs)
summary={'total':len(results),'passed':sum(x['passed'] for x in results),'results':results};a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps(summary,indent=2));print(summary['passed'],'/',summary['total']);raise SystemExit(summary['passed']!=summary['total'])
