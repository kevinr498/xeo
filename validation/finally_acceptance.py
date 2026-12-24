#!/usr/bin/env python3
"""Independent native finalizer execution/order/pending control and rejection tests."""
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
E='type Failure=distinct Int'
with tempfile.TemporaryDirectory() as td:
 root=pathlib.Path(td)
 case(root,'normal','try{io.println("body")}finally{io.println("end")}\nio.println("next")',want='body\nend\nnext\n',repro=True)
 case(root,'catch-success','try{throw Failure(7)}catch Failure as e{io.println(unwrap(e))}finally{io.println("end")}',E,'7\nend\n')
 case(root,'catch-skipped','try{if false{throw Failure(7)} io.println("ok")}catch Failure{io.println("bad")}finally{io.println("end")}',E,'ok\nend\n')
 case(root,'return-before-finally','io.println(f())','fn f()->Int{try{return 42}finally{io.println("cleanup")}}','cleanup\n42\n')
 case(root,'return-frozen','io.println(f())','fn f()->Int{var n=41 try{return n}finally{n=100}}','41\n')
 case(root,'catch-return','io.println(f())',E+' fn f()->Int{try{throw Failure(4)}catch Failure as e{return unwrap(e)}finally{io.println("cleanup")}}','cleanup\n4\n')
 case(root,'unit-return','f()\nio.println("done")','fn f(){try{return}finally{io.println("cleanup")}}','cleanup\ndone\n')
 case(root,'uncaught-through-finally','try{f()}catch Failure as e{io.println(unwrap(e))}',E+' fn f() throws Failure{try{throw Failure(8)}finally{io.println("cleanup")}}','cleanup\n8\n')
 case(root,'rethrow','try{try{throw Failure(9)}catch Failure as e{throw e}finally{io.println("cleanup")}}catch Failure as e{io.println(unwrap(e))}',E,'cleanup\n9\n')
 case(root,'different-handler-error','try{try{throw A(1)}catch A{throw B(2)}finally{io.println("cleanup")}}catch B as e{io.println(unwrap(e))}','type A=distinct Int type B=distinct Int','cleanup\n2\n')
 case(root,'nested-normal','try{try{io.println("body")}finally{io.println("inner")} io.println("between")}finally{io.println("outer")}',want='body\ninner\nbetween\nouter\n')
 case(root,'nested-return','io.println(f())','fn f()->Int{try{try{return 7}finally{io.println("inner")}}finally{io.println("outer")}}','inner\nouter\n7\n')
 case(root,'nested-error','try{try{try{throw Failure(3)}finally{io.println("inner")}}finally{io.println("outer")}}catch Failure as e{io.println(unwrap(e))}',E,'inner\nouter\n3\n')
 case(root,'local-catch-preserves-error','try{try{throw Failure(42)}finally{try{throw Failure(1)}catch Failure as e{io.println(unwrap(e))}}}catch Failure as e{io.println(unwrap(e))}',E,'1\n42\n')
 case(root,'local-catch-preserves-return','io.println(f())',E+' fn f()->Int{try{return 8}finally{try{throw Failure(2)}catch Failure as e{io.println(unwrap(e))}}}','2\n8\n')
 case(root,'aggregate-return','let p=f()\nio.println(p.x)','struct P{x:Int} fn f()->P{var p=P(x:6) try{return p}finally{p=P(x:9)}}','6\n')
 case(root,'return-expression-error','try{io.println(f())}catch Failure as e{io.println(unwrap(e))}',E+' fn bad()->Int throws Failure{throw Failure(11)} fn f()->Int throws Failure{try{return bad()}finally{io.println("cleanup")}}','cleanup\n11\n')
 case(root,'loop-repeated','var i=0\nwhile i<3{try{io.println(i)}finally{io.println("end")} i+=1}',want='0\nend\n1\nend\n2\nend\n')
 case(root,'fatal-bypass','try{let z=0\nio.println(1/z)}finally{io.println("wrong")}',status=70)
 for name,body,defs in [
  ('no-handler','try{io.println(1)}',''),
  ('standalone','finally{io.println(1)}',''),
  ('double-finally','try{}finally{}finally{}',''),
  ('catch-after-finally','try{throw Failure(1)}finally{}catch Failure{}',E),
  ('return-finalizer','try{}finally{return}',''),
  ('nested-return-finalizer','try{}finally{if true{return}}',''),
  ('nested-loop-return-finalizer','try{}finally{while false{return}}',''),
  ('nested-catch-return-finalizer','try{}finally{try{throw Failure(1)}catch Failure{return}}',E),
  ('escape-throw','try{}finally{throw Failure(1)}',E),
  ('escape-despite-outer-catch','try{try{}finally{throw Failure(1)}}catch Failure{}',E),
  ('escape-despite-declared','try{f()}catch Failure{}',E+' fn f() throws Failure{try{}finally{throw Failure(1)}}'),
  ('escape-call','try{}finally{f()}',E+' fn f() throws Failure{throw Failure(1)}'),
  ('catch-type-impossible','try{}catch Failure{}finally{}',E),
  ('protected-scope-unavailable','try{let x=1}finally{io.println(x)}',''),
  ('handler-binding-unavailable','try{throw Failure(1)}catch Failure as e{}finally{io.println(unwrap(e))}',E),
  ('try-only-unhandled','try{throw Failure(1)}finally{}',E),
  ('finally-rethrows-inner','try{}finally{try{throw Failure(1)}catch Failure as e{throw e}}',E),
  ('affine-outer-consumed','let a=own(1)\ntry{}finally{let x=take(a)}',''),
  ('arena-outer-consumed','let a=allocate(1)\ntry{}finally{drop(a)}',''),
  ('reference-source','try{}finally{}','fn f(x:&Int){}'),
 ]:case(root,name,body,defs)
summary={'total':len(results),'passed':sum(x['passed'] for x in results),'results':results};a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps(summary,indent=2));print(summary['passed'],'/',summary['total']);raise SystemExit(summary['passed']!=summary['total'])
