#!/usr/bin/env python3
"""Native typed exception propagation and effect-rejection acceptance."""
import argparse,json,pathlib,subprocess,tempfile,hashlib
p=argparse.ArgumentParser();p.add_argument('--compiler',type=pathlib.Path,required=True);p.add_argument('--report',type=pathlib.Path,required=True);a=p.parse_args();cli=a.compiler.resolve();results=[]
def run(cmd):
    r=subprocess.run([str(x) for x in cmd],capture_output=True,timeout=15)
    return r.returncode,r.stdout.decode(errors='replace'),r.stderr.decode(errors='replace')
def case(root,name,body,defs='',want=None,status=None,repro=False):
    d=root/name;d.mkdir();f=d/'t.xeo';f.write_text('import std.io\n'+defs+'\nfn main(){\n'+body+'\n}\n');e=d/'build/t';b=run([cli,'build',f]);ex=run([e]) if b[0]==0 and e.is_file() else None
    if status is not None:ok=ex is not None and ex[0]==status and ex[1]==(want or '')
    elif want is None:ok=b[0]!=0 and not e.exists()
    else:ok=ex is not None and ex[0]==0 and ex[1]==want
    if repro and ok:
        before=hashlib.sha256(e.read_bytes()).hexdigest();e.unlink();b2=run([cli,'build',f]);ok=b2[0]==0 and hashlib.sha256(e.read_bytes()).hexdigest()==before
    results.append({'test':name,'passed':bool(ok),'build':b,'execution':ex});print('PASS' if ok else 'FAIL',name)
E='type Failure=distinct Int'
F=E+'\nfn fail(n:Int)->Int throws Failure{throw Failure(n)}'
with tempfile.TemporaryDirectory() as td:
    root=pathlib.Path(td)
    case(root,'direct-throw','try{throw Failure(42)}catch Failure as e{io.println(unwrap(e))}',E,'42\n',repro=True)
    case(root,'typed-call','try{io.println(fail(17))}catch Failure as e{io.println(unwrap(e))}',F,'17\n')
    case(root,'success-skips-catch','try{io.println(ok())}catch Failure {io.println("bad")}',E+' fn ok()->Int throws Failure{return 42}','42\n')
    case(root,'unit-success','try{ok() io.println("ok")}catch Failure{io.println("bad")}',E+' fn ok() throws Failure{}','ok\n')
    case(root,'propagation','try{io.println(outer(5))}catch Failure as e{io.println(unwrap(e))}',F+' fn outer(x:Int)->Int throws Failure{return fail(x)}','5\n')
    case(root,'multi-types','try{f(false)}catch A as e{io.println(unwrap(e))}catch B as e{io.println(unwrap(e))}','type A=distinct Int type B=distinct Int fn f(flag:Bool) throws A,B{if flag{throw A(1)}else{throw B(2)}}','2\n')
    case(root,'string-error','try{f()}catch Bad as e{io.println(unwrap(e))}','type Bad=distinct String fn f() throws Bad{throw Bad("bad-input")}','bad-input\n')
    case(root,'boolean-error','try{throw Invalid(true)}catch Invalid as e{if unwrap(e){io.println("yes")}}','type Invalid=distinct Bool','yes\n')
    case(root,'nested-rethrow','try{try{throw Failure(2)}catch Failure as e{throw e}}catch Failure as e{io.println(unwrap(e))}',E,'2\n')
    case(root,'catch-other-outer','try{try{throw A(1)}catch A{throw B(9)}}catch B as e{io.println(unwrap(e))}','type A=distinct Int type B=distinct Int','9\n')
    case(root,'catch-return','io.println(f())',F+' fn f()->Int{try{return fail(7)}catch Failure as e{return unwrap(e)}}','7\n')
    case(root,'recursive-propagation','try{io.println(f(10))}catch Failure as e{io.println(unwrap(e))}',E+' fn f(n:Int)->Int throws Failure{if n==0{throw Failure(12)} return n+f(n-1)}','12\n')
    case(root,'partial-args','try{sink(mark(1),10+fail(2),mark(3))}catch Failure as e{io.println(unwrap(e))}\nio.println(mark(4))',F+' fn mark(n:Int)->Int{io.println(n) return n} fn sink(a:Int,b:Int,c:Int){}','1\n2\n4\n4\n')
    case(root,'short-circuit','try{if false && check(){io.println("bad")}else{io.println("ok")}}catch Failure{io.println("bad")}',E+' fn check()->Bool throws Failure{throw Failure(1)}','ok\n')
    case(root,'generic-error','try{thrower::<Failure>(Failure(6))}catch Failure as e{io.println(unwrap(e))}',E+' fn thrower<T>(value:T) throws T{throw value}','6\n')
    case(root,'aggregate-return-handled','let p=f()\nio.println(p.x)',F+' struct P{x:Int} fn f()->P{try{return P(x:fail(9))}catch Failure as e{return P(x:unwrap(e))}}','9\n')
    case(root,'payload-eval-throws','try{throw A(boom())}catch A{io.println("wrong")}catch B as e{io.println(unwrap(e))}','type A=distinct Int type B=distinct Int fn boom()->Int throws B{throw B(5)}','5\n')
    case(root,'fatal-not-caught','try{let z=0\nio.println(1/z)\nthrow Failure(1)}catch Failure{io.println("incorrect")}',E,status=70)
    for name,body,defs in [
        ('undeclared-throw','f()',E+' fn f(){throw Failure(1)}'),
        ('unhandled-main','fail(5)',F),
        ('undeclared-propagation','try{f()}catch Failure{}',F+' fn f(){let x=fail(1)}'),
        ('main-throws','',E+' fn f() throws Int{}'),
        ('primitive-error','try{throw 1}catch Failure{}',E),
        ('primitive-declaration','', 'fn f() throws Int{}'),
        ('unknown-error','', 'fn f() throws Missing{}'),
        ('duplicate-decl','',E+' fn f() throws Failure,Failure{}'),
        ('duplicate-catch','try{throw Failure(1)}catch Failure{}catch Failure{}',E),
        ('impossible-catch','try{io.println(1)}catch Failure{}',E),
        ('different-nominal','try{throw A(1)}catch B{}','type A=distinct Int type B=distinct Int'),
        ('catch-body-escapes','try{throw A(1)}catch A{throw B(1)}','type A=distinct Int type B=distinct Int'),
        ('same-try-sibling-rethrow','try{if false{throw B(1)} throw A(1)}catch A{throw B(2)}catch B{}','type A=distinct Int type B=distinct Int'),
        ('catch-binding-scope','try{throw Failure(1)}catch Failure as e{}\nio.println(unwrap(e))',E),
        ('bare-rethrow','try{throw Failure(1)}catch Failure{throw}',E),
        ('finally-escaping-error','try{throw Failure(1)}catch Failure{}finally{throw Failure(2)}',E),
        ('no-typed-catch','try{throw Failure(1)}catch {}',E),
        ('incomplete-return','try{io.println(f())}catch Failure{}',E+' fn f()->Int throws Failure{if true{throw Failure(1)}}'),
        ('generic-primitive-error','try{f::<Int>(1)}catch Failure{}',E+' fn f<T>(x:T) throws T{throw x}'),
        ('throwing-aggregate-return','',E+' struct P{x:Int} fn f()->P throws Failure{return P(x:1)}'),
        ('exception-outer-affine-move','let a=own(1)\ntry{let b=take(a) throw Failure(1)}catch Failure{}',E),
        ('exception-outer-arena-move','let a=allocate(1)\ntry{drop(a) throw Failure(1)}catch Failure{}',E),
        ('exception-ref-unused','try{throw Failure(1)}catch Failure{}',E+' fn read(n:&Int)->Int{return *n}'),
        ('exception-affine-signature','try{throw Failure(1)}catch Failure{}',E+' fn f(n:Owned<Int>){}'),
        ('partial-arena-arg','try{sink(allocate(1),fail(2))}catch Failure{}',F+' fn sink(n:ArenaBox<Int>,x:Int){}'),
    ]:case(root,name,body,defs)
summary={'total':len(results),'passed':sum(x['passed'] for x in results),'results':results};a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps(summary,indent=2));print(summary['passed'],'/',summary['total']);raise SystemExit(summary['passed']!=summary['total'])
