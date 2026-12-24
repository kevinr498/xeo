#!/usr/bin/env python3
"""Independent native CLI checks for affine owner availability and moves."""
import argparse,json,pathlib,subprocess,tempfile,hashlib
p=argparse.ArgumentParser();p.add_argument('--compiler',type=pathlib.Path,required=True);p.add_argument('--report',type=pathlib.Path,required=True);a=p.parse_args();cli=a.compiler.resolve();results=[]
def run(cmd):
    r=subprocess.run([str(x) for x in cmd],capture_output=True,timeout=15)
    return r.returncode,r.stdout.decode(errors='replace'),r.stderr.decode(errors='replace')
def case(root,name,body,defs='',want=None,repro=False):
    d=root/name;d.mkdir();f=d/'t.xeo';f.write_text('import std.io\n'+defs+'\nfn main(){\n'+body+'\n}\n');e=d/'build/t'
    b=run([cli,'build',f]);ex=run([e]) if b[0]==0 and e.is_file() else None
    ok=(b[0]!=0 and not e.exists()) if want is None else (ex is not None and ex[0]==0 and ex[1]==want)
    if repro and ok:
        before=hashlib.sha256(e.read_bytes()).hexdigest();e.unlink();b2=run([cli,'build',f]);ok=b2[0]==0 and hashlib.sha256(e.read_bytes()).hexdigest()==before
    results.append({'test':name,'passed':bool(ok),'build':b,'execution':ex});print('PASS' if ok else 'FAIL',name)
with tempfile.TemporaryDirectory() as td:
    root=pathlib.Path(td)
    case(root,'move-local','let a=own(41)\nlet b=a\nio.println(take(b))',want='41\n',repro=True)
    case(root,'move-string','let a=own("hello")\nlet b=a\nio.println(take(b))',want='hello\n')
    case(root,'move-nominal','let a=own(Id(13))\nlet b=a\nio.println(unwrap(take(b)))','type Id=distinct UInt64','13\n')
    case(root,'move-return','let a=own(42)\nlet b=transfer(a)\nio.println(take(b))','fn transfer(a:Owned<Int>)->Owned<Int>{return a}','42\n')
    case(root,'generic','let a=own(UInt16(65535))\nlet b=transfer::<UInt16>(a)\nio.println(take(b))','fn transfer<T>(a:Owned<T>)->Owned<T>{return a}','65535\n')
    case(root,'reinitialize','var a=own(1)\nio.println(take(a))\na=own(2)\nio.println(take(a))',want='1\n2\n')
    case(root,'self-rebind','var a=own(9)\na=a\nio.println(take(a))',want='9\n')
    case(root,'branch-reinit','var a=own(1)\nlet n=take(a)\nif false{a=own(2)}else{a=own(3)}\nio.println(take(a))',want='3\n')
    case(root,'terminated-branch','io.println(f(false))\nio.println(f(true))','fn f(flag:Bool)->Int{let a=own(7) if flag{return take(a)} return take(a)}','7\n7\n')
    case(root,'terminated-match','io.println(f(E.A()))\nio.println(f(E.B()))','enum E{A B} fn f(e:E)->Int{let a=own(8) match e{A=>{return take(a)} B=>{}} return take(a)}','8\n8\n')
    case(root,'loop-reinit','var a=own(10)\nvar i=0\nwhile i<3{let v=take(a) a=own(v+1) i+=1}\nio.println(take(a))',want='13\n')
    case(root,'loop-local','var i=0\nwhile i<3{let a=own(i) io.println(take(a)) i+=1}',want='0\n1\n2\n')
    case(root,'short-circuit','let a=own(true)\nif false && take(a){io.println("bad")}else{io.println("no")}',want='no\n')
    case(root,'shadow','let a=own(1)\nif true{let a=own(2) io.println(take(a))}\nio.println(take(a))',want='2\n1\n')
    case(root,'copy-payload','let a=take(own(9))\nlet b=own(a)\nlet c=own(a)\nio.println(take(b)+take(c))',want='18\n')
    for name,body,defs in [
        ('move-twice','let a=own(1)\nlet b=a\nlet c=a',''),
        ('take-twice','let a=own(1)\nlet b=take(a)\nlet c=take(a)',''),
        ('call-twice','let a=own(1)\nf(a)\nf(a)','fn f(a:Owned<Int>){}'),
        ('same-args','let a=own(1)\nf(a,a)','fn f(a:Owned<Int>,b:Owned<Int>){}'),
        ('take-args','let a=own(1)\nf(take(a),take(a))','fn f(a:Int,b:Int){}'),
        ('return-consumed','f(own(1))','fn f(a:Owned<Int>)->Owned<Int>{ let b=a return a }'),
        ('rebind-from-dead','var a=own(1)\nlet b=take(a)\na=a',''),
        ('rebind-let','let a=own(1)\nlet b=take(a)\na=own(2)',''),
        ('branch-uncertain','let a=own(1)\nif false{let n=take(a)}\nlet b=take(a)',''),
        ('branch-reinit-only-one','var a=own(1)\nlet b=take(a)\nif true{a=own(2)}\nlet c=take(a)',''),
        ('short-circuit-uncertain','let a=own(true)\nlet b=false && take(a)\nlet c=take(a)',''),
        ('short-circuit-left','let a=own(true)\nlet b=take(a) || take(a)',''),
        ('loop-consume','let a=own(1)\nwhile false{let b=take(a)}',''),
        ('loop-condition','let a=own(true)\nwhile take(a){}',''),
        ('zero-iteration','var a=own(1)\nlet b=take(a)\nwhile false{a=own(2)}\nlet c=take(a)',''),
        ('match-uncertain','let a=own(1)\nmatch E.A(){A=>{let b=take(a)} B=>{}}\nlet c=take(a)','enum E{A B}'),
        ('wrong-payload','let a:Owned<Bool>=own(1)',''),
        ('narrowing','let a:Owned<UInt8>=own(255)',''),
        ('nested-owner','let a=own(1)\nlet b=own(a)',''),
        ('nested-optional','let a=Optional<Owned<Int>>.None()',''),
        ('owned-struct','let a=own(P(x:1))','struct P{x:Int}'),
        ('owner-field','', 'struct P{x:Owned<Int>}'),
        ('owner-enum','', 'enum E{V(x:Owned<Int>)}'),
        ('owner-generic-arg','f::<Owned<Int>>()','fn f<T>(){}'),
        ('owner-reference-type','', 'fn f(a:&Owned<Int>){}'),
        ('owner-borrow','let a=own(1)\nf(&a)','fn f(a:&Int){}'),
        ('owner-borrow-after-move','var a=own(1)\nlet b=take(a)\nf(&mut a)','fn f(a:&mut Int){}'),
        ('owner-print','let a=own(1)\nio.println(a)',''),
        ('owner-unwrap','let a=own(1)\nlet b=unwrap(a)',''),
        ('owner-compare','let a=own(1)\nlet b=a==a',''),
        ('owner-cast','let a=own(1)\nlet b=Int(a)','')
    ]:case(root,name,body,defs)
summary={'total':len(results),'passed':sum(x['passed'] for x in results),'results':results};a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps(summary,indent=2));print(summary['passed'],'/',summary['total']);raise SystemExit(summary['passed']!=summary['total'])
