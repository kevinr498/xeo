#!/usr/bin/env python3
"""Independent native and rejection checks for call-scoped stack references."""
import argparse,json,pathlib,subprocess,tempfile,hashlib
p=argparse.ArgumentParser();p.add_argument('--compiler',type=pathlib.Path,required=True);p.add_argument('--report',type=pathlib.Path,required=True);a=p.parse_args();cli=a.compiler.resolve();results=[]
def run(cmd):
    r=subprocess.run([str(x) for x in cmd],capture_output=True,timeout=15)
    return (r.returncode,r.stdout.decode(errors='replace'),r.stderr.decode(errors='replace'))
def case(root,name,body,defs,want=None,trap=False,repro=False):
    d=root/name;d.mkdir();f=d/'t.xeo';f.write_text('import std.io\n'+defs+'\nfn main(){\n'+body+'\n}\n');e=d/'build/t';b=run([cli,'build',f]);ex=run([e]) if b[0]==0 and e.is_file() else None
    if trap:ok=ex is not None and ex[0]!=0
    elif want is None:ok=b[0]!=0 and not e.exists()
    else:ok=ex is not None and ex[0]==0 and ex[1]==want
    if repro and ok:
        before=hashlib.sha256(e.read_bytes()).hexdigest();e.unlink();b2=run([cli,'build',f]);ok=b2[0]==0 and hashlib.sha256(e.read_bytes()).hexdigest()==before
    results.append({'test':name,'passed':bool(ok),'build':b,'execution':ex});print('PASS' if ok else 'FAIL',name)
R='fn read(x:&Int)->Int{return *x}'
M='fn bump(x:&mut Int){*x+=1}'
P='struct P{x:Int y:Int}'
with tempfile.TemporaryDirectory() as td:
    root=pathlib.Path(td)
    case(root,'shared-read','let x=41\nio.println(read(&x))',R,'41\n',repro=True)
    case(root,'exclusive-update','var x=41\nbump(&mut x)\nio.println(x)',M,'42\n')
    case(root,'sequential-borrows','var x=40\nbump(&mut x)\nbump(&mut x)\nio.println(read(&x))',M+'\n'+R,'42\n')
    case(root,'same-shared','let x=21\nio.println(sum(&x,&x))','fn sum(a:&Int,b:&Int)->Int{return *a+*b}','42\n')
    case(root,'disjoint-mut','var a=3\nvar b=7\nswap(&mut a,&mut b)\nio.println(a)\nio.println(b)','fn swap(a:&mut Int,b:&mut Int){let tmp = *a; *a = *b; *b = tmp}','7\n3\n')
    case(root,'immutable-value-parameter','io.println(outer(42))',R+'\nfn outer(v:Int)->Int{return read(&v)}','42\n')
    case(root,'borrowed-string','let a="hello"\nio.println(get(&a))','fn get(v:&String)->String{return *v}','hello\n')
    case(root,'generic-read','let a="generic"\nio.println(get::<String>(&a))','fn get<T>(v:&T)->T{return *v}','generic\n')
    case(root,'nominal-read','let a=MeterId(77)\nio.println(unwrap(get(&a)))','type MeterId=distinct UInt64\nfn get(v:&MeterId)->MeterId{return *v}','77\n')
    case(root,'aggregate-read','let p=P(x:5,y:6)\nlet q=get(&p)\nio.println(q.y)',P+'\nfn get(p:&P)->P{return *p}','6\n')
    case(root,'aggregate-replace','var p=P(x:5,y:6)\nreplace(&mut p)\nio.println(p.x)\nio.println(p.y)',P+'\nfn replace(p:&mut P){*p=P(x:40,y:2)}','40\n2\n')
    case(root,'aggregate-snapshot','var p=P(x:5,y:6)\nshow(p,mutate(&mut p))\nio.println(p.x)',P+'\nfn mutate(p:&mut P)->Int{*p=P(x:9,y:7);return 1}\nfn show(p:P,x:Int){io.println(p.x)\nio.println(x)}','5\n1\n9\n')
    case(root,'nested-sequential','var a=3\nio.println(add(touch(&mut a),touch(&mut a)))\nio.println(a)','fn touch(v:&mut Int)->Int{*v+=1;return *v}\nfn add(a:Int,b:Int)->Int{return a+b}','9\n5\n')
    case(root,'scope-shadow','var n=1\nif true {var n=40\nbump(&mut n)\nio.println(n)}\nio.println(n)',M,'41\n1\n')
    case(root,'narrow-overflow','var b:UInt8=255\nbump(&mut b)','fn bump(b:&mut UInt8){*b+=1}',trap=True)
    for name,body,defs in [
        ('unborrowed-argument','let x=1\nread(x)',R),
        ('exclusive-to-shared','var x=1\nread(&mut x)',R),
        ('shared-to-exclusive','var x=1\nbump(&x)',M),
        ('immutable-to-exclusive','let x=1\nbump(&mut x)',M),
        ('wrong-pointee','let x="x"\nread(&x)',R),
        ('borrow-value-binding','let x=41\nlet b=&x\nio.println(*b+1)',''),
        ('borrow-local-type','let x=1\nlet b:&Int=&x',''),
        ('return-ref','let x=1\nf(&x)','fn f(x:&Int)->&Int{return x}'),
        ('store-field','let a=1\nlet x=Bad(v:&a)','struct Bad{v:&Int}'),
        ('store-generic','let a=1\nlet x=Optional<&Int>.Some(value:&a)',''),
        ('temporary-borrow','read(&41)',R),
        ('field-borrow','let p=P(x:1,y:2)\nread(&p.x)',P+'\n'+R),
        ('nonref-deref','let x=1\nio.println(*x)',''),
        ('reborrow','let x=1\nf(&x)',R+'\nfn f(x:&Int)->Int{return read(&x)}'),
        ('forward','let x=1\nf(&x)',R+'\nfn f(x:&Int)->Int{return read(x)}'),
        ('mutate-shared','var x=1\nf(&x)','fn f(x:&Int){*x=2}'),
        ('ref-rebind','var x=1\nf(&mut x)','fn f(x:&mut Int){x=2}'),
        ('same-exclusive','var x=1\nf(&mut x,&mut x)','fn f(a:&mut Int,b:&mut Int){}'),
        ('mixed-loan','var x=1\nf(&x,&mut x)','fn f(a:&Int,b:&mut Int){}'),
        ('mixed-loan-reverse','var x=1\nf(&mut x,&x)','fn f(a:&mut Int,b:&Int){}'),
        ('read-before-exclusive','var x=1\nf(x,&mut x)','fn f(v:Int,b:&mut Int){}'),
        ('read-after-exclusive','var x=1\nf(&mut x,x)','fn f(b:&mut Int,v:Int){}'),
        ('nested-mutable-shared','var x=1\nf(&x,touch(&mut x))','fn f(a:&Int,b:Int){}\nfn touch(v:&mut Int)->Int{*v+=1;return *v}'),
        ('nested-read-exclusive','var x=1\nf(&mut x,read(&x))',R+'\nfn f(a:&mut Int,b:Int){}'),
        ('nominal-mismatch','let a=InvoiceId(1)\nf(&a)','type AccountId=distinct UInt64 type InvoiceId=distinct UInt64 fn f(a:&AccountId){}'),
        ('out-of-scope','if true{let n=1}\nread(&n)',R),
        ('borrow-reference-type-argument','let a=1\nf::<&Int>(&a)','fn f<T>(a:T){}'),
        ('print-reference','let a=1\nf(&a)','fn f(a:&Int){io.println(a)}'),
        ('compare-reference','let a=1\nf(&a)','fn f(a:&Int){let b=a==a}'),
        ('aggregate-field-mutation','var p=P(x:1,y:2)\nf(&mut p)',P+'\nfn f(p:&mut P){(*p).x=8}'),
    ]:
        # 0.73 adds inferred immutable local loan bindings. Preserve the
        # historic case identity but now require actual native dereference.
        if name == 'borrow-value-binding':
            case(root,name,body,defs,'42\n',repro=True)
        else:
            case(root,name,body,defs)
summary={'total':len(results),'passed':sum(x['passed'] for x in results),'results':results};a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps(summary,indent=2));print(summary['passed'],'/',summary['total']);raise SystemExit(summary['passed']!=summary['total'])
