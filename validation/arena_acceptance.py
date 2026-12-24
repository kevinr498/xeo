#!/usr/bin/env python3
"""Independent native allocation, cleanup, capacity and static misuse tests."""
import argparse,json,pathlib,subprocess,tempfile,hashlib
p=argparse.ArgumentParser();p.add_argument('--compiler',type=pathlib.Path,required=True);p.add_argument('--report',type=pathlib.Path,required=True);a=p.parse_args();cli=a.compiler.resolve();results=[]
def run(cmd):
    r=subprocess.run([str(x) for x in cmd],capture_output=True,timeout=15)
    return r.returncode,r.stdout.decode(errors='replace'),r.stderr.decode(errors='replace')
def case(root,name,body,defs='',want=None,status=None,repro=False):
    d=root/name;d.mkdir();f=d/'t.xeo';f.write_text('import std.io\n'+defs+'\nfn main(){\n'+body+'\n}\n');e=d/'build/t'
    b=run([cli,'build',f]);ex=run([e]) if b[0]==0 and e.is_file() else None
    if status is not None: ok=ex is not None and ex[0]==status and ex[1]==(want or '')
    elif want is None: ok=b[0]!=0 and not e.exists()
    else: ok=ex is not None and ex[0]==0 and ex[1]==want
    if repro and ok:
        before=hashlib.sha256(e.read_bytes()).hexdigest();e.unlink();b2=run([cli,'build',f]);ok=b2[0]==0 and hashlib.sha256(e.read_bytes()).hexdigest()==before
    results.append({'test':name,'passed':bool(ok),'build':b,'execution':ex});print('PASS' if ok else 'FAIL',name)
with tempfile.TemporaryDirectory() as td:
    root=pathlib.Path(td)
    case(root,'direct-use','let x=allocate(42)\nio.println(extract(x))',want='42\n',repro=True)
    case(root,'temporary-extract','io.println(extract(allocate(17)))',want='17\n')
    case(root,'string','let x=allocate("hello")\nio.println(extract(x))',want='hello\n')
    case(root,'numeric-width','let a:ArenaBox<UInt8>=allocate(UInt8(255))\nio.println(extract(a))',want='255\n')
    case(root,'nominal','let n=allocate(Id(83))\nio.println(unwrap(extract(n)))','type Id=distinct UInt64','83\n')
    case(root,'generic-return','let n=pass::<Int>(allocate(19))\nio.println(extract(n))','fn pass<T>(x:ArenaBox<T>)->ArenaBox<T>{return x}','19\n')
    case(root,'move-rebind','var n=allocate(1)\nn=n\nio.println(extract(n))',want='1\n')
    case(root,'reassign-release','var n=allocate(0)\nvar i=0\nwhile i<1000{n=allocate(i) i+=1}\nio.println(extract(n))',want='999\n')
    case(root,'explicit-drop-reuse','var i=0\nwhile i<2000{drop(allocate(i)) i+=1}\nio.println(i)',want='2000\n')
    case(root,'lexical-scope-reuse','var i=0\nwhile i<3000{let n=allocate(i) i+=1}\nio.println(i)',want='3000\n')
    case(root,'conditional-cleanup','var i=0\nwhile i<1000{let n=allocate(i) if i%2==0{drop(n)} i+=1}\nio.println(i)',want='1000\n')
    case(root,'match-cleanup','var i=0\nwhile i<1000{match E.A(){A=>{let n=allocate(i)} B=>{let n=allocate(1)}} i+=1}\nio.println(i)','enum E{A B}','1000\n')
    case(root,'parameter-cleanup','var i=0\nwhile i<2000{consume(allocate(i)) i+=1}\nio.println(i)','fn consume(n:ArenaBox<Int>){}','2000\n')
    case(root,'early-return-cleanup','var i=0\nwhile i<1000{let n=go(i) i+=1}\nio.println(i)','fn go(x:Int)->Int{let a=allocate(x) if x>=0{return x} return 0}','1000\n')
    case(root,'aggregate-return-cleanup','var i=0\nwhile i<1000{let p=go(i) i+=1}\nlet p=go(7)\nio.println(p.x)','struct P{x:Int} fn go(n:Int)->P{let a=allocate(n) return P(x:n)}','7\n')
    case(root,'owner-return-cleanup','var i=0\nwhile i<1000{let a=go(allocate(i)) let b=extract(a) i+=1}\nio.println(i)','fn go(n:ArenaBox<Int>)->ArenaBox<Int>{let t=allocate(0) return n}','1000\n')
    case(root,'recursive-return','let a=go(allocate(42),12)\nio.println(extract(a))','fn go(a:ArenaBox<Int>,n:Int)->ArenaBox<Int>{if n==0{return a}let tmp=allocate(n) return go(a,n-1)}','42\n')
    live='\n'.join(f'let n{i}=allocate({i})' for i in range(128))
    case(root,'exact-capacity',live+'\nio.println(extract(n127))',want='127\n')
    case(root,'capacity-fatal',live+'\nlet overflow=allocate(999)',status=72)
    case(root,'full-then-release',live+'\ndrop(n0)\nlet next=allocate(999)\nio.println(extract(next))',want='999\n')
    live_var=live.replace('let n0=','var n0=',1)
    case(root,'rhs-before-drop',live_var+'\nn0=allocate(999)',status=72)
    for name,body,defs in [
        ('double-extract','let n=allocate(1)\nlet a=extract(n)\nlet b=extract(n)',''),
        ('drop-then-extract','let n=allocate(1)\ndrop(n)\nlet a=extract(n)',''),
        ('move-then-drop','let n=allocate(1)\nlet b=n\ndrop(n)',''),
        ('double-arg','let n=allocate(1)\nf(n,n)','fn f(a:ArenaBox<Int>,b:ArenaBox<Int>){}'),
        ('after-conditional','let n=allocate(1)\nif true{drop(n)}\nlet a=extract(n)',''),
        ('loop-consume','let n=allocate(1)\nwhile false{drop(n)}',''),
        ('wrong-type','let n:ArenaBox<Bool>=allocate(1)',''),
        ('implicit-narrow','let n:ArenaBox<UInt8>=allocate(1)',''),
        ('wrong-extract','let n=extract(1)',''),
        ('wrong-drop','drop(1)',''),
        ('owned-instead-of-arena','let n=own(1)\ndrop(n)',''),
        ('nested-arena','let n=allocate(allocate(1))',''),
        ('nested-owned','let n=allocate(own(1))',''),
        ('allocate-aggregate','let n=allocate(P(x:1))','struct P{x:Int}'),
        ('arena-field','', 'struct P{x:ArenaBox<Int>}'),
        ('arena-enum','', 'enum E{V(x:ArenaBox<Int>)}'),
        ('optional-arena','let n=Optional<ArenaBox<Int>>.None()',''),
        ('explicit-generic-arg','f::<ArenaBox<Int>>()','fn f<T>(){}'),
        ('borrow-arena','let n=allocate(1)\nf(&n)','fn f(a:&Int){}'),
        ('arena-reference-type','','fn f(a:&ArenaBox<Int>){}'),
        ('print-handle','let n=allocate(1)\nio.println(n)',''),
        ('cast-handle','let n=allocate(1)\nlet a=Int(n)',''),
        ('compare-handle','let n=allocate(1)\nlet a=n==n',''),
        ('unused-temp','allocate(1)',''),
        ('self-reinit-moved','var n=allocate(1)\ndrop(n)\nn=n',''),
    ]:case(root,name,body,defs)
summary={'total':len(results),'passed':sum(x['passed'] for x in results),'results':results};a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps(summary,indent=2));print(summary['passed'],'/',summary['total']);raise SystemExit(summary['passed']!=summary['total'])
