#!/usr/bin/env python3
"""Independent executable/compile-failure checks for closed generic specialization."""
import argparse, pathlib, json, subprocess, tempfile, hashlib
p=argparse.ArgumentParser()
p.add_argument('--compiler',type=pathlib.Path,required=True)
p.add_argument('--report',type=pathlib.Path,required=True)
a=p.parse_args()
cli=a.compiler.resolve()
results=[]
def run(cmd):
    r=subprocess.run([str(x) for x in cmd],capture_output=True,timeout=15)
    return (r.returncode,r.stdout.decode(errors='replace'),r.stderr.decode(errors='replace'))
def case(root,name,src,want=None,trap=False,repro=False):
    d=root/name; d.mkdir(); f=d/'t.xeo'; f.write_text(src)
    e=d/'build/t'; b=run([cli,'build',f])
    ex=run([e]) if b[0]==0 and e.is_file() else None
    if trap: ok=ex is not None and ex[0]!=0
    elif want is None: ok=b[0]!=0 and not e.exists()
    else: ok=ex is not None and ex[0]==0 and ex[1]==want
    if repro and ok:
        before=hashlib.sha256(e.read_bytes()).hexdigest()
        e.unlink()
        b2=run([cli,'build',f])
        ok=b2[0]==0 and hashlib.sha256(e.read_bytes()).hexdigest()==before
    results.append({'test':name,'passed':bool(ok),'build':b,'execution':ex})
    print('PASS' if ok else 'FAIL',name)
def src(body,more=''):
    return 'import std.io\n'+more+'\nfn main() {\n'+body+'\n}\n'
identity='fn echo<T>(v:T)->T {return v}'
with tempfile.TemporaryDirectory() as td:
    root=pathlib.Path(td)
    for ty,val,want in [('Int','42','42'),('Int8','-7','-7'),('Int16','-1024','-1024'),('Int32','-32769','-32769'),('Int64','-2147483649','-2147483649'),('UInt8','255','255'),('UInt16','65535','65535'),('UInt32','4294967295','4294967295'),('UInt64','18446744073709551615','18446744073709551615'),('String','"fine"','fine')]:
        case(root,'typed-'+ty,src(f'let v:{ty}={val}\nio.println(echo::<{ty}>(v))',identity),want+'\n')
    case(root,'bool',src('if echo::<Bool>(true) {io.println("true")} else {io.println("false")}',identity),'true\n')
    case(root,'alias-reuse',src('io.println(echo::<Int>(2))\nio.println(echo::<Int64>(3))',identity),'2\n3\n',repro=True)
    case(root,'two-arguments',src('io.println(second::<String,Int>("zero",9))','fn second<A,B>(a:A,b:B)->B {return b}'),'9\n')
    case(root,'nested-call',src('io.println(id2::<Int>(echo::<Int>(6)))',identity+'\nfn id2<U>(v:U)->U {return echo::<U>(v)}'),'6\n')
    case(root,'nominal-distinct',src('io.println(unwrap(echo::<AccountId>(AccountId(17))))','type AccountId=distinct UInt64\n'+identity),'17\n')
    case(root,'struct-copy',src('let p=echo::<P>(P(x:1,y:2))\nio.println(p.x)\nio.println(p.y)','struct P {x:Int y:Int}\n'+identity),'1\n2\n')
    case(root,'generic-option',src('match some::<Int>(7) {Some(v)=>{io.println(v)} None=>{}}','fn some<T>(v:T)->Optional<T> {return Optional<T>.Some(value:v)}'),'7\n')
    case(root,'generic-result-error',src('match error::<Int,String>("no") {Ok(v)=>{io.println(v)} Err(e)=>{io.println(e)}}','fn error<T,E>(e:E)->Result<T,E> {return Result<T,E>.Err(error:e)}'),'no\n')
    case(root,'recursion',src('io.println(recur::<Int>(8))','fn recur<T>(n:T)->T {if n==0 {return n} else {return recur::<T>(n-1)+1}}'),'8\n')
    case(root,'checked-overflow',src('let x:UInt8=255\nio.println(plus::<UInt8>(x))','fn plus<T>(v:T)->T {return v+1}'),trap=True)
    case(root,'specialized-unsupported-operator',src('io.println(plus::<String>("a"))','fn plus<T>(v:T)->T {return v+1}'))
    for name,body,more in [
        ('wrong-argument','io.println(echo::<Int>("a"))',identity),
        ('wrong-return','let x:String=echo::<Int>(1)',identity),
        ('no-inference','echo(1)',identity),
        ('wrong-arity','echo::<Int,String>(1)',identity),
        ('unknown-type','echo::<Undefined>(1)',identity),
        ('unrestricted-any','echo::<any>(1)',identity),
        ('unit-type','echo::<Unit>(1)',identity),
        ('unsupported-type','echo::<Array<Int>>(1)',identity),
        ('generic-type-constructor','let a=Box<Int>(value:1)','struct Box<T> {value:T}'),
        ('non-generic-turbofish','foo::<Int>(1)','fn foo(v:Int)->Int{return v}'),
        ('unused-template','io.println(1)',identity),
        ('unbound-type','echo::<T>(1)',identity),
        ('nominal-mix','let a:InvoiceId=echo::<CustomerId>(CustomerId(1))','type InvoiceId=distinct UInt64\ntype CustomerId=distinct UInt64\n'+identity),
        ('bad-branch','echo::<Int>(1)','fn echo<T>(v:T)->T {if false {return "bad"} return v}'),
        ('capability-through-template','echo::<Int>(1)','fn echo<T>(v:T)->T {network.listen(8080) return v}'),
        ('duplicate-type-param','foo::<Int,Int>(1)','fn foo<T,T>(v:T)->T{return v}'),
        ('duplicate-function','echo::<Int>(1)',identity+'\nfn echo(v:Int)->Int{return v}'),
        ('recursive-expansion','grow::<Int>(1)','fn grow<T>(v:T) {grow::<Optional<T>>(Optional<T>.Some(value:v))}'),
        ('over-four-params','foo::<Int,Int,Int,Int,Int>(1)','fn foo<A,B,C,D,E>(v:A)->A {return v}'),
    ]: case(root,name,src(body,more))
summary={'total':len(results),'passed':sum(x['passed'] for x in results),'results':results}
a.report.parent.mkdir(parents=True,exist_ok=True)
a.report.write_text(json.dumps(summary,indent=2))
print(summary['passed'],'/',summary['total'])
raise SystemExit(summary['passed']!=summary['total'])
