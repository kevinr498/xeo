#!/usr/bin/env python3
"""Independent native CLI checks for bounded generic struct/enum specializations."""
import argparse,json,pathlib,subprocess,tempfile,hashlib
p=argparse.ArgumentParser();p.add_argument('--compiler',type=pathlib.Path,required=True);p.add_argument('--report',type=pathlib.Path,required=True);a=p.parse_args();cli=a.compiler.resolve();results=[]
def run(cmd):
    r=subprocess.run([str(x) for x in cmd],capture_output=True,timeout=15)
    return (r.returncode,r.stdout.decode(errors='replace'),r.stderr.decode(errors='replace'))
def case(root,name,body,defs,want=None,repro=False):
    d=root/name;d.mkdir();f=d/'t.xeo';f.write_text('import std.io\n'+defs+'\nfn main(){\n'+body+'\n}\n');e=d/'build/t'
    b=run([cli,'build',f]);ex=run([e]) if b[0]==0 and e.is_file() else None
    ok=(b[0]!=0 and not e.exists()) if want is None else (ex is not None and ex[0]==0 and ex[1]==want)
    if repro and ok:
        before=hashlib.sha256(e.read_bytes()).hexdigest();e.unlink();b2=run([cli,'build',f]);ok=b2[0]==0 and hashlib.sha256(e.read_bytes()).hexdigest()==before
    results.append({'test':name,'passed':bool(ok),'build':b,'execution':ex});print('PASS' if ok else 'FAIL',name)
B='struct Box<T>{v:T}'
E='enum Choice<T,E>{Yes(v:T) No(e:E) Empty}'
with tempfile.TemporaryDirectory() as td:
    root=pathlib.Path(td)
    case(root,'struct-int','let b=Box::<Int>(v:42)\nio.println(b.v)',B,'42\n',True)
    case(root,'struct-string','io.println(Box::<String>(v:"native").v)',B,'native\n')
    case(root,'alias-canonical','let a:Box<Int64>=Box::<Int>(v:4)\nio.println(a.v)',B,'4\n')
    case(root,'nested-struct','let a:Box<Box<Int>>=Box::<Box<Int64>>(v:Box::<Int>(v:9))\nio.println(a.v.v)',B,'9\n')
    case(root,'nominal','let b=Box::<MeterId>(v:MeterId(72))\nio.println(unwrap(b.v))','type MeterId=distinct UInt64\n'+B,'72\n')
    case(root,'field-order','let p=Pair::<Int,String>(y:"b",x:11)\nio.println(p.x)\nio.println(p.y)','struct Pair<A,B>{x:A y:B}','11\nb\n')
    case(root,'copy-rebind','var b=Box::<Int>(v:3)\nlet a=b\nb=Box::<Int>(v:4)\nio.println(a.v)\nio.println(b.v)',B,'3\n4\n')
    case(root,'concrete-return','let a=f(Box::<String>(v:"works"))\nio.println(a.v)',B+'\nfn f(v:Box<String>)->Box<String>{return v}','works\n')
    case(root,'generic-return','let b=wrap::<Int>(8)\nio.println(b.v)',B+'\nfn wrap<T>(v:T)->Box<T>{return Box::<T>(v:v)}','8\n')
    case(root,'enum-payload','match Choice::<Int,String>.Yes(v:42){Yes(v)=>{io.println(v)} No(e)=>{io.println(e)} Empty=>{}}',E,'42\n')
    case(root,'enum-error','match Choice::<Int,String>.No(e:"bad"){Choice<Int,String>.Yes(v)=>{} Choice<Int,String>.No(e)=>{io.println(e)} Choice<Int,String>.Empty=>{}}',E,'bad\n')
    case(root,'enum-empty','match Choice::<Int,String>.Empty(){Yes(v)=>{} No(e)=>{} Empty=>{io.println("empty")}}',E,'empty\n')
    case(root,'enum-struct','match Choice::<Box<Int>,String>.Yes(v:Box::<Int>(v:12)){Yes(b)=>{io.println(b.v)} No(e)=>{} Empty=>{}}',B+'\n'+E,'12\n')
    case(root,'option-generic','let v=Optional<Box<Int>>.Some(value:Box::<Int>(v:16))\nmatch v{Some(b)=>{io.println(b.v)} None=>{}}',B,'16\n')
    case(root,'phantom-layout','let a=A(marker:Marker::<A>(flag:true))\nif a.marker.flag{io.println("ok")}','struct Marker<T>{flag:Bool} struct A{marker:Marker<A>}','ok\n')
    case(root,'comparisons','let a=Box::<Int>(v:1)\nif a.v<2 && a.v>=1{io.println("yes")}',B,'yes\n')
    for name,body,defs in [
        ('unused-struct','',B),
        ('unused-enum','',E),
        ('wrong-arity','let a=Box::<Int,Bool>(v:1)',B),
        ('missing-turbofish','let a=Box<Int>(v:1)',B),
        ('wrong-field-type','let a=Box::<Int>(v:false)',B),
        ('wrong-field','let a=Box::<Int>(wrong:1)',B),
        ('missing-field','let a=Box::<Int>()',B),
        ('wrong-identity','let a:Box<Int>=Box::<Bool>(v:true)',B),
        ('cross-declaration','let a:Box<Int>=Crate::<Int>(v:1)',B+' struct Crate<T>{v:T}'),
        ('phantom-identity','let a:Marker<Int>=Marker::<String>(flag:true)','struct Marker<T>{flag:Bool}'),
        ('phantom-unknown','let a=Marker::<Missing>(flag:true)','struct Marker<T>{flag:Bool}'),
        ('phantom-unit','let a=Marker::<Unit>(flag:true)','struct Marker<T>{flag:Bool}'),
        ('phantom-any','let a=Marker::<any>(flag:true)','struct Marker<T>{flag:Bool}'),
        ('unknown-payload','let a=Choice::<Int,String>.Unknown()',E),
        ('wrong-enum-payload','let a=Choice::<Int,String>.Yes(v:"bad")',E),
        ('nonexhaustive','match Choice::<Int,String>.Empty(){Empty=>{}}',E),
        ('wrong-qualified-arm','match Choice::<Int,String>.Empty(){Choice<Bool,String>.Empty=>{} Yes(v)=>{} No(e)=>{}}',E),
        ('direct-cycle','let a=Optional<Loop<Int>>.None()','struct Loop<T>{v:Loop<T>}'),
        ('enum-inactive-cycle','let a=Cycle::<Int>.Empty()','enum Cycle<T>{Empty Next(v:Cycle<T>)}'),
        ('mutual-cycle','let a=Loop::<Int>.Empty()','struct Node<T>{v:Loop<T>} enum Loop<T>{Empty More(v:Node<T>)}'),
        ('type-growth','let a=Optional<Grow<Int>>.None()','struct Grow<T>{v:Grow<Optional<T>>}'),
        ('frame-layout','let a=Optional<Eight<Int>>.None()','struct Pair<T>{a:T b:T} struct Quad<T>{a:Pair<T> b:Pair<T>} struct Eight<T>{a:Quad<T> b:Quad<T>}'),
        ('phantom-oversize','let a=Tag::<Optional<Eight<Int>>>(flag:true)','struct Tag<T>{flag:Bool} struct Pair<T>{a:T b:T} struct Quad<T>{a:Pair<T> b:Pair<T>} struct Eight<T>{a:Quad<T> b:Quad<T>}'),
        ('untyped-name','let a:Box=Box::<Int>(v:1)',B),
        ('field-mutation','var a=Box::<Int>(v:1)\na.v=2',B),
        ('unsupported-bounds','let a=Box::<Int>(v:1)','struct Box<T:Trait>{v:T}'),
        ('duplicate-params','let a=Box::<Int,Int>(v:1)','struct Box<T,T>{v:T}'),
        ('dead-branch','let a=Box::<Int>(v:1)\nif false {let b=Box::<Bool>(v:1)}',B),
    ]: case(root,name,body,defs)
summary={'total':len(results),'passed':sum(x['passed'] for x in results),'results':results};a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps(summary,indent=2));print(summary['passed'],'/',summary['total']);raise SystemExit(summary['passed']!=summary['total'])
