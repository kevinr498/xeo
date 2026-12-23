#!/usr/bin/env python3
"""Independent CLI acceptance of nominal and integer width features."""
import argparse, json, pathlib, subprocess, tempfile
p=argparse.ArgumentParser();p.add_argument('--compiler',type=pathlib.Path,required=True);p.add_argument('--report',type=pathlib.Path,required=True);a=p.parse_args();cli=a.compiler.resolve()
results=[]
def run(cmd):
    r=subprocess.run([str(v) for v in cmd],capture_output=True,timeout=15)
    return r.returncode,r.stdout.decode(errors='replace'),r.stderr.decode(errors='replace')
def case(root,name,source,kind,expected=None):
    d=root/name;d.mkdir();f=d/'sample.xeo';f.write_text(source);exe=d/'build/sample'
    b=run([cli,'build',f])
    if kind=='reject': ok=b[0]!=0 and not exe.exists();ex=None
    else:
        ex=run([exe]) if b[0]==0 and exe.is_file() else None
        if kind=='output': ok=bool(ex and ex[0]==0 and ex[1]==expected)
        elif kind=='trap': ok=bool(ex and ex[0]==70 and ex[1]=='')
        else: raise ValueError(kind)
    results.append({'test':name,'passed':ok,'build':b,'execution':ex});print('PASS' if ok else 'FAIL',name)
def prog(body): return 'import std.io\nfn main() {\n'+body+'\n}\n'
ids='type CustomerId = distinct UInt64\ntype InvoiceId = distinct UInt64\n'
with tempfile.TemporaryDirectory() as t:
    root=pathlib.Path(t)
    for bits in (8,16,32,64):
        lo=-(1<<(bits-1));hi=(1<<(bits-1))-1;uh=(1<<bits)-1
        case(root,f'signed-{bits}-literal',prog(f'let x: Int{bits} = {lo}\n let y: Int{bits} = {hi}\n io.println(x)\n io.println(y)'),'output',f'{lo}\n{hi}\n')
        case(root,f'unsigned-{bits}-literal',prog(f'let x: UInt{bits} = {uh}\n io.println(x)'),'output',f'{uh}\n')
        case(root,f'signed-{bits}-overflow',prog(f'var x: Int{bits} = {hi}\n x += 1\n io.println(x)'),'trap')
        case(root,f'unsigned-{bits}-overflow',prog(f'var x: UInt{bits} = {uh}\n x += 1\n io.println(x)'),'trap')
        case(root,f'unsigned-{bits}-underflow',prog(f'var x: UInt{bits} = 0\n x -= 1\n io.println(x)'),'trap')
        case(root,f'signed-{bits}-div',prog(f'let x: Int{bits} = {lo}\n let d: Int{bits} = -1\n io.println(x / d)'),'trap')
        case(root,f'signed-{bits}-range',prog(f'let x: Int{bits} = {hi+1}'),'reject')
        case(root,f'unsigned-{bits}-range',prog(f'let x: UInt{bits} = -1'),'reject')
    case(root,'nominal-round-trip','import std.io\n'+ids+'fn id(a: CustomerId) -> CustomerId { return a }\nfn main() { let a = CustomerId(42)\n io.println(unwrap(id(a))) }','output','42\n')
    case(root,'nominal-incompatible','import std.io\n'+ids+'fn id(a: CustomerId) -> CustomerId { return a }\nfn main() { let a = InvoiceId(42)\n io.println(unwrap(id(a))) }','reject')
    case(root,'nominal-no-implicit','import std.io\n'+ids+'fn main() { let a: CustomerId = 42\n io.println(unwrap(a)) }','reject')
    case(root,'nominal-equality','import std.io\n'+ids+'fn main() { let a = CustomerId(42)\n let b= InvoiceId(42)\n io.println(a == b) }','reject')
    case(root,'nominal-no-raw-print','import std.io\n'+ids+'fn main() { io.println(CustomerId(42)) }','reject')
    case(root,'signed-to-unsigned-negative',prog('let x: Int64 = -1\n io.println(UInt64(x))'),'trap')
    case(root,'unsigned-to-signed-max',prog('let x: UInt64 = 18446744073709551615\n io.println(Int64(x))'),'trap')
    case(root,'unsigned-cross-width',prog('let x: UInt64 = 255\n io.println(UInt8(x))'),'output','255\n')
    case(root,'unsigned-conv-overflow',prog('let x: UInt64 = 256\n io.println(UInt8(x))'),'trap')
    case(root,'no-implicit-widening',prog('let x: Int8 = 7\n let y: Int64 = x\n io.println(y)'),'reject')
    case(root,'no-implicit-narrowing',prog('let x: Int64 = 7\n let y: Int8 = x\n io.println(y)'),'reject')
    case(root,'contextual-literal-vs-expression',prog('let x: Int8 = 1 + 2\n io.println(x)'),'reject')
    case(root,'explicit-checked-conversion',prog('let x: Int8 = Int8(1 + 2)\n io.println(x)'),'output','3\n')
summary={'total':len(results),'passed':sum(x['passed'] for x in results),'results':results};a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps(summary,indent=2));print(summary['passed'], '/',summary['total']);raise SystemExit(summary['passed'] != summary['total'])
