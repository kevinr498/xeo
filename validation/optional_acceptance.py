#!/usr/bin/env python3
"""Independent CLI checks for built-in strictly typed Optional/Result values."""
import argparse,pathlib,json,subprocess,tempfile
p=argparse.ArgumentParser();p.add_argument('--compiler',type=pathlib.Path,required=True);p.add_argument('--report',type=pathlib.Path,required=True);a=p.parse_args();cli=a.compiler.resolve();results=[]
def run(cmd):
 r=subprocess.run([str(x) for x in cmd],capture_output=True,timeout=15);return (r.returncode,r.stdout.decode(errors='replace'),r.stderr.decode(errors='replace'))
def case(root,name,src,want=None):
 d=root/name;d.mkdir();f=d/'t.xeo';f.write_text(src);e=d/'build/t';b=run([cli,'build',f]);ex=run([e]) if b[0]==0 and e.is_file() else None
 ok=(b[0]!=0 and not e.exists()) if want is None else (ex is not None and ex[0]==0 and ex[1]==want)
 results.append({'test':name,'passed':bool(ok),'build':b,'execution':ex});print('PASS' if ok else 'FAIL',name)
def src(body,more=''): return 'import std.io\n'+more+'\nfn main() {\n'+body+'\n}\n'
o='Some(v)=>{io.println(v)} None=>{io.println("none")}'
r='Ok(v)=>{io.println(v)} Err(e)=>{io.println(e)}'
with tempfile.TemporaryDirectory() as td:
 root=pathlib.Path(td)
 case(root,'optional-some',src('match Optional<Int>.Some(value:42) {'+o+'}'),'42\n')
 case(root,'optional-none',src('match Optional<Int>.None() {'+o+'}'),'none\n')
 case(root,'result-ok',src('match Result<Int,String>.Ok(value:42) {'+r+'}'),'42\n')
 case(root,'result-err',src('match Result<Int,String>.Err(error:"failed") {'+r+'}'),'failed\n')
 case(root,'canonical-int64',src('let x:Optional<Int64> = Optional<Int>.Some(value:8)\nmatch x {'+o+'}'),'8\n')
 case(root,'adjacent-type-close',src('let x:Optional<Int>=Optional<Int>.Some(value:9)\nmatch x {'+o+'}'),'9\n')
 case(root,'qualified-instantiation-match',src('match Optional<Int>.Some(value:4) {Optional<Int64>.Some(v)=>{io.println(v)} Optional<Int>.None=>{}}'),'4\n')
 case(root,'nested-result-optional',src('match foo() {Ok(x)=>{match x {'+o+'}} Err(e)=>{io.println(e)}}','fn foo()->Result<Optional<Int>,String> { return Result<Optional<Int>,String>.Ok(value:Optional<Int>.Some(value:42)) }'),'42\n')
 case(root,'nominal-payload',src('let x=Optional<CustomerId>.Some(value:CustomerId(43))\nmatch x {Some(v)=>{io.println(unwrap(v))} None=>{}}','type CustomerId=distinct UInt64'),'43\n')
 case(root,'aggregate-payload',src('let x=Optional<P>.Some(value:P(x:9))\nmatch x {Some(p)=>{io.println(p.x)} None=>{}}','struct P {x:Int}'),'9\n')
 case(root,'copy-on-rebind',src('var x=Optional<Int>.Some(value:7)\nlet y=x\nx=Optional<Int>.None()\nmatch y {'+o+'}'),'7\n')
 case(root,'function-arg-and-return',src('match choose(Optional<Int>.Some(value:8)) {'+o+'}','fn choose(a:Optional<Int>)->Optional<Int> {return a}'),'8\n')
 case(root,'absent-no-null',src('let x:Optional<Int> = null'))
 case(root,'no-conversion-to-option',src('let x:Optional<Int> = 42'))
 case(root,'wrong-option-arity',src('let x=Optional<Int,String>.None()'))
 case(root,'wrong-result-arity',src('let x=Result<Int>.Ok(value:1)'))
 case(root,'wrong-payload',src('let x=Optional<Int>.Some(value:"bad")'))
 case(root,'wrong-result-payload',src('let x=Result<Int,String>.Err(error:42)'))
 case(root,'nonexhaustive',src('match Optional<Int>.None(){None=>{}}'))
 case(root,'wrong-instantiation',src('let x:Optional<Int> = Optional<Int8>.None()'))
 case(root,'result-error-type-identity',src('let x:Result<Int,String> = Result<Int,Bool>.Ok(value:42)'))
 case(root,'nominal-option-mismatch',src('let x:Optional<CustomerId> = Optional<InvoiceId>.None()','type CustomerId=distinct UInt64\ntype InvoiceId=distinct UInt64'))
 case(root,'wrong-qualifier',src('match Optional<Int>.None(){Optional<String>.None=>{} Some(v)=>{}}'))
 case(root,'unit-argument',src('let x=Optional<Unit>.None()'))
 case(root,'arbitrary-user-generic-unsupported',src('let x=Unknown<Int>.None()'))
 case(root,'cycle-through-optional','struct A { b:Optional<A> }\nfn main() {}')
 case(root,'oversized-payload','struct A {'+' '.join('f'+str(i)+':Int' for i in range(8))+'}\nfn main(){let x=Optional<A>.None()}')
summary={'total':len(results),'passed':sum(x['passed'] for x in results),'results':results};a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps(summary,indent=2));print(summary['passed'],'/',summary['total']);raise SystemExit(summary['passed']!=summary['total'])
