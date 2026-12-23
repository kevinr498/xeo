#!/usr/bin/env python3
"""Black-box release compiler tests of value structs, their ABI and rejects."""
import argparse,json,pathlib,subprocess,tempfile
p=argparse.ArgumentParser();p.add_argument('--compiler',type=pathlib.Path,required=True);p.add_argument('--report',type=pathlib.Path,required=True);a=p.parse_args();cli=a.compiler.resolve();results=[]
def run(cmd):
 r=subprocess.run([str(x) for x in cmd],capture_output=True,timeout=15);return (r.returncode,r.stdout.decode(errors='replace'),r.stderr.decode(errors='replace'))
def case(root,name,src,want=None):
 d=root/name;d.mkdir();f=d/'t.xeo';f.write_text(src);e=d/'build/t';b=run([cli,'build',f]);ex=run([e]) if b[0]==0 and e.is_file() else None
 ok=(b[0]!=0 and not e.exists()) if want is None else (ex is not None and ex[0]==0 and ex[1]==want)
 results.append({'test':name,'passed':bool(ok),'build':b,'execution':ex});print('PASS' if ok else 'FAIL',name)
pre='import std.io\nstruct P { x: Int y: Int }\nstruct N { p: P label: String }\n'
def src(body,more=''): return pre+more+'\nfn main() {\n'+body+'\n}\n'
with tempfile.TemporaryDirectory() as td:
 root=pathlib.Path(td)
 case(root,'named-fields-unordered',src('let p=P(y: 2,x: 1)\nio.println(p.x)\nio.println(p.y)'),'1\n2\n')
 case(root,'nested-property-from-return',src('io.println(make().p.y)\nio.println(make().label)','fn make() -> N { return N(p: P(y: 8,x: 7),label: "ok") }'),'8\nok\n')
 case(root,'whole-value-copy',src('var a=P(x: 1,y: 2)\nlet b=a\na=P(x: 3,y: 4)\nio.println(b.x)\nio.println(a.x)'),'1\n3\n')
 case(root,'callee-rebind-caller-unchanged',src('let a=P(x: 1,y: 2)\nlet b=change(a)\nio.println(a.x)\nio.println(b.x)','fn change(x: P) -> P { var v=x\nv=P(x: 9,y: v.y)\nreturn v }'),'1\n9\n')
 case(root,'recursive-return',src('io.println(recur(8).x)','fn recur(n: Int) -> P { if n == 0 { return P(x: 0,y: 1) } else { let q=recur(n-1)\nreturn P(x: q.x+1,y: q.y) } }'),'8\n')
 case(root,'multiple-aggregates',src('let a=P(x: 1,y: 2)\nlet b=P(x: 3,y: 4)\nlet c=both(a,b,10)\nio.println(c.x)\nio.println(c.y)','fn both(a:P,b:P, c:Int) -> P { return P(x: a.x + b.x + c,y: a.y+b.y) }'),'14\n6\n')
 case(root,'constructor-source-order',src('let p=P(y: mark(2),x: mark(1))\nio.println(p.x)','fn mark(x:Int) -> Int { io.println(x)\nreturn x }'),'2\n1\n1\n')
 case(root,'missing-field',src('let p=P(x: 1)'))
 case(root,'duplicate-field',src('let p=P(x: 1,x: 2,y: 2)'))
 case(root,'unknown-field',src('let p=P(x: 1,z: 2)'))
 case(root,'incorrect-field-type',src('let p=P(x: "bad",y: 2)'))
 case(root,'unqualified-positional',src('let p=P(1,2)'))
 case(root,'wrong-field-access',src('let p=P(x: 1,y: 2)\nio.println(p.z)'))
 case(root,'field-mutation-unsupported',src('var p=P(x: 1,y: 2)\np.x=2'))
 case(root,'direct-struct-print-unsupported',src('io.println(P(x: 1,y: 2))'))
 case(root,'struct-equality-unsupported',src('let p=P(x: 1,y: 2)\nio.println(p == p)'))
 case(root,'recursive-layout','struct A { a:A }\nfn main() {}')
 case(root,'mutual-layout','struct A { b:B }\nstruct B { a:A }\nfn main() {}')
 case(root,'overwide-layout','struct A {'+' '.join(f'a{i}:Int' for i in range(9))+' }\nfn main() {}')
 case(root,'different-type-same-shape',src('let a=P(x: 1,y: 2)\n let b: Q=a','struct Q { x:Int y:Int }'))
 case(root,'nominal-field-no-coercion','type CustomerId = distinct UInt64\ntype InvoiceId = distinct UInt64\nstruct C { id: CustomerId }\nfn main() { let c=C(id: InvoiceId(3)) }')
summary={'total':len(results),'passed':sum(x['passed'] for x in results),'results':results};a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps(summary,indent=2));print(summary['passed'],'/',summary['total']);raise SystemExit(summary['passed']!=summary['total'])
