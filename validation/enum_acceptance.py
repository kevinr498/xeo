#!/usr/bin/env python3
"""Independent CLI checks of enum construction and exhaustive matching."""
import argparse,pathlib,json,subprocess,tempfile
p=argparse.ArgumentParser();p.add_argument('--compiler',type=pathlib.Path,required=True);p.add_argument('--report',type=pathlib.Path,required=True);a=p.parse_args();cli=a.compiler.resolve();results=[]
def run(cmd):
 r=subprocess.run([str(x) for x in cmd],capture_output=True,timeout=15);return (r.returncode,r.stdout.decode(errors='replace'),r.stderr.decode(errors='replace'))
def case(root,name,src,want=None):
 d=root/name;d.mkdir();f=d/'t.xeo';f.write_text(src);e=d/'build/t';b=run([cli,'build',f]);ex=run([e]) if b[0]==0 and e.is_file() else None
 ok=(b[0]!=0 and not e.exists()) if want is None else (ex is not None and ex[0]==0 and ex[1]==want)
 results.append({'test':name,'passed':bool(ok),'build':b,'execution':ex});print('PASS' if ok else 'FAIL',name)
pre='import std.io\nenum Status { Pending Paid(amount: Int, note: String) Failed(reason: String) }\n'
def src(body,more=''): return pre+more+'\nfn main() {\n'+body+'\n}\n'
arms='Pending => { io.println("pending") } Paid(amount,note) => { io.println(amount)\nio.println(note) } Failed(reason) => { io.println(reason) }'
with tempfile.TemporaryDirectory() as td:
 root=pathlib.Path(td)
 case(root,'unit-construct',src('let s=Status.Pending()\nmatch s {'+arms+'}'),'pending\n')
 case(root,'named-payload-order',src('let s=Status.Paid(note:"ok",amount:42)\nmatch s {'+arms+'}'),'42\nok\n')
 case(root,'qualified-match',src('match Status.Failed(reason:"failure") {Status.Pending=>{io.println("pending")} Status.Paid(a,n)=>{io.println(a)} Status.Failed(reason)=>{io.println(reason)}}'),'failure\n')
 case(root,'payload-ignore',src('match Status.Paid(amount:42,note:"ignored") { Pending=>{} Paid(a,_)=>{io.println(a)} Failed(_)=>{} }'),'42\n')
 case(root,'all-arms-return',src('io.println(get(Status.Paid(amount:42,note:"x")))','fn get(s:Status)->Int { match s {Pending=>{return 0} Paid(a,_)=>{return a} Failed(_)=>{return 1}} }'),'42\n')
 case(root,'evaluate-once',src('match generate() {'+arms+'}','fn generate()->Status {io.println("once")\nreturn Status.Pending()}'),'once\npending\n')
 case(root,'rebind-safe-copy',src('var s=Status.Paid(amount:9,note:"old")\n let c=s\ns=Status.Pending()\nmatch c {'+arms+'}'),'9\nold\n')
 case(root,'recursive-value-return',src('match get(6) {'+arms+'}','fn get(n:Int)->Status {if n==0 {return Status.Paid(amount:1,note:"done")} else {return get(n-1)} }'),'1\ndone\n')
 case(root,'enum-inside-struct',src('let s=Box(value:Status.Failed(reason:"nested"))\nmatch s.value {'+arms+'}','struct Box {value:Status}'),'nested\n')
 case(root,'struct-inside-enum',src('let s=Wrapped.Item(value:P(x:5))\nmatch s {Item(p)=>{io.println(p.x)} Empty=>{}}','struct P {x:Int}\nenum Wrapped {Item(value:P) Empty}'),'5\n')
 case(root,'nonexhaustive',src('match Status.Pending() {Pending=>{}}'))
 case(root,'duplicate-arm',src('match Status.Pending() {Pending=>{} Pending=>{} Paid(a,n)=>{} Failed(r)=>{}}'))
 case(root,'unknown-arm',src('match Status.Pending() {Pending=>{} Paid(a,n)=>{} Failed(r)=>{} Other=>{}}'))
 case(root,'foreign-qualifier',src('match Status.Pending() {Other.Pending=>{} Paid(a,n)=>{} Failed(r)=>{}}','enum Other {Pending}'))
 case(root,'wrong-binder-count',src('match Status.Pending() {Pending=>{} Paid(a)=>{} Failed(r)=>{}}'))
 case(root,'duplicate-binder',src('match Status.Pending() {Pending=>{} Paid(a,a)=>{} Failed(r)=>{}}'))
 case(root,'scope-escape',src('match Status.Pending() {Pending=>{} Paid(a,n)=>{} Failed(r)=>{}}\nio.println(a)'))
 case(root,'wrong-field-type',src('let s=Status.Paid(amount:"bad",note:"x")'))
 case(root,'missing-payload-field',src('let s=Status.Paid(amount:1)'))
 case(root,'positional-payload',src('let s=Status.Paid(1,"x")'))
 case(root,'direct-payload-read',src('let s=Status.Paid(amount:1,note:"x")\nio.println(s.amount)'))
 case(root,'wrong-nominal-enum',src('let s:Status=Other.Pending()','enum Other {Pending}'))
 case(root,'nonenum-match',src('match 42 {Pending=>{}}'))
 case(root,'cycle','enum E {Node(value:E)}\nfn main(){}')
 case(root,'mixed-cycle','struct S { e:E }\nenum E {Node(value:S)}\nfn main(){}')
summary={'total':len(results),'passed':sum(x['passed'] for x in results),'results':results};a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps(summary,indent=2));print(summary['passed'],'/',summary['total']);raise SystemExit(summary['passed']!=summary['total'])
