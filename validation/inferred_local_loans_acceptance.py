import argparse, tempfile, pathlib, subprocess, sys, json
if not __debug__: raise SystemExit('Acceptance checks require Python assertions enabled')
parser=argparse.ArgumentParser(description='Independent native inferred-local-loan acceptance')
parser.add_argument('positional_compiler',nargs='?',type=pathlib.Path)
parser.add_argument('--compiler',type=pathlib.Path)
parser.add_argument('--report',type=pathlib.Path)
args=parser.parse_args()
if (args.positional_compiler is None)==(args.compiler is None):
 parser.error('Specify exactly one compiler path, positional or --compiler')
xeo=str((args.compiler or args.positional_compiler).resolve());count=[0,0];results=[]
def call(args): return subprocess.run(args,capture_output=True,text=True,timeout=30)
def positive(label,src,want):
 with tempfile.TemporaryDirectory(prefix='xeo073-') as d:
  p=pathlib.Path(d)/'main.xeo'; p.write_text('import std.io\n'+src); out=p.with_name('main')
  r=call([xeo,'build',str(p),'-o',str(out)]); assert r.returncode==0,(label,r.stderr,r.stdout)
  assert out.read_bytes()[:4]==b'\x7fELF',label
  r=call([str(out)]); assert (r.returncode,r.stdout)==(0,want),(label,r.returncode,r.stdout,r.stderr)
 count[0]+=1; results.append({'test':label,'passed':True,'kind':'native_elf_positive'}); print('PASS',label,flush=True)
def negative(label,src,code='BORROW-004',heap=False):
 with tempfile.TemporaryDirectory(prefix='xeo073-') as d:
  p=pathlib.Path(d)/'main.xeo'; p.write_text(('import std.heap\n' if heap else '')+src)
  if heap: p.with_name('xeo.toml').write_text('[security]\ndefault="deny"\n[memory.heap]\npages=1\n')
  r=call([xeo,'check',str(p)]); assert r.returncode!=0 and (not code or code in r.stderr+r.stdout),(label,r.stderr,r.stdout)
 count[1]+=1; results.append({'test':label,'passed':True,'kind':'compiler_rejection'}); print('REJECT',label,flush=True)
positive('shared independent local','fn main(){var x=5 let r=&x let s=&x io.println(*r+*s) x=7 io.println(x)}','10\n7\n')
positive('exclusive sequential','fn main(){var x=1 let r=&mut x; *r=42 io.println(*r) let s=&mut x; *s+=2 io.println(*s) io.println(x)}','42\n44\n44\n')
positive('condition last use','fn main(){var x=3 let r=&x if *r==3{x=9}else{x=8} io.println(x)}','9\n')
for flag in ('true','false'):
 positive('branch '+flag,f'fn choose(b:Bool){{var x=3 let r=&x if b{{io.println(*r)}}else{{x=7 io.println(x)}} x=9 io.println(x)}} fn main(){{choose({flag})}}',('3' if flag=='true' else '7')+'\n9\n')
positive('loop reentry','fn main(){var x:UInt64=0 while x<1000{let r=&mut x; *r+=1} io.println(x)}','1000\n')
positive('loop exit last-use','fn main(){var x=0 let r=&mut x while *r<1000{*r+=1} io.println(x)}','1000\n')
positive('root shadowing','fn main(){var x=1 let outer=&mut x if true{var x=5 let inner=&mut x; *inner+=1 io.println(*inner) io.println(x)} *outer+=2 io.println(*outer) io.println(x)}','6\n6\n3\n3\n')
positive('enum tag read last use','enum E{A(v:Int) B} fn main(){var e=E.A(v:6) let r=&e match *r{A(v)=>{io.println(v) e=E.B()} B=>{e=E.A(v:7)}} match e {A(v)=>{io.println(v)} B=>{io.println(8)}}}','6\n8\n')
positive('struct copy return','struct P{x:Int y:Int} fn f()->P{var p=P(x:3,y:4) let edit=&mut p; *edit=P(x:5,y:6) return *edit} fn main(){let p=f() io.println(p.x+p.y)}','11\n')
positive('ordinary ref call interop','fn read(v:&Int)->Int{return *v} fn bump(v:&mut Int){*v+=1} fn main(){var x=8 let r=&x io.println(read(&x)+*r) bump(&mut x) io.println(x)}','16\n9\n')
positive('recoverable caught loan','type Fault=distinct Int fn fail() throws Fault{throw Fault(9)} fn main(){var x=8 let r=&mut x try{*r+=1 fail()}catch Fault{io.println(*r)}finally{*r+=2} io.println(x)}','9\n11\n')
positive('finally on early return','fn f()->Int{var x=3 let r=&x try{return 8}finally{io.println(*r)}} fn main(){io.println(f())}','3\n8\n')
positive('local loan abandoned before catch','type Fault=distinct Int fn fail() throws Fault{throw Fault(1)} fn main(){var x=1 try{let r=&mut x; *r+=1 fail()}catch Fault{x+=3} io.println(x)}','5\n')
positive('64 simultaneous shared loans','fn main(){var x=1 '+''.join(f'let r{i}=&x ' for i in range(64))+' io.println('+'+'.join(f'*r{i}' for i in range(64))+') x=2 io.println(x)}','64\n2\n')
N=[('shared write','fn main(){var x=1 let r=&x x=2 let y=*r}'),('exclusive read','fn main(){var x=1 let r=&mut x let a=x let y=*r}'),('exclusive direct write','fn main(){var x=1 let r=&mut x x=2 let y=*r}'),('shared exclusive overlap','fn main(){var x=1 let r=&x let s=&mut x let y=*r+*s}'),('exclusive shared overlap','fn main(){var x=1 let r=&mut x let s=&x let y=*r+*s}'),('two exclusive overlap','fn main(){var x=1 let r=&mut x let s=&mut x let y=*r+*s}'),('exclusive nested borrow','fn g(v:&Int)->Int{return *v} fn main(){var x=1 let r=&mut x let y=g(&x)+*r}'),('shared nested mut','fn g(v:&mut Int)->Int{*v+=1 return *v} fn main(){var x=1 let r=&x let y=g(&mut x)+*r}'),('branch merge','fn main(){var x=1 let r=&x if true{x=2}else{} let y=*r}'),('loop backedge','fn main(){var x=1 var n=0 let r=&x while n<2{let y=*r x=2 n+=1}}'),('catch liveness','type Fault=distinct Int fn fail() throws Fault{throw Fault(1)} fn main(){var x=1 let r=&x try{x=2 fail()}catch Fault{let y=*r}}'),('finally liveness','type Fault=distinct Int fn fail() throws Fault{throw Fault(1)} fn main(){var x=1 let r=&x try{fail()}catch Fault{x=2}finally{let y=*r}}'),('return through finally','fn f()->Int{var x=1 let r=&x try{x=2 return 3}finally{let y=*r}} fn main(){let y=f()}'),('whole-expression write','fn main(){var x=1 let r=&x x=*r}'),('array root','fn main(){let x:[Int;2]=[1,2] let r=&x}'),('affine root','fn main(){let x=own(1) let r=&x}'),('arena root','fn main(){let x=allocate(1) let r=&x}'),('65 loans','fn main(){let x=1 '+''.join(f'let r{i}=&x ' for i in range(65))+'}')]
for label,src in N: negative(label,src)
negative('approved heap root','fn main(){let h=heap.box(1) let r=&h}',heap=True)
for label,src in [('reference copy','fn main(){let x=1 let r=&x let s=r}'),('reference reborrow','fn main(){let x=1 let r=&x let s=&r}'),('ref forwarding','fn f(v:&Int){} fn main(){let x=1 let r=&x f(r)}'),('ref return','fn f()->Int{let x=1 let r=&x return r} fn main(){let y=f()}'),('ref container','fn main(){let x=1 let r=&x let a:[Int;1]=[r]}'),('write shared','fn main(){var x=1 let r=&x; *r=2}'),('mut immutable','fn main(){let x=1 let r=&mut x}'),('ref rebind','fn main(){var x=1 let r=&x r=&x}'),('subobject root','struct P{x:Int} fn main(){let p=P(x:1) let r=&p.x}')]: negative(label,src,code=None)
summary={'total':len(results),'passed':len(results),'positive_real_ELF':count[0],'negative_compiler':count[1],'results':results}
if args.report:
 args.report.parent.mkdir(parents=True,exist_ok=True)
 args.report.write_text(json.dumps(summary,indent=2)+'\n')
print(json.dumps({k:v for k,v in summary.items() if k!='results'}))
