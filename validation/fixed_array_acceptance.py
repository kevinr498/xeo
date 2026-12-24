#!/usr/bin/env python3
"""Independent native fixed-array acceptance: type, layout, ABI, bounds and order."""
import argparse,hashlib,json,pathlib,subprocess,tempfile,random
p=argparse.ArgumentParser();p.add_argument("--compiler",type=pathlib.Path,required=True);p.add_argument("--report",type=pathlib.Path,required=True);a=p.parse_args();cli=a.compiler.resolve();results=[]
def run(cmd):
 r=subprocess.run([str(x) for x in cmd],capture_output=True,timeout=25);return r.returncode,r.stdout.decode(errors="replace"),r.stderr.decode(errors="replace")
def case(root,label,body,defs="",want=None,status=0,repro=False,diag=None):
 d=root/label;d.mkdir();src=d/"t.xeo";src.write_text("import std.io\n"+defs+"\nfn main(){\n"+body+"\n}\n");exe=d/"build/t"
 b=run([cli,"build",src]);ex=run([exe]) if b[0]==0 and exe.is_file() else None
 good=(b[0]!=0 and not exe.exists()) if want is None else (ex is not None and ex[0]==status and ex[1]==want)
 if diag and good:good=b[0]==1 and diag in b[2]
 if repro and good:
  first=hashlib.sha256(exe.read_bytes()).hexdigest();exe.unlink();again=run([cli,"build",src]);good=again[0]==0 and hashlib.sha256(exe.read_bytes()).hexdigest()==first
 results.append({"test":label,"passed":bool(good),"build":b,"execution":ex});print("PASS" if good else "FAIL",label,flush=True)
 if not good:print("  ",b[:2],b[2][-600:],ex,flush=True)
with tempfile.TemporaryDirectory(prefix="xeo-fixed-array-") as td:
 root=pathlib.Path(td)
 case(root,"demonstrate-native-index-length","let a:[UInt64;4]=[10,20,30,40]\nlet i:UInt64=2\nio.println(a[i])\nio.println(a.len)",want="30\n4\n",repro=True)
 case(root,"copy-whole-reassignment","var a:[UInt8;3]=[1,2,3]\nlet b=a\na=[4,5,6]\nio.println(b[2])\nio.println(a[2])",want="3\n6\n")
 case(root,"call-and-return-native-array","let v=make()\nlet w=echo(v)\nio.println(get(w,2))\nio.println(get(v,0))",defs="fn make()->[UInt64;3]{return [11,22,33]}\nfn echo(a:[UInt64;3])->[UInt64;3]{return a}\nfn get(a:[UInt64;3],i:UInt64)->UInt64{return a[i]}",want="33\n11\n")
 case(root,"contextual-array-call-literal","io.println(get([5,6,7],1))",defs="fn get(a:[UInt8;3],i:UInt64)->UInt8{return a[i]}",want="6\n")
 case(root,"signed-width-values","let a:[Int8;3]=[-128,0,127]\nio.println(a[0])\nio.println(a[1])\nio.println(a[2])",want="-128\n0\n127\n")
 case(root,"maximum-UInt64-values","let a:[UInt64;2]=[0,18446744073709551615]\nlet i:UInt64=1\nio.println(a[i])",want="18446744073709551615\n")
 case(root,"native-boolean-elements","let a:[Bool;2]=[true,false]\nio.println(a[0])\nio.println(a[1])",want="true\nfalse\n")
 case(root,"nominal-element-preserved","let a:[MeterId;2]=[MeterId(7),MeterId(42)]\nio.println(unwrap(a[1]))",defs="type MeterId=distinct UInt64",want="42\n")
 case(root,"native-struct-stride-and-hidden-return","let a:[Pair;3]=[Pair(a:1,b:2),Pair(a:3,b:4),Pair(a:5,b:65535)]\nlet v=pick(a,2)\nio.println(v.a)\nio.println(v.b)\nio.println(a[1].b)",defs="struct Pair{a:UInt64 b:UInt16}\nfn pick(v:[Pair;3],i:UInt64)->Pair{return v[i]}",want="5\n65535\n4\n",repro=True)
 case(root,"struct-field-string-copy","let a:[Thing;2]=[Thing(name:\"first\",n:1),Thing(name:\"second\",n:2)]\nlet i:UInt64=1\nlet b=a[i]\nio.println(b.name)\nio.println(b.n)",defs="struct Thing{name:String n:UInt64}",want="second\n2\n")
 case(root,"base-before-index-one-evaluation","io.println(make()[index()])",defs='fn make()->[UInt8;3]{io.println("base") return [5,6,7]}\nfn index()->UInt64{io.println("index") return 1}',want="base\nindex\n6\n")
 case(root,"length-evaluates-base-once","io.println(make().len)",defs='fn make()->[UInt8;2]{io.println("once") return [5,6]}',want="once\n2\n")
 case(root,"throwing-array-return-currently-unsupported", 'try {io.println(make().len)} catch Failure as e {io.println(unwrap(e))}',defs='type Failure=distinct UInt64\nfn make()->[UInt8;2] throws Failure {throw Failure(77)}')
 case(root,"length-throwing-scalar-in-base-propagates", 'try {io.println(echo([fail(),2]).len)} catch Failure as e {io.println(unwrap(e))}\nio.println("done")',defs='type Failure=distinct UInt64\nfn fail()->UInt8 throws Failure {throw Failure(77)}\nfn echo(a:[UInt8;2])->[UInt8;2]{return a}',want="77\ndone\n")
 case(root,"max-array-arg-and-return-copy","let a=make()\nlet b=echo(a)\nlet p=b[15]\nio.println(p.a)\nio.println(p.d)",defs="struct Quad{a:UInt64 b:UInt64 c:UInt64 d:UInt64}\nfn make()->[Quad;16]{return ["+",".join(f"Quad(a:{i},b:{i+1},c:{i+2},d:{i+3})" for i in range(16))+"]}\nfn echo(v:[Quad;16])->[Quad;16]{return v}",want="15\n18\n")
 case(root,"mixed-affine-throw-array-literal-denied","let work=allocate(1)\ntry {let a:[Int;2]=[extract(work),fail()]} catch Failure as e {io.println(unwrap(e))}",defs="type Failure=distinct Int\nfn fail()->Int throws Failure {throw Failure(7)}")
 case(root,"left-to-right-literal-initialization","let a:[UInt64;3]=[step(1),step(2),step(3)]\nio.println(a[2])",defs="fn step(x:UInt64)->UInt64{io.println(x) return x}",want="1\n2\n3\n3\n")
 case(root,"max-64-qword-aggregate", "let v=make()\nlet p=v[15]\nio.println(p.a)\nio.println(p.d)",defs="struct Quad{a:UInt64 b:UInt64 c:UInt64 d:UInt64}\nfn make()->[Quad;16]{return ["+",".join(f"Quad(a:{i},b:{i+1},c:{i+2},d:{i+3})" for i in range(16))+"]}",want="15\n18\n")
 rng=random.Random(7132026)
 for n in range(1,17):
  vals=[rng.randrange(0,65536) for _ in range(n)];order=list(range(n));rng.shuffle(order)
  body=f"let a:[UInt16;{n}]=["+",".join(map(str,vals))+"]\n"
  for i in order:body+=f"io.println(read(a,{i}))\n"
  body+="io.println(a.len)"
  expected="".join(str(vals[i])+"\n" for i in order)+str(n)+"\n"
  case(root,f"differential-all-indexes-n{n}",body,defs=f"fn read(a:[UInt16;{n}],i:UInt64)->UInt16{{return a[i]}}",want=expected)
 for label,val in [("length-index",3),("length-plus-one",4),("max-u64-index",18446744073709551615)]:
  case(root,"dynamic-"+label,f'let a:[UInt64;3]=[1,2,3]\nlet i=id({val})\nio.println("before")\nio.println(a[i])\nio.println("unreachable")',defs="fn id(n:UInt64)->UInt64{return n}",want="before\n",status=70)
 for label,body,defs in [
  ("zero-length","let a:[UInt8;0]=[]",""),
  ("too-many-elements","let a:[UInt8;17]=["+",".join("0" for _ in range(17))+"]",""),
  ("too-few-initializers","let a:[UInt8;3]=[1,2]",""),
  ("too-many-initializers","let a:[UInt8;2]=[1,2,3]",""),
  ("missing-context","let a=[1,2]",""),
  ("wrong-element-type","let a:[UInt8;2]=[true,2]",""),
  ("width-overflow","let a:[UInt8;2]=[256,2]",""),
  ("wrong-nominal-element","let a:[MeterId;1]=[InvoiceId(2)]","type MeterId=distinct UInt64\ntype InvoiceId=distinct UInt64"),
  ("implicit-nominal-conversion","let a:[MeterId;1]=[1]","type MeterId=distinct UInt64"),
  ("negative-index","let a:[UInt8;2]=[1,2]\nio.println(a[-1])",""),
  ("literal-index-equal-length","let a:[UInt8;2]=[1,2]\nio.println(a[2])",""),
  ("wrong-index-type","let a:[UInt8;2]=[1,2]\nlet i:UInt8=1\nio.println(a[i])",""),
  ("non-array-index","let a:UInt64=1\nio.println(a[0])",""),
  ("invalid-member","let a:[UInt8;1]=[1]\nio.println(a.count)",""),
  ("nested-array-type","let a:[[UInt8;2];2]=[[1,2],[3,4]]",""),
  ("direct-string-array","let a:[String;1]=[\"a\"]",""),
  ("affine-array","let a:[Owned<UInt8>;1]=[own(1)]",""),
  ("array-field","let a=Bad(v: 1)","struct Bad{v:[UInt8;1]}"),
  ("array-reference","let a:[UInt8;1]=[1]\nignore(a)","fn ignore(a:&[UInt8;1]){}"),
  ("element-mutation","var a:[UInt8;2]=[1,2]\na[0]=3",""),
  ("too-wide-layout","let a:[Five;16]=["+",".join("Five(a:1,b:2,c:3,d:4,e:5)" for _ in range(16))+"]","struct Five{a:UInt64 b:UInt64 c:UInt64 d:UInt64 e:UInt64}"),
  ("array-length-type-mismatch","let a:[UInt8;2]=[1,2]\nlet b:[UInt8;3]=a",""),
  ("array-equality-not-defined","let a:[UInt8;1]=[1]\nio.println(a==a)",""),
  ("dead-branch-invalid-index","let a:[UInt8;1]=[1]\nif false {io.println(a[1])}","")]:
  case(root,label,body,defs)
 # Independently exercise parser recursion through all newly-admitted shapes.
 case(root,"deep-call-parser-limit","io.println("+"id("*180+"1"+")"*180+")",defs="fn id(x:UInt64)->UInt64{return x}",diag="PAR-002")
 case(root,"deep-unary-parser-limit","io.println("+"!"*180+"true)",diag="PAR-002")
 case(root,"deep-index-parser-limit","let a:[UInt64;1]=[0]\nio.println("+ "a["*180+"0"+"]"*180+")",diag="PAR-002")
 case(root,"deep-array-literal-parser-limit","let a:[UInt64;1]="+ "["*180+"0"+"]"*180,diag="PAR-002")
summary={"total":len(results),"passed":sum(r["passed"] for r in results),"results":results};a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps(summary,indent=2)+"\n");print(f"{summary['passed']}/{summary['total']} fixed-array checks passed");raise SystemExit(summary["passed"]!=summary["total"])
