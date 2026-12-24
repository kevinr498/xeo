#!/usr/bin/env python3
"""Independent relational integer affine proof and native differential checks."""
import argparse,hashlib,json,pathlib,random,struct,subprocess,tempfile
ap=argparse.ArgumentParser();ap.add_argument("--compiler",type=pathlib.Path,required=True);ap.add_argument("--report",type=pathlib.Path,required=True);a=ap.parse_args()
cli=a.compiler.resolve();results=[]
def record(label,cond,detail=None):
    results.append({"test":label,"passed":bool(cond),"detail":detail});print("PASS" if cond else "FAIL",label,flush=True)
    if not cond:raise RuntimeError(label)
def run(*args):return subprocess.run([str(x) for x in args],capture_output=True,timeout=40)
def function(name,args,ret,pre,post,body):
    return f"fn {name}({args})->{ret} "+(f"requires {pre} " if pre is not None else "")+f"ensures {post}{{return {body}}}\n"
def setup(stage,label,text):
    d=stage/label;d.mkdir();src=d/"main.xeo";src.write_text(text);return src,d/"build/main"
def build(stage,label,text):
    src,exe=setup(stage,label,text);r=run(cli,"build",src)
    if r.returncode:print(r.stderr.decode(errors="replace")[-800:])
    record(label+"-build",r.returncode==0 and exe.is_file())
    report=json.loads((exe.parent/"main.verification.json").read_text())
    return src,exe,report
def contract(name,args,ret,pre,post,body):
    return function(name,args,ret,pre,post,body)
def reject(stage,label,text):
    src,exe=setup(stage,label,text+"fn main(){}\n")
    r=run(cli,"verify",src)
    record(label,r.returncode!=0 and not exe.exists(),r.stderr.decode(errors="replace")[:400])
    return r
def proof_row(rep):
    return next(x for x in rep["proven_properties"] if x.get("algorithm")=="checked_affine_integer_order_polytope_v1")
def vertices_oracle(limits,greater,lesser,d):
    # Independently compute exact clipped rectangle corners and crossings.
    from fractions import Fraction
    (lo0,hi0),(lo1,hi1)=limits
    corners=[(lo0,lo1),(hi0,lo1),(hi0,hi1),(lo0,hi1)]
    out=set(v for v in corners if v[greater]-v[lesser]>=d)
    for i,a in enumerate(corners):
        b=corners[(i+1)%4]
        fa=a[greater]-a[lesser]-d;fb=b[greater]-b[lesser]-d
        if fa*fb<0:
            t=Fraction(fa,fa-fb)
            v=tuple(Fraction(a[j])+t*(b[j]-a[j]) for j in (0,1))
            assert all(q.denominator==1 for q in v)
            out.add(tuple(int(q) for q in v))
    return sorted(out)
def bounds(label,src,exe,rep,expected_limits,expected,expected_relation):
    row=proof_row(rep)
    actual=(int(row["result_min"]),int(row["result_max"]))
    record(label+"-exact-result-extrema",actual==expected)
    limits=[(int(q["box_min"]),int(q["box_max"])) for q in row["parameters"]]
    relation=row["relation"];g=relation["greater_parameter"];l=relation["lesser_parameter"];d=int(relation["minimum_difference"])
    vertices=[tuple(map(int,v)) for v in row["vertices"]]
    record(label+"-exact-admitted-vertices",limits==expected_limits and vertices==vertices_oracle(limits,g,l,d) and (g,l,d)==expected_relation and not any("cardinality" in q for q in row["parameters"]))
    record(label+"-source-native-proof-evidence-bound",rep["source_sha256"]==hashlib.sha256(src.read_bytes()).hexdigest() and rep["executable_sha256"]==hashlib.sha256(exe.read_bytes()).hexdigest() and re_full_hex(rep["proof_evidence_sha256"]) and row.get("enumerated") is False)
    params=",".join(f"{q['name']}:{q['type']}" for q in row["parameters"])
    box=",".join(f"{a}:{b}" for a,b in limits);vs=",".join(f"{a}:{b}" for a,b in vertices)
    canon=(f"xeo-checked-contracts-v4\nsource.sha256={rep['source_sha256']}\nmodel=checked-typed-ir\n"
        f"relational-affine\t{row['function']}\t{params}\t{row['return_type']}\t{str(row['has_requires']).lower()}\t{box}\t{g}:{l}:{d}\t{vs}\t{actual[0]}:{actual[1]}\t{row['expression_nodes']}\n").encode()
    digest=hashlib.sha256(canon).hexdigest()
    needle=b"XEO_CHECKED_CONTRACTS_V4\0"+canon+b"\0"+digest.encode()+b"\0";binary=exe.read_bytes();pos=binary.find(needle)
    phoff=struct.unpack_from("<Q",binary,32)[0];n=struct.unpack_from("<H",binary,56)[0];readonly=False
    for i in range(n):
        ty,flags,off,_,_,size,_,_=struct.unpack_from("<IIQQQQQQ",binary,phoff+56*i)
        if ty==1 and flags==4 and pos>=off and pos+len(needle)<=off+size:readonly=True
    provenance=json.loads((exe.parent/"main.provenance.json").read_text())
    record(label+"-canonical-v4-hash-and-readonly-ELF",readonly and rep["proof_evidence_sha256"]==digest and provenance["contract_proof_evidence_sha256"]==digest)
    return row
def re_full_hex(s):return isinstance(s,str) and len(s)==64 and all(x in "0123456789abcdef" for x in s)
try:
    with tempfile.TemporaryDirectory(prefix="xeo-relational-affine-") as tmp:
        stage=pathlib.Path(tmp);mx=2**64-1;maxs=2**63-1;mins=-2**63
        debit=contract("debit","balance:UInt64,amount:UInt64","UInt64","balance>=amount && amount>0","result==balance-amount","balance-amount")
        rng=random.Random(0x58454f62);pairs=[(1,1),(mx,1),(mx,mx),(mx,mx-1),(2,1)]
        for _ in range(24):
            amount=rng.randint(1,mx);balance=rng.randint(amount,mx);pairs.append((balance,amount))
        src,exe,rep=build(stage,"wide-debit","import std.io\n"+debit+"fn main(){\n"+"\n".join(f"io.println(debit(UInt64({x}),UInt64({y})))" for x,y in pairs)+"\n}\n")
        row=bounds("wide-debit",src,exe,rep,[(0,mx),(1,mx)],(0,mx-1),(0,1,0))
        q=run(exe);record("native-wide-debit-random-and-boundary",q.returncode==0 and q.stdout=="".join(f"{x-y}\n" for x,y in pairs).encode())
        original=exe.read_bytes();record("reproducible-relational-artifact",run(cli,"build",src).returncode==0 and exe.read_bytes()==original)
        for label,x,y in [("insufficient",5,6),("zero-amount",10,0)]:
            src2,exe2,_=build(stage,label,debit+f"fn main(){{let x=debit(UInt64({x}),UInt64({y}))}}\n")
            record(label+"-actual-precondition-gate",run(exe2).returncode==78)
        strict=contract("f","x:UInt64,y:UInt64","UInt64","y<x","result==x-y && result>0","x-y")
        f,e,r=build(stage,"strict-reversed","import std.io\n"+strict+f"fn main(){{io.println(f(UInt64({mx}),UInt64(0)))}}\n")
        bounds("strict-reversed",f,e,r,[(0,mx),(0,mx)],(1,mx),(0,1,1));record("strict-native-max",run(e).stdout==f"{mx}\n".encode())
        _,e,_=build(stage,"strict-equal-excluded",strict+"fn main(){let a=f(UInt64(5),UInt64(5))}")
        record("strict-equal-native-gate",run(e).returncode==78)
        # Independent brute-force oracle over small signed boxes, with both
        # orientations and strict/non-strict boundaries. Actual native all
        # admitted points compared to Python, not estimated by the verifier.
        for i in range(12):
            lo,hi=sorted((rng.randint(-8,1),rng.randint(0,8)));jl,jh=sorted((rng.randint(-8,1),rng.randint(0,8)))
            rev=i%2==1;strictness=i%3==0
            rel=("x<y" if strictness else "x<=y") if rev else ("x>y" if strictness else "x>=y")
            pairs=[(x,y) for x in range(lo,hi+1) for y in range(jl,jh+1) if ((y-x) if rev else (x-y))>=int(strictness)]
            if not pairs:
                lo,hi,jl,jh=-2,2,-2,2;pairs=[(x,y) for x in range(lo,hi+1) for y in range(jl,jh+1) if ((y-x) if rev else (x-y))>=int(strictness)]
            vals=[2*x-3*y for x,y in pairs]
            pre=f"x>={lo} && x<={hi} && y>={jl} && y<={jh} && {rel}"
            fun=contract("f","x:Int64,y:Int64","Int64",pre,"result==x*2-y*3","x*2-y*3")
            txt="import std.io\n"+fun+"fn main(){\n"+"\n".join(f"io.println(f(Int64({x}),Int64({y})))" for x,y in pairs)+"\n}\n"
            f,e,r=build(stage,"grid-"+str(i),txt)
            bounds("grid-"+str(i),f,e,r,[(lo,hi),(jl,jh)],(min(vals),max(vals)),(1,0,int(strictness)) if rev else (0,1,int(strictness)))
            q=run(e);record("grid-"+str(i)+"-all-admitted-native-values",q.returncode==0 and q.stdout=="".join(f"{z}\n" for z in vals).encode())
        eq=contract("f","x:Int64,y:Int64","Int64","x>=7 && x<=7 && y>=7 && y<=7 && x>=y","result==0","x-y")
        f,e,r=build(stage,"point","import std.io\n"+eq+"fn main(){io.println(f(Int64(7),Int64(7)))}")
        bounds("point",f,e,r,[(7,7),(7,7)],(0,0),(0,1,0));record("point-native",run(e).stdout==b"0\n")
        reject(stage,"strict-empty-domain",eq.replace("x>=y","x>y"))
        reject(stage,"signed-unbounded-difference-overflow",contract("f","x:Int64,y:Int64","Int64","x>=y","result==x-y","x-y"))
        reject(stage,"checked-intermediate-overflow-not-hidden",contract("f","x:UInt64,y:UInt64","UInt64","x>=y","result==x","(x+1)-1"))
        reject(stage,"false-postcondition",contract("f","x:UInt64,y:UInt64","UInt64","x>=y","result>0","x-y"))
        reject(stage,"nonlinear-relational-body",contract("f","x:UInt64,y:UInt64","UInt64","x>=y","result==x*y","x*y"))
        reject(stage,"multiple-relations-outside-subset",contract("f","x:UInt64,y:UInt64","UInt64","x>=y && y>=x","result==x-y","x-y"))
        reject(stage,"unsupported-arithmetic-relation",contract("f","x:UInt64,y:UInt64","UInt64","x+1>=y","result==x","x"))
        reject(stage,"unsupported-disjunction",contract("f","x:UInt64,y:UInt64","UInt64","x>=y || y>=x","result==x","x"))
finally:
    a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps({"total":len(results),"passed":sum(x["passed"] for x in results),"results":results},indent=2)+"\n")
print(f"{len(results)}/{len(results)} relational affine checks passed")
