#!/usr/bin/env python3
"""Independent exact upper-sum relational proof and native differential checks."""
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
def vertices_oracle(limits,maximum):
    from fractions import Fraction
    (lo0,hi0),(lo1,hi1)=limits
    corners=[(lo0,lo1),(hi0,lo1),(hi0,hi1),(lo0,hi1)]
    out=set(v for v in corners if sum(v)<=maximum)
    for i,a in enumerate(corners):
        b=corners[(i+1)%4]
        fa=sum(a)-maximum;fb=sum(b)-maximum
        if fa*fb<0:
            t=Fraction(fa,fa-fb);v=tuple(Fraction(a[j])+t*(b[j]-a[j]) for j in (0,1))
            assert all(q.denominator==1 for q in v)
            out.add(tuple(int(q) for q in v))
    return sorted(out)
def bounds(label,src,exe,rep,expected_limits,expected,maximum):
    row=next(r for r in rep["proven_properties"] if r.get("algorithm")=="checked_affine_integer_sum_polytope_v1")
    actual=(int(row["result_min"]),int(row["result_max"]))
    record(label+"-exact-result-extrema",actual==expected)
    limits=[(int(q["box_min"]),int(q["box_max"])) for q in row["parameters"]]
    vertices=[tuple(map(int,v)) for v in row["vertices"]]
    record(label+"-exact-integral-clipped-vertices",limits==expected_limits and vertices==vertices_oracle(limits,maximum) and row["sum_relation"]=={"coefficient_x":"1","coefficient_y":"1","maximum_sum":str(maximum)} and not any("cardinality" in q for q in row["parameters"]))
    record(label+"-source-native-evidence-bound",rep["source_sha256"]==hashlib.sha256(src.read_bytes()).hexdigest() and rep["executable_sha256"]==hashlib.sha256(exe.read_bytes()).hexdigest() and len(rep["proof_evidence_sha256"])==64 and row.get("enumerated") is False)
    params=",".join(f"{q['name']}:{q['type']}" for q in row["parameters"])
    box=",".join(f"{a}:{b}" for a,b in limits);vs=",".join(f"{a}:{b}" for a,b in vertices)
    canon=(f"xeo-checked-contracts-v5\nsource.sha256={rep['source_sha256']}\nmodel=checked-typed-ir\n"
        f"sum-relational-affine\t{row['function']}\t{params}\t{row['return_type']}\t{str(row['has_requires']).lower()}\t{box}\t1:1:{maximum}\t{vs}\t{actual[0]}:{actual[1]}\t{row['expression_nodes']}\n").encode()
    digest=hashlib.sha256(canon).hexdigest()
    needle=b"XEO_CHECKED_CONTRACTS_V5\0"+canon+b"\0"+digest.encode()+b"\0";binary=exe.read_bytes();pos=binary.find(needle)
    phoff=struct.unpack_from("<Q",binary,32)[0];n=struct.unpack_from("<H",binary,56)[0];readonly=False
    for i in range(n):
        ty,flags,off,_,_,size,_,_=struct.unpack_from("<IIQQQQQQ",binary,phoff+56*i)
        if ty==1 and flags==4 and pos>=off and pos+len(needle)<=off+size:readonly=True
    provenance=json.loads((exe.parent/"main.provenance.json").read_text())
    record(label+"-canonical-v5-hash-and-readonly-ELF",readonly and rep["proof_evidence_sha256"]==digest and provenance["contract_proof_evidence_sha256"]==digest)
    return row
try:
    with tempfile.TemporaryDirectory(prefix="xeo-sum-relational-affine-") as tmp:
        stage=pathlib.Path(tmp);mx=2**64-1
        pre=f"amount<= {mx} - balance && amount>0"
        credit=contract("credit","balance:UInt64,amount:UInt64","UInt64",pre,"result==balance+amount","balance+amount")
        rng=random.Random(0x58454f65);pairs=[(0,1),(mx-1,1),(0,mx),(mx-2,2)]
        for _ in range(24):
            amount=rng.randint(1,mx);balance=rng.randint(0,mx-amount);pairs.append((balance,amount))
        src,exe,rep=build(stage,"wide-credit","import std.io\n"+credit+"fn main(){\n"+"\n".join(f"io.println(credit(UInt64({x}),UInt64({y})))" for x,y in pairs)+"\n}\n")
        row=bounds("wide-credit",src,exe,rep,[(0,mx),(1,mx)],(1,mx),mx)
        q=run(exe);record("native-wide-credit-random-and-boundary",q.returncode==0 and q.stdout=="".join(f"{x+y}\n" for x,y in pairs).encode())
        old=exe.read_bytes();record("reproducible-sum-proof-artifact",run(cli,"build",src).returncode==0 and exe.read_bytes()==old)
        for label,x,y in [("max-plus-one",mx,1),("overflow-by-one",mx-2,3),("zero-amount",10,0)]:
            _,ex,_=build(stage,label,credit+f"fn main(){{let x=credit(UInt64({x}),UInt64({y}))}}")
            record(label+"-actual-native-gate",run(ex).returncode==78)
        strict=contract("f","x:UInt64,y:UInt64","UInt64",f"y<{mx}-x","result==x+y","x+y")
        f,e,r=build(stage,"strict-sum-bound","import std.io\n"+strict+f"fn main(){{io.println(f(UInt64({mx-1}),UInt64(0)))}}")
        bounds("strict-sum-bound",f,e,r,[(0,mx),(0,mx)],(0,mx-1),mx-1);record("strict-native-maximum",run(e).stdout==f"{mx-1}\n".encode())
        _,e,_=build(stage,"strict-equal-max-excluded",strict+f"fn main(){{let result=f(UInt64({mx-1}),UInt64(1))}}")
        record("strict-equal-max-native-gate",run(e).returncode==78)
        for i in range(12):
            # Keep small actual domains at the UInt64 ceiling so the order
            # relation cuts the box rather than being redundant.
            lo=mx-rng.randint(4,12);hi=mx-rng.randint(0,3)
            yl=rng.randint(0,3);yh=rng.randint(5,13)
            pairs=[(x,y) for x in range(lo,hi+1) for y in range(yl,yh+1) if x+y<=mx]
            if not pairs:
                lo,hi,yl,yh=mx-7,mx-1,0,10;pairs=[(x,y) for x in range(lo,hi+1) for y in range(yl,yh+1) if x+y<=mx]
            if i%2:
                body=f"{mx}-x-y";vals=[mx-x-y for x,y in pairs]
            else:
                body="x+y";vals=[x+y for x,y in pairs]
            pre=f"x>={lo} && x<={hi} && y>={yl} && y<={yh} && y<={mx}-x"
            fun=contract("f","x:UInt64,y:UInt64","UInt64",pre,"result=="+body,body)
            txt="import std.io\n"+fun+"fn main(){\n"+"\n".join(f"io.println(f(UInt64({x}),UInt64({y})))" for x,y in pairs)+"\n}\n"
            f,e,r=build(stage,"grid-"+str(i),txt)
            bounds("grid-"+str(i),f,e,r,[(lo,hi),(yl,yh)],(min(vals),max(vals)),mx)
            q=run(e);record("grid-"+str(i)+"-all-admitted-native-values",q.returncode==0 and q.stdout=="".join(f"{z}\n" for z in vals).encode())
        point=contract("f","x:UInt64,y:UInt64","UInt64",f"x>={mx} && y<=0 && y<={mx}-x","result==x+y","x+y")
        f,e,r=build(stage,"point","import std.io\n"+point+f"fn main(){{io.println(f(UInt64({mx}),UInt64(0)))}}")
        bounds("point",f,e,r,[(mx,mx),(0,0)],(mx,mx),mx);record("point-native",run(e).stdout==f"{mx}\n".encode())
        reject(stage,"empty-sum-domain",contract("f","x:UInt64,y:UInt64","UInt64",f"x>={mx} && y>0 && y<={mx}-x","result==x+y","x+y"))
        reject(stage,"checked-intermediate-overflow-not-hidden",contract("f","x:UInt64,y:UInt64","UInt64",f"y<={mx}-x","result==x","(x+1)-1"))
        reject(stage,"false-postcondition",contract("f","x:UInt64,y:UInt64","UInt64",f"y<={mx}-x","result>0","x+y"))
        reject(stage,"nonlinear-sum-relation-body",contract("f","x:UInt64,y:UInt64","UInt64",f"y<={mx}-x","result==x*y","x*y"))
        reject(stage,"nontotal-subtraction-bound",contract("f","x:UInt64,y:UInt64","UInt64",f"y<={mx-1}-x","result==x+y","x+y"))
        reject(stage,"mixed-orders-outside-subset",contract("f","x:UInt64,y:UInt64","UInt64",f"y<={mx}-x && x>=y","result==x+y","x+y"))
        reject(stage,"unsupported-disjunction",contract("f","x:UInt64,y:UInt64","UInt64",f"y<={mx}-x || y==0","result==x+y","x+y"))
finally:
    a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps({"total":len(results),"passed":sum(x["passed"] for x in results),"results":results},indent=2)+"\n")
print(f"{len(results)}/{len(results)} exact sum relational checks passed")
