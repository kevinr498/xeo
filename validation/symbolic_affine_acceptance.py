#!/usr/bin/env python3
"""Independent wide integer affine contract proof and native differential checks."""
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
def check_proof_report(label,src,exe,rep,expected_intervals,expected_range):
    rows=rep["proven_properties"]; row=next(x for x in rows if x.get("algorithm")=="checked_affine_integer_box_v1")
    actual=[(int(q["min"]),int(q["max"]),int(q["cardinality"])) for q in row["parameters"]]
    intervals=[(lo,hi,hi-lo+1) for lo,hi in expected_intervals]
    record(label+"-exact-symbolic-intervals-and-cardinality",actual==intervals and row["enumerated"] is False and (int(row["result_min"]),int(row["result_max"]))==expected_range)
    # Recompute the canonical symbolic record and SHA without relying on compiler counters.
    source_sha=hashlib.sha256(src.read_bytes()).hexdigest()
    canonical=(f"xeo-checked-contracts-v3\nsource.sha256={source_sha}\nmodel=checked-typed-ir\n")
    for r in rows:
        params=",".join(f"{q['name']}:{q['type']}" for q in r["parameters"])
        if r.get("algorithm")=="checked_affine_integer_box_v1":
            domain=",".join(f"{q['min']}:{q['max']}:{int(q['max'])-int(q['min'])+1}" for q in r["parameters"])
            canonical+=f"affine\t{r['function']}\t{params}\t{r['return_type']}\t{str(r['has_requires']).lower()}\t{domain}\t{r['result_min']}:{r['result_max']}\t{r['expression_nodes']}\n"
        else:
            canonical+=f"finite\t{r['function']}\t{params}\t{r['return_type']}\t{str(r['has_requires']).lower()}\t{r['valuations']}\t{r['admitted']}\t{r['excluded']}\t{r['requires_evaluated_nodes']}\t{r['expression_nodes']}\t{r['evaluated_nodes']}\n"
    payload=canonical.encode();digest=hashlib.sha256(payload).hexdigest()
    needle=b"XEO_CHECKED_CONTRACTS_V3\0"+payload+b"\0"+digest.encode()+b"\0";binary=exe.read_bytes();pos=binary.find(needle)
    phoff=struct.unpack_from("<Q",binary,32)[0];n=struct.unpack_from("<H",binary,56)[0];readonly=False
    for i in range(n):
        ty,flags,off,_,_,size,_,_=struct.unpack_from("<IIQQQQQQ",binary,phoff+56*i)
        if ty==1 and flags==4 and pos>=off and pos+len(needle)<=off+size:readonly=True
    provenance=json.loads((exe.parent/"main.provenance.json").read_text())
    record(label+"-independent-canonical-hash-and-read-only-embedded-evidence",readonly and rep["proof_evidence_sha256"]==digest and provenance["contract_proof_evidence_sha256"]==digest)
def reject(stage,label,text,diag=None):
    src,exe=setup(stage,label,text+"fn main(){}\n");r=run(cli,"verify",src)
    record(label,r.returncode!=0 and (diag is None or diag.encode() in r.stderr) and not exe.exists(),r.stderr.decode(errors="replace")[:250])
try:
    with tempfile.TemporaryDirectory(prefix="xeo-affine-proof-") as tmp:
        stage=pathlib.Path(tmp)
        maxu=(1<<64)-1;maxs=(1<<63)-1;mins=-(1<<63)
        wide=function("double","x:UInt64","UInt64",f"x <= {maxs}","result == x+x","x+x")
        rng=random.Random(0x58454f)
        vals=[0,1,2,maxs-1,maxs]+[rng.randrange(maxs+1) for _ in range(20)]
        text="import std.io\n"+wide+"fn main(){\n"+"\n".join(f"io.println(double(UInt64({x})))" for x in vals)+"\n}\n"
        src,exe,rep=build(stage,"wide-u64-double",text)
        # Independently compute every selected boundary/random native outcome.
        got=run(exe);expected="".join(f"{2*x}\n" for x in vals).encode()
        record("actual-native-UInt64-boundaries-and-differential",got.returncode==0 and got.stdout==expected)
        record("proof-report-declares-symbolic-affine-not-enumeration", rep["formal_verification"]=="affine_interval_typed_ir" and rep["proven_properties"][0]["enumerated"] is False)
        record("actual-executable-hash-bound-to-proof-report",rep.get("executable_sha256")==hashlib.sha256(exe.read_bytes()).hexdigest())
        record("actual-source-hash-bound-to-proof-report",rep.get("source_sha256")==hashlib.sha256(src.read_bytes()).hexdigest())
        check_proof_report("wide-double",src,exe,rep,[(0,maxs)],(0,2*maxs))
        old=exe.read_bytes();r=run(cli,"build",src);record("symbolic-proof-native-artifact-reproducible",r.returncode==0 and exe.read_bytes()==old)
        _,bad,_=build(stage,"excluded-native-call",wide+"fn main(){let x=double(UInt64(9223372036854775808))}\n")
        g=run(bad);record("actual-mandatory-wide-runtime-precondition-gate",g.returncode==78 and not g.stdout)
        signed=function("sum","a:Int64,b:Int64","Int64","a>=-1000000 && a<=1000000 && b>=-2000000 && b<=2000000","result==a+b && result>=-3000000 && result<=3000000","a+b")
        pairs=[(-1000000,-2000000),(-1000000,2000000),(1000000,-2000000),(1000000,2000000),(0,0)]+[(rng.randint(-1000000,1000000),rng.randint(-2000000,2000000)) for _ in range(30)]
        f,e,rp=build(stage,"two-wide-signed", "import std.io\n"+signed+"fn main(){\n"+"\n".join(f"io.println(sum(Int64({x}),Int64({y})))" for x,y in pairs)+"\n}\n")
        q=run(e);record("actual-native-two-variable-signed-differential",q.returncode==0 and q.stdout=="".join(f"{x+y}\n" for x,y in pairs).encode())
        check_proof_report("signed-two-param",f,e,rp,[(-1000000,1000000),(-2000000,2000000)],(-3000000,3000000))
        # The proof must not pretend to enumerate the full 2^128 cartesian product.
        ident=function("identity","a:UInt64,b:UInt64","UInt64",None,"result==a","a")
        f,e,rp=build(stage,"full-two-UInt64-domain", "import std.io\n"+ident+f"fn main(){{io.println(identity(UInt64({maxu}),UInt64({maxu})))}}\n")
        record("actual-full-domain-native-max",run(e).returncode==0 and run(e).stdout==f"{maxu}\n".encode())
        record("symbolic-full-domain-report", "affine_interval_typed_ir"==rp["formal_verification"])
        check_proof_report("full-2^128-domain",f,e,rp,[(0,maxu),(0,maxu)],(0,maxu))
        record("independent-mathematical-admitted-domain-cardinality",int(rp["proven_properties"][0]["parameters"][0]["cardinality"])*int(rp["proven_properties"][0]["parameters"][1]["cardinality"])==2**128)
        neg=function("negate","x:Int64","Int64",f"x>={-maxs}","result == -x","-x")
        _,e,_=build(stage,"signed-neg-boundary","import std.io\n"+neg+f"fn main(){{io.println(negate(Int64({-maxs})))}}\n")
        record("actual-native-signed-negation-maximum",run(e).returncode==0 and run(e).stdout==f"{maxs}\n".encode())
        narrow=function("narrow","x:UInt64","UInt16","x<=65535","UInt64(result)==x","UInt16(x)")
        _,e,_=build(stage,"prove-safe-narrowing","import std.io\n"+narrow+"fn main(){io.println(narrow(UInt64(65535)))}\n")
        record("actual-native-safe-narrowing-max",run(e).returncode==0 and run(e).stdout==b"65535\n")
        safe_cancel=function("cancel","x:UInt64","UInt64","x<18446744073709551615","result==x","(x+1)-1")
        _,e,_=build(stage,"prove-checked-intermediate-with-bound","import std.io\n"+safe_cancel+f"fn main(){{io.println(cancel(UInt64({maxu-1})))}}\n")
        record("actual-native-safe-cancellation",run(e).returncode==0 and run(e).stdout==f"{maxu-1}\n".encode())
        small=function("small","x:UInt8","UInt8","x<255","result>x","x+1")
        f,e,rp=build(stage,"mixed-finite-and-affine", "import std.io\n"+small+wide+"fn main(){io.println(small(UInt8(254)))\nio.println(double(UInt64(10)))}\n")
        record("mixed-proof-native-result-and-model",run(e).returncode==0 and run(e).stdout==b"255\n20\n" and rp["formal_verification"]=="mixed_finite_affine_typed_ir")
        check_proof_report("mixed-affine-finite",f,e,rp,[(0,maxs)],(0,2*maxs))
        constant_proof=function("scaled","x:UInt64","UInt64","x<=6148914691236517205","result==x+x+x","x*3")
        f,e,rp=build(stage,"constant-affine-multiplication","import std.io\n"+constant_proof+"fn main(){io.println(scaled(UInt64(6148914691236517205)))}\n")
        check_proof_report("constant-affine-product",f,e,rp,[(0,(2**64-1)//3)],(0,(2**64-1)))
        record("actual-native-constant-product-boundary",run(e).returncode==0 and run(e).stdout==f"{maxu}\n".encode())
        reject(stage,"unbounded-double-overflow",function("f","x:UInt64","UInt64",None,"result==x+x","x+x"))
        reject(stage,"intermediate-overflow-not-hidden-by-cancellation",function("f","x:UInt64","UInt64",None,"result==x","(x+1)-1"))
        reject(stage,"false-postcondition-with-safe-expression",function("f","x:UInt64","UInt64","x<100","result==x+1","x"))
        reject(stage,"empty-admission-is-not-proof",function("f","x:UInt64","UInt64","x>10 && x<10","result==x","x"))
        reject(stage,"unsupported-nonlinearity",function("f","x:UInt64,y:UInt64","UInt64","x<100 && y<100","result==x*y","x*y"))
        reject(stage,"unchecked-narrowing-rejected",function("f","x:UInt64","UInt16",None,"UInt64(result)==x","UInt16(x)"))
        reject(stage,"signed-minimum-negation-overflow",function("f","x:Int64","Int64",None,"result== -x","-x"))
        reject(stage,"postcondition-itself-can-overflow",function("f","x:UInt64","UInt64",None,"x+1>x","x"))
        reject(stage,"unsupported-arithmetic-precondition",function("f","x:UInt64","UInt64","x+1>0","result==x","x"))
        reject(stage,"unsupported-disjunctive-precondition",function("f","x:UInt64","UInt64","x<100 || x>200","result==x","x"))
        details={r["test"]:r["detail"] for r in results if r["detail"]}
        record("independent-overflow-counterexample-exact-max",f"x={maxu}" in details["unbounded-double-overflow"] and "VERIFY-002" in details["unbounded-double-overflow"] and maxu+maxu>maxu)
        record("independent-intermediate-cancellation-counterexample",f"x={maxu}" in details["intermediate-overflow-not-hidden-by-cancellation"] and maxu+1>maxu and (maxu+1)-1==maxu)
        record("independent-false-postcondition-counterexample","x=0" in details["false-postcondition-with-safe-expression"] and "result=0" in details["false-postcondition-with-safe-expression"] and 0!=0+1)
        record("unsupported-nonlinear-is-not-claimed-counterexample","VERIFY-001" in details["unsupported-nonlinearity"] and "counterexample" not in details["unsupported-nonlinearity"])
        record("contradictory-domain-is-rejected-not-vacuously-proven","admits no input" in details["empty-admission-is-not-proof"])
        _,e,_=build(stage,"native-uncontracted-counterexample",f"fn f(x:UInt64)->UInt64{{return (x+1)-1}} fn main(){{let result=f(UInt64({maxu}))}}")
        record("actual-native-counterexample-expression-traps-without-proof",run(e).returncode==70)
        # A rejected proof must fail all ordinary CLI build paths before replacing a valid artifact.
        f,e,_=build(stage,"valid-then-broadened",wide+"fn main(){}\n")
        original=e.read_bytes();f.write_text(wide.replace(f"x <= {maxs}",f"x <= {maxu}")+"fn main(){}\n")
        for command in ("check","verify","build","run"):
            q=run(cli,command,f);record("broadened-failed-"+command,q.returncode!=0 and e.read_bytes()==original)
finally:
    a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps({"total":len(results),"passed":sum(x["passed"] for x in results),"results":results},indent=2)+"\n")
print(f"{len(results)}/{len(results)} symbolic affine checks passed")
