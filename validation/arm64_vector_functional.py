#!/usr/bin/env python3
"""Native scalar-vector functional comparisons for the ARM preview."""
import argparse,hashlib,json,pathlib,platform,random,subprocess,tempfile
p=argparse.ArgumentParser()
p.add_argument("--compiler",required=True,type=pathlib.Path)
p.add_argument("--report",required=True,type=pathlib.Path)
p.add_argument("--cross-build-only",action="store_true")
a=p.parse_args();cli=a.compiler.resolve();results=[]
if not a.cross_build_only:
    assert platform.system()=="Linux" and platform.machine()=="aarch64"
def case(label,body,want,defs=""):
    with tempfile.TemporaryDirectory(prefix="xeo-vector-functional-") as td:
        d=pathlib.Path(td)
        source=d/"main.xeo"
        source.write_text("import std.io\nimport std.heap\n"+defs+"\nfn main(){\n"+body+"\n}\n")
        (d/"xeo.toml").write_text('[security]\ndefault="deny"\n[console]\nstdout=true\n[memory.heap]\npages=1\n')
        binary=d/"native"
        build=subprocess.run([str(cli),"build","--target","linux-aarch64",str(source),"-o",str(binary)],capture_output=True,timeout=30)
        assert build.returncode==0,(label,build.stderr.decode(),build.stdout.decode())
        raw=binary.read_bytes()
        assert raw[:6]==b"\x7fELF\x02\x01" and int.from_bytes(raw[18:20],"little")==183
        actual=None
        if not a.cross_build_only:
            proc=subprocess.run([str(binary)],capture_output=True,timeout=10)
            actual=proc.stdout.decode()
            assert proc.returncode==0 and actual==want,(label,proc.returncode,actual,want,proc.stderr.decode())
        results.append({"test":label,"passed":True,"execution_performed":not a.cross_build_only,"sha256":hashlib.sha256(raw).hexdigest(),"expected":want,"actual":actual})
        print("PASS",label,"native" if not a.cross_build_only else "cross-build-only",flush=True)
for tp,lo,hi in [("Int8",-128,127),("Int16",-32768,32767),("Int32",-2147483648,2147483647),("Int",-9223372036854775808,9223372036854775807),("UInt8",0,255),("UInt16",0,65535),("UInt32",0,4294967295),("UInt64",0,18446744073709551615)]:
    case("scalar-"+tp,f"var v:HeapVec<{tp}>=heap.vec(2) heap.push(v,{tp}({lo})) heap.push(v,{tp}({hi})) io.println(heap.at(v,UInt64(0))) io.println(heap.pop(v)) heap.set(v,UInt64(0),{tp}({hi})) io.println(heap.pop(v)) io.println(heap.len(v))",f"{lo}\n{hi}\n{hi}\n0\n")
case("bool", "var v:HeapVec<Bool>=heap.vec(2) heap.push(v,false) heap.push(v,true) let a=heap.at(v,UInt64(0)) heap.set(v,UInt64(0),true) io.println(a) io.println(heap.pop(v)) io.println(heap.pop(v))","false\ntrue\ntrue\n")
case("nominal","var a:HeapVec<AccountId>=heap.vec(2) heap.push(a,AccountId(77)) heap.push(a,AccountId(88)) io.println(unwrap(heap.pop(a))) heap.set(a,UInt64(0),AccountId(42)) io.println(unwrap(heap.at(a,UInt64(0))))","88\n42\n","type AccountId=distinct UInt64")
case("capacity-61","var a:HeapVec<UInt64>=heap.vec(61) var n:UInt64=0 while n<61{heap.push(a,n) n+=1} io.println(heap.capacity(a)) io.println(heap.len(a)) io.println(heap.pop(a)) heap.push(a,UInt64(77)) io.println(heap.at(a,UInt64(60))) io.println(heap.len(a))","61\n61\n60\n77\n61\n")
for seed in (33,71,95):
    rng=random.Random(seed);v=[];lines=["var a:HeapVec<UInt64>=heap.vec(12)"];out=[]
    for _ in range(90):
        op=rng.randrange(4);n=rng.randrange(1,100000)
        if op==0 and len(v)<12:lines.append(f"heap.push(a,UInt64({n}))");v.append(n)
        elif op==1 and v:lines.append("io.println(heap.pop(a))");out.append(str(v.pop()))
        elif op==2 and v:
            i=rng.randrange(len(v));lines.append(f"heap.set(a,UInt64({i}),UInt64({n}))");v[i]=n
        elif v:
            i=rng.randrange(len(v));lines.append(f"io.println(heap.at(a,UInt64({i})))");out.append(str(v[i]))
        else:lines.append("io.println(heap.len(a))");out.append(str(len(v)))
    lines.append("io.println(heap.len(a))");out.append(str(len(v)))
    case("list-oracle-"+str(seed),"\n".join(lines),"\n".join(out)+"\n")
a.report.write_text(json.dumps({"compiler_sha256":hashlib.sha256(cli.read_bytes()).hexdigest(),"mode":"cross-build-only" if a.cross_build_only else "native-arm64","total":len(results),"passed":len(results),"results":results},indent=2)+"\n")
print(f"{len(results)}/{len(results)} functional cases; execution performed={not a.cross_build_only}")
