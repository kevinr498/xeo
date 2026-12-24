#!/usr/bin/env python3
"""Independent black-box acceptance of the restricted native secret profile."""
import argparse,hashlib,json,os,pathlib,random,subprocess,tempfile
if not __debug__:raise SystemExit("assertions required")
p=argparse.ArgumentParser();p.add_argument("--compiler",type=pathlib.Path,required=True);p.add_argument("--source",type=pathlib.Path,default=pathlib.Path(__file__).resolve().parent.parent);p.add_argument("--report",type=pathlib.Path,required=True);a=p.parse_args()
exe=a.compiler.resolve(); source=a.source.resolve(); results=[]
def test(name, condition):
    assert condition,name
    results.append({"test":name,"passed":True})
def call(args,**kwargs):
    return subprocess.run(args,capture_output=True,timeout=10,**kwargs)
with tempfile.TemporaryDirectory(prefix="xeo-secret-independent-") as t:
    d=pathlib.Path(t);main=d/"main.xeo";policy=d/"xeo.toml"
    original=(source/"examples/secret_equality/main.xeo").read_text()
    config=(source/"examples/secret_equality/xeo.toml").read_text()
    main.write_text(original);policy.write_text(config)
    r=call([str(exe),"build",str(main)]);test("native-cli-build",r.returncode==0 and (d/"build/main").is_file())
    binary=d/"build/main"; raw=binary.read_bytes()
    test("static-native-elf",raw[:4]==b"\x7fELF" and raw[4]==2)
    sec=json.loads((d/"build/main.security.json").read_text())
    test("metadata-effective",sec["secret_compare_effective"] is True)
    test("metadata-read-bound",sec["secret_compare_max_reads_per_fd"]==33)
    test("metadata-disclosure",sec["secret_compare_disclosure"]=="one-equality-bit-or-invalid-input")
    test("metadata-nondumpable",sec["secret_compare_nondumpable"] is True)
    test("metadata-internal-exit",sec["secret_internal_integrity_exit"]==103)
    def run(fa,fb):
        return call(["/bin/bash","-c",'exec "$1" 0<&"$2" 3<&"$3"',"native",str(binary),str(fa),str(fb)],pass_fds=tuple({fa,fb}))
    def run_bytes(name,x,y,pre_a=b"",pre_b=b""):
        aa=d/"candidate";bb=d/"expected"
        aa.write_bytes(pre_a+x);bb.write_bytes(pre_b+y)
        with aa.open("rb") as f,bb.open("rb") as g:
            f.seek(len(pre_a));g.seek(len(pre_b))
            r=run(f.fileno(),g.fileno())
            want=(b"true\n" if x==y else b"false\n") if len(x)==len(y)==32 else b"InvalidInput\n"
            test(name,(r.returncode,r.stdout,r.stderr)==(0,want,b""))
    rng=random.Random(818187)
    pattern=bytes(rng.randrange(256) for _ in range(32))
    for i in range(32):
        y=bytearray(pattern);y[i]^=128;run_bytes("mismatch-position-%02d"%i,pattern,bytes(y))
    for i in range(128):
        mode=i%4
        x=bytes(rng.randrange(256) for _ in range(32 if mode<2 else rng.randrange(0,75)))
        y=x if mode==0 else bytes(rng.randrange(256) for _ in range(32 if mode<3 else rng.randrange(0,75)))
        run_bytes("differential-%03d"%i,x,y)
    for size in [0,1,2,30,31,33,34,63,100,2048]:
        y=bytes([0])*size
        run_bytes("candidate-length-%d"%size,y,pattern)
        run_bytes("expected-length-%d"%size,pattern,y)
    run_bytes("all-nul",bytes(32),bytes(32))
    run_bytes("all-ff",bytes([255])*32,bytes([255])*32)
    run_bytes("distinct-offsets",pattern,pattern,b"padding-a",b"padding-bb")
    run_bytes("offset-end",b"",pattern,b"consumed")
    aa=d/"candidate";bb=d/"expected";aa.write_bytes(pattern);bb.write_bytes(pattern)
    with aa.open("rb") as f:
        q=run(f.fileno(),f.fileno());test("single-shared-open-file",q.returncode==0 and q.stdout==b"InvalidInput\n" and not q.stderr)
    with aa.open("rb") as f,bb.open("r+b") as g:
        q=run(f.fileno(),g.fileno());test("expected-rw-denied",q.returncode==125 and not q.stdout and not q.stderr and f.tell()==g.tell()==0)
    with aa.open("r+b") as f,bb.open("rb") as g:
        q=run(f.fileno(),g.fileno());test("candidate-rw-denied",q.returncode==125 and not q.stdout and not q.stderr and f.tell()==g.tell()==0)
    with aa.open("rb") as f:
        q=call(["/bin/bash","-c",'exec "$1" 0<&"$2" 3<&-',"native",str(binary),str(f.fileno())],pass_fds=(f.fileno(),))
        test("expected-missing-denied",q.returncode==125 and not q.stdout and not q.stderr and f.tell()==0)
    with bb.open("rb") as g:
        q=call(["/bin/bash","-c",'exec "$1" 0<&- 3<&"$2"',"native",str(binary),str(g.fileno())],pass_fds=(g.fileno(),))
        test("candidate-missing-denied",q.returncode==125 and not q.stdout and not q.stderr and g.tell()==0)
    with bb.open("rb") as g:
        q=call(["/bin/bash","-c",'exec "$1" 3<&"$2"',"native",str(binary),str(g.fileno())],pass_fds=(g.fileno(),),input=pattern)
        test("candidate-pipe-denied",q.returncode==125 and not q.stdout and not q.stderr and g.tell()==0)
    with aa.open("rb") as f:
        r,w=os.pipe()
        try:
            os.write(w,pattern);os.close(w);w=-1
            q=run(f.fileno(),r);test("expected-pipe-denied",q.returncode==125 and not q.stdout and not q.stderr and f.tell()==0)
        finally:
            os.close(r)
            if w>=0:os.close(w)
    # Runtime artifacts must stay intact if a subsequent source or manifest check fails.
    for label,s in {
        "missing-import":original.replace("import std.secret",""),
        "raw-print-candidate":original.replace("io.println(equal)","io.println(candidate)"),
        "raw-print-expected":original.replace("io.println(equal)","io.println(expected)"),
        "repeated-disclose":original.replace("io.println(equal)","io.println(secret.discloseEqual(candidate,expected))"),
        "forge-token":original.replace("secret.readCandidate()","Secret.Bytes32()"),
        "duplicate-candidate":original.replace("secret.readExpected()","secret.readCandidate()"),
        "mutable-expected":original.replace("let expected:","var expected:"),
        "same-identifier":original.replace("let expected:","let candidate:"),
        "wrong-width":original.replace("Secret<Bytes32>","Secret<UInt64>"),
        "wrong-order":original.replace("candidate, expected","expected, candidate"),
        "wrong-token":original.replace("candidate, expected","candidate, candidate"),
        "unhandled-error":original.replace('InvalidInput => { io.println("InvalidInput") }',''),
        "raw-alias":original.replace("let expected:","let alias=candidate\n    let expected:"),
        "raw-borrow":original.replace("io.println(equal)","let leak=&expected"),
        "arbitrary-user-secret":'type Secret=distinct UInt64\nfn main(){}',
        "fake-secret-struct":'struct Secret<T>{value:T}\nfn main(){}',
        "fake-secret-fn":'fn Secret(v:UInt64)->UInt64{return v}\nfn main(){}',
        "secret-generic-arg":'fn f<Secret>(v:Secret)->Secret{return v}\nfn main(){}',
        "spoof-import":'import std.secret\nimport std.gc\nfn main(){let x:Secret<UInt64>=UInt64(0)}',
        "extra-import":'import std.net\n'+original
    }.items():
        main.write_text(s);q=call([str(exe),"build",str(main)]);test("deny-"+label,q.returncode!=0 and binary.read_bytes()==raw)
    main.write_text(original)
    for label,c in {
        "no-grant":config.split("[secret.compare]")[0],
        "no-stdout":config.replace("stdout = true","stdout = false"),
        "unknown-format":config.replace("fixed32-equality-v1","raw"),
        "extra-grant":config+'\nallow_export=true\n',
        "mixed-input":config+'\n[input.stdin]\nformat="uint64-decimal-line-v1"\n',
    }.items():
        policy.write_text(c);q=call([str(exe),"build",str(main)]);test("manifest-deny-"+label,q.returncode!=0 and binary.read_bytes()==raw)
    policy.write_text(config)
    main.write_text('import std.io\ntype Bytes32=distinct UInt64\ntype SecretInputError=distinct UInt8\nstruct SecretLike{v:UInt64}\nfn main(){io.println("Secret") let secret=Bytes32(1) let e=SecretInputError(0)}\n')
    # Ordinary source must use an ordinary manifest, and not accidentally gain secret machinery.
    policy.write_text(config.split("[secret.compare]")[0])
    q=call([str(exe),"build",str(main)]);test("ordinary-lookalikes-allowed",q.returncode==0)
    q=call([str(binary)]);test("ordinary-string-allowed",(q.returncode,q.stdout,q.stderr)==(0,b"Secret\n",b""))
    test("ordinary-no-secret-effective","secret_compare_effective" not in json.loads((d/"build/main.security.json").read_text()))
report={"implementation_commit":"f351811a601174527f9db3f6662fcabb2cb7c629","compiler_sha256":hashlib.sha256(exe.read_bytes()).hexdigest(),"total":len(results),"passed":len(results),"results":results}
a.report.write_text(json.dumps(report,indent=2)+"\n");print(json.dumps({k:v for k,v in report.items() if k!="results"}))
