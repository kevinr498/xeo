#!/usr/bin/env python3
"""Independent black-box checks for native ASCII HTML text escaping."""
import argparse, hashlib, html, json, os, pathlib, random, subprocess, tempfile
if not __debug__:raise SystemExit("assertions required")
p=argparse.ArgumentParser()
p.add_argument("--compiler",required=True,type=pathlib.Path)
p.add_argument("--source",type=pathlib.Path,default=pathlib.Path(__file__).resolve().parent.parent)
p.add_argument("--report",required=True,type=pathlib.Path)
a=p.parse_args();exe=a.compiler.resolve();source=a.source.resolve();checks=[]
def test(name,condition):
    assert condition,name
    checks.append({"test":name,"passed":True})
def call(argv,**kwargs):return subprocess.run(argv,stderr=subprocess.PIPE,timeout=10,**kwargs)
def encode(b):
    return b"".join({38:b"&amp;",60:b"&lt;",62:b"&gt;",34:b"&quot;",39:b"&#39;"}.get(v,bytes([v])) for v in b)
with tempfile.TemporaryDirectory(prefix="xeo-html-gate-") as tmp:
    d=pathlib.Path(tmp);main=d/"main.xeo";manifest=d/"xeo.toml"
    cfg=(source/"examples/html_text/xeo.toml").read_text()
    src=(source/"examples/html_text/main.xeo").read_text()
    main.write_text(src);manifest.write_text(cfg)
    q=call([str(exe),"build",str(main)],stdout=subprocess.PIPE)
    binary=d/"build/main"
    test("cli-native-build",q.returncode==0 and binary.is_file())
    raw=binary.read_bytes();test("native-elf",raw[:5]==b"\x7fELF\x02")
    meta=json.loads((d/"build/main.security.json").read_text())
    expected={"html_text_format_approved":"printable-ascii-escape-v1","html_text_effective":True,"html_text_sink_only":True,"html_text_sigpipe_ignored":True,"html_text_max_input_bytes":128,"html_text_max_read_attempts":129,"html_text_max_output_bytes":768,"html_text_invalid_input_exit":104,"html_text_internal_integrity_exit":105,"startup_failure_exit":125,"stdout_authorized":True}
    for field,value in expected.items():test("metadata-"+field,meta[field]==value)
    test("metadata-deny-ambient",meta["filesystem_read"]==meta["filesystem_write"]==meta["outbound"]==[] and meta["subprocesses"] is False)
    payload=d/"input"
    def run(name,b,prefix=b""):
        payload.write_bytes(prefix+b)
        with payload.open("rb") as fd:
            fd.seek(len(prefix));q=call([str(binary)],stdin=fd,stdout=subprocess.PIPE);offset=fd.tell()-len(prefix)
        okay=len(b)<=128 and all(32<=x<=126 for x in b)
        if okay:
            want=encode(b)
            condition=(q.returncode,q.stdout,q.stderr)==(0,want,b"") and html.unescape(q.stdout.decode("ascii")).encode("ascii")==b and offset==len(b)
        else:condition=(q.returncode,q.stdout,q.stderr)==(104,b"",b"") and 0<=offset<=min(len(b),129)
        test(name,condition)
    for n in range(256):run("single-byte-%03d"%n,bytes([n]))
    for n in range(129):run("length-%03d"%n,b'"'*n)
    for n in [129,130,255,4096]:run("oversize-%d"%n,b'"'*n)
    rng=random.Random(820820)
    for n in range(160):
        if n%4==0:b=bytes(rng.randrange(32,127) for _ in range(rng.randrange(129)))
        elif n%4==1:b=bytes(rng.choice(b'&<>"\'ABC xyz') for _ in range(rng.randrange(160)))
        elif n%4==2:b=bytes(rng.randrange(256) for _ in range(rng.randrange(1,180)))
        else:b=(b"SAFE<>&\"'"*16)[:127]+bytes([rng.choice([0,10,31,127,128,255])])
        run("seeded-%03d"%n,b)
    for i,b in enumerate([b"<script>alert(1)</script>",b"<img src=x onerror=alert(1)>",b'"><svg onload=alert(1)>',b"&lt;script&gt;",b"<!-- comment -->",b"</style><script>",b"&amp;#x3c;",b"\x3c"+b"A"*126+b"\x80",b"\xf0\x9f\x98\x80",b" & < > \" ' " ]):
        run("context-%02d"%i,b)
    run("current-offset",b"<&>",b"ignored prefix")
    run("current-offset-empty",b"",b"ignored")
    payload.write_bytes(b'abc<')
    with payload.open("r+b") as f:
        q=call([str(binary)],stdin=f,stdout=subprocess.PIPE);test("descriptor-readwrite-rejected",q.returncode==125 and not q.stdout and not q.stderr and f.tell()==0)
    q=call([str(binary)],input=b"abc",stdout=subprocess.PIPE)
    test("descriptor-pipe-rejected",q.returncode==125 and not q.stdout and not q.stderr)
    fd=os.open(payload,os.O_PATH)
    try:
        q=call([str(binary)],stdin=fd,stdout=subprocess.PIPE);test("descriptor-path-only-rejected",q.returncode==125 and not q.stdout and not q.stderr)
    finally:os.close(fd)
    fd=os.open(d,os.O_RDONLY|os.O_DIRECTORY)
    try:
        q=call([str(binary)],stdin=fd,stdout=subprocess.PIPE);test("descriptor-directory-rejected",q.returncode==125 and not q.stdout and not q.stderr)
    finally:os.close(fd)
    q=call(["/bin/bash","-c",'exec "$1" 0<&-',"native",str(binary)],stdout=subprocess.PIPE)
    test("descriptor-closed-rejected",q.returncode==125 and not q.stdout and not q.stderr)
    with payload.open("rb") as f,open("/dev/full","wb") as full:
        q=call([str(binary)],stdin=f,stdout=full);test("full-output-device",q.returncode==74 and not q.stderr and f.tell()==4)
    rd,wr=os.pipe();os.close(rd)
    try:
        with payload.open("rb") as f:
            q=call([str(binary)],stdin=f,stdout=wr);test("closed-pipe-output-no-sigpipe",q.returncode==74 and not q.stderr and f.tell()==4)
    finally:os.close(wr)
    with payload.open("rb") as f:
        q=call(["/bin/bash","-c",'exec "$1" 1>&-',"native",str(binary)],stdin=f)
        test("closed-stdout",q.returncode==74 and not q.stderr and f.tell()==4)
    for label,bad in {
        "missing-html-import":src.replace("import std.html",""),
        "extra-io-import":src.replace("import std.html","import std.html\nimport std.io"),
        "wrong-type":src.replace("HtmlTextAscii","String"),
        "mutable-token":src.replace("let raw","var raw"),
        "token-constructor":src.replace("html.readText()","Untrusted<HtmlTextAscii>()"),
        "wrong-source":src.replace("html.readText()","input.readDecimal()"),
        "raw-io":src.replace("html.writeEscapedText(raw)","io.println(raw)"),
        "raw-sink":src.replace("html.writeEscapedText(raw)","html.writeRaw(raw)"),
        "other-context":src.replace("html.writeEscapedText(raw)","html.writeAttribute(raw)"),
        "literal-sink":src.replace("html.writeEscapedText(raw)",'html.writeEscapedText("<p>")'),
        "duplicate-sink":src.replace("html.writeEscapedText(raw)","html.writeEscapedText(raw)\n    html.writeEscapedText(raw)"),
        "copy-token":src.replace("html.writeEscapedText(raw)","let copy=raw\n    html.writeEscapedText(copy)"),
        "borrow-token":src.replace("html.writeEscapedText(raw)","let reference=&raw\n    html.writeEscapedText(raw)"),
        "conditional-sink":src.replace("html.writeEscapedText(raw)","if true { html.writeEscapedText(raw) }"),
        "missing-sink":src.replace("html.writeEscapedText(raw)",""),
        "extra-statement":src.replace("html.writeEscapedText(raw)","html.writeEscapedText(raw)\n    let x=UInt64(1)"),
        "extra-function":src+"\nfn other(){}\n",
        "other-profile":src.replace("import std.html","import std.html\nimport std.secret"),
    }.items():
        main.write_text(bad);q=call([str(exe),"build",str(main)],stdout=subprocess.PIPE)
        test("deny-"+label,q.returncode!=0 and binary.read_bytes()==raw)
    main.write_text(src)
    for label,bad in {
        "missing-grant":cfg.split("[html.text]")[0],
        "missing-stdout":cfg.replace("stdout = true","stdout = false"),
        "wrong-format":cfg.replace("printable-ascii-escape-v1","raw-v1"),
        "extra-key":cfg+"\nallow_raw=true\n",
        "duplicate-format":cfg+'\nformat="printable-ascii-escape-v1"\n',
        "mixed-input":cfg+'\n[input.stdin]\nformat="uint64-decimal-line-v1"\n',
        "mixed-secret":cfg+'\n[secret.compare]\nformat="fixed32-equality-v1"\n',
    }.items():
        manifest.write_text(bad);q=call([str(exe),"build",str(main)],stdout=subprocess.PIPE)
        test("manifest-deny-"+label,q.returncode!=0 and binary.read_bytes()==raw)
    # A grant alone must not empower arbitrary code; ordinary stdout behavior remains explicit.
    manifest.write_text(cfg);main.write_text("fn main(){}\n")
    q=call([str(exe),"build",str(main)],stdout=subprocess.PIPE)
    test("unused-html-grant-ordinary-allowed",q.returncode==0)
    m=json.loads((d/"build/main.security.json").read_text())
    test("unused-grant-no-runtime-html",m["html_text_effective"] is False and m["html_text_max_input_bytes"]==0 and m["html_text_max_output_bytes"]==0)
    q=call([str(binary)],stdout=subprocess.PIPE,input=b"ignored")
    test("unused-grant-no-input-read",(q.returncode,q.stdout,q.stderr)==(0,b"",b""))
result={"compiler_sha256":hashlib.sha256(exe.read_bytes()).hexdigest(),"total":len(checks),"passed":len(checks),"results":checks}
a.report.write_text(json.dumps(result,indent=2)+"\n")
print(json.dumps({k:v for k,v in result.items() if k!="results"}))
