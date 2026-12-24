#!/usr/bin/env python3
"""Independent native localhost HTTP query and HTML-context acceptance."""
import argparse, hashlib, html, json, pathlib, random, socket, subprocess, tempfile, time
from html.parser import HTMLParser
if not __debug__:raise SystemExit("assertions required")
p=argparse.ArgumentParser();p.add_argument("--compiler",required=True,type=pathlib.Path);p.add_argument("--source",type=pathlib.Path,default=pathlib.Path(__file__).resolve().parent.parent);p.add_argument("--report",required=True,type=pathlib.Path);a=p.parse_args()
exe=a.compiler.resolve();source=a.source.resolve();results=[]
def test(name,condition):
    assert condition,name
    results.append({"test":name,"passed":True})
def call(args,**kwargs):return subprocess.run(args,capture_output=True,timeout=15,**kwargs)
unreserved=set(b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._~-")
escapes={38:b"&amp;",60:b"&lt;",62:b"&gt;",34:b"&quot;",39:b"&#39;"}
def percent(b):return b"".join(b"%%%02X"%i for i in b)
def escaped(b):return b"".join(escapes.get(i,bytes([i])) for i in b)
def expected_response(b):
    body=b'<!doctype html><html><head><meta charset="utf-8"><title>Xeo text</title></head><body><p>'+escaped(b)+b"</p></body></html>"
    return b"HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: "+str(len(body)).encode()+b"\r\nConnection: close\r\nContent-Security-Policy: default-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'\r\nX-Content-Type-Options: nosniff\r\n\r\n"+body
def request(encoded,headers=b"Host: localhost\r\n",path=b"/text?value=",method=b"GET",version=b"HTTP/1.1",tail=b""):
    return method+b" "+path+encoded+b" "+version+b"\r\n"+headers+b"\r\n"+tail
class FixedPage(HTMLParser):
    def __init__(self):super().__init__(convert_charrefs=True);self.start=[];self.end=[];self.data=[];self.p=False
    def handle_starttag(self,t,attrs):self.start.append((t,attrs));self.p=t=="p" or self.p
    def handle_endtag(self,t):self.end.append(t);self.p=False if t=="p" else self.p
    def handle_data(self,d):
        if self.p:self.data.append(d)
with tempfile.TemporaryDirectory(prefix="xeo-query-independent-") as tmp:
    d=pathlib.Path(tmp);main=d/"serve.xeo";manifest=d/"xeo.toml";binary=d/"build/serve"
    src=(source/"examples/http_text_query/serve.xeo").read_text()
    cfg=(source/"examples/http_text_query/xeo.toml").read_text()
    used=set()
    def fresh_port():
        while True:
            with socket.socket(socket.AF_INET,socket.SOCK_STREAM) as s:
                s.bind(("127.0.0.1",0));port=s.getsockname()[1]
            if port not in used:used.add(port);return port
    def build(port):
        main.write_text(src.replace("18086",str(port)));manifest.write_text(cfg.replace("18086",str(port)))
        q=call([str(exe),"build",str(main)])
        assert q.returncode==0 and binary.is_file(),q.stderr.decode(errors="replace")[-1000:]
    port=fresh_port();build(port);raw=binary.read_bytes()
    test("actual-native-elf",raw[:5]==b"\x7fELF\x02")
    meta=json.loads((d/"build/serve.security.json").read_text())
    expected={"web_text_query_format_approved":"percent-ascii-html-text-v1","web_text_query_effective":True,"web_text_query_path":"/text","web_text_query_field":"value","web_text_query_max_encoded_bytes":384,"web_text_query_max_decoded_bytes":128,"web_text_query_max_escaped_bytes":768,"web_text_query_invalid_request_exit":76,"startup_failure_exit":125,"stdout_authorized":False}
    for k,v in expected.items():test("metadata-"+k,meta[k]==v)
    test("metadata-exact-listener",meta["inbound_tcp_ports"]==[port] and meta["inbound_bind_address"]=="127.0.0.1" and meta["outbound"]==meta["filesystem_read"]==meta["filesystem_write"]==[])
    def exchange(port,req,parts=1):
        child=subprocess.Popen([str(binary)],stdout=subprocess.PIPE,stderr=subprocess.PIPE)
        client=None;data=bytearray()
        try:
            deadline=time.monotonic()+4
            while client is None:
                if child.poll() is not None:raise AssertionError("listener exited before connect "+str(child.returncode))
                try:client=socket.create_connection(("127.0.0.1",port),timeout=.3)
                except OSError:
                    if time.monotonic()>=deadline:raise AssertionError("listener not ready")
                    time.sleep(.004)
            client.settimeout(6)
            try:
                n=max(1,(len(req)+parts-1)//parts)
                for i in range(0,len(req),n):
                    client.sendall(req[i:i+n])
                    if parts>1:time.sleep(.01)
                client.shutdown(socket.SHUT_WR)
            except (BrokenPipeError,ConnectionResetError,OSError):
                # Valid cases must still match the entire exact response below.
                pass
            while True:
                try:chunk=client.recv(4096)
                except ConnectionResetError:break
                if not chunk:break
                data.extend(chunk)
            out,err=child.communicate(timeout=7)
            assert out==err==b"", (child.returncode,out,err)
            return child.returncode,bytes(data)
        finally:
            if client:client.close()
            if child.poll() is None:child.kill();child.communicate()
    def check(name,req,want,parts=1):
        port=fresh_port();build(port);status,actual=exchange(port,req,parts)
        if want is None:test(name,status==76 and actual==b"")
        else:
            exact=expected_response(want)
            test(name,status==0 and actual==exact)
            # Parse exact fixed document, independently confirm dynamic value stays ordinary text.
            response=actual.split(b"\r\n\r\n",1);head,body=response
            parser=FixedPage();parser.feed(body.decode("ascii"));parser.close()
            assert parser.start==[("html",[]),("head",[]),("meta",[("charset","utf-8")]),("title",[]),("body",[]),("p",[])] and parser.end==["title","head","p","body","html"],name
            assert "".join(parser.data).encode("ascii")==want,name
            assert b"Content-Length: "+str(len(body)).encode() in head,name
    # Encoded bytes: every value, including control/non-ASCII denials.
    for b in range(256):check("pct-byte-%03d"%b,request(percent(bytes([b]))),bytes([b]) if 32<=b<=126 else None)
    # Every raw printable byte, excluding ordinary delimiter forms that must be escaped.
    for b in range(32,127):check("raw-byte-%03d"%b,request(bytes([b])),bytes([b]) if b in unreserved else None)
    for n in [0,1,2,15,16,127,128]:
        val=b'"'*n;check("expansion-%03d"%n,request(percent(val)),val)
    for n in [129,130,256]:
        check("decoded-limit-%03d"%n,request(b"A"*n),None)
    check("encoded-limit",request(b"%22"*129),None)
    rng=random.Random(838380)
    for i in range(48):
        n=rng.randrange(0,129);val=bytes(rng.randrange(32,127) for _ in range(n))
        enc=b"".join(bytes([b]) if b in unreserved and rng.getrandbits(1) else percent(bytes([b])) for b in val)
        check("mixed-oracle-%02d"%i,request(enc),val,parts=3 if i%8==0 else 1)
    for i,val in enumerate([b"<script>alert(1)</script>",b'"><img src=x onerror=alert(1)>',b"<!--text-->",b"</p><svg/onload=alert(1)>",b"&lt;script&gt;",b"%3Cscript%3E",b"&value=another",b"both + %",b"line; semicolon",b"#fragment",b"?value=x",b"\"",b"'" ]):
        check("text-context-%02d"%i,request(percent(val)),val,parts=2 if i%3==0 else 1)
    cases={
        "empty-percent":request(b"%"),
        "one-digit-percent":request(b"%A"),
        "lower-hex-first":request(b"%f0"),
        "lower-hex-second":request(b"%0a"),
        "nonhex":request(b"%G1"),
        "duplicate-param":request(b"x&value=y"),
        "extra-param":request(b"x&more=y"),
        "raw-equals":request(b"x=y"),
        "raw-plus":request(b"x+y"),
        "raw-hash":request(b"x#f"),
        "double-question":request(b"x?value=y"),
        "wrong-path":request(b"x",path=b"/other?value="),
        "wrong-field":request(b"x",path=b"/text?other="),
        "no-value-key":request(b"x",path=b"/text?"),
        "missing-equals":request(b"",path=b"/text?value"),
        "legacy-root":request(b"",path=b"/"),
        "absolute-target":request(b"x",path=b"http://localhost/text?value="),
        "wrong-method":request(b"x",method=b"POST"),
        "head-method":request(b"x",method=b"HEAD"),
        "wrong-version":request(b"x",version=b"HTTP/1.0"),
        "missing-host":request(b"x",headers=b""),
        "duplicate-host":request(b"x",headers=b"Host: localhost\r\nHost: localhost\r\n"),
        "wrong-host":request(b"x",headers=b"Host: other.invalid\r\n"),
        "content-length":request(b"x",headers=b"Host: localhost\r\nContent-Length: 0\r\n"),
        "transfer-encoding":request(b"x",headers=b"Host: localhost\r\nTransfer-Encoding: chunked\r\n",tail=b"0\r\n\r\n"),
        "unknown-header":request(b"x",headers=b"Host: localhost\r\nX-Bogus: 1\r\n"),
        "folded-header":request(b"x",headers=b"Host: localhost\r\n more\r\n"),
        "bad-crlf":request(b"x").replace(b"\r\n",b"\n"),
        "trailing-within-frame":request(b"x",tail=b"body"),
        "pipeline-within-frame":request(b"x",tail=request(b"y")),
    }
    for name,req in cases.items():check("invalid-"+name,req,None)
    check("headers-allowed",request(b"abc",headers=b"Host: localhost\r\nAccept: text/html\r\nUser-Agent: Xeo-local-test\r\nConnection: close\r\n"),b"abc",parts=4)
    # Compiler: each unsafe source must refuse and preserve previous successful binary.
    port=fresh_port();build(port);raw=binary.read_bytes();base=main.read_text();policy=manifest.read_text()
    for label,bad in {
        "wrong-field":base.replace('"value"','"name"'),
        "dynamic-port":base.replace(str(port),"p"),
        "dynamic-field":base.replace('"value"',"name"),
        "multiple-statements":base.replace('web.serveTextQuery('+str(port)+', "value")','web.serveTextQuery('+str(port)+', "value")\n    web.serveTextQuery('+str(port)+', "value")'),
        "ordinary-handler":base+"\nfn handler(){}\n",
        "extra-import":base.replace("import std.web","import std.web\nimport std.io"),
        "wrong-function":base.replace("serveTextQuery","serveRaw"),
        "no-import":base.replace("import std.web",""),
        "wrong-port":base.replace(str(port),str(port+1 if port<65535 else port-1)),
    }.items():
        main.write_text(bad);q=call([str(exe),"build",str(main)]);test("compile-denied-"+label,q.returncode!=0 and binary.read_bytes()==raw)
    main.write_text(base)
    for label,bad in {
        "missing-format":policy.split("[web.text_query]")[0],
        "wrong-format":policy.replace("percent-ascii-html-text-v1","raw"),
        "extra-key":policy+"\nallow_raw=true\n",
        "duplicate-format":policy+'\nformat="percent-ascii-html-text-v1"\n',
        "extra-port":policy.replace("tcp = ["+str(port)+"]","tcp = ["+str(port)+", 18086]"),
        "missing-port":policy.replace("tcp = ["+str(port)+"]","tcp = []"),
        "stdout":policy+"\n[console]\nstdout=true\n",
        "stdin":policy+'\n[input.stdin]\nformat="uint64-decimal-line-v1"\n',
    }.items():
        manifest.write_text(bad);q=call([str(exe),"build",str(main)]);test("manifest-denied-"+label,q.returncode!=0 and binary.read_bytes()==raw)
result={"compiler_sha256":hashlib.sha256(exe.read_bytes()).hexdigest(),"total":len(results),"passed":len(results),"results":results}
a.report.write_text(json.dumps(result,indent=2)+"\n")
print(json.dumps({k:v for k,v in result.items() if k!="results"}))
