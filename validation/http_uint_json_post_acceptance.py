#!/usr/bin/env python3
"""Independent black-box native bounded native canonical UInt64 JSON POST acceptance."""
import argparse,hashlib,json,os,pathlib,random,socket,subprocess,tempfile,time
if not __debug__:raise SystemExit("assertions required")
p=argparse.ArgumentParser();p.add_argument("--compiler",required=True,type=pathlib.Path);p.add_argument("--source",type=pathlib.Path,default=pathlib.Path(__file__).resolve().parent.parent);p.add_argument("--report",required=True,type=pathlib.Path);a=p.parse_args()
exe=a.compiler.resolve();source=a.source.resolve();results=[];MAX=(1<<64)-1
def test(name,condition):
    assert condition,name
    results.append({"test":name,"passed":True})
def call(args,**kwargs):return subprocess.run(args,capture_output=True,timeout=15,**kwargs)
def response(v):
    body=str(v).encode("ascii")
    return b"HTTP/1.1 200 OK\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: "+str(len(body)).encode()+b"\r\nConnection: close\r\nX-Content-Type-Options: nosniff\r\n\r\n"+body
def body(v):return b'{"value":'+v+b'}'
def request(data,headers=None,path=b"/number",method=b"POST",version=b"HTTP/1.1",tail=b""):
    if headers is None:headers=b"Host: localhost\r\nContent-Type: application/json\r\nContent-Length: "+str(len(data)).encode()+b"\r\n"
    return method+b" "+path+b" "+version+b"\r\n"+headers+b"\r\n"+data+tail
with tempfile.TemporaryDirectory(prefix="xeo-uint-post-independent-") as tmp:
    d=pathlib.Path(tmp);main=d/"serve.xeo";manifest=d/"xeo.toml";binary=d/"build/serve"
    cfg=(source/"examples/http_uint_json_post/xeo.toml").read_text()
    src=(source/"examples/http_uint_json_post/serve.xeo").read_text()
    lo,hi=map(int,pathlib.Path("/proc/sys/net/ipv4/ip_local_port_range").read_text().split());used=set()
    idx=0
    def reserve():
        global idx
        for _ in range(64512):
            port=1024+(os.getpid()*991+idx)%64512;idx+=1
            if lo<=port<=hi or port in used:continue
            sock=socket.socket(socket.AF_INET,socket.SOCK_STREAM)
            try:sock.bind(("127.0.0.1",port));sock.listen(1)
            except OSError:sock.close();continue
            used.add(port);return port,sock
        raise AssertionError("no non-ephemeral port available")
    def make_source(port,handler):
        return 'import std.web\nfn handle(value:UInt64)->UInt64{'+handler+'}\nfn main(){web.serveUIntJson('+str(port)+',"value",handle)}\n'
    def build(port,handler,tracked=False):
        main.write_text(src.replace("18089",str(port)) if tracked else make_source(port,handler))
        manifest.write_text(cfg.replace("18089",str(port)))
        q=call([str(exe),"build",str(main)])
        assert q.returncode==0 and binary.is_file(),q.stderr.decode(errors="replace")[-1000:]
    port,res=reserve();build(port,"return value*UInt64(2)",tracked=True);res.close()
    raw=binary.read_bytes();test("actual-static-native-elf",raw[:5]==b"\x7fELF\x02")
    meta=json.loads((d/"build/serve.security.json").read_text())
    expected={"web_uint_query_format_approved":"uint64-json-object-post-v1","web_uint_query_effective":True,"web_uint_query_method":"POST","web_uint_query_path":"/number","web_uint_query_field":"value","web_uint_query_handler":"handle","web_uint_query_handler_signature":"UInt64->UInt64","web_uint_query_content_type":"application/json","web_uint_query_body_min_bytes":11,"web_uint_query_body_max_bytes":30,"web_uint_query_max_total_request_bytes":4096,"web_uint_query_receive_attempts":16,"web_uint_query_invalid_request_exit":76,"web_uint_query_arithmetic_failure_exit":70,"stdout_authorized":False}
    for k,v in expected.items():test("metadata-"+k,meta[k]==v)
    test("metadata-exact-local-authority",meta["inbound_tcp_ports"]==[port] and meta["inbound_bind_address"]=="127.0.0.1" and meta["outbound"]==meta["filesystem_read"]==meta["filesystem_write"]==[] and meta["subprocesses"] is False)
    def exchange(port,res,req,parts):
        # Keep the reservation throughout compilation, release only immediately before native bind.
        # Another process could still race in the small launch interval; fail loudly, never silently retry.
        res.close()
        child=subprocess.Popen([str(binary)],stdout=subprocess.PIPE,stderr=subprocess.PIPE)
        client=None;data=bytearray()
        try:
            deadline=time.monotonic()+4
            while client is None:
                if child.poll() is not None:raise AssertionError("listener exited before connect "+str(child.returncode))
                try:client=socket.create_connection(("127.0.0.1",port),timeout=.25)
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
            except (BrokenPipeError,ConnectionResetError,OSError):pass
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
    def check(name,handler,req,status,want=None,parts=1):
        port,res=reserve()
        try:build(port,handler);code,data=exchange(port,res,req,parts)
        finally:res.close()
        if status==0:
            test(name,code==0 and data==response(want))
            head,decoded=data.split(b"\r\n\r\n",1)
            assert json.loads(decoded)==want and decoded==str(want).encode("ascii") and type(json.loads(decoded)) is int,name
        else:test(name,code==status and data==b"")
    identity="return value";trap="return value/UInt64(0)"
    # Every possible byte in the declared one-character numeric value. A valid digit reaches the checked trap;
    # every invalid byte must be denied before any handler instruction runs.
    for n in range(256):check("post-value-byte-%03d"%n,trap,request(body(bytes([n]))),70 if 48<=n<=57 else 76)
    for n in [0,1,9,10,99,100,255,256,65535,65536,2**32-1,2**32,2**63-1,2**63,MAX-1,MAX]:
        check("numeric-boundary-%d"%n,identity,request(body(str(n).encode())),0,n,parts=4 if n%3==0 else 1)
    for exp in range(1,20):
        for v in [10**exp-1,10**exp]:
            check("decimal-width-%d"%v,identity,request(body(str(v).encode())),0,v)
    rng=random.Random(860086)
    for i in range(64):
        x=rng.randrange(0,MAX+1);op=i%6
        if op==0:body_src="return value";want=x
        elif op==1:
            k=rng.randrange(MAX+1);body_src=f"return value+UInt64({k})";want=x+k
        elif op==2:
            k=rng.randrange(MAX+1);body_src=f"return value-UInt64({k})";want=x-k
        elif op==3:
            k=rng.randrange(8);body_src=f"return value*UInt64({k})";want=x*k
        elif op==4:
            k=rng.randrange(1,1024);body_src=f"return value/UInt64({k})";want=x//k
        else:
            body_src="return UInt64(UInt8(value))";x=rng.randrange(500);want=x if x<256 else MAX+1
        valid=0<=want<=MAX;check("post-arithmetic-%03d"%i,body_src,request(body(str(x).encode())),0 if valid else 70,want if valid else None,parts=3 if i%9==0 else 1)
    bad_values=[b"",b"00",b"01",b"+1",b"-1",b"1.0",b"1e3",b"%31",b"1 2",b" 1",b"1 ",b"18446744073709551616",b"9"*21,b"1\x00",b"1\r\n",b"true",b"null",b'"1"',b"1,2"]
    for i,v in enumerate(bad_values):check("invalid-value-%02d"%i,trap,request(body(v)),76)
    bad_objects=[b"",b"{}",b"[]",b'{"other":1}',b'{"value":1,"value":2}',b'{"value":1,"other":2}',b'{ "value":1}',b'{"value" :1}',b'{"value": 1}',b'{"value":1 }',b' {"value":1}',b'{"value":1} ',b'{"Value":1}',b'{"valu\x00e":1}',b'{"value":[1]}',b'{"value":{}}',b'{"value"\n:1}',b'{"value":1',b'"value":1}',b'{"value":1}}',b'\xef\xbb\xbf{"value":1}',b'{"value":1}\n']
    for i,b in enumerate(bad_objects):check("invalid-object-%02d"%i,trap,request(b),76)
    canonical=body(b"42");base=b"Host: localhost\r\nContent-Type: application/json\r\nContent-Length: 12\r\n"
    hcases={
        "missing-host":base.replace(b"Host: localhost\r\n",b""),
        "wrong-host":base.replace(b"Host: localhost",b"Host: other.invalid"),
        "duplicate-host":base+b"hOsT: localhost\r\n",
        "missing-type":base.replace(b"Content-Type: application/json\r\n",b""),
        "type-case":base.replace(b"application/json",b"Application/JSON"),
        "type-param":base.replace(b"application/json",b"application/json; charset=utf-8"),
        "type-trailing-space":base.replace(b"application/json",b"application/json "),
        "type-duplicate":base+b"content-type: application/json\r\n",
        "type-other":base.replace(b"application/json",b"text/plain"),
        "length-missing":base.replace(b"Content-Length: 12\r\n",b""),
        "length-duplicate":base+b"CONTENT-LENGTH: 12\r\n",
        "length-conflicting":base+b"Content-Length: 13\r\n",
        "length-leading-zero":base.replace(b"Length: 12",b"Length: 012"),
        "length-short":base.replace(b"Length: 12",b"Length: 1"),
        "length-below-min":base.replace(b"Length: 12",b"Length: 10"),
        "length-above-max":base.replace(b"Length: 12",b"Length: 31"),
        "length-huge":base.replace(b"Length: 12",b"Length: 18446744073709551616"),
        "length-signed":base.replace(b"Length: 12",b"Length: +12"),
        "length-trailing-space":base.replace(b"Length: 12",b"Length: 12 "),
        "length-comma":base.replace(b"Length: 12",b"Length: 12,12"),
        "trailing-body":base.replace(b"Length: 12",b"Length: 11"),
        "truncated-body":base.replace(b"Length: 12",b"Length: 13"),
        "transfer":base+b"Transfer-Encoding: chunked\r\n",
        "expect":base+b"Expect: 100-continue\r\n",
        "arbitrary-header":base+b"X-Other: ignored\r\n",
        "folded":base+b" other\r\n",
        "dup-optional-header":base+b"User-Agent: x\r\nuser-agent: y\r\n",
        "connection-keepalive":base+b"Connection: keep-alive\r\n",
    }
    for label,h in hcases.items():check("header-deny-"+label,trap,request(canonical,headers=h),76)
    for label,q in {
      "get":request(canonical,method=b"GET"),
      "put":request(canonical,method=b"PUT"),
      "path":request(canonical,path=b"/other"),
      "query":request(canonical,path=b"/number?value=42"),
      "version":request(canonical,version=b"HTTP/1.0"),
      "lf":request(canonical).replace(b"\r\n",b"\n"),
      "body-trailing":request(canonical,tail=b"extra"),
      "observed-pipeline":request(canonical,tail=request(body(b"5"))),
      "no-body-eof":request(b"",headers=base),
    }.items():check("request-deny-"+label,trap,q,76)
    # Mixed header-name casing, allowed leading spacing and exact local host.
    mix=b"hOsT: 127.0.0.1\r\nCoNtEnT-TyPe:  application/json\r\nCONTENT-LENGTH:12\r\nAccept: application/json\r\nUser-Agent: local\r\nConnection: Close\r\n"
    check("valid-case-fold-and-fragments",identity,request(canonical,headers=mix),0,42,parts=7)
    for n in [4095,4096,4097]:
        base_request=request(canonical,headers=base+b"User-Agent: x\r\n")
        long_header=base+b"User-Agent: "+b"x"*(1+n-len(base_request))+b"\r\n"
        r=request(canonical,headers=long_header);assert len(r)==n
        check("total-request-bound-%d"%n,identity,r,0 if n<=4096 else 76,42 if n<=4096 else None,parts=2)
    # Observe lack of any response before actual body completion, then send remaining body.
    port,res=reserve();build(port,"return value*UInt64(2)");res.close()
    child=subprocess.Popen([str(binary)],stdout=subprocess.PIPE,stderr=subprocess.PIPE);client=None
    try:
        deadline=time.monotonic()+4
        while client is None:
            if child.poll() is not None:raise AssertionError("startup before body probe")
            try:client=socket.create_connection(("127.0.0.1",port),timeout=.25)
            except OSError:
                if time.monotonic()>=deadline:raise
                time.sleep(.004)
        client.settimeout(.15);client.sendall(request(b"",headers=base)+canonical[:7])
        try:
            data=client.recv(1);test("partial-post-no-early-response",False)
        except socket.timeout:test("partial-post-no-early-response",True)
        client.settimeout(6);client.sendall(canonical[7:]);parts=[]
        while True:
            data=client.recv(4096)
            if not data:break
            parts.append(data)
        out,err=child.communicate(timeout=7)
        test("delayed-final-post-exact-response",child.returncode==0 and out==err==b"" and b"".join(parts)==response(84))
    finally:
        if client:client.close()
        if child.poll() is None:child.kill();child.communicate()
    port,res=reserve();build(port,"return value*UInt64(2)",tracked=True);res.close();raw=binary.read_bytes();base=main.read_text();policy=manifest.read_text()
    for k,bad in {
      "wrong-method":base.replace("serveUIntJson","serveUIntQuery"),
      "graph-method":base.replace("serveUIntJson","serveUIntQueryGraph"),
      "wrong-field":base.replace('"value"','"other"'),
      "wrong-handler":base.replace(", handle",", other"),
      "mis-typed-param":base.replace("value: UInt64","value: UInt8"),
      "wrong-return":base.replace("-> UInt64","-> UInt8"),
      "generic":base.replace("fn handle(","fn handle<T>("),
      "raw-print":base.replace("return value * UInt64(2)","io.println(value) return value"),
      "recursive":base.replace("return value * UInt64(2)","return handle(value)"),
      "helper-effect":base.replace("return value * UInt64(2)","return helper(value)")+"\nfn helper(x:UInt64)->UInt64{return x}\n",
      "extra-import":base.replace("import std.web","import std.web\nimport std.io"),
    }.items():
        main.write_text(bad);q=call([str(exe),"build",str(main)]);test("source-deny-"+k,q.returncode!=0 and binary.read_bytes()==raw)
    main.write_text(base)
    for k,bad in {
      "missing-profile":policy.split("[web.uint_query]")[0],
      "get-profile":policy.replace("uint64-json-object-post-v1","uint64-decimal-json-v1"),
      "graph-profile":policy.replace("uint64-json-object-post-v1","uint64-decimal-json-graph-v1"),
      "stdout":policy+"\n[console]\nstdout=true\n",
      "other-profile":policy+'\n[web.text_query]\nformat="percent-ascii-html-text-v1"\n',
      "extra-key":policy+"\nallow_raw=true\n",
    }.items():
        manifest.write_text(bad);q=call([str(exe),"build",str(main)]);test("manifest-deny-"+k,q.returncode!=0 and binary.read_bytes()==raw)
result={"compiler_sha256":hashlib.sha256(exe.read_bytes()).hexdigest(),"total":len(results),"passed":len(results),"results":results}
a.report.write_text(json.dumps(result,indent=2)+"\n");print(json.dumps({k:v for k,v in result.items() if k!="results"}))
