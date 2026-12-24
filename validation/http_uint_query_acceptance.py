#!/usr/bin/env python3
"""Independent black-box native bounded UInt64 HTTP handler acceptance."""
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
def request(v,headers=b"Host: localhost\r\n",path=b"/number?value=",method=b"GET",version=b"HTTP/1.1",tail=b""):
    return method+b" "+path+v+b" "+version+b"\r\n"+headers+b"\r\n"+tail
with tempfile.TemporaryDirectory(prefix="xeo-uint-http-independent-") as tmp:
    d=pathlib.Path(tmp);main=d/"serve.xeo";manifest=d/"xeo.toml";binary=d/"build/serve"
    cfg=(source/"examples/http_uint_query/xeo.toml").read_text()
    src=(source/"examples/http_uint_query/serve.xeo").read_text()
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
    def make_source(port,body):
        return 'import std.web\nfn handle(value:UInt64)->UInt64{'+body+'}\nfn main(){web.serveUIntQuery('+str(port)+',"value",handle)}\n'
    def build(port,body,tracked=False):
        main.write_text(src.replace("18087",str(port)) if tracked else make_source(port,body))
        manifest.write_text(cfg.replace("18087",str(port)))
        q=call([str(exe),"build",str(main)])
        assert q.returncode==0 and binary.is_file(),q.stderr.decode(errors="replace")[-1000:]
    port,res=reserve();build(port,"return value*UInt64(2)",tracked=True);res.close()
    raw=binary.read_bytes();test("actual-static-native-elf",raw[:5]==b"\x7fELF\x02")
    meta=json.loads((d/"build/serve.security.json").read_text())
    expected={"web_uint_query_format_approved":"uint64-decimal-json-v1","web_uint_query_effective":True,"web_uint_query_path":"/number","web_uint_query_field":"value","web_uint_query_handler":"handle","web_uint_query_handler_signature":"UInt64->UInt64","web_uint_query_max_decimal_digits":20,"web_uint_query_max_handler_frame_qwords":256,"web_uint_query_max_handler_ir_nodes":512,"web_uint_query_invalid_request_exit":76,"web_uint_query_arithmetic_failure_exit":70,"startup_failure_exit":125,"stdout_authorized":False}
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
    def check(name,body,req,status,want=None,parts=1):
        port,res=reserve()
        try:build(port,body);code,data=exchange(port,res,req,parts)
        finally:res.close()
        if status==0:
            test(name,code==0 and data==response(want))
            head,decoded=data.split(b"\r\n\r\n",1)
            assert json.loads(decoded)==want and decoded==str(want).encode("ascii") and type(json.loads(decoded)) is int,name
            assert b"Content-Length: "+str(len(decoded)).encode()+b"\r\n" in data,name
        else:test(name,code==status and data==b"")
    identity="return value"
    trap="return value/UInt64(0)"
    check("identity-zero",identity,request(b"0"),0,0)
    check("identity-max",identity,request(str(MAX).encode()),0,MAX)
    # Every byte, including raw controls. Invalid input must be rejected before a deliberately trapping handler.
    for n in range(256):
        v=bytes([n]);check("single-byte-%03d"%n,trap,request(v),70 if 48<=n<=57 else 76)
    points=set([0,1,9,10,99,100,MAX,MAX-1])
    for i in range(1,20):
        v=10**i
        if v<=MAX:points.update([v-1,v,v+1])
    for i in range(0,64,4):points.update([2**i-1,2**i,2**i+1])
    for i,n in enumerate(sorted(points)):check("boundary-%03d"%i,identity,request(str(n).encode()),0,n,parts=3 if i%13==0 else 1)
    rng=random.Random(840084)
    for i in range(96):
        op=i%8
        value=rng.randrange(0,MAX+1)
        if op==0:body=identity;want=value
        elif op==1:
            k=rng.randrange(0,MAX+1);body="return value+UInt64(%d)"%k;want=value+k
        elif op==2:
            k=rng.randrange(0,MAX+1);body="return value-UInt64(%d)"%k;want=value-k
        elif op==3:
            k=rng.randrange(0,8);body="return value*UInt64(%d)"%k;want=value*k
        elif op==4:
            k=rng.randrange(1,1000);body="return value/UInt64(%d)"%k;want=value//k
        elif op==5:
            k=rng.randrange(1,1000);body=f"return value%UInt64({k})";want=value%k
        elif op==6:
            k=rng.randrange(0,MAX+1);body="if value>UInt64(%d){return value-UInt64(%d)}else{return value/UInt64(2)}"%(k,k);want=value-k if value>k else value//2
        else:
            if i%16==7:value=rng.randrange(256)
            body="let narrowed:UInt8=UInt8(value) return UInt64(narrowed)";want=value if value<=255 else MAX+1
        ok=0<=want<=MAX
        check("arithmetic-oracle-%03d"%i,body,request(str(value).encode()),0 if ok else 70,want if ok else None)
    for i,(body,value,want) in enumerate([
        ("var x=value x+=UInt64(5) x*=UInt64(2) return x",7,24),
        ("if value==UInt64(2)||value==UInt64(3){return UInt64(1)}else{return UInt64(100)}",2,1),
        ("if value==UInt64(2)||value==UInt64(3){return UInt64(1)}else{return UInt64(100)}",4,100),
        ("return UInt64(UInt8(value))",255,255),
        ("return value%UInt64(0)",1,None),
        ("return UInt64(UInt8(value))",256,None),
        ("return UInt64(Int64(value))",MAX,None),
        ("let v=Int64(-9223372036854775808) return UInt64(-v)",0,None),
        ("return value*UInt64(2)",MAX//2,MAX-1),
        ("return value*UInt64(2)",MAX//2+1,None),
        ("return value+UInt64(1)",MAX,None),
        ("return value-UInt64(1)",0,None),
        ("return value/UInt64(0)",0,None),
    ]):check("specific-handler-%02d"%i,body,request(str(value).encode()),0 if want is not None else 70,want)
    for i,v in enumerate([b"",b"00",b"01",b"00123",b"00000000000000000000",b"18446744073709551616",b"99999999999999999999",b"100000000000000000000",b"1"*4096,b"-1",b"+1",b"1.0",b"1e3",b"1x",b"%31",b"1+2",b"1&value=2",b"1&foo=2",b"1%00",b"1\x00",b"0xFF"]):
        # Large input can be rejected on receive cap with 76; complete short malformed data must never reach the handler.
        check("invalid-number-%02d"%i,trap,request(v),76)
    malformed={
       "wrong-path":request(b"42",path=b"/text?value="),
       "wrong-field":request(b"42",path=b"/number?other="),
       "missing-equals":request(b"",path=b"/number?value"),
       "wrong-method":request(b"42",method=b"POST"),
       "wrong-version":request(b"42",version=b"HTTP/1.0"),
       "no-host":request(b"42",headers=b""),
       "double-host":request(b"42",headers=b"Host: localhost\r\nHost: localhost\r\n"),
       "wrong-host":request(b"42",headers=b"Host: other.invalid\r\n"),
       "content-length":request(b"42",headers=b"Host: localhost\r\nContent-Length: 0\r\n"),
       "transfer-encoding":request(b"42",headers=b"Host: localhost\r\nTransfer-Encoding: chunked\r\n",tail=b"0\r\n\r\n"),
       "unknown-header":request(b"42",headers=b"Host: localhost\r\nX-Other: 1\r\n"),
       "folded-header":request(b"42",headers=b"Host: localhost\r\n more\r\n"),
       "wrong-crlf":request(b"42").replace(b"\r\n",b"\n"),
       "observed-trailing":request(b"42",tail=b"body"),
       "observed-pipeline":request(b"42",tail=request(b"5"))
    }
    for k,r in malformed.items():check("request-deny-"+k,trap,r,76)
    check("fragmented-allowed-headers","return value*UInt64(2)",request(b"42",headers=b"Host: localhost\r\nUser-Agent: Xeo-local-test\r\nAccept: application/json\r\nConnection: close\r\n"),0,84,parts=4)
    port,res=reserve();build(port,"return value*UInt64(2)",tracked=True);res.close()
    raw=binary.read_bytes();base=main.read_text();policy=manifest.read_text()
    for label,bad in {
        "wrong-field":base.replace('"value"','"other"'),
        "wrong-port":base.replace(str(port),str(port+1 if port<65535 else port-1)),
        "wrong-handler":base.replace(", handle",", other"),
        "call-instead-of-handler":base.replace(", handle",", handle(UInt64(1))"),
        "wrong-param-type":base.replace("value: UInt64","value: UInt8"),
        "wrong-return-type":base.replace("-> UInt64","-> UInt8"),
        "reference-param":base.replace("value: UInt64","value: &UInt64"),
        "generic-handler":base.replace("fn handle(","fn handle<T>("),
        "recursive-handler":base.replace("return value * UInt64(2)","return handle(value)"),
        "pure-helper-unsupported":base.replace("return value * UInt64(2)","return helper(value)")+"\nfn helper(x:UInt64)->UInt64{return x}\n",
        "unreachable-recursion":base.replace("return value * UInt64(2)","if false{return handle(value)} return value"),
        "loop":base.replace("return value * UInt64(2)","while true{} return value"),
        "raw-print":base.replace("return value * UInt64(2)","io.println(value) return value"),
        "array":base.replace("return value * UInt64(2)","let a:[UInt64;1]=[value] return a[0]"),
        "borrow":base.replace("return value * UInt64(2)","let reference=&value return value"),
        "wrong-return":base.replace("return value * UInt64(2)",'return "wrong"'),
        "extra-import":base.replace("import std.web","import std.web\nimport std.io"),
        "extra-declaration":base+"\nfn other(){}\n",
        "extra-main-statement":base.replace("fn main() {","fn main() { let a=UInt64(1)"),
        "frame-bound":make_source(port," ".join("let local%d=UInt64(1)"%i for i in range(256))+" return value"),
        "ir-bound":make_source(port,"var x=value "+"x=x+UInt64(1) "*170+"return x"),
    }.items():
        main.write_text(bad);q=call([str(exe),"build",str(main)]);test("source-deny-"+label,q.returncode!=0 and binary.read_bytes()==raw)
    main.write_text(base)
    for label,bad in {
        "no-query-format":policy.split("[web.uint_query]")[0],
        "wrong-query-format":policy.replace("uint64-decimal-json-v1","raw"),
        "no-port":policy.replace("tcp = ["+str(port)+"]","tcp = []"),
        "extra-port":policy.replace("tcp = ["+str(port)+"]","tcp = ["+str(port)+", 18087]"),
        "stdout":policy+"\n[console]\nstdout=true\n",
        "extra-key":policy+"\nallow_raw=true\n",
        "other-query":policy+'\n[web.text_query]\nformat="percent-ascii-html-text-v1"\n',
    }.items():
        manifest.write_text(bad);q=call([str(exe),"build",str(main)]);test("manifest-deny-"+label,q.returncode!=0 and binary.read_bytes()==raw)
result={"compiler_sha256":hashlib.sha256(exe.read_bytes()).hexdigest(),"total":len(results),"passed":len(results),"results":results}
a.report.write_text(json.dumps(result,indent=2)+"\n")
print(json.dumps({k:v for k,v in result.items() if k!="results"}))
