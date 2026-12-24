#!/usr/bin/env python3
"""Independent black-box native bounded native UInt64 HTTP handler graph acceptance."""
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
with tempfile.TemporaryDirectory(prefix="xeo-graph-http-independent-") as tmp:
    d=pathlib.Path(tmp);main=d/"serve.xeo";manifest=d/"xeo.toml";binary=d/"build/serve"
    cfg=(source/"examples/http_uint_query_graph/xeo.toml").read_text()
    src=(source/"examples/http_uint_query_graph/serve.xeo").read_text()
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
    def make_source(port,handler,helpers):
        return 'import std.web\nfn handle(value:UInt64)->UInt64{'+handler+'}\n'+helpers+'\nfn main(){web.serveUIntQueryGraph('+str(port)+',"value",handle)}\n'
    def build(port,handler,helpers,tracked=False):
        main.write_text(src.replace("18088",str(port)) if tracked else make_source(port,handler,helpers))
        manifest.write_text(cfg.replace("18088",str(port)))
        q=call([str(exe),"build",str(main)])
        assert q.returncode==0 and binary.is_file(),q.stderr.decode(errors="replace")[-1000:]
    port,res=reserve();build(port,"","",tracked=True);res.close()
    raw=binary.read_bytes();test("actual-static-native-elf",raw[:5]==b"\x7fELF\x02")
    meta=json.loads((d/"build/serve.security.json").read_text())
    expected={"profile":"loopback-http-uint64-native-handler-graph-v1","web_uint_query_format_approved":"uint64-decimal-json-graph-v1","web_uint_query_effective":True,"web_uint_query_path":"/number","web_uint_query_field":"value","web_uint_query_handler":"handle","web_uint_query_handler_signature":"UInt64->UInt64","web_uint_query_max_decimal_digits":20,"web_uint_query_invalid_request_exit":76,"web_uint_query_arithmetic_failure_exit":70,"stdout_authorized":False}
    for k,v in expected.items():test("metadata-"+k,meta[k]==v)
    rows=[
      "web.uint_query.graph.functions=3","web.uint_query.graph.structural_nodes=14","web.uint_query.graph.expanded_nodes=26","web.uint_query.graph.activation_depth=3","web.uint_query.graph.stack_qwords=29",
      "web.uint_query.graph.function.0=handle(UInt64)->UInt64","web.uint_query.graph.calls.0=2,1,1","web.uint_query.graph.function.1=double(UInt64)->UInt64","web.uint_query.graph.calls.1=2","web.uint_query.graph.function.2=add(UInt64,UInt64)->UInt64","web.uint_query.graph.calls.2="]
    test("graph-evidence-exact",meta["web_uint_query_graph_evidence"]==rows)
    verify=json.loads((d/"build/serve.verification.json").read_text())
    test("same-graph-verification-evidence",verify["graph_evidence"]==rows and verify["proven_properties"]==[] and verify["executable_sha256"]==hashlib.sha256(raw).hexdigest())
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
    def check(name,handler,helpers,req,status,want=None,parts=1):
        port,res=reserve()
        try:build(port,handler,helpers);code,data=exchange(port,res,req,parts)
        finally:res.close()
        if status==0:
            test(name,code==0 and data==response(want))
            head,decoded=data.split(b"\r\n\r\n",1)
            assert json.loads(decoded)==want and decoded==str(want).encode("ascii") and type(json.loads(decoded)) is int,name
        else:test(name,code==status and data==b"")
    identity="return id(value)"
    idfn="fn id(x:UInt64)->UInt64{return x}"
    trap="return fail(value)"
    failfn="fn fail(x:UInt64)->UInt64{return x/UInt64(0)}"
    for n in [0,1,9,10,99,100,255,256,65535,65536,2**32-1,2**32,2**63-1,2**63,MAX-1,MAX]:
        check("identity-%d"%n,identity,idfn,request(str(n).encode()),0,n)
    diamond="return add(double(value),double(value))"
    diamondfs="fn double(x:UInt64)->UInt64{return add(x,x)} fn add(a:UInt64,b:UInt64)->UInt64{return a+b}"
    rng=random.Random(858585)
    for i in range(96):
        val=rng.randrange(0,MAX+1);op=i%6
        if op==0:
            h,fs=diamond,diamondfs;want=val*4
        elif op==1:
            k=rng.randrange(1,100);h=f"return subtract(add(value,UInt64({k})),UInt64({k}))";fs="fn add(a:UInt64,b:UInt64)->UInt64{return a+b} fn subtract(a:UInt64,b:UInt64)->UInt64{return a-b}";want=val if val+k<=MAX else MAX+1
        elif op==2:
            k=rng.randrange(0,8);h=f"return add(multiply(value,UInt64({k})),multiply(value,UInt64(2)))";fs="fn multiply(a:UInt64,b:UInt64)->UInt64{return a*b} fn add(a:UInt64,b:UInt64)->UInt64{return a+b}";want=val*(k+2)
        elif op==3:
            k=rng.randrange(1,1000);h=f"return div(value,UInt64({k}))";fs="fn div(a:UInt64,b:UInt64)->UInt64{return a/b}";want=val//k
        elif op==4:
            k=rng.randrange(1,100);h=f"return choose(value,UInt64({k}))";fs="fn choose(a:UInt64,b:UInt64)->UInt64{if above(a,b){return delta(a,b)}else{return a+b}} fn above(a:UInt64,b:UInt64)->Bool{return a>b} fn delta(a:UInt64,b:UInt64)->UInt64{return a-b}";want=val-k if val>k else val+k
        else:
            if i%2:val=rng.randrange(256)
            h="return widen(narrow(value))";fs="fn narrow(x:UInt64)->UInt8{return UInt8(x)} fn widen(x:UInt8)->UInt64{return UInt64(x)}";want=val if val<=255 else MAX+1
        good=0<=want<=MAX;check("graph-model-%03d"%i,h,fs,request(str(val).encode()),0 if good else 70,want if good else None,parts=3 if i%13==0 else 1)
    # Asymmetric positions ensure six native argument registers/stack order are actually used correctly.
    ordered="return digit(UInt8(value%UInt64(10)),UInt16(2),UInt32(3),UInt64(4),UInt64(5),UInt64(6))"
    orderedfs="fn digit(a:UInt8,b:UInt16,c:UInt32,d:UInt64,e:UInt64,f:UInt64)->UInt64{return UInt64(a)*UInt64(100000)+UInt64(b)*UInt64(10000)+UInt64(c)*UInt64(1000)+d*UInt64(100)+e*UInt64(10)+f}"
    for n in [0,1,3,9,17,MAX]:
        check("six-order-%d"%n,ordered,orderedfs,request(str(n).encode()),0,(n%10)*100000+23456)
    mixed="return choose(a(value),UInt8(2),UInt16(3),UInt32(4),UInt64(5),value==UInt64(8))"
    mixedfs="fn a(x:UInt64)->UInt64{return x+UInt64(1)} fn choose(a:UInt64,b:UInt8,c:UInt16,d:UInt32,e:UInt64,f:Bool)->UInt64{if f{return a*UInt64(10000)+UInt64(b)*UInt64(1000)+UInt64(c)*UInt64(100)+UInt64(d)*UInt64(10)+e}else{return e*UInt64(10000)+UInt64(d)*UInt64(1000)+UInt64(c)*UInt64(100)+UInt64(b)*UInt64(10)+a}}"
    for n in [0,3,8,9]:check("six-mixed-order-%d"%n,mixed,mixedfs,request(str(n).encode()),0,(n+1)*10000+2345 if n==8 else 54320+n+1)
    # Maximum reachable 7 helpers and depth4.
    sev=" ".join(f"fn f{i}(x:UInt64)->UInt64{{return x+UInt64({i})}}" for i in range(1,8))
    sevbody="return "+"+".join(f"f{i}(value)" for i in range(1,8))
    check("seven-all-reachable",sevbody,sev,request(b"10"),0,98)
    dep="fn f1(x:UInt64)->UInt64{return f2(x)+UInt64(1)} fn f2(x:UInt64)->UInt64{return f3(x)+UInt64(2)} fn f3(x:UInt64)->UInt64{return x+UInt64(3)}"
    check("depth4-actual","return f1(value)",dep,request(b"33"),0,39,parts=4)
    # Short circuit must not enter the checked trapping helper on the false branch.
    h="if value==UInt64(0)||bad(value){return UInt64(7)}else{return UInt64(8)}"
    fs="fn bad(x:UInt64)->Bool{return x/UInt64(0)==UInt64(1)}"
    check("short-circuit-avoids-trap",h,fs,request(b"0"),0,7)
    check("short-circuit-reaches-trap",h,fs,request(b"1"),70)
    for i,v in enumerate([b"",b"00",b"01",b"+1",b"-1",b"1e2",b"%31",b"1.0",b"18446744073709551616",b"9"*21,b"1&value=2",b"1\x00",b"\xff",b"1+2"]):
        check("invalid-before-graph-%02d"%i,trap,failfn,request(v),76)
    for label,r in {"host":request(b"42",headers=b"Host: other.invalid\r\n"),"duplicate-host":request(b"42",headers=b"Host: localhost\r\nHost: localhost\r\n"),"body":request(b"42",headers=b"Host: localhost\r\nContent-Length: 0\r\n"),"trailing":request(b"42",tail=b"extra"),"method":request(b"42",method=b"POST"),"route":request(b"42",path=b"/text?value=")}.items():check("request-deny-"+label,trap,failfn,r,76)
    check("valid-reaches-trap",trap,failfn,request(b"42"),70)
    port,res=reserve();build(port,"","",tracked=True);res.close();raw=binary.read_bytes();base=main.read_text();policy=manifest.read_text()
    def deny(label,body,helpers):
        main.write_text(make_source(port,body,helpers));q=call([str(exe),"build",str(main)])
        test("source-deny-"+label,q.returncode!=0 and binary.read_bytes()==raw)
    eight=" ".join(f"fn f{i}(x:UInt64)->UInt64{{return x}}" for i in range(1,9))
    deny("eight-all-reachable","return "+"+".join(f"f{i}(value)" for i in range(1,9)),eight)
    deny("unreachable","return value",idfn)
    deny("direct-cycle","return handle(value)",idfn)
    deny("mutual-cycle","return a(value)","fn a(x:UInt64)->UInt64{return b(x)} fn b(x:UInt64)->UInt64{return a(x)}")
    deny("dead-cycle","return a(value)","fn a(x:UInt64)->UInt64{if false{return a(x)} return x}")
    deny("dead-effect","return a(value)","fn a(x:UInt64)->UInt64{if false{io.println(x)} return x}")
    deny("loop","return a(value)","fn a(x:UInt64)->UInt64{while false{} return x}")
    deny("reference","return a(value)","fn a(x:UInt64)->UInt64{let r=&x return x}")
    deny("array","return a(value)","fn a(x:UInt64)->UInt64{let xs=[x,x] return xs[0]}")
    deny("wrong-arity","return a(value)","fn a(x:UInt64,y:UInt64)->UInt64{return x+y}")
    deny("wrong-param","return a(value)","fn a(x:UInt8)->UInt64{return UInt64(x)}")
    deny("wrong-result","return a(value)","fn a(x:UInt64)->Bool{return x==UInt64(0)}")
    deny("generic","return a(value)","fn a<T>(x:T)->T{return x}")
    deny("depth5-all-reachable","return f1(value)","fn f1(x:UInt64)->UInt64{return f2(x)} fn f2(x:UInt64)->UInt64{return f3(x)} fn f3(x:UInt64)->UInt64{return f4(x)} fn f4(x:UInt64)->UInt64{return x}")
    deny("frame-limit","return a(value)","fn a(x:UInt64)->UInt64{"+" ".join(f"let a{i}=x" for i in range(256))+" return x}")
    deny("structural-node-limit","return a(value)","fn a(x:UInt64)->UInt64{var v=x "+"v=v+UInt64(1) "*260+"return v}")
    def repeated(name,target,n):return f"fn {name}(x:UInt64)->UInt64{{var y=x "+f"y={target}(y) "*n+"return y}"
    deny("expanded-work-limit","var y=value "+"y=f1(y) "*12+"return y",repeated("f1","f2",12)+repeated("f2","f3",12)+"fn f3(x:UInt64)->UInt64{return x}")
    for label,bad in {"leaf-method":base.replace("serveUIntQueryGraph","serveUIntQuery"),"wrong-field":base.replace('"value"','"other"'),"wrong-handler":base.replace(",handle",",double"),"extra-import":base.replace("import std.web","import std.web\nimport std.io")}.items():
        main.write_text(bad);q=call([str(exe),"build",str(main)]);test("source-deny-"+label,q.returncode!=0 and binary.read_bytes()==raw)
    main.write_text(base)
    for label,bad in {"leaf-format":policy.replace("uint64-decimal-json-graph-v1","uint64-decimal-json-v1"),"missing-graph":policy.split("[web.uint_query]")[0],"stdout":policy+"\n[console]\nstdout=true\n","other-query":policy+'\n[web.text_query]\nformat="percent-ascii-html-text-v1"\n'}.items():
        manifest.write_text(bad);q=call([str(exe),"build",str(main)]);test("manifest-deny-"+label,q.returncode!=0 and binary.read_bytes()==raw)
result={"compiler_sha256":hashlib.sha256(exe.read_bytes()).hexdigest(),"total":len(results),"passed":len(results),"results":results}
a.report.write_text(json.dumps(result,indent=2)+"\n");print(json.dumps({k:v for k,v in result.items() if k!="results"}))
