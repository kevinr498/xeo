#!/usr/bin/env python3
"""Independent black-box native Xeo two-field canonical JSON POST checks."""
import argparse, hashlib, json, os, pathlib, random, socket, subprocess, tempfile, time
if not __debug__: raise SystemExit("assertions required")
p=argparse.ArgumentParser();p.add_argument("--compiler",required=True,type=pathlib.Path);p.add_argument("--source",type=pathlib.Path,default=pathlib.Path(__file__).resolve().parent.parent);p.add_argument("--report",required=True,type=pathlib.Path);a=p.parse_args()
exe=a.compiler.resolve(); source=a.source.resolve(); MAX=(1<<64)-1; results=[]
def record(name,ok):
    assert ok,name
    results.append({"test":name,"passed":True})
def body(left,right): return b'{"left":'+left+b',"right":'+right+b'}'
def dec(i): return str(i).encode()
def reply(i):
    val=dec(i)
    return b"HTTP/1.1 200 OK\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: "+dec(len(val))+b"\r\nConnection: close\r\nX-Content-Type-Options: nosniff\r\n\r\n"+val
def headers(b):return b"Host: localhost\r\nContent-Type: application/json\r\nContent-Length: "+dec(len(b))+b"\r\n"
def req(b,h=None,method=b"POST",path=b"/number",extra=b""):
    return method+b" "+path+b" HTTP/1.1\r\n"+(headers(b) if h is None else h)+b"\r\n"+b+extra
with tempfile.TemporaryDirectory(prefix="xeo-pair-independent-") as d0:
    d=pathlib.Path(d0); main=d/"serve.xeo"; manifest=d/"xeo.toml"; binary=d/"build/serve"
    cfg=(source/"examples/http_uint_json_pair/xeo.toml").read_text()
    src=(source/"examples/http_uint_json_pair/serve.xeo").read_text()
    lo,hi=map(int,pathlib.Path("/proc/sys/net/ipv4/ip_local_port_range").read_text().split()); used=set(); offset=0
    def reserve():
        global offset
        for _ in range(64512):
            port=1024+(os.getpid()*997+offset)%64512;offset+=1
            if lo<=port<=hi or port in used:continue
            s=socket.socket()
            try:s.bind(("127.0.0.1",port));s.listen(1)
            except OSError:s.close();continue
            used.add(port);return port,s
        raise AssertionError("no non-ephemeral port")
    def compile(port,handler,tracked=False):
        main.write_text(src.replace("18090",str(port)) if tracked else ('import std.web\nfn handle(left:UInt64,right:UInt64)->UInt64{'+handler+'}\nfn main(){web.serveUIntJsonPair('+str(port)+',"left","right",handle)}\n'))
        manifest.write_text(cfg.replace("18090",str(port)))
        q=subprocess.run([str(exe),"build",str(main)],capture_output=True,timeout=15)
        assert q.returncode==0 and binary.is_file(),q.stderr.decode(errors="replace")[-1600:]
    def connect(port,res):
        res.close(); child=subprocess.Popen([str(binary)],stdout=subprocess.PIPE,stderr=subprocess.PIPE)
        limit=time.monotonic()+4
        try:
            while True:
                if child.poll() is not None:raise AssertionError("listener exited "+str(child.returncode))
                try:c=socket.create_connection(("127.0.0.1",port),timeout=.25);c.settimeout(6);return child,c
                except OSError:
                    if time.monotonic()>limit:raise
                    time.sleep(.004)
        except BaseException:
            if child.poll() is None:child.kill()
            child.communicate();raise
    def collect(child,c):
        chunks=[]
        try:
            while True:
                try:b=c.recv(4096)
                except ConnectionResetError:break
                if not b:break
                chunks.append(b)
            out,err=child.communicate(timeout=7)
            assert out==err==b"", (out,err)
            return child.returncode,b"".join(chunks)
        finally:
            c.close()
            if child.poll() is None:child.kill();child.communicate()
    def check(name,handler,r,status,value=None,parts=1):
        port,res=reserve()
        try:compile(port,handler);child,c=connect(port,res)
        finally:res.close()
        try:
            size=max(1,(len(r)+parts-1)//parts)
            for i in range(0,len(r),size):
                c.sendall(r[i:i+size])
                if parts>1:time.sleep(.008)
            c.shutdown(socket.SHUT_WR)
        except OSError:pass
        code,data=collect(child,c)
        record(name,code==status and data==(reply(value) if status==0 else b""))
    port,res=reserve();compile(port,"return left-right",True)
    res.close()
    record("static-native-elf",binary.read_bytes()[:5]==b"\x7fELF\x02")
    md=json.loads((d/"build/serve.security.json").read_text())
    exp={"web_uint_query_format_approved":"uint64-json-pair-post-v1","web_uint_query_effective":True,"web_uint_query_method":"POST","web_uint_query_path":"/number","web_uint_query_fields":["left:UInt64","right:UInt64"],"web_uint_query_handler":"handle","web_uint_query_handler_signature":"(UInt64,UInt64)->UInt64","web_uint_query_content_type":"application/json","web_uint_query_body_min_bytes":20,"web_uint_query_body_max_bytes":58,"web_uint_query_max_total_request_bytes":4096,"web_uint_query_receive_attempts":16,"web_uint_query_invalid_request_exit":76,"web_uint_query_arithmetic_failure_exit":70,"stdout_authorized":False}
    for k,v in exp.items():record("metadata-"+k,md[k]==v)
    record("no-unrelated-authority",md["inbound_tcp_ports"]==[port] and md["inbound_bind_address"]=="127.0.0.1" and md["outbound"]==md["filesystem_read"]==md["filesystem_write"]==[] and md["subprocesses"] is False)
    trap="return left/UInt64(0)"; left="return left";right="return right"
    for side in (0,1):
        for i in range(256):
            b=body(bytes([i]),b"9") if side==0 else body(b"9",bytes([i]))
            check("byte-%d-%03d"%(side,i),trap,req(b),70 if 48<=i<=57 else 76)
    vals=[0,1,9,10,99,100,255,256,65535,65536,2**32-1,2**32,2**63-1,2**63,MAX-1,MAX]
    for i,v in enumerate(vals):
        for j,w in enumerate(vals):
            want=v-w
            check("subtraction-%02d-%02d"%(i,j),"return left-right",req(body(dec(v),dec(w))),0 if want>=0 else 70,want if want>=0 else None,parts=3 if (i+j)%19==0 else 1)
    for e in range(1,20):
        for v in [10**e-1,10**e]:
            for side in (0,1):
                check("width-%d-%d"%(side,v),left if side==0 else right,req(body(dec(v),b"4") if side==0 else body(b"4",dec(v))),0,v)
    rng=random.Random(870087)
    for i in range(96):
        x=rng.randrange(MAX+1);y=rng.randrange(MAX+1);op=i%6
        if op==0:h="return left+right";v=x+y
        elif op==1:h="return right-left";v=y-x
        elif op==2:h="return left*right";x=rng.randrange(2**34);y=rng.randrange(2**34);v=x*y
        elif op==3:h="return left/right";y=rng.randrange(1,MAX+1);v=x//y
        elif op==4:h="return left*UInt64(10)+right";x=rng.randrange(1,MAX//10+1);y=rng.randrange(10);v=x*10+y
        else:h="return UInt64(UInt8(right))+left";y=rng.randrange(500);v=x+y if y<256 else MAX+1
        ok=0<=v<=MAX
        check("math-%03d"%i,h,req(body(dec(x),dec(y))),0 if ok else 70,v if ok else None,parts=4 if i%11==0 else 1)
    bad=[b"",b"00",b"01",b"+1",b"-1",b"1.0",b"1e2",b"1 2",b" 1",b"1 ",b"18446744073709551616",b"9"*21,b"1\x00",b"1\r\n",b"true",b"null",b'"1"',b"1,2"]
    for side in (0,1):
        for i,v in enumerate(bad):
            check("bad-field-%d-%02d"%(side,i),trap,req(body(v,b"7") if side==0 else body(b"7",v)),76)
    objects=[b"{}",b"[]",b'{"right":1,"left":2}',b'{"left":1}',b'{"right":1}',b'{"left":1,"left":2}',b'{"left":1,"right":2,"right":3}',b'{"left":1,"other":2}',b'{"left":1,"right":2,"extra":3}',b'{"Left":1,"right":2}',b'{"left":1,"Right":2}',b'{"left":1, "right":2}',b'{"left":1,"right" :2}',b'{"left": 1,"right":2}',b'{ "left":1,"right":2}',b'{"left":1,"right":2 }',b'{"left":1,"right":2}}',b'{"left":1,"right":2',b'{"left":[1],"right":2}',b'{"left":1,"right":{}}',b'\xef\xbb\xbf{"left":1,"right":2}',b'{"l\\u0065ft":1,"right":2}',b'{"left":1,"r\\u0069ght":2}',b'{"left":1,"right":2}\n']
    for i,b in enumerate(objects):check("bad-object-%02d"%i,trap,req(b),76)
    canonical=body(b"42",b"7");base=headers(canonical)
    edits={
       "no-host":base.replace(b"Host: localhost\r\n",b""),
       "wrong-host":base.replace(b"localhost",b"untrusted.invalid"),
       "duplicate-host":base+b"hOsT: localhost\r\n",
       "no-content-type":base.replace(b"Content-Type: application/json\r\n",b""),
       "wrong-content-type":base.replace(b"application/json",b"Application/JSON"),
       "type-param":base.replace(b"application/json",b"application/json; charset=utf-8"),
       "dup-type":base+b"content-type: application/json\r\n",
       "no-length":base.split(b"Content-Length:")[0],
       "dup-length":base+b"CONTENT-LENGTH: "+dec(len(canonical))+b"\r\n",
       "length-leading-zero":base.replace(dec(len(canonical))+b"\r\n",b"0"+dec(len(canonical))+b"\r\n"),
       "length-below":base.replace(dec(len(canonical))+b"\r\n",b"19\r\n"),
       "length-above":base.replace(dec(len(canonical))+b"\r\n",b"59\r\n"),
       "length-short":base.replace(dec(len(canonical))+b"\r\n",dec(len(canonical)-1)+b"\r\n"),
       "length-long":base.replace(dec(len(canonical))+b"\r\n",dec(len(canonical)+1)+b"\r\n"),
       "transfer":base+b"Transfer-Encoding: chunked\r\n",
       "expect":base+b"Expect: 100-continue\r\n",
       "unknown":base+b"X-Unknown: 1\r\n",
       "duplicate-opt":base+b"User-Agent: A\r\nuser-agent: B\r\n",
       "keepalive":base+b"Connection: keep-alive\r\n"}
    for name,h in edits.items():check("header-deny-"+name,trap,req(canonical,h),76)
    for n in (4095,4096,4097):
        r=req(canonical,base+b"User-Agent: X\r\n");h=base+b"User-Agent: "+b"x"*(1+n-len(r))+b"\r\n";r=req(canonical,h);assert len(r)==n
        check("total-bound-%d"%n,"return left-right",r,0 if n<=4096 else 76,35 if n<=4096 else None,parts=2)
    for name,r in {"GET":req(canonical,method=b"GET"),"other-path":req(canonical,path=b"/else"),"query":req(canonical,path=b"/number?left=1"),"trailing":req(canonical,extra=b"X"),"pipeline":req(canonical,extra=req(canonical))}.items():check("request-deny-"+name,trap,r,76)
    # Prove exact completion of both fields required before successful or trapping handler.
    for h,expect in [("return left-right",0),(trap,70)]:
        port,res=reserve();compile(port,h);child,c=connect(port,res)
        try:
            c.sendall(req(canonical,base)[:-2]);c.settimeout(.12)
            try:c.recv(1);record("no-early-response-"+str(expect),False)
            except socket.timeout:record("no-early-response-"+str(expect),True)
            c.settimeout(6);c.sendall(canonical[-2:]);code,data=collect(child,c)
            record("complete-second-field-"+str(expect),code==expect and data==(reply(35) if expect==0 else b""))
        finally:
            c.close()
            if child.poll() is None:child.kill();child.communicate()
    port,res=reserve();compile(port,"return left-right",True);res.close();raw=binary.read_bytes();s=main.read_text();m=manifest.read_text()
    deny_src={"reversed-literals":s.replace('"left", "right"','"right", "left"'),"duplicate-literals":s.replace('"right", handle','"left", handle'),"wrong-type":s.replace("right: UInt64","right: UInt8"),"wrong-descriptor":s.replace("left: UInt64","lhs: UInt64").replace("left - right","lhs - right"),"wrong-method":s.replace("serveUIntJsonPair","serveUIntJson"),"helper":s.replace("return left - right","return helper(left,right)")+"\nfn helper(left: UInt64,right: UInt64)->UInt64{return left-right}\n","wrong-return":s.replace("-> UInt64","-> UInt8")}
    for name,val in deny_src.items():
        assert val!=s,name
        main.write_text(val);q=subprocess.run([str(exe),"build",str(main)],capture_output=True,timeout=15);record("source-deny-"+name,q.returncode!=0 and binary.read_bytes()==raw)
    main.write_text(s)
    for name,val in {"no-profile":m.split("[web.uint_query]")[0],"single-field":m.replace("uint64-json-pair-post-v1","uint64-json-object-post-v1"),"get":m.replace("uint64-json-pair-post-v1","uint64-decimal-json-v1"),"graph":m.replace("uint64-json-pair-post-v1","uint64-decimal-json-graph-v1"),"stdout":m+"\n[console]\nstdout=true\n","raw":m+"\nallow_raw=true\n"}.items():
        manifest.write_text(val);q=subprocess.run([str(exe),"build",str(main)],capture_output=True,timeout=15);record("manifest-deny-"+name,q.returncode!=0 and binary.read_bytes()==raw)
result={"compiler_sha256":hashlib.sha256(exe.read_bytes()).hexdigest(),"total":len(results),"passed":len(results),"results":results}
a.report.write_text(json.dumps(result,indent=2)+"\n");print(json.dumps({k:v for k,v in result.items() if k!="results"}))
