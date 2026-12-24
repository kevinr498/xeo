#!/usr/bin/env python3
"""Independent native HTTP subset/framing and policy evidence, on real TCP sockets."""
import argparse, hashlib, json, pathlib, socket, struct, subprocess, tempfile, time
p=argparse.ArgumentParser();p.add_argument('--compiler',type=pathlib.Path,required=True);p.add_argument('--report',type=pathlib.Path,required=True)
a=p.parse_args();cli=a.compiler.resolve();results=[]
base='[security]\ndefault="deny"\n'
def manifest(port): return base+f'[network.inbound]\ntcp=[{port}]\n'
def src(port,body='café'):return f'import std.web\nfn main(){{web.serve({port},"{body}")}}\n'
def cmd(*args):return subprocess.run([str(x) for x in args],capture_output=True,timeout=15)
def rec(name,ok,detail=None):
 results.append(dict(test=name,passed=bool(ok),detail=detail));print('PASS' if ok else 'FAIL',name)
def reserve():
 with socket.socket() as s:
  s.bind(('127.0.0.1',0));return s.getsockname()[1]
def setup(root,name,m,s):
 d=root/name;d.mkdir();f=d/'main.xeo';f.write_text(s)
 if m is not None:(d/'xeo.toml').write_text(m)
 b=cmd(cli,'build',f);return d,f,d/'build/main',b
def request(host='localhost',extra=b'',line=b'GET / HTTP/1.1\r\n'):
 return line+b'Host: '+host.encode()+b'\r\n'+extra+b'\r\n'
def response(body):
 return b'HTTP/1.1 200 OK\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: '+str(len(body)).encode()+b'\r\nConnection: close\r\n\r\n'+body
def exchange(exe,port,chunks):
 proc=subprocess.Popen([str(exe)],stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
 try:
  client=None;deadline=time.monotonic()+3
  while time.monotonic()<deadline and proc.poll() is None:
   try:client=socket.create_connection(('127.0.0.1',port),timeout=.15);break
   except OSError:time.sleep(.01)
  data=b''
  if client:
   with client:
    client.settimeout(4)
    for i,c in enumerate(chunks):
     try:client.sendall(c)
     except (BrokenPipeError,ConnectionResetError):break
     if i<len(chunks)-1:time.sleep(.02)
    try:
     while True:
      b=client.recv(4096)
      if not b:break
      data+=b
    except ConnectionResetError:pass
  out,err=proc.communicate(timeout=8);return proc.returncode,data,out,err
 finally:
  if proc.poll() is None:proc.kill();proc.wait()
with tempfile.TemporaryDirectory(prefix='xeo-http-') as td:
 root=pathlib.Path(td)
 def trial(name,make,expected,body='café'):
  port=reserve();d,f,e,b=setup(root,name,manifest(port),src(port,body));got=exchange(e,port,make(port)) if b.returncode==0 else None
  rec(name,got==expected,{'code':got[0] if got else None,'received':len(got[1]) if got else None})
 good=(0,response('café'.encode()),b'',b'');bad=(76,b'',b'',b'')
 trial('exact-utf8-response',lambda p:[request(f'127.0.0.1:{p}',b'User-Agent: Python\r\nAccept: */*\r\nConnection: CLOSE\r\n')],good)
 trial('fragmented-request-line-and-terminator',lambda p:[b'GET / HT',b'TP/1.1\r',b'\nhOsT: localhost\r',b'\n\r',b'\n'],good)
 trial('local-host-with-port',lambda p:[request('localhost:'+str(p))],good)
 trial('local-ip-without-port',lambda p:[request('127.0.0.1')],good)
 trial('exact-4096-byte-header',lambda p:[request('localhost',b'Accept: '+b'x'*(4096-len(request())-10)+b'\r\n')],good)
 trial('max-1024-byte-body',lambda p:[request()],(0,response(('é'*512).encode()),b'',b''),'é'*512)
 for name,make in [
  ('missing-host',lambda p:b'GET / HTTP/1.1\r\n\r\n'),
  ('wrong-host',lambda p:request('example.com')),
  ('wrong-host-port',lambda p:request('localhost:'+str(p%65535+1))),
  ('host-case',lambda p:request('LOCALHOST')),
  ('duplicate-host-mixed-case',lambda p:request(extra=b'hOsT: localhost\r\n')),
  ('duplicate-accept',lambda p:request(extra=b'Accept: a\r\naCcEpT: b\r\n')),
  ('duplicate-connection',lambda p:request(extra=b'Connection: close\r\nConnection: close\r\n')),
  ('content-length-zero',lambda p:request(extra=b'Content-Length: 0\r\n')),
  ('transfer-encoding',lambda p:request(extra=b'tRaNsFeR-EnCoDiNg: chunked\r\n')),
  ('both-framing',lambda p:request(extra=b'Content-Length: 1\r\nTransfer-Encoding: chunked\r\n')),
  ('unknown-header',lambda p:request(extra=b'Cookie: x\r\n')),
  ('keepalive',lambda p:request(extra=b'Connection: keep-alive\r\n')),
  ('bad-method',lambda p:request(line=b'POST / HTTP/1.1\r\n')),
  ('head-method',lambda p:request(line=b'HEAD / HTTP/1.1\r\n')),
  ('wrong-version',lambda p:request(line=b'GET / HTTP/1.0\r\n')),
  ('query',lambda p:request(line=b'GET /?q=x HTTP/1.1\r\n')),
  ('traversal',lambda p:request(line=b'GET /../secret HTTP/1.1\r\n')),
  ('encoded-path',lambda p:request(line=b'GET /%2f HTTP/1.1\r\n')),
  ('absolute-uri',lambda p:request(line=b'GET http://localhost/ HTTP/1.1\r\n')),
  ('space-before-colon',lambda p:b'GET / HTTP/1.1\r\nHost : localhost\r\n\r\n'),
  ('folded-header',lambda p:request(extra=b'Accept: x\r\n more\r\n')),
  ('tab-value',lambda p:request(extra=b'Accept: \tx\r\n')),
  ('nul-value',lambda p:request(extra=b'Accept: x\x00y\r\n')),
  ('nonascii-header',lambda p:request(extra=b'Accept: \xc3\xa9\r\n')),
  ('trailing-space',lambda p:request(extra=b'Accept: x \r\n')),
  ('empty-value',lambda p:request(extra=b'Accept: \r\n')),
  ('trailing-observed-bytes',lambda p:request()+b'body'),
  ('pipelined-observed',lambda p:request()+request()),
  ('oversize',lambda p:request(extra=b'Accept: '+b'x'*4100+b'\r\n')),
 ]: trial(name,lambda p,m=make:[m(p)],bad)
 trial('partial-request-timeout',lambda p:[b'GET / HTTP/1.1\r\nHost: localhost\r\n'],(75,b'',b'',b''))
 port=reserve();d,f,e,b=setup(root,'http-policy',manifest(port),src(port));rawdir,rf,re,rb=setup(root,'raw-policy',manifest(port),src(port).replace('std.web','std.net').replace('web.serve','net.serve'))
 if b.returncode==rb.returncode==0:
  h=json.loads((d/'build/main.security.json').read_text());r=json.loads((rawdir/'build/main.security.json').read_text());data=e.read_bytes()
  canon=(f'xeo-capability-v1\nmode=manifest\nsecurity.default=deny\nconsole.stdout.approved=false\nconsole.stdout.effective=false\nnetwork.inbound.tcp.approved={port}\nnetwork.inbound.tcp.effective={port}\nnetwork.inbound.bind=127.0.0.1\nnetwork.inbound.protocol=http-one-shot-v1\n').encode()
  digest=hashlib.sha256(canon).hexdigest();needle=b'XEO_CAPABILITY_POLICY_V1\0'+canon+b'\0'+digest.encode()+b'\0'
  off=data.find(needle);phoff=struct.unpack_from('<Q',data,32)[0];n=struct.unpack_from('<H',data,56)[0];readonly=False
  for i in range(n):
   ty,flags,offset,_,_,filesize,_,_=struct.unpack_from('<IIQQQQQQ',data,phoff+56*i)
   if ty==1 and flags==4 and off>=offset and off+len(needle)<=offset+filesize:readonly=True
  rec('distinct-readonly-http-policy',readonly and h['effective_manifest_sha256']==digest and h['profile']=='loopback-http-one-shot' and r['effective_manifest_sha256']!=digest and r['profile']=='loopback-one-shot')
  rec('http-policy-elf-digest',h['executable_sha256']==hashlib.sha256(data).hexdigest() and h['inbound_tcp_ports']==[port] and h['outbound']==[])
  rec('http-reproducible',cmd(cli,'build',f).returncode==0 and e.read_bytes()==data)
 else:rec('http-policy-builds',False)
 for name,m,s in [('no-http-grant',base,src(port)),('http-no-manifest',None,src(port)),('http-wrong-port',manifest(port),src(port%65535+1)),('http-mixed-net',manifest(port),'import std.net\n'+src(port)),('http-dynamic-port',manifest(port),src(str(port)+'+0')),('http-oversize-body',manifest(port),src(port,'é'*513)),('http-blank-body',manifest(port),src(port,'')),('http-extra-code',manifest(port),src(port).replace('web.serve','let x=1\nweb.serve'))]:
  _,_,e,b=setup(root,name,m,s);rec(name,b.returncode!=0 and not e.exists())
summary=dict(total=len(results),passed=sum(x['passed'] for x in results),results=results);a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps(summary,indent=2));print(summary['passed'],'/',summary['total']);raise SystemExit(summary['passed']!=summary['total'])
