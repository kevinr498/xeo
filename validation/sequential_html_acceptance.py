#!/usr/bin/env python3
"""Independent finite sequential connections, failure isolation and exact policy."""
import argparse,hashlib,json,os,pathlib,socket,struct,subprocess,tempfile,time
p=argparse.ArgumentParser();p.add_argument('--compiler',type=pathlib.Path,required=True);p.add_argument('--report',type=pathlib.Path,required=True)
a=p.parse_args();cli=a.compiler.resolve();results=[]
base='[security]\ndefault="deny"\n'
def manifest(port):return base+f'[network.inbound]\ntcp=[{port}]\n'
def src(port,count,name='index.html'):return f'import std.web\nfn main(){{web.serveAssetMany({port},"{name}",{count})}}\n'
def cmd(*args):return subprocess.run([str(x) for x in args],capture_output=True,timeout=15)
def rec(name,ok,detail=None):
 results.append(dict(test=name,passed=bool(ok),detail=detail));print('PASS' if ok else 'FAIL',name)
lo,hi=map(int,pathlib.Path('/proc/sys/net/ipv4/ip_local_port_range').read_text().split())
ports=[n for n in range(12000,65000) if n<lo or n>hi];idx=os.getpid()%len(ports)
def reservation():
 global idx
 for _ in range(len(ports)):
  pn=ports[idx%len(ports)];idx+=1;s=socket.socket()
  try:s.bind(('127.0.0.1',pn));s.listen(1);return s,pn
  except OSError:s.close()
 raise RuntimeError('no test port')
def setup(root,name,pnum,count,body,m=True):
 d=root/name;d.mkdir();f=d/'main.xeo';f.write_text(src(pnum,count))
 if m:(d/'xeo.toml').write_text(manifest(pnum))
 (d/'index.html').write_bytes(body)
 return d,f,d/'build/main'
def req(port):return f'GET / HTTP/1.1\r\nHost: localhost:{port}\r\nConnection: close\r\n\r\n'.encode()
def response(body):return b'HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: '+str(len(body)).encode()+b'\r\nConnection: close\r\n\r\n'+body
def connect(proc,pn):
 deadline=time.monotonic()+3
 while time.monotonic()<deadline and proc.poll() is None:
  try:return socket.create_connection(('127.0.0.1',pn),timeout=.15)
  except OSError:time.sleep(.01)
 raise RuntimeError(f'cannot connect status={proc.poll()}')
def serve(e,pn,requests):
 proc=subprocess.Popen([str(e)],stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
 got=[]
 try:
  for reqbytes in requests:
   with connect(proc,pn) as client:
    client.settimeout(3)
    if reqbytes:client.sendall(reqbytes)
    body=b''
    try:
     while True:
      data=client.recv(4096)
      if not data:break
      body+=data
    except ConnectionResetError:pass
    got.append(body)
  out,err=proc.communicate(timeout=8)
  try:
   with socket.create_connection(('127.0.0.1',pn),timeout=.2):closed=False
  except OSError:closed=True
  return proc.returncode,got,out,err,closed
 finally:
  if proc.poll() is None:proc.kill();proc.wait()
with tempfile.TemporaryDirectory(prefix='xeo-many-') as td:
 root=pathlib.Path(td);body='<html>café</html>'.encode();good=response(body)
 def case(name,count,requests,want,body=body):
  reserve,pn=reservation();d,f,e=setup(root,name,pn,count,body);b=cmd(cli,'build',f);reserve.close()
  got=serve(e,pn,requests(pn)) if b.returncode==0 else None;rec(name,got==want,dict(code=got[0],received=[len(x) for x in got[1]]) if got else b.stderr.decode())
 case('three-valid',3,lambda p:[req(p)]*3,(0,[good]*3,b'',b'',True))
 case('malformed-then-valid',2,lambda p:[b'GET / HTTP/1.1\r\n\r\n',req(p)],(76,[b'',good],b'',b'',True))
 case('valid-malformed-valid-host-state-reset',3,lambda p:[req(p),b'GET / HTTP/1.1\r\n\r\n',req(p)],(76,[good,b'',good],b'',b'',True))
 case('slow-then-valid',2,lambda p:[b'GET / HTTP/1.1\r\n',req(p)],(75,[b'',good],b'',b'',True))
 case('first-failure-wins',3,lambda p:[b'GET / HTTP/1.1\r\n\r\n',b'GET / HTTP/1.1\r\n',req(p)],(76,[b'',b'',good],b'',b'',True))
 case('listener-timeout-before-budget',2,lambda p:[req(p)],(75,[good],b'',b'',True))
 big=b'x'*16384
 case('max-16-clients-max-asset',16,lambda p:[req(p)]*16,(0,[response(big)]*16,b'',b'',True),big)
 reserve,pn=reservation();d,f,e=setup(root,'policy',pn,1,body);b=cmd(cli,'build',f);data=e.read_bytes();s=json.loads((d/'build/main.security.json').read_text())
 canon=(f'xeo-capability-v1\nmode=manifest\nsecurity.default=deny\nconsole.stdout.approved=false\nconsole.stdout.effective=false\nnetwork.inbound.tcp.approved={pn}\nnetwork.inbound.tcp.effective={pn}\nnetwork.inbound.bind=127.0.0.1\nnetwork.inbound.protocol=http-asset-sequential-v1\nnetwork.inbound.connection_budget=1\n').encode()
 digest=hashlib.sha256(canon).hexdigest();needle=b'XEO_CAPABILITY_POLICY_V1\0'+canon+b'\0'+digest.encode()+b'\0'
 off=data.find(needle);phoff=struct.unpack_from('<Q',data,32)[0];n=struct.unpack_from('<H',data,56)[0];readonly=False
 for i in range(n):
  ty,flags,offset,_,_,filesize,_,_=struct.unpack_from('<IIQQQQQQ',data,phoff+56*i)
  if ty==1 and flags==4 and off>=offset and off+len(needle)<=offset+filesize:readonly=True
 rec('readonly-effective-count-policy',readonly and s['effective_manifest_sha256']==digest and s['connection_budget']==1 and s['profile']=='loopback-http-asset-sequential' and s['filesystem_read']==[])
 rec('reproducible-one',cmd(cli,'build',f).returncode==0 and e.read_bytes()==data)
 f.write_text(src(pn,2));rec('changed-count-different-policy',cmd(cli,'build',f).returncode==0 and e.read_bytes()!=data and json.loads((d/'build/main.security.json').read_text())['effective_manifest_sha256']!=digest)
 data2=e.read_bytes();f.write_text(src(pn,17));r=cmd(cli,'run',f)
 rec('invalid-count-run-no-stale-elf',r.returncode==1 and b'SEC-006' in r.stderr and not r.stdout and e.read_bytes()==data2)
 rec('occupied-real-port-fails-closed',cmd(e).returncode==125)
 reserve.close();rec('compiled-count-still-two',serve(e,pn,[req(pn)]*2)==(0,[good]*2,b'',b'',True))
 for name,c in [('zero',0),('negative',-1),('count17',17),('dynamic-count','1+1'),('boolean-count','true'),('huge-count',9223372036854775807),('str-count','"3"')]:
  reserve,pn=reservation();d,f,e=setup(root,name,pn,c,body);b=cmd(cli,'build',f);reserve.close();rec(name,b.returncode!=0 and not e.exists() and b'SEC-' in b.stderr)
 reserve,pn=reservation();d,f,e=setup(root,'no-grant',pn,2,body,m=False);b=cmd(cli,'build',f);reserve.close();rec('no-grant',b.returncode!=0 and not e.exists())
summary=dict(total=len(results),passed=sum(x['passed'] for x in results),results=results);a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps(summary,indent=2));print(summary['passed'],'/',summary['total']);raise SystemExit(summary['passed']!=summary['total'])
