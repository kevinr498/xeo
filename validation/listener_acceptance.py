#!/usr/bin/env python3
"""Independent real kernel TCP and compile-time capability acceptance."""
import argparse, hashlib, json, os, pathlib, socket, subprocess, tempfile, time
p=argparse.ArgumentParser()
p.add_argument('--compiler',type=pathlib.Path,required=True)
p.add_argument('--report',type=pathlib.Path,required=True)
a=p.parse_args(); cli=a.compiler.resolve(); results=[]
BASE='[security]\ndefault="deny"\n'
def manifest(port): return BASE+f'[network.inbound]\ntcp=[{port}]\n'
def source(port,payload='hello, Xeo!'): return f'import std.net\nfn main(){{net.serve({port},"{payload}")}}\n'
def cmd(*argv): return subprocess.run([str(x) for x in argv],capture_output=True,timeout=15)
def rec(name,ok,detail=None):
 results.append(dict(test=name,passed=bool(ok),detail=detail));print('PASS' if ok else 'FAIL',name)
def setup(root,name,m,s):
 d=root/name;d.mkdir(); f=d/'main.xeo';f.write_text(s)
 if m is not None: (d/'xeo.toml').write_text(m)
 b=cmd(cli,'build',f)
 return d,f,d/'build/main',b
def serve(e,port):
 proc=subprocess.Popen([str(e)],stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
 try:
  deadline=time.monotonic()+3;client=None
  while time.monotonic()<deadline and proc.poll() is None:
   try: client=socket.create_connection(('127.0.0.1',port),timeout=.2);break
   except OSError: time.sleep(.02)
  data=b''
  if client:
   with client:
    client.settimeout(2)
    while True:
     chunk=client.recv(4096)
     if not chunk: break
     data+=chunk
  out,err=proc.communicate(timeout=7)
  return proc.returncode,data,out,err
 finally:
  if proc.poll() is None:proc.kill();proc.wait()
with tempfile.TemporaryDirectory(prefix='xeo-listener-') as td:
 root=pathlib.Path(td)
 reserve=socket.socket();reserve.bind(('127.0.0.1',0));port=reserve.getsockname()[1]
 d,f,e,b=setup(root,'good',manifest(port),source(port,'Xeo café'))
 rec('compile-approved-port',b.returncode==0 and e.is_file())
 if b.returncode==0:
  sec=json.loads((d/'build/main.security.json').read_text())
  rec('report-port-and-bound-executable',sec['profile']=='loopback-one-shot' and sec['manifest_inbound_tcp_approved']==port and sec['inbound_tcp_ports']==[port] and sec['inbound_bind_address']=='127.0.0.1' and not sec['stdout_authorized'] and sec['outbound']==[] and sec['executable_sha256']==hashlib.sha256(e.read_bytes()).hexdigest())
  rec('occupied-port-fails-closed',cmd(e).returncode==125)
  u,uf,ue,ub=setup(root,'unused',manifest(port),'fn main(){}')
  rec('unused-approval-does-not-bind',ub.returncode==0 and cmd(ue).returncode==0 and json.loads((u/'build/main.security.json').read_text())['inbound_tcp_ports']==[])
  reserve.close()
  rec('real-loopback-exact-utf8',serve(e,port)==(0,'Xeo café'.encode(),b'',b''))
  original=e.read_bytes(); (d/'xeo.toml').write_text(BASE+'[network.inbound]\n tcp = [ '+str(port)+' ] # formatting\n')
  rec('reproducible-semantic-policy',cmd(cli,'build',f).returncode==0 and e.read_bytes()==original)
  # A real TCP close can leave TIME_WAIT; use fresh unbound ports per run.
  def fresh(name):
   with socket.socket() as sock:
    sock.bind(('127.0.0.1',0)); new_port=sock.getsockname()[1]
   nd,nf,ne,nb=setup(root,name,manifest(new_port),source(new_port,'Xeo café'))
   return nd,ne,new_port,nb
  td2,te,tport,tb=fresh('tamper-good'); before=te.read_bytes()
  (td2/'xeo.toml').write_text(BASE);(td2/'build/main.security.json').write_text('{"inbound_tcp_ports":[]}')
  rec('manifest-sidecar-tamper-cannot-change-elf',tb.returncode==0 and serve(te,tport)==(0,'Xeo café'.encode(),b'',b'') and te.read_bytes()==before)
  _,e,_,b=fresh('timeout-good')
  rec('idle-times-out',b.returncode==0 and cmd(e).returncode==75)
  for fd in (0,1,2):
   r=subprocess.run([str(e)],preexec_fn=lambda n=fd: os.close(n),timeout=7)
   rec('missing-standard-descriptor-'+str(fd),r.returncode==125)
 else: reserve.close()
 for i,(name,m,s) in enumerate([
  ('no-manifest',None,source(port)),('no-grant',BASE,source(port)),('wrong-port',manifest(port),source(port+1 if port<65535 else port-1)),
  ('zero',manifest(0),source(0)),('overflow',manifest(65536),source(65536)),('dynamic',manifest(port),source(str(port)+'+0')),
  ('multiple',BASE+'[network.inbound]\ntcp=[1,2]',source(port)),('empty-list',BASE+'[network.inbound]\ntcp=[]',source(port)),
  ('leading-zero',BASE+'[network.inbound]\ntcp=[08080]',source(8080)),('udp',BASE+'[network.inbound]\nudp=[8080]',source(8080)),
  ('empty-payload',manifest(port),source(port,'')),('oversized-utf8',manifest(port),source(port,'é'*513)),
  ('mixed-console',manifest(port),'import std.io\n'+source(port)),('extra-code',manifest(port),source(port).replace('net.serve','let a=1\nnet.serve')),
  ('conditional',manifest(port),f'import std.net\nfn main(){{if true {{net.serve({port},"a")}}}}'),
  ('other-function',manifest(port),source(port)+'fn other(){}'),('no-import',manifest(port),source(port).replace('import std.net\n','')),
  ('other-network-operation',manifest(port),source(port).replace('net.serve','net.connect')),
 ]):
  _,_,exe,b=setup(root,str(i),m,s);rec(name,b.returncode!=0 and not exe.exists(),b.stderr.decode(errors='replace')[:200])
summary={'total':len(results),'passed':sum(x['passed'] for x in results),'results':results};a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps(summary,indent=2));print(summary['passed'],'/',summary['total']);raise SystemExit(summary['passed']!=summary['total'])
