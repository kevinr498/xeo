#!/usr/bin/env python3
"""Independent three-route immutable-site, snapshot and path safety acceptance."""
import argparse,hashlib,json,os,pathlib,socket,struct,subprocess,tempfile,time
p=argparse.ArgumentParser();p.add_argument('--compiler',type=pathlib.Path,required=True);p.add_argument('--report',type=pathlib.Path,required=True)
a=p.parse_args();cli=a.compiler.resolve();results=[]
base='[security]\ndefault="deny"\n'
names=['index.html','styles.css','app.js'];routes=['/','/styles.css','/app.js'];mimes=['text/html; charset=utf-8','text/css; charset=utf-8','text/javascript; charset=utf-8']
bodies=[b'<h1>caf\xc3\xa9</h1>\n',b'h1{color:teal}\n',b'console.log("Xeo");\n']
def manifest(port):return base+f'[network.inbound]\ntcp=[{port}]\n'
def source(port,count,files=names):
 return 'import std.web\nfn main(){web.serveSite('+str(port)+','+str(count)+','+','.join(json.dumps(n) for n in files)+')}\n'
def cmd(*args):return subprocess.run([str(x) for x in args],capture_output=True,timeout=15)
def rec(name,ok,detail=None):
 results.append(dict(test=name,passed=bool(ok),detail=detail));print('PASS' if ok else 'FAIL',name)
lo,hi=map(int,pathlib.Path('/proc/sys/net/ipv4/ip_local_port_range').read_text().split());ports=[n for n in range(12000,65000) if n<lo or n>hi];idx=os.getpid()%len(ports)
def reserve():
 global idx
 for _ in range(len(ports)):
  pn=ports[idx%len(ports)];idx+=1;s=socket.socket()
  try:s.bind(('127.0.0.1',pn));s.listen(1);return s,pn
  except OSError:s.close()
 raise RuntimeError('no test port')
def setup(root,name,pn,count,bs=bodies,files=names,m=True):
 d=root/name;d.mkdir();f=d/'main.xeo';f.write_text(source(pn,count,files))
 if m:(d/'xeo.toml').write_text(manifest(pn))
 for file,b in zip(names,bs):(d/file).write_bytes(b)
 return d,f,d/'build/main'
def req(port,path):return f'GET {path} HTTP/1.1\r\nHost: localhost:{port}\r\nConnection: close\r\n\r\n'.encode()
def rsp(mime,body):return b'HTTP/1.1 200 OK\r\nContent-Type: '+mime.encode()+b'\r\nContent-Length: '+str(len(body)).encode()+b'\r\nConnection: close\r\n\r\n'+body
def connect(proc,pn):
 deadline=time.monotonic()+3
 while time.monotonic()<deadline and proc.poll() is None:
  try:return socket.create_connection(('127.0.0.1',pn),timeout=.15)
  except OSError:time.sleep(.015)
 raise RuntimeError(f'cannot connect status={proc.poll()}')
def serve(e,pn,requests):
 proc=subprocess.Popen([str(e)],stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE);out=[]
 try:
  for chunks in requests:
   with connect(proc,pn) as c:
    c.settimeout(3);data=b''
    for i,b in enumerate(chunks):
     c.sendall(b)
     if i<len(chunks)-1:time.sleep(.02)
    try:
     while True:
      b=c.recv(4096)
      if not b:break
      data+=b
    except ConnectionResetError:pass
    out.append(data)
  stdout,stderr=proc.communicate(timeout=8);return proc.returncode,out,stdout,stderr
 finally:
  if proc.poll() is None:proc.kill();proc.wait()
with tempfile.TemporaryDirectory(prefix='xeo-site-') as td:
 root=pathlib.Path(td);rs=[rsp(m,b) for m,b in zip(mimes,bodies)]
 reserve0,pn=reserve();d,f,e=setup(root,'evidence',pn,3);b=cmd(cli,'build',f);rec('build',b.returncode==0 and e.is_file())
 data=e.read_bytes();assetreport=d/'build/main.assets.json';report=json.loads(assetreport.read_text());prov=json.loads((d/'build/main.provenance.json').read_text());sec=json.loads((d/'build/main.security.json').read_text())
 rows=[dict(route=r,name=n,bytes=len(b),mime=m,sha256=hashlib.sha256(b).hexdigest()) for r,n,b,m in zip(routes,names,bodies,mimes)]
 canon=('xeo-site-assets-v1\n'+''.join(f"{x['route']}\t{x['name']}\t{x['bytes']}\t{x['mime']}\t{x['sha256']}\n" for x in rows)).encode();digest=hashlib.sha256(canon).hexdigest();elfsha=hashlib.sha256(data).hexdigest()
 rec('ordered-content-manifest',report==dict(format='xeo-site-assets-v1',executable_sha256=elfsha,manifest_sha256=digest,assets=rows) and prov['embedded_assets']==rows and prov['embedded_site_manifest_sha256']==digest)
 def readonly(needle):
  off=data.find(needle);phoff=struct.unpack_from('<Q',data,32)[0];n=struct.unpack_from('<H',data,56)[0]
  for i in range(n):
   ty,flags,o,_,_,size,_,_=struct.unpack_from('<IIQQQQQQ',data,phoff+56*i)
   if ty==1 and flags==4 and off>=o and off+len(needle)<=o+size:return True
  return False
 marker=b'XEO_EMBEDDED_SITE_V1\0'+canon+b'\0'+digest.encode()+b'\0'
 rec('read-only-manifest-and-assets',readonly(marker) and all(readonly(x) for x in bodies))
 rec('policy-without-runtime-files',sec['profile']=='loopback-http-site-sequential' and sec['inbound_tcp_ports']==[pn] and sec['connection_budget']==3 and sec['filesystem_read']==[] and sec['outbound']==[])
 old_report=assetreport.read_bytes();rec('reproducible',cmd(cli,'build',f).returncode==0 and e.read_bytes()==data and assetreport.read_bytes()==old_report)
 for filename,body in zip(names,bodies):rec('output-clobber-'+filename,cmd(cli,'build',f,'-o',d/filename).returncode!=0 and (d/filename).read_bytes()==body)
 (d/'styles.css').write_bytes(b'body{color:black}');rec('changed-css-content-not-authority',cmd(cli,'build',f).returncode==0 and e.read_bytes()!=data and json.loads(assetreport.read_text())['manifest_sha256']!=digest and json.loads((d/'build/main.security.json').read_text())['effective_manifest_sha256']==sec['effective_manifest_sha256'])
 (d/'styles.css').write_bytes(bodies[1]);rec('exact-original-restored',cmd(cli,'build',f).returncode==0 and e.read_bytes()==data)
 for n in names:(d/n).unlink()
 reserve0.close();rec('all-routes-after-assets-removed',serve(e,pn,[[req(pn,r)] for r in routes])==(0,rs,b'',b''))
 run=cmd(cli,'run',f);rec('no-stale-run-missing-assets',run.returncode==1 and not run.stdout and b'ASSET-001' in run.stderr)
 f.write_text('fn main(){}');rec('stale-site-report-not-trusted',cmd(cli,'build',f).returncode==0 and assetreport.read_bytes()==old_report and hashlib.sha256(e.read_bytes()).hexdigest()!=report['executable_sha256'])
 def trial(name,paths,expected,bs=bodies,code=0):
  s,pn=reserve();d,f,e=setup(root,name,pn,len(paths),bs);b=cmd(cli,'build',f);s.close()
  got=serve(e,pn,[([req(pn,path)] if isinstance(path,str) else path(pn)) for path in paths]) if b.returncode==0 else None
  rec(name,got==(code,expected,b'',b''),{'status':got[0],'lengths':[len(x) for x in got[1]]} if got else b.stderr.decode())
 trial('route-isolation-malformed-repeated',['/styles.css','/index.html','/app.js','/styles.css?x=1','/','/%2f','/../app.js','/APP.js','/app.js'],[rs[1],b'',rs[2],b'',rs[0],b'',b'',b'',rs[2]],code=76)
 trial('fragmented-css-route',[lambda p:[b'GET /sty',b'les.css HTTP/1.1\r\nHost: localhost\r',b'\n\r\n']], [rs[1]])
 bs=[b'x'*16384,b'y'*16384,b'z'*16384];trial('three-max-assets-total-48k',routes,[rsp(m,b) for m,b in zip(mimes,bs)],bs)
 for i,(n,role) in enumerate(zip(names,['html','css','js'])):
  for kind in ['missing','invalid','empty','oversize','symlink','hardlink','fifo','directory']:
   s,pn=reserve();d,f,e=setup(root,f'{role}-{kind}',pn,3);a0=d/n;a0.unlink();other=d/'other';other.write_bytes(b'ok')
   if kind=='invalid':a0.write_bytes(b'\xff')
   elif kind=='empty':a0.write_bytes(b'')
   elif kind=='oversize':a0.write_bytes(b'x'*16385)
   elif kind=='symlink':a0.symlink_to(other)
   elif kind=='hardlink':os.link(other,a0)
   elif kind=='fifo':os.mkfifo(a0)
   elif kind=='directory':a0.mkdir()
   b=cmd(cli,'build',f);s.close();rec(f'{role}-{kind}',b.returncode!=0 and not e.exists())
 for name,files in [('wrong-css-role',['index.html','script.js','app.js']),('wrong-js-role',['index.html','styles.css','index.html']),('traversal-css',['index.html','../styles.css','app.js']),('absolute-html',['/index.html','styles.css','app.js']),('nested-js',['index.html','styles.css','sub/app.js'])]:
  s,pn=reserve();d,f,e=setup(root,name,pn,3,files=files);b=cmd(cli,'build',f);s.close();rec(name,b.returncode!=0 and not e.exists())
summary=dict(total=len(results),passed=sum(x['passed'] for x in results),results=results);a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps(summary,indent=2));print(summary['passed'],'/',summary['total']);raise SystemExit(summary['passed']!=summary['total'])
