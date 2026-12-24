#!/usr/bin/env python3
"""Independent native immutable HTML snapshot and safe build-path checks."""
import argparse, hashlib,json,os,pathlib,socket,struct,subprocess,tempfile,time
p=argparse.ArgumentParser();p.add_argument('--compiler',type=pathlib.Path,required=True);p.add_argument('--report',type=pathlib.Path,required=True)
a=p.parse_args();cli=a.compiler.resolve();results=[]
base='[security]\ndefault="deny"\n'
def manifest(port):return base+f'[network.inbound]\ntcp=[{port}]\n'
def src(port,name='index.html'):return f'import std.web\nfn main(){{web.serveAsset({port},"{name}")}}\n'
def cmd(*args):return subprocess.run([str(x) for x in args],capture_output=True,timeout=15)
def rec(name,ok,detail=None):
 results.append(dict(test=name,passed=bool(ok),detail=detail));print('PASS' if ok else 'FAIL',name)
def port():
 with socket.socket() as s:s.bind(('127.0.0.1',0));return s.getsockname()[1]
def setup(root,name,pnum,asset='index.html',m=True):
 d=root/name;d.mkdir();f=d/'main.xeo';f.write_text(src(pnum,asset))
 if m:(d/'xeo.toml').write_text(manifest(pnum))
 return d,f,d/'build/main'
def serve(e,pnum,path='/'):
 proc=subprocess.Popen([str(e)],stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
 try:
  deadline=time.monotonic()+3;client=None
  while time.monotonic()<deadline and proc.poll() is None:
   try:client=socket.create_connection(('127.0.0.1',pnum),timeout=.15);break
   except OSError:time.sleep(.015)
  data=b''
  if client:
   with client:
    client.settimeout(4);client.sendall(f'GET {path} HTTP/1.1\r\nHost: localhost:{pnum}\r\nConnection: close\r\n\r\n'.encode())
    try:
     while True:
      b=client.recv(4096)
      if not b:break
      data+=b
    except ConnectionResetError:pass
  out,err=proc.communicate(timeout=8);return proc.returncode,data,out,err
 finally:
  if proc.poll() is None:proc.kill();proc.wait()
def response(body):
 return b'HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: '+str(len(body)).encode()+b'\r\nConnection: close\r\n\r\n'+body
with tempfile.TemporaryDirectory(prefix='xeo-asset-') as td:
 root=pathlib.Path(td);pnum=port();d,f,e=setup(root,'original',pnum);asset=d/'index.html';body=b'<!doctype html>\r\n<h1>caf\xc3\xa9</h1>\x00\n';asset.write_bytes(body);b=cmd(cli,'build',f)
 rec('build-html',b.returncode==0 and e.is_file())
 data=e.read_bytes();sha=hashlib.sha256(body).hexdigest();prov=json.loads((d/'build/main.provenance.json').read_text());sec=json.loads((d/'build/main.security.json').read_text())
 rec('exact-provenance',prov['embedded_asset']==dict(name='index.html',sha256=sha,bytes=len(body),mime='text/html; charset=utf-8') and prov['executable_sha256']==hashlib.sha256(data).hexdigest())
 needle=b'XEO_EMBEDDED_ASSET_V1\0index.html\0'+str(len(body)).encode()+b'\0'+sha.encode()+b'\0'
 def readonly(needle):
  off=data.find(needle);phoff=struct.unpack_from('<Q',data,32)[0];n=struct.unpack_from('<H',data,56)[0]
  for i in range(n):
   ty,flags,offset,_,_,filesize,_,_=struct.unpack_from('<IIQQQQQQ',data,phoff+56*i)
   if ty==1 and flags==4 and off>=offset and off+len(needle)<=offset+filesize:return True
  return False
 rec('read-only-content-and-evidence',readonly(needle) and readonly(body))
 rec('no-runtime-filesystem-permission',sec['profile']=='loopback-http-asset-one-shot' and sec['filesystem_read']==[] and sec['filesystem_write']==[] and sec['inbound_tcp_ports']==[pnum])
 rec('asset-reproducible',cmd(cli,'build',f).returncode==0 and e.read_bytes()==data)
 rec('cannot-overwrite-asset',cmd(cli,'build',f,'-o',asset).returncode!=0 and asset.read_bytes()==body)
 asset.write_bytes(b'<h1>new</h1>');rec('changed-asset-different-elf-same-policy',cmd(cli,'build',f).returncode==0 and e.read_bytes()!=data and json.loads((d/'build/main.security.json').read_text())['effective_manifest_sha256']==sec['effective_manifest_sha256'])
 asset.write_bytes(body);rec('restore-exact-elf',cmd(cli,'build',f).returncode==0 and e.read_bytes()==data)
 asset.unlink();rec('deleted-file-still-served-exactly',serve(e,pnum)==(0,response(body),b'',b''))
 rec('run-rejects-missing-file-no-stale-execution',cmd(cli,'run',f).returncode!=0)
 # Second native request with a fresh port, maximum asset.
 pnum=port();d,f,e=setup(root,'maximum',pnum);maxbody=('é'*8191).encode()+b'\x00x';(d/'index.html').write_bytes(maxbody)
 rec('max-16384-byte-native-response',len(maxbody)==16384 and cmd(cli,'build',f).returncode==0 and serve(e,pnum)==(0,response(maxbody),b'',b''))
 pnum=port();d,f,e=setup(root,'non-root',pnum);(d/'index.html').write_bytes(body)
 rec('asset-not-addressable-by-filename',cmd(cli,'build',f).returncode==0 and serve(e,pnum,'/index.html')==(76,b'',b'',b''))
 for name,filename in [('traversal','../index.html'),('abs','/index.html'),('subdir','sub/index.html'),('dot','./index.html'),('url','https://example.com/a.html'),('percent','%2e%2e.html'),('upper-ext','index.HTML'),('other-ext','index.css'),('no-stem','.html'),('oversize-name','a'*60+'.html'),('unicode','é.html')]:
  pn=port();d,f,e=setup(root,name,pn,filename);(d/'index.html').write_bytes(body);b=cmd(cli,'build',f);rec(name,b.returncode!=0 and not e.exists())
 for name,kind in [('symlink','symlink'),('hardlink','hardlink'),('directory','directory'),('fifo','fifo'),('empty','empty'),('invalid-utf8','invalid'),('oversize','oversize'),('missing','missing')]:
  pn=port();d,f,e=setup(root,name,pn);asset=d/'index.html';other=d/'other.html';other.write_bytes(body)
  if kind=='symlink':asset.symlink_to(other)
  elif kind=='hardlink':os.link(other,asset)
  elif kind=='directory':asset.mkdir()
  elif kind=='fifo':os.mkfifo(asset)
  elif kind=='empty':asset.write_bytes(b'')
  elif kind=='invalid':asset.write_bytes(b'\xff')
  elif kind=='oversize':asset.write_bytes(b'x'*16385)
  b=cmd(cli,'build',f);rec(name,b.returncode!=0 and not e.exists())
 pnum=port();d,f,e=setup(root,'no-grant',pnum,m=False);(d/'index.html').write_bytes(body);rec('no-manifest-no-asset-load',cmd(cli,'check',f).returncode!=0 and not e.exists())
 pnum=port();d,f,e=setup(root,'all-entrypoints',pnum);(d/'index.html').write_bytes(body);rec('check-and-xeoc',cmd(cli,'check',f).returncode==0 and cmd(cli.with_name('xeoc'),f).returncode==0 and e.is_file())
summary=dict(total=len(results),passed=sum(x['passed'] for x in results),results=results);a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps(summary,indent=2));print(summary['passed'],'/',summary['total']);raise SystemExit(summary['passed']!=summary['total'])
