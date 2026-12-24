#!/usr/bin/env python3
"""Independent actual native process-map and static ELF/evidence acceptance."""
import argparse,hashlib,json,os,pathlib,re,select,socket,struct,subprocess,tempfile,time
p=argparse.ArgumentParser();p.add_argument('--compiler',type=pathlib.Path,required=True);p.add_argument('--report',type=pathlib.Path,required=True);a=p.parse_args();cli=a.compiler.resolve();results=[]
def record(name,ok,detail=None):
 results.append({'test':name,'passed':bool(ok),'detail':detail});print('PASS' if ok else 'FAIL',name,flush=True)
 if not ok:print(str(detail)[-3000:],flush=True)
def cmd(args):return subprocess.run([str(x) for x in args],capture_output=True,timeout=20)
def elf(raw):
 assert raw[:7]==b'\x7fELF\x02\x01\x01'
 typ,machine,version=struct.unpack_from('<HHI',raw,16)
 entry,po=struct.unpack_from('<QQ',raw,24);eh,pe,pn=struct.unpack_from('<HHH',raw,52)
 if typ!=2 or machine!=62 or version!=1 or eh!=64 or pe!=56 or not 0<pn<=64:return False
 loads=[];stacks=[]
 for i in range(pn):
  t,flags,off,va,pa,files,mem,align=struct.unpack_from('<IIQQQQQQ',raw,po+56*i)
  if t==1:
   if flags not in (4,5,6) or not 0<mem or files>mem or off+files>len(raw) or off%4096!=va%4096 or align!=4096:return False
   loads.append((va,va+mem,off,files,flags))
  elif t==0x6474e551:stacks.append(flags)
  else:return False
 if stacks!=[6]:return False
 if sum(1 for va,end,off,files,flags in loads if flags==5 and va<=entry<va+files)!=1:return False
 rounded=sorted((va//4096*4096,(end+4095)//4096*4096) for va,end,*_ in loads)
 if any(x[1]>y[0] for x,y in zip(rounded,rounded[1:])):return False
 return True
def inspect(pid):
 maps=pathlib.Path(f'/proc/{pid}/maps').read_text().splitlines();st=pathlib.Path(f'/proc/{pid}/status').read_text()
 wx=[l for l in maps if 'w' in l.split()[1] and 'x' in l.split()[1]]
 stack=[l for l in maps if l.endswith('[stack]')]
 return not wx and len(stack)==1 and stack[0].split()[1]=='rw-p' and re.search(r'(?m)^NoNewPrivs:\s+1$',st) is not None and re.search(r'(?m)^Seccomp:\s+2$',st) is not None, {'maps':maps,'wx':wx,'stack':stack,'security_lines':[l for l in st.splitlines() if l.startswith(('NoNewPrivs:','Seccomp:'))]}
base='[security]\ndefault="deny"\n'
def build(root,name,source,manifest,assets={}):
 d=root/name;d.mkdir();f=d/'main.xeo';f.write_text(source);(d/'xeo.toml').write_text(manifest)
 for path,data in assets.items():(d/path).write_text(data)
 out=d/'native';b=cmd([cli,'build',f,'-o',out]);ok=b.returncode==0 and out.is_file()
 record(name+'-build',ok,{'stderr':b.stderr.decode(errors='replace')})
 if not ok:return None
 raw=out.read_bytes();s=json.loads(out.with_suffix('.security.json').read_text())
 record(name+'-independent-elf',elf(raw))
 ok=s['startup_memory_policy']=='linux-x86_64-query-reject-read-implies-exec-v1' and s['elf_validation']=='elf64-static-wx-v2' and s['canonical_policy_loaded_read_only'] is True and s['executable_sha256']==hashlib.sha256(raw).hexdigest() and not any(any(p in x for p in ['personality','mmap','mprotect','munmap','brk']) for x in s['post_startup_syscalls'])
 record(name+'-exact-security-evidence',ok,s)
 return out
def run_console(out,name,setup):
 proc=subprocess.Popen(setup+[str(out)],stdout=subprocess.PIPE,stderr=subprocess.PIPE)
 try:
  if not select.select([proc.stdout],[],[],5)[0]:record(name+'-ready',False,'timeout');return
  r=proc.stdout.readline()
  if r==b'ready\n' and proc.poll() is None:
   ok,detail=inspect(proc.pid);record(name+'-effective-NX-and-sandbox',ok,detail)
  else:
   rc=proc.wait(timeout=2);err=proc.stderr.read().decode(errors='replace')
   # Actual inherited-personality request may be refused by the launcher,
   # cleared by kernel exec, or retained and rejected125 by the Xeo guard.
   if setup and rc==125:
    record(name+'-inherited-flag-failclosed',True,{'returncode':rc,'stderr':err})
   elif setup and rc!=0 and 'failed to set personality' in err:
    results.append({'test':name+'-inherited-request-unavailable','passed':True,'skipped_actual_request':True,'detail':err});print('SKIP',name,flush=True)
   else:record(name+'-ready',False,{'exit':rc,'stdout':r.decode(errors='replace'),'stderr':err})
 finally:
  if proc.poll() is None:proc.kill()
  proc.communicate(timeout=3)
def freeport():
 s=socket.socket();s.bind(('127.0.0.1',0));port=s.getsockname()[1];s.close();return port
def listening(proc,port):
 try:
  # Match the socket inode in this process rather than just a global port.
  inodes={os.readlink(f)[8:-1] for f in pathlib.Path(f'/proc/{proc.pid}/fd').iterdir() if os.readlink(f).startswith('socket:[')}
  rows=pathlib.Path('/proc/net/tcp').read_text().splitlines()[1:]
  return any(x[1]==f'0100007F:{port:04X}' and x[3]=='0A' and x[9] in inodes for x in (r.split() for r in rows))
 except (FileNotFoundError,PermissionError,ProcessLookupError):return False
def run_listener(out,name,port,raw):
 proc=subprocess.Popen([str(out)],stdout=subprocess.PIPE,stderr=subprocess.PIPE)
 try:
  deadline=time.monotonic()+4
  while not listening(proc,port) and proc.poll() is None and time.monotonic()<deadline:time.sleep(.02)
  if proc.poll() is not None or not listening(proc,port):record(name+'-listen-ready',False,{'code':proc.poll()});return
  ok,detail=inspect(proc.pid);record(name+'-effective-NX-and-sandbox',ok,detail)
  with socket.create_connection(('127.0.0.1',port),timeout=3) as s:
   if not raw:s.sendall(b'GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n')
   data=bytearray()
   while True:
    try:
     c=s.recv(4096)
     if not c:break
     data+=c
    except (TimeoutError,ConnectionResetError):break
  record(name+'-actual-service',b'Xeo' in data and (raw or b'200 OK' in data),data.decode(errors='replace'))
 finally:
  if proc.poll() is None:proc.kill()
  proc.communicate(timeout=3)
with tempfile.TemporaryDirectory(prefix='xeo-wx-independent-') as td:
 root=pathlib.Path(td)
 pure='import std.io\nfn main(){io.println("ready") while true{}}'
 programs=[
 ('console',pure,''),
 ('arena','import std.io\nfn main(){let a=allocate(42) io.println("ready") while true{}}',''),
 ('owned-heap','import std.io\nimport std.heap\nfn main(){let a=heap.box(UInt64(1)) io.println("ready") while true{}}','[memory.heap]\npages=1\n'),
 ('heap-transfer','import std.io\nimport std.heap\nfn make()->HeapBox<UInt64>{return heap.box(UInt64(1))} fn main(){let a=make() io.println("ready") while true{}}','[memory.heap]\npages=1\n'),
 ('heap-access','import std.io\nimport std.heap\nfn main(){var a=heap.box(UInt64(1)) heap.replace(a,UInt64(2)) io.println("ready") while true{}}','[memory.heap]\npages=1\n'),
 ('heap-vector','import std.io\nimport std.heap\nfn main(){var a:HeapVec<UInt64>=heap.vec(3) heap.push(a,42) io.println("ready") while true{}}','[memory.heap]\npages=1\n'),
 ('managed-gc','import std.io\nimport std.gc\nfn main(){let a=gc.node(UInt64(42)) io.println("ready") while true{}}','[memory.gc]\npages=1\n'),
 ('typed-managed-gc','import std.io\nimport std.gc\nfn main(){let a:Gc<UInt64>=gc.node(UInt64(42)) io.println("ready") while true{}}','[memory.gc]\npages=1\n'),
 ]
 for name,source,extra in programs:
  out=build(root,name,source,base+'[console]\nstdout=true\n'+extra)
  if out:
   run_console(out,name+'-normal',[])
   run_console(out,name+'-inherited',['setarch','x86_64','--read-implies-exec'])
 for name,method,args,assets,raw in [
 ('raw-loopback','net.serve','"Xeo"',{},True),
 ('http-literal','web.serve','"Xeo"',{},False),
 ('http-embedded','web.serveAsset','"index.html"',{'index.html':'<h1>Xeo</h1>'},False),
 ('http-sequential','web.serveAssetMany','"index.html",2',{'index.html':'<h1>Xeo</h1>'},False),
 ('http-site','web.serveSite','2,"index.html","styles.css","app.js"',{'index.html':'<h1>Xeo</h1>','styles.css':'h1{color:black}','app.js':'console.log("Xeo")'},False),
 ]:
  port=freeport();module='std.net' if raw else 'std.web';source=f'import {module}\nfn main(){{{method}({port},{args})}}'
  out=build(root,name,source,base+f'[network.inbound]\ntcp=[{port}]\n',assets)
  if out:run_listener(out,name,port,raw)
summary={'total':len(results),'passed':sum(x['passed'] for x in results),'actual_inherited_request_skips':sum(x.get('skipped_actual_request',False) for x in results),'results':results,'compiler_sha256':hashlib.sha256(cli.read_bytes()).hexdigest()};a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps(summary,indent=2)+'\n');print(f"{summary['passed']}/{summary['total']} native W^X/evidence checks passed; inherited request skips {summary['actual_inherited_request_skips']}");raise SystemExit(summary['total']!=summary['passed'])
