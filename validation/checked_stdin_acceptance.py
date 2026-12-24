#!/usr/bin/env python3
"""Independent actual native checked external-input validation and rejection tests."""
import argparse,hashlib,json,os,pathlib,random,socket,subprocess,tempfile
p=argparse.ArgumentParser();p.add_argument('--compiler',type=pathlib.Path,required=True);p.add_argument('--report',type=pathlib.Path,required=True);a=p.parse_args();cli=a.compiler.resolve();results=[]
SRC='''import std.input
import std.io
fn main(){
 let raw: Untrusted<DecimalLine> = input.readDecimal()
 let parsed = input.validateUInt64(raw)
 match parsed {
  Ok(n) => { io.println(n) }
  Err(error) => { match error {
   Io => { io.println("Io") }
   Empty => { io.println("Empty") }
   Malformed => { io.println("Malformed") }
   Overflow => { io.println("Overflow") }
   TooLong => { io.println("TooLong") }
   Trailing => { io.println("Trailing") }
   MissingTerminator => { io.println("MissingTerminator") }
  }}
 }
}
'''
BASE='[security]\ndefault="deny"\n[console]\nstdout=true\n'
GRANT='[input.stdin]\nformat="uint64-decimal-line-v1"\n'
def record(name,ok,detail=None):
 results.append({'test':name,'passed':bool(ok),'detail':detail});print('PASS' if ok else 'FAIL',name,flush=True)
 if not ok:print(str(detail)[-2600:],flush=True)
def build(root,name,source=SRC,manifest=BASE+GRANT,negative=False):
 d=root/name;d.mkdir();f=d/'main.xeo';f.write_text(source)
 if manifest is not None:(d/'xeo.toml').write_text(manifest)
 o=d/'native';r=subprocess.run([str(cli),'build',str(f),'-o',str(o)],capture_output=True,timeout=30)
 ok=(r.returncode!=0 and not o.exists()) if negative else (r.returncode==0 and o.exists() and o.read_bytes()[:4]==b'\x7fELF')
 record(name+'-build',ok,{'exit':r.returncode,'stderr':r.stderr.decode(errors='replace')})
 return o if ok and not negative else None
def run_file(o,path,data,start=0):
 path.write_bytes(data)
 with path.open('rb') as f:
  f.seek(start);r=subprocess.run([str(o)],stdin=f,capture_output=True,timeout=5);pos=f.tell()
 return {'code':r.returncode,'out':r.stdout.decode(errors='replace'),'err':r.stderr.decode(errors='replace'),'offset':pos}
def oracle(data):
 x=data[:22]
 if not x:return 'Empty\n'
 if b'\n' not in x:return 'TooLong\n' if len(x)>20 else 'MissingTerminator\n'
 payload,_,rest=x.partition(b'\n')
 if rest:return 'Trailing\n'
 if not payload:return 'Empty\n'
 if len(payload)>20:return 'TooLong\n'
 if len(payload)>1 and payload[0]==48:return 'Malformed\n'
 if any(n<48 or n>57 for n in payload):return 'Malformed\n'
 n=int(payload)
 return 'Overflow\n' if n>2**64-1 else str(n)+'\n'
with tempfile.TemporaryDirectory(prefix='xeo-input-') as td:
 root=pathlib.Path(td);o=build(root,'checked')
 if o is None:raise SystemExit(1)
 metadata=json.loads(o.with_suffix('.security.json').read_text());verification=json.loads(o.with_suffix('.verification.json').read_text());raw=o.read_bytes();digest=hashlib.sha256(raw).hexdigest()
 record('exact-input-capability-and-proof-scope',metadata['profile']=='console-untrusted-decimal-input-v1' and metadata['input_stdin_format_approved']=='uint64-decimal-line-v1' and metadata['input_stdin_effective'] is True and metadata['input_stdin_max_read_bytes']==22 and metadata['input_stdin_regular_readonly_current_offset'] is True and metadata['input_internal_integrity_exit']==102 and metadata['post_startup_syscalls']==['read(fd=0, fixed byte pointer, count=1)','write(fd=1)','exit'] and metadata['canonical_policy_loaded_read_only'] is True and metadata['executable_sha256']==digest and verification['executable_sha256']==digest and verification['formal_verification']=='unsupported' and verification['proven_properties']==[] and b'input.stdin.format.approved=uint64-decimal-line-v1' in raw,{'security':metadata,'verification':verification})
 datafile=root/'external-fixture'
 specimens=[
 ('zero',b'0\n'),('one',b'1\n'),('nine',b'9\n'),('ten',b'10\n'),('max',b'18446744073709551615\n'),('max-minus-one',b'18446744073709551614\n'),('max-plus-one',b'18446744073709551616\n'),
 ('long-20-overflow',b'99999999999999999999\n'),('empty',b''),('lf-only',b'\n'),('leading-zero',b'01\n'),('two-zero',b'00\n'),('sign-plus',b'+1\n'),('sign-minus',b'-1\n'),('space',b' 1\n'),('trailing-space',b'1 \n'),('tab',b'1\t\n'),('crlf',b'1\r\n'),('nul',b'1\x00\n'),('utf8','１\n'.encode()),('ascii-letter',b'x\n'),('missing-lf',b'42'),('21-digit-missing-lf',b'1'*21),('21-digit-with-lf',b'1'*21+b'\n'),('22-byte-no-lf',b'1'*22),('22-byte-lf-with-trailer',b'1\n'+b'x'*20),('missing-lf-large',b'1'*2000),('two-lines',b'1\n2\n'),('lf-trailing-nul',b'1\n\x00'),('lf-first-trailing',b'\nx'),('bad-max-last',b'1844674407370955161x\n'),('invalid-prefix-no-lf',b'ab'),('very-long-after-lf',b'42\n'+b'x'*400),('long-leading-zero',b'0'*21+b'\n')]
 for name,buf in specimens:
  r=run_file(o,datafile,buf);want=oracle(buf)
  record('native-'+name,r['code']==0 and r['out']==want and r['offset']==min(len(buf),22),{'expected':want,'actual':r,'length':len(buf)})
 # Independent deterministic oracles across valid, near-boundary, and non-ASCII/raw inputs.
 for seed in range(8):
  rng=random.Random(8000+seed)
  for i in range(16):
   mode=i%4
   if mode==0:buf=str(rng.randrange(0,2**64)).encode()+b'\n'
   elif mode==1:buf=str(rng.randrange(2**64,10**20)).encode()+b'\n'
   elif mode==2:buf=bytes(rng.choice(b'0123456789+- \r\n\x00') for _ in range(rng.randrange(0,45)))
   else:buf=bytes(rng.randrange(256) for _ in range(rng.randrange(0,45)))
   r=run_file(o,datafile,buf);want=oracle(buf);record(f'differential-{seed}-{i}',r['code']==0 and r['out']==want and r['offset']==min(len(buf),22),{'expected':want,'actual':r,'length':len(buf)})
 r=run_file(o,datafile,b'not-read:42\n',9);record('current-inherited-offset',r['code']==0 and r['out']=='42\n' and r['offset']==12,r)
 def reject_fd(label,fd):
  try:
   r=subprocess.run([str(o)],stdin=fd,capture_output=True,timeout=5);record(label,r.returncode==125 and not r.stdout,{'code':r.returncode,'out':r.stdout.decode(errors='replace')})
  finally:os.close(fd)
 datafile.write_bytes(b'42\n')
 reject_fd('startup-read-write-denied',os.open(datafile,os.O_RDWR))
 reject_fd('startup-writeonly-denied',os.open(datafile,os.O_WRONLY))
 reject_fd('startup-O_PATH-denied',os.open(datafile,os.O_PATH))
 reject_fd('startup-directory-denied',os.open(root,os.O_RDONLY))
 reject_fd('startup-device-denied',os.open('/dev/null',os.O_RDONLY))
 rd,wr=os.pipe();os.close(wr);reject_fd('startup-pipe-denied',rd)
 a1,a2=socket.socketpair();a2.close();reject_fd('startup-socket-denied',a1.detach())
 # Closed fd0 via preexec, test-only launcher, not source capability.
 r=subprocess.run([str(o)],capture_output=True,preexec_fn=lambda: os.close(0),timeout=5);record('startup-closed-stdin-denied',r.returncode==125 and not r.stdout,{'code':r.returncode,'out':r.stdout.decode(errors='replace')})
 p=root/'fifo';os.mkfifo(p);reject_fd('startup-FIFO-denied',os.open(p,os.O_RDONLY|os.O_NONBLOCK))
 # No file data changes the executable or reports; unique hostile sample is not echoed.
 sample=b'XEO-EXTERNAL-SECRET-UNTRUSTED-61b99\n';r=run_file(o,datafile,sample)
 rows=[o]+list(o.parent.glob('*.json'))
 record('raw-input-not-echoed-or-embedded',r['out']==oracle(sample) and r['err']=='' and hashlib.sha256(o.read_bytes()).hexdigest()==digest and all(sample.strip() not in x.read_bytes() for x in rows),r)
 # Manifest may approve input without the exact language boundary; it remains unused.
 unused=build(root,'unused-approved-grant','import std.io fn main(){io.println("no input")}',BASE+GRANT)
 if unused:
  sec=json.loads(unused.with_suffix('.security.json').read_text());r=subprocess.run([str(unused)],input=b'raw bytes',capture_output=True,timeout=5)
  record('approved-unused-is-no-read-authority',sec['input_stdin_effective'] is False and sec['input_stdin_max_read_bytes']==0 and sec['post_startup_syscalls']==['write(fd=1)','exit'] and r.returncode==0 and r.stdout==b'no input\n',sec)
 # Actual checked value participates in ordinary typed computation.
 alt=SRC.replace('io.println(n)','io.println(n+UInt64(1))')
 x=build(root,'typed-computation',alt)
 if x:
  r=run_file(x,datafile,b'41\n');record('validated-value-normal-checked-arithmetic',r['code']==0 and r['out']=='42\n',r)
  r=run_file(x,datafile,b'18446744073709551615\n');record('validated-value-overflow-still-checks',r['code']==70 and not r['out'],r)
 # Silent but exhaustive typed processing; no stdout permission or authority.
 silent='import std.input fn main(){let raw:Untrusted<DecimalLine>=input.readDecimal() let parsed=input.validateUInt64(raw) match parsed {Ok(n)=>{let a=n} Err(error)=>{let b=error}}}'
 y=build(root,'silent-validating',silent,'[security]\ndefault="deny"\n'+GRANT)
 if y:
  s=json.loads(y.with_suffix('.security.json').read_text());r=run_file(y,datafile,b'42\n')
  record('no-stdout-unless-authorized',s['post_startup_syscalls']==['read(fd=0, fixed byte pointer, count=1)','exit'] and r['code']==0 and not r['out'],{'sec':s,'actual':r})
 for label,source,manifest in [
 ('no-manifest',SRC,None),('no-input-grant',SRC,BASE),('wrong-format',SRC,BASE+'[input.stdin]\nformat="raw"\n'),('no-import',SRC.replace('import std.input\n',''),BASE+GRANT),
 ('no-token-type',SRC.replace(': Untrusted<DecimalLine>',''),BASE+GRANT),('wrong-token-type',SRC.replace('Untrusted<DecimalLine>','Untrusted<String>'),BASE+GRANT),('mutable-raw',SRC.replace('let raw:','var raw:'),BASE+GRANT),
 ('raw-print-before-validation',SRC.replace('let parsed','io.println(raw)\n let parsed',1),BASE+GRANT),('raw-copy-before-validation',SRC.replace('let parsed','let duplicate=raw\n let parsed',1),BASE+GRANT),
 ('second-read',SRC.replace('let parsed','let second:Untrusted<DecimalLine>=input.readDecimal()\n let parsed',1),BASE+GRANT),('validate-wrong-token',SRC.replace('input.validateUInt64(raw)','input.validateUInt64(UInt64(42))'),BASE+GRANT),
 ('second-validate',SRC.replace('io.println(n)','let b=input.validateUInt64(raw) io.println(n)'),BASE+GRANT),('raw-print-after-validation',SRC.replace('io.println(n)','io.println(raw res)'.replace(' res','')),BASE+GRANT),
 ('raw-cast-after-validation',SRC.replace('io.println(n)','io.println(UInt64(raw))'),BASE+GRANT),('result-print-instead-match',SRC.replace('match parsed {','io.println(parsed)\n match parsed {'),BASE+GRANT),
 ('missing-result-arm','import std.input fn main(){let raw:Untrusted<DecimalLine>=input.readDecimal() let parsed=input.validateUInt64(raw) match parsed{Ok(n)=>{let x=n}}}',BASE+GRANT),
 ('ignore-validate','import std.input fn main(){let raw:Untrusted<DecimalLine>=input.readDecimal()}',BASE+GRANT),('ignore-result','import std.input fn main(){let raw:Untrusted<DecimalLine>=input.readDecimal() let parsed=input.validateUInt64(raw)}',BASE+GRANT),
 ('construct-token','import std.input fn main(){let raw:Untrusted<DecimalLine>=Untrusted<DecimalLine>(UInt64(1)) let parsed=input.validateUInt64(raw) match parsed{Ok(n)=>{} Err(e)=>{}}}',BASE+GRANT),
 ('input-owner-mix',SRC.replace('io.println(n)','let b=heap.box(n) io.println(n)'),BASE+GRANT+'[memory.heap]\npages=1\n'),
 ('input-network-mix',SRC,BASE+GRANT+'[network.inbound]\ntcp=[23456]\n'),('input-managed-mix',SRC,BASE+GRANT+'[memory.gc]\npages=1\n'),
 ('user-function-escape',SRC.replace('fn main()','fn reveal(x:Untrusted<DecimalLine>){} fn main()'),BASE+GRANT),
 ('user-forged-error-type',SRC.replace('fn main()','enum InputError { Io } fn main()'),BASE+GRANT),
 ('taint-in-ordinary-source','import std.io fn main(){let raw:Untrusted<DecimalLine>=1}',BASE),
 ('stdout-not-approved',SRC,'[security]\ndefault="deny"\n'+GRANT)
 ]:build(root,label,source,manifest,negative=True)
summary={'total':len(results),'passed':sum(r['passed'] for r in results),'results':results,'compiler_sha256':hashlib.sha256(cli.read_bytes()).hexdigest()};a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps(summary,indent=2)+'\n');print(f"{summary['passed']}/{summary['total']} independent checked input cases passed");raise SystemExit(summary['total']!=summary['passed'])
