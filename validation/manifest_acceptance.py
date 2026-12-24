#!/usr/bin/env python3
"""Independent CLI policy binding, rejection and canonical native evidence checks."""
import argparse,pathlib,tempfile,subprocess,json,hashlib,os,struct
p=argparse.ArgumentParser();p.add_argument('--compiler',type=pathlib.Path,required=True);p.add_argument('--report',type=pathlib.Path,required=True);a=p.parse_args();cli=a.compiler.resolve();results=[]
GOOD='import std.io\nfn main(){io.println("approved")}\n'
EMPTY='fn main(){}\n'
BASE='[security]\ndefault = "deny"\n'
ALLOW=BASE+'[console]\nstdout=true\n'
DENY=BASE+'[console]\nstdout=false\n'
def run(*args):
 r=subprocess.run([str(x) for x in args],capture_output=True,timeout=10);return r.returncode,r.stdout.decode(errors='replace'),r.stderr.decode(errors='replace')
def rec(name,ok,detail=None):
 results.append({'test':name,'passed':bool(ok),'detail':detail});print('PASS' if ok else 'FAIL',name)
def setup(root,name,manifest,source=GOOD):
 d=root/name;d.mkdir();s=d/'main.xeo';s.write_text(source)
 if manifest is not None:
  if isinstance(manifest,bytes):(d/'xeo.toml').write_bytes(manifest)
  else:(d/'xeo.toml').write_text(manifest)
 return d,s,d/'build/main'
def case(root,name,manifest,source=GOOD,want=None):
 d,s,e=setup(root,name,manifest,source);b=run(cli,'build',s)
 ex=run(e) if b[0]==0 and e.is_file() else None
 ok=(b[0]!=0 and not e.exists()) if want is None else(ex is not None and ex[0]==0 and ex[1]==want)
 rec(name,ok,{'build':b,'exec':ex})
 return d,s,e
with tempfile.TemporaryDirectory() as td:
 root=pathlib.Path(td)
 case(root,'legacy-explicit-import',None,want='approved\n')
 case(root,'legacy-no-import',None,EMPTY,'')
 d,s,e=case(root,'explicit-grant-import',ALLOW,want='approved\n')
 data=e.read_bytes();security=json.loads((d/'build/main.security.json').read_text())
 canon=b'xeo-capability-v1\nmode=manifest\nsecurity.default=deny\nconsole.stdout.approved=true\nconsole.stdout.effective=true\n'
 digest=hashlib.sha256(canon).hexdigest()
 needle=b'XEO_CAPABILITY_POLICY_V1\0'+canon+b'\0'+digest.encode()+b'\0'
 off=data.find(needle);phoff=struct.unpack_from('<Q',data,32)[0];n=struct.unpack_from('<H',data,56)[0];readonly=False
 for i in range(n):
  ty,flags,offset,vaddr,paddr,filesize,memsize,align=struct.unpack_from('<IIQQQQQQ',data,phoff+56*i)
  if ty==1 and flags==4 and off>=offset and off+len(needle)<=offset+filesize:readonly=True
 rec('canonical-readonly-policy', readonly and security['effective_manifest_sha256']==digest and security['executable_sha256']==hashlib.sha256(data).hexdigest(),security)
 raw=security['manifest_source_sha256'];(d/'xeo.toml').write_bytes(b'# reordered format\r\n[console]\r\nstdout = true\r\n[security]\r\ndefault="deny"\r\n')
 b=run(cli,'build',s);sec2=json.loads((d/'build/main.security.json').read_text())
 rec('format-equivalence',b[0]==0 and e.read_bytes()==data and sec2['effective_manifest_sha256']==digest and sec2['manifest_source_sha256']!=raw)
 (d/'xeo.toml').write_text(DENY);(d/'build/main.security.json').write_text('{"stdout_authorized":false}')
 rec('existing-executable-fixed-policy',run(e)[:2]==(0,'approved\n') and e.read_bytes()==data)
 rec('denied-run-no-stale',run(cli,'run',s)[0]!=0 and run(cli,'run',s)[1]=='')
 case(root,'manifest-denial',DENY)
 case(root,'manifest-missing-console',BASE)
 case(root,'manifest-empty-console',BASE+'[console]\n')
 case(root,'approved-no-import',ALLOW,EMPTY,'')
 case(root,'denied-no-import',DENY,EMPTY,'')
 case(root,'grant-no-source-import',ALLOW,'fn main(){io.println("bad")}\n')
 for name,m in [
 ('missing-security','[console]\nstdout=true'),
 ('missing-default','[security]\n'),
 ('allow-default','[security]\ndefault="allow"'),
 ('duplicate-security',BASE+BASE),
 ('duplicate-default',BASE+'default="deny"'),
 ('duplicate-console',ALLOW+'[console]\n'),
 ('duplicate-stdout',ALLOW+'stdout=false'),
 ('numeric-stdout',BASE+'[console]\nstdout=1'),
 ('string-stdout',BASE+'[console]\nstdout="true"'),
 ('unknown-key',BASE+'anything=true'),
 ('network-unsupported',ALLOW+'[network.outbound]\ntcp=[8080]'),
 ('filesystem-unsupported',ALLOW+'[filesystem]\nread=["."]'),
 ('package-unsupported',ALLOW+'[package]\nname="test"'),
 ('global-key','stdout=true\n'+BASE),
 ('dotted-key',BASE+'console.stdout=true'),
 ('unknown-unicode',ALLOW+'# café'),
 ('bad-utf8',b'\xff'),
 ('oversized',ALLOW+'#'+'a'*17000),
 ]:case(root,name,m)
 d,s,e=setup(root,'ancestor-policy',None);(d.parent/'xeo.toml').write_text(ALLOW)
 rec('ancestor-policy-rejected',run(cli,'check',s)[0]!=0);(d.parent/'xeo.toml').unlink()
 d,s,e=setup(root,'symlink-policy',None);target=d/'real.toml';target.write_text(ALLOW);(d/'xeo.toml').symlink_to(target)
 rec('symlink-policy-rejected',run(cli,'check',s)[0]!=0)
 d,s,e=setup(root,'dangling-policy',None);(d/'xeo.toml').symlink_to(d/'missing.toml')
 rec('dangling-policy-rejected',run(cli,'check',s)[0]!=0)
 d,s,e=setup(root,'directory-policy',None);(d/'xeo.toml').mkdir()
 rec('directory-policy-rejected',run(cli,'check',s)[0]!=0)
 d,s,e=setup(root,'fifo-policy',None);os.mkfifo(d/'xeo.toml')
 rec('fifo-policy-rejected',run(cli,'check',s)[0]!=0)
 d,s,e=setup(root,'symlink-source',ALLOW);alias=d/'alias.xeo';alias.symlink_to(s)
 rec('symlink-source-rejected',run(cli,'check',alias)[0]!=0)
 d,s,e=setup(root,'output-policy-clobber',ALLOW);m=d/'xeo.toml';before=m.read_bytes()
 b=run(cli,'build',s,'-o',m);rec('output-policy-clobber-rejected',b[0]!=0 and m.read_bytes()==before)
 d,s,e=setup(root,'entrypoint',DENY);xeoc=cli.with_name('xeoc')
 for i,args in enumerate([(cli,'check',s),(cli,'build',s),(cli,'run',s),(xeoc,s)]):rec('denied-entrypoint-'+str(i),run(*args)[0]!=0)
summary={'total':len(results),'passed':sum(x['passed'] for x in results),'results':results};a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps(summary,indent=2));print(summary['passed'],'/',summary['total']);raise SystemExit(summary['passed']!=summary['total'])
