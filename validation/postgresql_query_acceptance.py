#!/usr/bin/env python3
"""Validate offline SELECT artifacts on isolated PostgreSQL via external libpq; not Xeo runtime."""
import argparse,ctypes as C,ctypes.util,hashlib,json,os,pathlib,re,secrets,subprocess,tempfile
p=argparse.ArgumentParser();p.add_argument('--compiler',type=pathlib.Path,required=True);p.add_argument('--report',type=pathlib.Path,required=True)
a=p.parse_args();cli=a.compiler.resolve();results=[]
def rec(name,ok,detail=None):
 results.append(dict(test=name,passed=bool(ok),detail=detail));print('PASS' if ok else 'FAIL',name,flush=True)
def cmd(*args):return subprocess.run([str(x) for x in args],capture_output=True,timeout=20)
if os.environ.get('XEO_TEST_PG_DISPOSABLE')!='1':raise SystemExit('dedicated disposable local PG fixture opt-in required')
port=os.environ.get('XEO_TEST_PGPORT','55432');assert port.isdecimal() and 1024<=int(port)<=65535
assert os.environ.get('PGPASSFILE') and pathlib.Path(os.environ['PGPASSFILE']).is_file()
psql=os.environ.get('XEO_TEST_PSQL');assert psql
lib=C.CDLL(ctypes.util.find_library('pq') or 'libpq.so.5')
ptr=C.c_void_p;ch=C.c_char_p;ui=C.c_uint;ii=C.c_int
def setupfn(name,args,ret):
 f=getattr(lib,name);f.argtypes=args;f.restype=ret;return f
connect=setupfn('PQconnectdb',[ch],ptr);status=setupfn('PQstatus',[ptr],ii);finish=setupfn('PQfinish',[ptr],None)
execsql=setupfn('PQexec',[ptr,ch],ptr)
execparams=setupfn('PQexecParams',[ptr,ch,ii,C.POINTER(ui),C.POINTER(ch),C.POINTER(ii),C.POINTER(ii),ii],ptr)
rstatus=setupfn('PQresultStatus',[ptr],ii);clear=setupfn('PQclear',[ptr],None);ntuples=setupfn('PQntuples',[ptr],ii);nfields=setupfn('PQnfields',[ptr],ii)
fname=setupfn('PQfname',[ptr,ii],ch);ftype=setupfn('PQftype',[ptr,ii],ui);isnull=setupfn('PQgetisnull',[ptr,ii,ii],ii)
value=setupfn('PQgetvalue',[ptr,ii,ii],ptr);length=setupfn('PQgetlength',[ptr,ii,ii],ii)
errfield=setupfn('PQresultErrorField',[ptr,ii],ch)
version=setupfn('PQlibVersion',[],ii)
def unpack(r):
 if not r:raise RuntimeError('libpq no result')
 try:
  st=rstatus(r)
  if st not in (1,2):return (st,[],[],(errfield(r,ord('C')) or b'').decode())
  cols=[(fname(r,j).decode(),ftype(r,j)) for j in range(nfields(r))]
  rows=[[None if isnull(r,i,j) else C.string_at(value(r,i,j),length(r,i,j)).decode('utf-8') for j in range(nfields(r))] for i in range(ntuples(r))]
  return st,cols,rows,None
 finally:clear(r)
def statement(c,s):return unpack(execsql(c,s.encode()))
def params(c,s,oids,values):
 assert len(oids)==len(values) and all(v is None or '\x00' not in v for v in values)
 arr=(ui*len(oids))(*oids);vs=(ch*len(values))(*[None if v is None else v.encode() for v in values])
 return unpack(execparams(c,s.encode(),len(oids),arr,vs,None,None,0))
def query(c,q,values):
 return params(c,q['sql'],[x['postgres_oid'] for x in q['parameters']],values)
def columns(q):return [(x['name'],x['postgres_oid']) for x in q['projection']]
def pg(db,sql=None,file=None):
 args=[psql,'-X','-w','-h','127.0.0.1','-p',port,'-U','xeo_test_admin','-d',db,'-v','ON_ERROR_STOP=1','-At']
 args+=['-f',str(file)] if file else ['-c',sql]
 return cmd(*args)
def build(root,name,source):
 d=root/name;d.mkdir();f=d/'model.xeo';f.write_text(source);r=cmd(cli,'db','generate',f);return d,f,r
# Fixed test source copied intentionally from tracked example; no user SQL or credentials.
src='''import std.db
type CustomerId=distinct UUID
type InvoiceId=distinct UUID
@table("customers") model Customer{
 @primary id:CustomerId
 @unique email:String
 active:Bool
 note:Optional<String>
}
@table("invoices") model Invoice{
 @primary id:InvoiceId
 @references(Customer.id) @index customer_id:CustomerId
 amount_cents:UInt64
 installments:UInt8
}
'''
queries='''query customer_by_email(email:String){SELECT id,email,note FROM Customer WHERE email=:email}
query invoice_by_id(id:InvoiceId){SELECT id,customer_id,amount_cents FROM Invoice WHERE id=:id}
query customer_invoices(customer:CustomerId,amount:UInt64){SELECT id,installments,amount_cents FROM Invoice WHERE amount_cents=:amount AND customer_id=:customer}
query customer_list(){SELECT id,active,note FROM Customer}
query by_installments(n:UInt8){SELECT id,installments FROM Invoice WHERE installments=:n}
'''
probe=pg('postgres',"SELECT current_user,host(inet_server_addr()),current_setting('server_version_num')")
rec('actual-local-pg-libpq-test',probe.returncode==0 and probe.stdout.startswith(b'xeo_test_admin|127.0.0.1|17'),{'server':probe.stdout.decode().strip(),'libpq_version':version()})
if not results[-1]['passed']:raise SystemExit(1)
with tempfile.TemporaryDirectory(prefix='xeo-query-') as td:
 root=pathlib.Path(td);d,f,b=build(root,'site',src+queries);rec('compile-typed-query-artifact',b.returncode==0,b.stderr.decode()[:200])
 if b.returncode:raise SystemExit(1)
 snapshot_path=d/'build/model.schema.json';ddl=d/'build/model.schema.sql';report_path=d/'build/model.database.json'
 snapshot=json.loads(snapshot_path.read_text());qs={q['name']:q for q in snapshot['queries']};report=json.loads(report_path.read_text())
 rec('typed-v2-metadata-and-no-execution',snapshot['format']=='xeo-postgresql-schema-v2' and len(qs)==5 and all(q['requires_transaction'] and q['read_only_transaction_required'] and q['required_capability']=='Read' and not q['execution_supported'] for q in qs.values()) and not report['database_connected'] and not report['database_execution_authorized'])
 rec('exact-binding-order',qs['customer_invoices']['sql'].endswith('"amount_cents" OPERATOR(pg_catalog.=) $2 AND "customer_id" OPERATOR(pg_catalog.=) $1') and [x['postgres_oid'] for x in qs['customer_invoices']['parameters']]==[2950,1700])
 rec('nullability-nominal-and-cardinality',qs['customer_by_email']['projection'][0]['nominal']=='CustomerId' and qs['customer_by_email']['projection'][2]['nullable'] and qs['customer_by_email']['cardinality']=='at_most_one' and qs['customer_invoices']['cardinality']=='many' and qs['customer_list']['cardinality']=='many' and qs['invoice_by_id']['parameters'][0]['nominal']=='InvoiceId')
 rec('narrow-bind-range-metadata',qs['by_installments']['parameters'][0]['integer_bounds']==dict(min='0',max='255',integral=True) and qs['by_installments']['parameters'][0]['postgres_oid']==21)
 before=snapshot_path.read_bytes();rec('schema-hash-binding',report['schema_sha256']==hashlib.sha256(before).hexdigest() and report['ddl_sha256']==hashlib.sha256(ddl.read_bytes()).hexdigest())
 rec('deterministic-query-plan',cmd(cli,'db','generate',f).returncode==0 and snapshot_path.read_bytes()==before)
 d0,f0,b0=build(root,'noqueries',src);rec('no-query-ddl-unchanged',b0.returncode==0 and (d0/'build/model.schema.sql').read_bytes()==ddl.read_bytes() and json.loads((d0/'build/model.schema.json').read_text())['format']=='xeo-postgresql-schema-v1')
 db='xeo_query_test_'+secrets.token_hex(6);assert re.fullmatch('xeo_query_test_[0-9a-f]{12}',db)
 assert pg('postgres','CREATE DATABASE '+db).returncode==0
 c=None
 try:
  r=pg(db,file=ddl);rec('actual-ddl-applies',r.returncode==0)
  c=connect(f'host=127.0.0.1 port={port} dbname={db} user=xeo_test_admin connect_timeout=5 sslmode=disable'.encode())
  if not c or status(c)!=0:raise RuntimeError('libpq test connection failed')
  cid='00000000-0000-0000-0000-000000000001';cid2='00000000-0000-0000-0000-000000000002'
  iid='00000000-0000-0000-0000-000000000003';iid2='00000000-0000-0000-0000-000000000004'
  attack="x' OR 1=1; DROP TABLE customers; --"
  insert='INSERT INTO public.customers (id,email,active,note) VALUES($1,$2,$3,$4)'
  assert statement(c,'BEGIN')[0]==1
  assert params(c,insert,[2950,25,16,25],[cid,attack,'true',None])[0]==1
  assert params(c,insert,[2950,25,16,25],[cid2,'normal@example.invalid','false','note'])[0]==1
  invoice='INSERT INTO public.invoices VALUES($1,$2,$3,$4)'
  assert params(c,invoice,[2950,2950,1700,21],[iid,cid,'18446744073709551615','255'])[0]==1
  assert params(c,invoice,[2950,2950,1700,21],[iid2,cid,'18446744073709551615','1'])[0]==1
  assert statement(c,'COMMIT')[0]==1
  assert statement(c,'BEGIN READ ONLY')[0]==1
  rec('actual-read-only-transaction',statement(c,'SHOW transaction_read_only')[2]==[['on']])
  q=qs['customer_by_email'];res=query(c,q,[attack]);rec('malicious-looking-bound-value-exact-row',res==(2,columns(q),[[cid,attack,None]],None))
  res=query(c,q,["' OR '1'='1 --"]);rec('unmatched-injection-shaped-data-zero-rows',res==(2,columns(q),[],None))
  res=query(c,q,['normal@example.invalid']);rec('exact-normal-row-nonnull-projection',res==(2,columns(q),[[cid2,'normal@example.invalid','note']],None))
  q=qs['customer_invoices'];res=query(c,q,[cid,'18446744073709551615']);rec('reversed-predicate-order-many-exact-oid-values',res[0]==2 and res[1]==columns(q) and sorted(res[2])==sorted([[iid,'255','18446744073709551615'],[iid2,'1','18446744073709551615']]))
  q=qs['invoice_by_id'];rec('uuid-at-most-one-correct',query(c,q,[iid])==(2,columns(q),[[iid,cid,'18446744073709551615']],None))
  q=qs['customer_list'];r=query(c,q,[]);rec('unfiltered-projection-exact-column-type-null',r[0]==2 and r[1]==columns(q) and sorted(r[2])==sorted([[cid,'t',None],[cid2,'f','note']]))
  q=qs['by_installments'];rec('pg-narrow-domain-valid',query(c,q,['255'])==(2,columns(q),[[iid,'255']],None))
  rec('metadata-not-live-xeo-binder-proof',query(c,q,['256'])==(2,columns(q),[],None))
  rec('table-intact-after-bound-attacks',statement(c,'SELECT count(*)::text FROM public.customers')[2]==[['2']] and statement(c,'SELECT count(*)::text FROM public.invoices')[2]==[['2']])
  rec('database-denies-write-in-readonly-transaction',params(c,'DELETE FROM public.customers WHERE id=$1',[2950],[cid])[3]=='25006')
  assert statement(c,'ROLLBACK')[0]==1
  rec('rollback-confirmed-count-unchanged',statement(c,'SELECT count(*)::text FROM public.customers')[2]==[['2']])
 finally:
  if c:finish(c)
  assert pg('postgres','DROP DATABASE '+db).returncode==0
 for name,q in [
 ('raw-sql-string','query q(){"SELECT id FROM customers"}'),
 ('unknown-column','query q(){SELECT doesnotexist FROM Customer}'),
 ('unknown-model','query q(){SELECT id FROM Unknown}'),
 ('wildcard','query q(){SELECT * FROM Customer}'),
 ('nominal-mismatch','query q(x:InvoiceId){SELECT id FROM Customer WHERE id=:x}'),
 ('widening-mismatch','query q(x:UInt16){SELECT id FROM Invoice WHERE installments=:x}'),
 ('nullable-filter','query q(x:String){SELECT id FROM Customer WHERE note=:x}'),
 ('dynamic-identifier','query q(x:String){SELECT :x FROM Customer}'),
 ('unknown-param','query q(x:String){SELECT id FROM Customer WHERE email=:y}'),
 ('unused-param','query q(x:String){SELECT id FROM Customer}'),
 ('duplicate-projection','query q(){SELECT id,id FROM Customer}'),
 ('literal-injection','query q(){SELECT id FROM Customer WHERE email="a; DROP TABLE customers; --"}'),
 ('untyped-parameter','query q(x){SELECT id FROM Customer WHERE email=:x}'),
 ('write-query','query q(){DELETE FROM Customer}'),
 ('multi-statement','query q(){SELECT id FROM Customer; DELETE FROM Customer}'),
 ]:
  d0,f0,b0=build(root,name,src+q+'\n');rec(name,b0.returncode!=0 and not (d0/'build/model.schema.json').exists())
summary=dict(total=len(results),passed=sum(x['passed'] for x in results),results=results);a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps(summary,indent=2));print(summary['passed'],'/',summary['total']);raise SystemExit(summary['passed']!=summary['total'])
