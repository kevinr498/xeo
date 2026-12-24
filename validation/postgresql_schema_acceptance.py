#!/usr/bin/env python3
"""Compiler schema artifacts and real PostgreSQL constraint checks (disposable local fixture only)."""
import argparse, hashlib, json, os, pathlib, re, secrets, subprocess, tempfile
p=argparse.ArgumentParser();p.add_argument('--compiler',type=pathlib.Path,required=True);p.add_argument('--report',type=pathlib.Path,required=True)
a=p.parse_args();cli=a.compiler.resolve();results=[]
def rec(name,ok,detail=None):
 results.append(dict(test=name,passed=bool(ok),detail=detail));print('PASS' if ok else 'FAIL',name,flush=True)
def cmd(*args):return subprocess.run([str(x) for x in args],capture_output=True,timeout=20)
def generate(root,name,s):
 d=root/name;d.mkdir();f=d/'model.xeo';f.write_text(s);b=cmd(cli,'db','generate',f);return d,f,d/'build/model.schema.sql',b
# Only an explicit opt-in to dedicated disposable local fixture. Never accept arbitrary DSN or production credentials.
if os.environ.get('XEO_TEST_PG_DISPOSABLE')!='1':
 raise SystemExit('Set XEO_TEST_PG_DISPOSABLE=1 for the dedicated local PostgreSQL test fixture')
psql=os.environ.get('XEO_TEST_PSQL');port=os.environ.get('XEO_TEST_PGPORT','55432')
assert psql and port.isdecimal() and 1024<=int(port)<=65535
assert os.environ.get('PGPASSFILE') and pathlib.Path(os.environ['PGPASSFILE']).is_file()
def pg(db,sql=None,file=None):
 args=[psql,'-X','-w','-h','127.0.0.1','-p',port,'-U','xeo_test_admin','-d',db,'-v','ON_ERROR_STOP=1','-v','VERBOSITY=verbose','-At']
 args+=['-f',str(file)] if file else ['-c',sql]
 return cmd(*args)
def success(name,db,sql,expected=None):
 r=pg(db,sql);rec(name,r.returncode==0 and (expected is None or r.stdout.decode().strip()==expected),r.stdout.decode().strip()[:180])
def failure(name,db,sql,state):
 r=pg(db,sql);rec(name,r.returncode!=0 and state in r.stderr.decode(errors='replace'),r.stderr.decode(errors='replace').splitlines()[0] if r.stderr else '')
def require_db():
 r=pg('postgres',"SELECT current_user,host(inet_server_addr()), current_setting('server_version_num')")
 if r.returncode or not r.stdout.startswith(b'xeo_test_admin|127.0.0.1|17'):raise RuntimeError('disposable PostgreSQL 17 not available')
 rec('actual-local-postgres-17',True,r.stdout.decode().strip())
def database():
 name='xeo_schema_test_'+secrets.token_hex(6)
 r=pg('postgres','CREATE DATABASE '+name)
 if r.returncode:raise RuntimeError('create disposable test database failed')
 return name
def drop(db):
 assert re.fullmatch(r'xeo_schema_test_[0-9a-f]{12}',db)
 r=pg('postgres','DROP DATABASE '+db)
 if r.returncode:raise RuntimeError('drop disposable test database failed')
billing='''import std.db
type CustomerId = distinct UUID
type InvoiceId = distinct UUID
@table("customers") model Customer {
 @primary id: CustomerId
 @unique email: String
 active: Bool
 rating: Int8
}
@table("invoices") model Invoice {
 @primary id: InvoiceId
 @references(Customer.id) @index customer_id: CustomerId
 amount_cents: UInt64
 installments: UInt8
 optional_reference: Optional<String>
}
'''
widths='''import std.db
type NodeId = distinct UInt32
@table("widths") model Widths {
 @primary id: UInt32
 s8: Int8
 s16: Int16
 s32: Int32
 s64: Int64
 u8: UInt8
 u16: UInt16
 u32: UInt32
 u64: UInt64
 @unique nullable_unique: Optional<String>
 optional_qty: Optional<UInt8>
}
@table("left_nodes") model LeftNode {
 @primary id: NodeId
 @references(RightNode.id) other_id: Optional<NodeId>
}
@table("right_nodes") model RightNode {
 @primary id: NodeId
 @references(LeftNode.id) other_id: Optional<NodeId>
}
@table("order") model Reserved {
 @primary id: UInt8
 @unique select: String
}
@table("target_ref") model TargetRef {
 @primary id: UInt8
 @references(Reserved.select) value: String
}
'''
require_db()
with tempfile.TemporaryDirectory(prefix='xeo-pg-schema-') as td:
 root=pathlib.Path(td);d,f,ddl,b=generate(root,'billing',billing)
 rec('compiler-generates-billing-ddl',b.returncode==0 and ddl.exists(),b.stderr.decode()[:200])
 if b.returncode:raise SystemExit(1)
 snapshot=json.loads((d/'build/model.schema.json').read_text());art=json.loads((d/'build/model.database.json').read_text())
 rec('typed-nominal-reference-retained',snapshot['models'][0]['fields'][0]['nominal']=='CustomerId' and snapshot['models'][1]['fields'][1]['nominal']=='CustomerId' and snapshot['models'][1]['fields'][0]['nominal']=='InvoiceId')
 data=ddl.read_bytes();snap=(d/'build/model.schema.json').read_bytes()
 rec('repeat-generate-identical-artifacts',cmd(cli,'db','generate',f).returncode==0 and ddl.read_bytes()==data and (d/'build/model.schema.json').read_bytes()==snap)
 db=database()
 try:
  r=pg(db,file=ddl);rec('real-generated-ddl-applies',r.returncode==0,r.stderr.decode()[:180])
  expected=[(m['table'],field['name'],field['postgres_type'].lower(),field['nullable']) for m in snapshot['models'] for field in m['fields']]
  q="""SELECT table_name,column_name,data_type,is_nullable FROM information_schema.columns WHERE table_schema='public' ORDER BY table_name,ordinal_position"""
  r=pg(db,q);actual=[tuple(x.split('|')[:3])+ (x.split('|')[3]=='YES',) for x in r.stdout.decode().splitlines()]
  rec('actual-catalog-exact-types-nullability',r.returncode==0 and actual==expected,actual)
  success('actual-pk-unique-check-fk-count',db,"SELECT count(*) FROM pg_constraint c JOIN pg_class t ON t.oid=c.conrelid JOIN pg_namespace n ON n.oid=t.relnamespace WHERE n.nspname='public' AND t.relname IN ('customers','invoices') AND c.contype IN ('p','u','c','f')",'7')
  success('actual-index-present',db,"SELECT count(*) FROM pg_indexes WHERE schemaname='public' AND tablename='invoices' AND indexname='__xeo_ix_1_1'",'1')
  success('actual-foreign-restrict-not-deferrable',db,"SELECT confupdtype::text||confdeltype::text||condeferrable::text FROM pg_constraint WHERE conname='__xeo_fk_1_1'",'rrfalse')
  cid="'00000000-0000-0000-0000-000000000001'";iid="'00000000-0000-0000-0000-000000000002'";badid="'00000000-0000-0000-0000-000000000099'"
  success('valid-customer-and-max-invoice',db,f"INSERT INTO customers VALUES ({cid},'customer@example.invalid',true,-128); INSERT INTO invoices VALUES ({iid},{cid},18446744073709551615,255,NULL); SELECT amount_cents||'|'||installments||'|'||(optional_reference IS NULL)::text FROM invoices",'INSERT 0 1\nINSERT 0 1\n18446744073709551615|255|true')
  success('signed-upper-bound',db,'UPDATE customers SET rating=127; SELECT rating FROM customers','UPDATE 1\n127')
  failure('signed-underflow',db,'UPDATE customers SET rating=-129','23514')
  failure('signed-overflow',db,'UPDATE customers SET rating=128','23514')
  failure('uint8-negative',db,'UPDATE invoices SET installments=-1','23514')
  failure('uint8-max-plus-one',db,'UPDATE invoices SET installments=256','23514')
  for label,val in [('negative','-1'),('overflow','18446744073709551616'),('fraction','1.5'),('nan',"'NaN'"),('infinity',"'Infinity'"),('negative-infinity',"'-Infinity'")]:
   failure('uint64-'+label,db,f'UPDATE invoices SET amount_cents={val}','23514')
  failure('required-not-null',db,'UPDATE customers SET email=NULL','23502')
  failure('pk-not-null',db,'UPDATE customers SET id=NULL','23502')
  failure('pk-duplicate',db,f"INSERT INTO customers VALUES ({cid},'other@example.invalid',true,0)",'23505')
  failure('unique-duplicate',db,f"INSERT INTO customers VALUES ({badid},'customer@example.invalid',true,0)",'23505')
  failure('foreign-missing-target',db,f'UPDATE invoices SET customer_id={badid}','23503')
  failure('delete-referenced-parent',db,f'DELETE FROM customers WHERE id={cid}','23503')
  failure('update-referenced-parent-key',db,f'UPDATE customers SET id={badid} WHERE id={cid}','23503')
  failure('malformed-uuid',db,"UPDATE invoices SET id='not-a-uuid'",'22P02')
  success('failed-updates-retained-original',db,'SELECT amount_cents||\'|\'||installments FROM invoices','18446744073709551615|255')
  r=pg(db,file=ddl);rec('repeat-ddl-fails-not-destructive-migration',r.returncode!=0 and '42P07' in r.stderr.decode())
  success('repeat-failure-preserves-original',db,'SELECT count(*) FROM invoices','1')
 finally:drop(db)
 db=database()
 try:
  success('preexisting-conflict-fixture',db,'CREATE TABLE invoices(id INTEGER)')
  r=pg(db,file=ddl);rec('ddl-conflict-fails',r.returncode!=0 and '42P07' in r.stderr.decode())
  success('transactional-ddl-no-partial-created-table',db,"SELECT (to_regclass('public.customers') IS NULL)::text||'|'||(to_regclass('public.invoices') IS NOT NULL)::text",'true|true')
 finally:drop(db)
 d,f,ddl,b=generate(root,'widths',widths);rec('generate-all-widths-cyclic-fk',b.returncode==0 and ddl.exists(),b.stderr.decode()[:160])
 if b.returncode:raise SystemExit(1)
 db=database()
 try:
  r=pg(db,file=ddl);rec('real-all-widths-cyclic-ddl-applies',r.returncode==0,r.stderr.decode()[:180])
  success('all-widths-min-max-and-null-unique',db,"INSERT INTO widths VALUES (0,-128,-32768,-2147483648,-9223372036854775808,0,0,0,0,NULL,NULL),(4294967295,127,32767,2147483647,9223372036854775807,255,65535,4294967295,18446744073709551615,NULL,255); SELECT count(*) FROM widths",'INSERT 0 2\n2')
  for label,col,low,high,state in [('s16','s16','-32769','32768','22003'),('s32','s32','-2147483649','2147483648','22003'),('s64','s64','-9223372036854775809','9223372036854775808','22003'),('u16','u16','-1','65536','23514'),('u32','u32','-1','4294967296','23514'),('optional-u8','optional_qty','-1','256','23514')]:
   failure(label+'-low',db,f'UPDATE widths SET {col}={low} WHERE id=0',state)
   failure(label+'-high',db,f'UPDATE widths SET {col}={high} WHERE id=0',state)
  success('cyclic-nullable-fk-valid-real-inserts',db,'INSERT INTO left_nodes VALUES (1,NULL); INSERT INTO right_nodes VALUES (2,1); UPDATE left_nodes SET other_id=2; SELECT other_id FROM left_nodes','INSERT 0 1\nINSERT 0 1\nUPDATE 1\n2')
  failure('cyclic-fk-invalid',db,'UPDATE left_nodes SET other_id=99','23503')
  success('quoted-reserved-names-nonprimary-unique-fk',db,"INSERT INTO \"order\" VALUES (1,'code'); INSERT INTO target_ref VALUES(1,'code'); SELECT value FROM target_ref",'INSERT 0 1\nINSERT 0 1\ncode')
  failure('nonprimary-unique-fk-rejects-missing',db,"UPDATE target_ref SET value='unknown'",'23503')
 finally:drop(db)
summary=dict(total=len(results),passed=sum(x['passed'] for x in results),results=results);a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps(summary,indent=2));print(summary['passed'],'/',summary['total']);raise SystemExit(summary['passed']!=summary['total'])
