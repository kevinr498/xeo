#!/usr/bin/env python3
"""Offline reviewed additive migration artifacts applied only in disposable PG."""
import argparse,hashlib,json,os,pathlib,re,secrets,subprocess,tempfile,uuid
ap=argparse.ArgumentParser()
ap.add_argument("--compiler",type=pathlib.Path,required=True)
ap.add_argument("--report",type=pathlib.Path,required=True)
a=ap.parse_args()
root=pathlib.Path(__file__).resolve().parents[1]
cli=a.compiler.resolve();results=[]
def record(label,ok):
    results.append(dict(test=label,passed=bool(ok)))
    print("PASS" if ok else "FAIL",label,flush=True)
    if not ok:raise RuntimeError(label)
def run(args,env=None,timeout=120,input_data=None):
    return subprocess.run([str(x) for x in args],cwd=root,env=env,capture_output=True,timeout=timeout,input=input_data)
if os.environ.get("XEO_TEST_PG_TLS_DISPOSABLE")!="1":
    raise SystemExit("explicit isolated local TLS fixture required")
psql=pathlib.Path(os.environ["XEO_TEST_PSQL"]).resolve(strict=True)
ca=pathlib.Path(os.environ["XEO_TEST_PG_TLS_CA"]).resolve(strict=True)
passfile=pathlib.Path(os.environ["XEO_TEST_PG_TLS_ADMIN_PGPASS"]).resolve(strict=True)
clean={k:v for k,v in os.environ.items() if not k.startswith("PG")}
admin=dict(clean,PGPASSFILE=str(passfile),PGSSLMODE="verify-full",PGSSLROOTCERT=str(ca),PGCHANNELBINDING="require",PGREQUIREAUTH="scram-sha-256")
def pg(db,sql=None,file=None,stdin=None):
    args=[psql,"-X","-w","-h","localhost","-p","55433","-U","xeo_test_admin","-d",db,"-v","ON_ERROR_STOP=1","-v","VERBOSITY=verbose","-At"]
    if file is not None:args+=["-f",file]
    elif sql is not None:args+=["-c",sql]
    return run(args,env=admin,timeout=20,input_data=stdin)
def uid(n):
    h=f"{n:02x}"*16
    return "-".join((h[:8],h[8:12],h[12:16],h[16:20],h[20:]))
def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()
probe=pg("postgres","SELECT current_user,host(inet_server_addr()),current_setting('server_version_num'),ssl,version FROM pg_stat_ssl WHERE pid=pg_backend_pid()")
record("migration-isolated-TLS17",probe.returncode==0 and re.fullmatch(rb"xeo_test_admin\|127\.0\.0\.1\|17[0-9]{4}\|t\|TLSv1\.[23]\n",probe.stdout) is not None)
created_dbs=[];created_roles=[]
def create_db(label):
    db="xeo_migration_"+secrets.token_hex(6)
    assert re.fullmatch(r"xeo_migration_[0-9a-f]{12}",db)
    q=pg("postgres","CREATE DATABASE "+db)
    if q.returncode==0:created_dbs.append(db)
    record(label,q.returncode==0)
    return db
# Compare canonical logical catalog structures rather than physical OIDs.
def signature(db):
    queries=[
      "SELECT json_agg(json_build_array(c.relname,a.attname,a.attnum,a.atttypid,a.attnotnull,a.atttypmod,a.attcollation) ORDER BY c.relname,a.attnum) FROM pg_attribute a JOIN pg_class c ON c.oid=a.attrelid JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='public' AND c.relkind='r' AND a.attnum>0 AND NOT a.attisdropped",
      "SELECT json_agg(json_build_array(c.relname,k.conname,k.contype,pg_get_constraintdef(k.oid,false),k.convalidated,k.condeferrable) ORDER BY c.relname,k.conname) FROM pg_constraint k JOIN pg_class c ON c.oid=k.conrelid JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='public'",
      "SELECT json_agg(json_build_array(c.relname,i.relname,pg_get_indexdef(x.indexrelid,0,false),x.indisunique,x.indisvalid) ORDER BY c.relname,i.relname) FROM pg_index x JOIN pg_class c ON c.oid=x.indrelid JOIN pg_class i ON i.oid=x.indexrelid JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='public'",
      "SELECT json_agg(json_build_array(c.relname,c.relrowsecurity,c.relforcerowsecurity) ORDER BY c.relname) FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='public' AND c.relkind='r'",
      "SELECT json_agg(json_build_array(c.relname,p.polname,p.polpermissive,p.polcmd,p.polroles::text,pg_get_expr(p.polqual,p.polrelid,false),pg_get_expr(p.polwithcheck,p.polrelid,false)) ORDER BY c.relname,p.polname) FROM pg_policy p JOIN pg_class c ON c.oid=p.polrelid JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='public'"
    ]
    out=pg(db,"SET search_path=pg_catalog,pg_temp; "+"; ".join(queries))
    if out.returncode:raise RuntimeError("independent catalog query failed")
    return out.stdout
def table_state(db):
    return pg(db,"SELECT (SELECT count(*) FROM public.customers),(SELECT count(*) FROM public.invoices)")
try:
    with tempfile.TemporaryDirectory(prefix="xeo-migration-") as tmp:
        stage=pathlib.Path(tmp)
        def command(kind,old,new):
            return run([cli,"db",kind,old,new],env=clean)
        def migrate_case(tenant):
            label="tenant" if tenant else "ordinary"
            directory=stage/label;directory.mkdir()
            source_dir=root/"examples"/("postgresql_tenant_migration" if tenant else "postgresql_migration")
            old=directory/"old.xeo";new=directory/"new.xeo"
            old.write_bytes((source_dir/"old.xeo").read_bytes());new.write_bytes((source_dir/"new.xeo").read_bytes())
            for f in (old,new):
                record(label+"-compile-"+f.stem,run([cli,"db","generate",f],env=clean).returncode==0)
            diff=command("diff",old,new)
            record(label+"-offline-diff-success",diff.returncode==0)
            d=json.loads(diff.stdout)
            record(label+"-exact-two-supported-additions",d["format"]=="xeo-postgresql-migration-v1" and d["status"]=="planned" and len(d["changes"])==2 and all(c["supported"] for c in d["changes"]))
            record(label+"-diff-no-live-connection-or-apply",d["database_connected"] is False and d["migration_applied"] is False)
            record(label+"-old-source-schema-DDL-hashes",d["old"]["source_sha256"]==sha(old) and d["old"]["schema_sha256"]==sha(directory/"build/old.schema.json") and d["old"]["ddl_sha256"]==sha(directory/"build/old.schema.sql"))
            record(label+"-new-source-schema-DDL-hashes",d["new"]["source_sha256"]==sha(new) and d["new"]["schema_sha256"]==sha(directory/"build/new.schema.json") and d["new"]["ddl_sha256"]==sha(directory/"build/new.schema.sql"))
            common=d["plan_sha256"];assert re.fullmatch(r"[0-9a-f]{64}",common)
            record(label+"-diff-did-not-write-plan-artifact",not list((directory/"build").glob("*.migration.*")))
            plan=command("plan",old,new)
            record(label+"-plan-identical-report",plan.returncode==0 and json.loads(plan.stdout)==d)
            sql=directory/"build"/f"new.migration.{common}.sql"
            report=directory/"build"/f"new.migration.{common}.json"
            record(label+"-content-addressed-plan-and-exact-SQL-hash",sql.is_file() and report.is_file() and sha(sql)==d["sql_sha256"] and json.loads(report.read_bytes())==d)
            canonical=report.read_text().rsplit(',\n  "plan_sha256":',1)[0]+"\n}\n"
            record(label+"-actual-canonical-plan-hash",hashlib.sha256(canonical.encode()).hexdigest()==common)
            body=sql.read_text()
            record(label+"-transactional-additive-only-SQL","BEGIN;" in body and "COMMIT;" in body and "ALTER TABLE" in body and "ADD COLUMN" in body and "CHECK" in body and not re.search(r"\b(DROP|TRUNCATE|DELETE|UPDATE)\b",body))
            record(label+"-deterministic-plan-reuse",command("plan",old,new).returncode==0 and json.loads(command("diff",old,new).stdout)==d)
            before=create_db(label+"-old-disposable-db-created")
            fresh=create_db(label+"-fresh-new-disposable-db-created")
            record(label+"-actual-old-schema-DDL",pg(before,file=directory/"build/old.schema.sql").returncode==0)
            record(label+"-actual-fresh-new-schema-DDL",pg(fresh,file=directory/"build/new.schema.sql").returncode==0)
            original=signature(before)
            ua,ub=uuid.uuid4(),uuid.uuid4()
            if tenant:
                seed=f"INSERT INTO public.customers(tenant_id,id,email) VALUES ('{ua}','{uid(7)}','seed-a@example.invalid'),('{ub}','{uid(7)}','seed-b@example.invalid'); INSERT INTO public.invoices(tenant_id,id,customer_id,cents) VALUES ('{ua}','{uid(9)}','{uid(7)}',42),('{ub}','{uid(9)}','{uid(7)}',43)"
            else:
                seed=f"INSERT INTO public.customers(id,email) VALUES ('{uid(7)}','seed@example.invalid'); INSERT INTO public.invoices(id,customer_id,cents) VALUES ('{uid(9)}','{uid(7)}',42)"
            record(label+"-seed-existing-rows",pg(before,seed).returncode==0)
            original_data=table_state(before).stdout
            data_sql=("SELECT tenant_id::text,id::text,email FROM public.customers ORDER BY tenant_id,id; SELECT tenant_id::text,id::text,customer_id::text,cents::text FROM public.invoices ORDER BY tenant_id,id" if tenant else "SELECT id::text,email FROM public.customers ORDER BY id; SELECT id::text,customer_id::text,cents::text FROM public.invoices ORDER BY id")
            old_rows=pg(before,data_sql).stdout
            record(label+"-actual-apply-reviewed-safe-SQL",pg(before,file=sql).returncode==0)
            record(label+"-existing-row-count-preserved",table_state(before).stdout==original_data)
            record(label+"-existing-identities-and-values-preserved",pg(before,data_sql).stdout==old_rows)
            z=pg(before,"SELECT (SELECT count(*) FROM public.customers WHERE note IS NOT NULL),(SELECT count(*) FROM public.invoices WHERE adjustment IS NOT NULL)")
            record(label+"-new-nullable-fields-NULL-on-prior-rows",z.returncode==0 and z.stdout.strip()==b"0|0")
            after=signature(before)
            record(label+"-migrated-catalog-equals-fresh-new-catalog",after==signature(fresh) and after!=original)
            z=pg(before,"UPDATE public.invoices SET adjustment=256")
            record(label+"-actual-new-width-constraint-enforced",z.returncode!=0 and b"23514" in z.stderr)
            z=pg(before,"UPDATE public.invoices SET adjustment=255; SELECT count(*) FROM public.invoices WHERE adjustment=255")
            record(label+"-actual-valid-new-width-value",z.returncode==0 and z.stdout.strip().splitlines()[-1]==(b"2" if tenant else b"1"))
            twice=pg(before,file=sql)
            record(label+"-repeat-migration-fails-atomically",twice.returncode!=0 and signature(before)==after and table_state(before).stdout==original_data)
            if tenant:
                # Explicit least-privilege tenant role: actual catalog old
                # expectation must reject new columns; new schema must open.
                role="xeo_tenant_"+ua.hex
                p=stage/"tenant-password";pw=secrets.token_hex(32)
                fd=os.open(p,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
                with os.fdopen(fd,"w") as f:f.write(pw+"\n")
                made=pg("postgres",stdin=f"CREATE ROLE {role} LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS PASSWORD '{pw}';\n".encode())
                if made.returncode==0:created_roles.append(role)
                record("migration-tenant-dedicated-restricted-role",made.returncode==0)
                record("migration-tenant-exact-role-grants",pg(before,f"REVOKE TEMP ON DATABASE {before} FROM PUBLIC; REVOKE CREATE ON SCHEMA public FROM PUBLIC; GRANT CONNECT ON DATABASE {before} TO {role}; GRANT USAGE ON SCHEMA public TO {role}; GRANT SELECT,INSERT ON public.customers,public.invoices TO {role}").returncode==0)
                env=dict(clean,XEO_PG_TEST_DB=before,XEO_PG_TEST_CA=str(ca),XEO_PG_TENANT_A_HEX=ua.hex,XEO_PG_TENANT_A_PASSWORD_FILE=str(p))
                target=stage/"cargo"
                for name in ("migration_old_tenant_runtime_rejects_added_columns","migration_new_tenant_runtime_accepts"):
                    test=run(["cargo","test","-p","xeo-postgres","--offline","--locked","--features","libpq","--target-dir",target,"--test","tenant_live","--",name,"--ignored","--exact","--test-threads=1","--nocapture"],env=env)
                    if test.returncode:print((test.stdout+test.stderr).decode(errors="replace")[-1200:])
                    record("actual-"+name,test.returncode==0 and b"1 passed; 0 failed" in test.stdout)
                actual=pg(before,f"SELECT (SELECT count(*) FROM public.customers WHERE tenant_id='{ua}'),(SELECT count(*) FROM public.invoices WHERE tenant_id='{ua}'),(SELECT count(*) FROM public.customers WHERE tenant_id='{ub}'),(SELECT count(*) FROM public.invoices WHERE tenant_id='{ub}')")
                record("migration-new-tenant-plan-actual-isolated-write",actual.returncode==0 and actual.stdout.strip()==b"2|2|1|1")
            return directory,old,new,sql,report
        directory,old,new,sql,report=migrate_case(False)
        migrate_case(True)
        # Content-addressed publication must not overwrite foreign/tampered
        # artifacts. Work only with disposable files.
        exact=sql.read_bytes();sql.write_bytes(exact+b"--tampered\n")
        reject=command("plan",old,new)
        record("migration-tampered-pair-rejected-without-overwrite",reject.returncode!=0 and sql.read_bytes()==exact+b"--tampered\n")
        sql.write_bytes(exact);saved=report.read_bytes();report.unlink()
        reject=command("plan",old,new)
        record("migration-foreign-partial-pair-no-overwrite",reject.returncode!=0 and sql.read_bytes()==exact and not report.exists())
        report.write_bytes(saved)
        # Valid schema variants: blocked risk classifications must not output
        # SQL even when some changes individually look compatible.
        simple=stage/"simple.xeo"
        simple.write_text('import std.db\ntype RowId=distinct UUID\n@table("items") model Item { @primary id:RowId name:String value:Optional<UInt8> }\n')
        variants={
          "required":'@primary id:RowId name:String value:Optional<UInt8> required:String',
          "drop":'@primary id:RowId name:String',
          "rename":'@primary id:RowId name:String renamed:Optional<UInt8>',
          "type-change":'@primary id:RowId name:String value:Optional<UInt16>',
          "nullability":'@primary id:RowId name:String value:UInt8',
          "reorder":'@primary id:RowId value:Optional<UInt8> name:String',
          "index-change":'@primary id:RowId @index name:String value:Optional<UInt8>',
          "mixed-safe-destructive":'@primary id:RowId name:String value:Optional<UInt16> safe:Optional<String>',
        }
        for label,fields in variants.items():
            path=stage/(label+".xeo")
            path.write_text('import std.db\ntype RowId=distinct UUID\n@table("items") model Item { '+fields+' }\n')
            diff=command("diff",simple,path)
            record("migration-valid-blocked-diff-"+label,diff.returncode==0)
            doc=json.loads(diff.stdout)
            record("migration-risk-blocked-no-SQL-"+label,doc["status"]=="blocked" and doc["sql_sha256"] is None and any(not q["supported"] for q in doc["changes"]))
            plan=command("plan",simple,path)
            record("migration-blocked-plan-no-current-SQL-"+label,plan.returncode!=0 and not list((stage/"build").glob(label+".migration.*.sql")))
        same=stage/"same.xeo";same.write_text(simple.read_text()+"\n// formatting only\n")
        unchanged=command("diff",simple,same)
        record("migration-semantic-no-op-different-source-hash",unchanged.returncode==0 and json.loads(unchanged.stdout)["status"]=="unchanged")
        record("migration-no-op-no-SQL",command("plan",simple,same).returncode==0 and not list((stage/"build").glob("same.migration.*.sql")))
        changed=stage/"newtable.xeo";changed.write_text(simple.read_text()+'\n@table("additional") model Additional { @primary id:RowId }\n')
        diff=command("diff",simple,changed)
        record("migration-new-table-ordinal-shift-blocked",diff.returncode==0 and json.loads(diff.stdout)["status"]=="blocked")
finally:
    for db in reversed(created_dbs):
        record("migration-disposable-db-dropped-"+db,pg("postgres","DROP DATABASE "+db).returncode==0)
    for role in reversed(created_roles):
        record("migration-disposable-tenant-role-dropped",pg("postgres","DROP ROLE "+role).returncode==0)
summary=dict(total=len(results),passed=sum(x["passed"] for x in results),results=results)
a.report.parent.mkdir(parents=True,exist_ok=True)
a.report.write_text(json.dumps(summary,indent=2))
print(summary["passed"],"/",summary["total"])
