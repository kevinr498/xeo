#!/usr/bin/env python3
"""Independent actual PostgreSQL acceptance for native typed nullable record read plans."""
import argparse,hashlib,json,os,pathlib,re,secrets,select,subprocess,tempfile,time,uuid
ap=argparse.ArgumentParser();ap.add_argument("--compiler",type=pathlib.Path,required=True);ap.add_argument("--report",type=pathlib.Path,required=True);a=ap.parse_args()
root=pathlib.Path(__file__).resolve().parents[1];cli=a.compiler.resolve();results=[]
def record(label,cond):
    results.append({"test":label,"passed":bool(cond)});print("PASS" if cond else "FAIL",label,flush=True)
    if not cond:raise RuntimeError(label)
if os.environ.get("XEO_TEST_PG_TLS_DISPOSABLE")!="1":raise SystemExit("explicit local disposable PG17 TLS fixture required")
psql=pathlib.Path(os.environ["XEO_TEST_PSQL"]).resolve(strict=True);ca=pathlib.Path(os.environ["XEO_TEST_PG_TLS_CA"]).resolve(strict=True);wrong=pathlib.Path(os.environ["XEO_TEST_PG_TLS_WRONG_CA"]).resolve(strict=True);pf=pathlib.Path(os.environ["XEO_TEST_PG_TLS_ADMIN_PGPASS"]).resolve(strict=True)
port=int(os.environ.get("XEO_TEST_PG_MIGRATION_PORT","55433"));assert port in (55433,55434)
clean={k:v for k,v in os.environ.items() if not k.startswith("PG")}
admin=dict(clean,PGPASSFILE=str(pf),PGSSLMODE="verify-full",PGSSLROOTCERT=str(ca),PGCHANNELBINDING="require",PGREQUIREAUTH="scram-sha-256")
def run(args,env=clean,stdin=None,timeout=90):
    return subprocess.run([str(x) for x in args],cwd=root,env=env,input=stdin,capture_output=True,timeout=timeout)
def pg(db,sql=None,file=None,stdin=None):
    args=[psql,"-X","-w","-h","localhost","-p",str(port),"-U","xeo_test_admin","-d",db,"-v","ON_ERROR_STOP=1","-Atq"]
    return run(args+(["-f",file] if file else ["-c",sql] if sql else []),admin,stdin,timeout=20)
def ok(db,sql):
    q=pg(db,sql)
    if q.returncode:raise RuntimeError("fixture query failed:"+q.stderr.decode(errors="replace")[-300:])
    return q.stdout
def uid(x):return str(uuid.UUID(bytes=bytes([x])*16))
db="xeo_nullable_record_read_"+secrets.token_hex(6);role="xeo_nullable_record_reader_"+secrets.token_hex(6);made_db=made_role=False
try:
    record("actual-PG17-verified-TLS",re.fullmatch(rb"xeo_test_admin\|127\.0\.0\.1\|17[0-9]{4}\|t\n",ok("postgres","SELECT current_user,host(inet_server_addr()),current_setting('server_version_num'),ssl FROM pg_stat_ssl WHERE pid=pg_backend_pid()")) is not None)
    with tempfile.TemporaryDirectory(prefix="xeo-native-nullable-record-read-") as tmp:
        stage=pathlib.Path(tmp);schema=stage/"billing.xeo";tracked=(root/"examples/postgresql_native_input_nullable_record_read/billing.xeo").read_text();schema.write_text(re.split(r"(?m)^struct\s+RateDetails\s*\{",tracked,maxsplit=1)[0])
        record("compiler-sealed-schema",run([cli,"db","generate",schema]).returncode==0)
        made_db=pg("postgres","CREATE DATABASE "+db).returncode==0;record("new-disposable-DB",made_db)
        record("actual-compiler-DDL",pg(db,file=stage/"build/billing.schema.sql").returncode==0)
        pw=secrets.token_hex(32);secret=stage/"secret";fd=os.open(secret,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600)
        with os.fdopen(fd,"w") as f:f.write(pw+"\n")
        q=pg("postgres",stdin=f"CREATE ROLE {role} LOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD '{pw}';\n".encode());made_role=q.returncode==0;record("dedicated-read-role",made_role)
        mx=2**64-1
        ok(db,f"REVOKE TEMP ON DATABASE {db} FROM PUBLIC; REVOKE CREATE ON SCHEMA public FROM PUBLIC; GRANT CONNECT ON DATABASE {db} TO {role}; GRANT USAGE ON SCHEMA public TO {role}; GRANT SELECT ON public.invoices,public.rates TO {role}; INSERT INTO public.invoices(id,rate) VALUES ('{uid(1)}',7),('{uid(2)}',9),('{uid(3)}',50),('{uid(4)}',{mx}),('{uid(5)}',11),('{uid(6)}',13),('{uid(7)}',15),('{uid(8)}',17),('{uid(9)}',19),('{uid(10)}',21),('{uid(11)}',23); INSERT INTO public.rates(id,cents,fee) VALUES (8,42,3),(10,3,4),(12,{mx},1),(14,{mx-5},5),(16,0,0),(18,7,65535),(20,42,NULL),(22,{mx-16},NULL),(24,42,0)")
        target=stage/"cargo";b=run(["cargo","build","--release","--offline","--locked","-p","xeo-cli","--features","libpq","--target-dir",target],timeout=180)
        if b.returncode:print(b.stderr.decode(errors="replace")[-1000:])
        record("optional-native-broker-built",b.returncode==0)
        binary=target/"release/xeo";app=stage/"app";app.mkdir();src=app/"main.xeo";manifest=app/"xeo.toml";inputs=stage/"inputs"
        steps=["read:invoice_rate","nullable_record:rate_details"];signature=["invoice:InvoiceId"]
        def policy(order=steps,cert=ca,sig=signature,extra=""):
            return f'[security]\ndefault="deny"\n[database.input_nullable_record_read_plan]\nport={port}\ndatabase="{db}"\nrole="{role}"\nca_sha256="{hashlib.sha256(cert.read_bytes()).hexdigest()}"\nsteps={json.dumps(order)}\ninputs={json.dumps(sig)}\n'+extra
        def frame(value):
            v=value.encode();inputs.write_bytes(b"xeo-db-inputs-v1\ninvoice\t"+str(len(v)).encode()+b"\n"+v+b"\n");inputs.chmod(0o600)
        def prepare(text=tracked,pol=None,cert=ca,exe=binary,sec=secret):
            src.write_text(text);manifest.write_text(policy() if pol is None else pol);return [str(x) for x in (exe,"db","run",src,"--ca",cert,"--secret-file",sec,"--inputs",inputs)]
        def invoke(label,status=None,good=False,result=None,**kw):
            r=run(prepare(**kw),timeout=65)
            if (status is not None and r.returncode!=status) or (good and r.returncode!=0) or (not good and r.returncode==0):print("unexpected status",r.returncode,r.stderr.decode(errors="replace")[-700:])
            record(label,r.returncode==status if status is not None else (r.returncode==0 if good else r.returncode!=0))
            if good:
                record(label+"-typed-confirmed-result",re.fullmatch(rb"Native nullable record read-only DB transaction confirmed committed \(plan SHA-256 [0-9a-f]{64}; reads 2; repeatable read snapshot; affected rows 0\)\.\nRead result UInt64: "+str(result).encode()+rb"\n",r.stdout) is not None)
            else:record(label+"-no-disclosed-result",b"Read result" not in r.stdout+r.stderr)
            return r
        def data():return ok(db,"SELECT id,rate FROM public.invoices ORDER BY id"),ok(db,"SELECT id,cents,fee FROM public.rates ORDER BY id")
        expected=data()
        def unchanged():return data()==expected and ok(db,f"SELECT count(*) FROM pg_stat_activity WHERE usename='{role}'").strip()==b"0"
        frame(uid(1));r=invoke("actual-dependent-read-native-arithmetic",good=True,result=45)
        record("bound-external-value-not-in-logs",uid(1).encode() not in r.stdout+r.stderr)
        record("no-write-or-leaked-session",unchanged())
        frame(uid(2));invoke("distinct-input-same-source",good=True,result=7)
        frame(uid(6));invoke("upper-width-valid",good=True,result=mx)
        frame(uid(3));invoke("required-record-missing",status=92)
        frame(uid(7));invoke("present-zero-record-fields",good=True,result=0)
        frame(uid(8));invoke("narrow-field-max-and-native-widen",good=True,result=65542)
        frame(uid(9));invoke("actual-SQL-NULL-native-None-branch",good=True,result=59)
        frame(uid(11));invoke("actual-present-zero-fee-not-null",good=True,result=42)
        frame(uid(10));invoke("actual-None-branch-native-overflow",status=70)
        frame(uid(99));invoke("required-first-row-missing",status=92)
        frame(uid(4));invoke("native-first-calculation-overflow",status=70)
        frame(uid(5));invoke("actual-record-handler-overflow",status=70)
        record("failure-paths-no-writes-or-sessions",unchanged())
        frame("'; DROP TABLE invoices; --");invoke("noncanonical-UUID-injection-rejected",sec=stage/"no-secret")
        frame(uid(1));inputs.chmod(0o644);invoke("unprotected-input-file-refused",sec=stage/"no-secret");inputs.chmod(0o600)
        inputs.write_bytes(inputs.read_bytes()+b"extra\n");invoke("trailing-input-data-refused",sec=stage/"no-secret")
        frame(uid(1))
        invoke("wrong-manifest-step-order",pol=policy(order=list(reversed(steps))),sec=stage/"no-secret")
        invoke("manifest-scalar-instead-record-denied",pol=policy(order=["read:invoice_rate","read:rate_details"]),sec=stage/"no-secret")
        invoke("old-profile-denied",pol=policy().replace("input_nullable_record_read_plan","input_record_read_plan"),sec=stage/"no-secret")
        invoke("required-operation-swapped-in-source-denied",text=tracked.replace("db.readRecord","db.readRequired"),sec=stage/"no-secret")
        invoke("incorrect-record-raw-scalar-use-denied",text=tracked.replace("db.returnScalar(UInt64,total)","db.returnScalar(UInt64,row)"),sec=stage/"no-secret")
        bad=tracked.replace("SELECT cents,fee","SELECT fee,cents").replace("SELECT cents, fee","SELECT fee, cents")
        record("wrong-projection-order-source-changed",bad!=tracked)
        invoke("wrong-projection-field-order-denied",text=bad,sec=stage/"no-secret")
        bad=tracked.replace("fee:Optional<UInt16>","cost:Optional<UInt16>")
        record("wrong-struct-name-source-changed",bad!=tracked)
        invoke("wrong-struct-field-name-denied",text=bad,sec=stage/"no-secret")
        bad=tracked.replace("fee:Optional<UInt16>","fee:Optional<UInt8>")
        record("wrong-struct-width-source-changed",bad!=tracked)
        invoke("wrong-struct-field-width-denied",text=bad,sec=stage/"no-secret")
        bad=tracked.replace("type InvoiceId = distinct UUID","type InvoiceId = distinct UUID\ntype Fee = distinct UInt16").replace("fee:Optional<UInt16>","fee:Optional<Fee>")
        record("wrong-struct-nominal-source-changed",bad!=tracked)
        invoke("wrong-struct-nominal-type-denied",text=bad,sec=stage/"no-secret")
        bad=tracked.replace("fee:Optional<UInt16>","fee:UInt16")
        record("wrong-field-nullability-source-changed",bad!=tracked)
        invoke("nullable-field-unchecked-cast-denied",text=bad,sec=stage/"no-secret")
        bad=tracked.replace(" None=>{return row.cents+17}","")
        record("nonexhaustive-nullable-handler-source-changed",bad!=tracked)
        invoke("nonexhaustive-nullable-handler-refused",text=bad,sec=stage/"no-secret")
        bad=tracked.replace("match row.fee {Some(fee)=>{return row.cents+UInt64(fee)} None=>{return row.cents+17}}","return row.cents")
        record("ignored-nullable-field-source-changed",bad!=tracked)
        invoke("nullable-handler-cannot-ignore-field",text=bad,sec=stage/"no-secret")
        invoke("wrong-manifest-input-type",pol=policy(sig=["invoice:UInt64"]),sec=stage/"no-secret")
        invoke("native-input-direct-import-denied",pol=policy(extra='native_input="invoice:InvoiceId"\n'),sec=stage/"no-secret")
        invoke("wrong-trusted-CA",cert=wrong,pol=policy(cert=wrong))
        for grant,revoke,label in [
            (f"GRANT INSERT ON public.rates TO {role}",f"REVOKE INSERT ON public.rates FROM {role}","effective-table-insert-right-refused"),
            (f"GRANT INSERT(cents) ON public.rates TO {role}",f"REVOKE INSERT(cents) ON public.rates FROM {role}","effective-column-insert-right-refused"),
            (f"GRANT UPDATE(cents) ON public.rates TO {role}",f"REVOKE UPDATE(cents) ON public.rates FROM {role}","effective-column-update-right-refused"),
            (f"GRANT DELETE ON public.rates TO {role}",f"REVOKE DELETE ON public.rates FROM {role}","effective-delete-right-refused"),
            (f"GRANT CREATE ON SCHEMA public TO {role}",f"REVOKE CREATE ON SCHEMA public FROM {role}","effective-DDL-right-refused"),
            (f"REVOKE SELECT ON public.rates FROM {role}",f"GRANT SELECT ON public.rates TO {role}","missing-target-read-right-refused")]:
            ok(db,grant)
            try:invoke(label)
            finally:ok(db,revoke)
        record("all-denials-no-modifications-or-sessions",unchanged())
        invoke("recovered-fresh-read-after-denials",good=True,result=45)
        record("final-no-write-or-leaked-session",unchanged())
        # SQL NULL is not a missing row; weakened schema is refused prior to reads.
        ok(db,"ALTER TABLE public.rates ALTER COLUMN cents DROP NOT NULL; UPDATE public.rates SET cents=NULL WHERE id=8")
        try:invoke("actual-null-nonnullable-cents-refused")
        finally:ok(db,"UPDATE public.rates SET cents=42 WHERE id=8; ALTER TABLE public.rates ALTER COLUMN cents SET NOT NULL")
        record("null-negative-fixture-restored",unchanged())
        invoke("fresh-read-after-null-shape-restored",good=True,result=45)
        key=ok(db,"SELECT conname FROM pg_constraint WHERE conrelid='public.rates'::regclass AND contype='p'").decode().strip()
        record("actual-primary-key-name-safe",re.fullmatch(r"[a-zA-Z_][a-zA-Z0-9_]*",key) is not None)
        ok(db,f'ALTER TABLE public.rates DROP CONSTRAINT "{key}"; INSERT INTO public.rates(id,cents,fee) VALUES (8,99,3)')
        try:invoke("actual-duplicate-record-shape-refused")
        finally:ok(db,f'DELETE FROM public.rates WHERE id=8 AND cents=99; ALTER TABLE public.rates ADD CONSTRAINT "{key}" PRIMARY KEY(id)')
        record("duplicate-negative-fixture-restored",unchanged())
        invoke("fresh-read-after-primary-key-restored",good=True,result=45)
        ok(db,"ALTER TABLE public.rates ADD COLUMN unexpected text")
        try:invoke("live-catalog-shape-drift-refused")
        finally:ok(db,"ALTER TABLE public.rates DROP COLUMN unexpected")
        invoke("dropped-column-catalog-residue-still-refused")
        record("drift-denials-no-data-modifications-or-sessions",unchanged())
        # Independently exercise actual PostgreSQL decoding of a full six-word
        # record, with two nullable columns and all four presence combinations.
        variant=tracked.replace("fee: Optional<UInt16>","fee: Optional<UInt16>\n    extra: UInt8\n    tax: Optional<UInt8>").replace("fee:Optional<UInt16>","fee:Optional<UInt16>\n    extra:UInt8\n    tax:Optional<UInt8>").replace("SELECT cents,fee FROM Rate","SELECT cents,fee,extra,tax FROM Rate")
        variant=re.sub(r"(?m)^fn sum\(row:RateDetails\)->UInt64 .*?$","fn sum(row:RateDetails)->UInt64 {match row.fee {Some(fee)=>{match row.tax {Some(tax)=>{return row.cents+UInt64(row.extra)+UInt64(fee)+UInt64(tax)} None=>{return row.cents+UInt64(row.extra)+UInt64(fee)+17}}} None=>{match row.tax {Some(tax)=>{return row.cents+UInt64(row.extra)+17+UInt64(tax)} None=>{return row.cents+UInt64(row.extra)+34}}}}}",variant)
        record("two-nullable-variant-source-built",variant!=tracked and "SELECT cents,fee,extra,tax" in variant)
        schema.write_text(re.split(r"(?m)^struct\s+RateDetails\s*\{",variant,maxsplit=1)[0])
        record("compiler-generates-four-field-two-nullable-DDL",run([cli,"db","generate",schema]).returncode==0)
        ok(db,"DROP TABLE public.rates,public.invoices")
        record("actual-two-nullable-generated-DDL",pg(db,file=stage/"build/billing.schema.sql").returncode==0)
        ok(db,f"GRANT SELECT ON public.invoices,public.rates TO {role}; INSERT INTO public.invoices(id,rate) VALUES ('{uid(31)}',40),('{uid(32)}',41),('{uid(33)}',42),('{uid(34)}',43),('{uid(35)}',44),('{uid(36)}',45); INSERT INTO public.rates(id,cents,fee,extra,tax) VALUES (41,42,3,1,4),(42,42,3,1,NULL),(43,42,NULL,1,4),(44,42,NULL,1,NULL),(45,42,0,1,0),(46,42,65535,1,255)")
        before=ok(db,"SELECT id,cents,fee,extra,tax FROM public.rates ORDER BY id")
        for key,result,label in [(31,50,"some-some"),(32,63,"some-none"),(33,64,"none-some"),(34,77,"none-none"),(35,43,"some-zero-some-zero"),(36,65833,"two-narrow-maxima")]:
            frame(uid(key));invoke("actual-six-word-"+label,good=True,result=result,text=variant)
        record("six-word-data-and-session-intact",ok(db,"SELECT id,cents,fee,extra,tax FROM public.rates ORDER BY id")==before and ok(db,f"SELECT count(*) FROM pg_stat_activity WHERE usename='{role}'").strip()==b"0")
finally:
    if made_db:record("disposable-DB-dropped",pg("postgres","DROP DATABASE "+db+" WITH (FORCE)").returncode==0)
    if made_role:record("disposable-role-dropped",pg("postgres","DROP ROLE "+role).returncode==0)
    a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps({"total":len(results),"passed":sum(x["passed"] for x in results),"results":results},indent=2)+"\n")
print(f"{len(results)}/{len(results)} typed nullable record read-only checks passed")
