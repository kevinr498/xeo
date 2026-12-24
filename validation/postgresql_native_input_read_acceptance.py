#!/usr/bin/env python3
"""Independent actual PostgreSQL acceptance for native typed input read plans."""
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
db="xeo_input_read_"+secrets.token_hex(6);role="xeo_input_reader_"+secrets.token_hex(6);made_db=made_role=False
try:
    record("actual-PG17-verified-TLS",re.fullmatch(rb"xeo_test_admin\|127\.0\.0\.1\|17[0-9]{4}\|t\n",ok("postgres","SELECT current_user,host(inet_server_addr()),current_setting('server_version_num'),ssl FROM pg_stat_ssl WHERE pid=pg_backend_pid()")) is not None)
    with tempfile.TemporaryDirectory(prefix="xeo-native-input-read-") as tmp:
        stage=pathlib.Path(tmp);schema=stage/"billing.xeo";tracked=(root/"examples/postgresql_native_input_read/billing.xeo").read_text();schema.write_text(re.split(r"(?m)^input\s+invoice\s*:",tracked,maxsplit=1)[0])
        record("compiler-sealed-schema",run([cli,"db","generate",schema]).returncode==0)
        made_db=pg("postgres","CREATE DATABASE "+db).returncode==0;record("new-disposable-DB",made_db)
        record("actual-compiler-DDL",pg(db,file=stage/"build/billing.schema.sql").returncode==0)
        pw=secrets.token_hex(32);secret=stage/"secret";fd=os.open(secret,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600)
        with os.fdopen(fd,"w") as f:f.write(pw+"\n")
        q=pg("postgres",stdin=f"CREATE ROLE {role} LOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD '{pw}';\n".encode());made_role=q.returncode==0;record("dedicated-read-role",made_role)
        mx=2**64-1
        ok(db,f"REVOKE TEMP ON DATABASE {db} FROM PUBLIC; REVOKE CREATE ON SCHEMA public FROM PUBLIC; GRANT CONNECT ON DATABASE {db} TO {role}; GRANT USAGE ON SCHEMA public TO {role}; GRANT SELECT ON public.invoices,public.rates TO {role}; INSERT INTO public.invoices(id,rate) VALUES ('{uid(1)}',7),('{uid(2)}',9),('{uid(3)}',50),('{uid(4)}',{mx}),('{uid(5)}',11),('{uid(6)}',13); INSERT INTO public.rates(id,cents) VALUES (8,42),(10,3),(12,{mx}),(14,{mx//2})")
        target=stage/"cargo";b=run(["cargo","build","--release","--offline","--locked","-p","xeo-cli","--features","libpq","--target-dir",target],timeout=180)
        if b.returncode:print(b.stderr.decode(errors="replace")[-1000:])
        record("optional-native-broker-built",b.returncode==0)
        binary=target/"release/xeo";app=stage/"app";app.mkdir();src=app/"main.xeo";manifest=app/"xeo.toml";inputs=stage/"inputs"
        steps=["read:invoice_rate","read:rate_cents"];signature=["invoice:InvoiceId"]
        def policy(order=steps,cert=ca,sig=signature,extra=""):
            return f'[security]\ndefault="deny"\n[database.input_read_plan]\nport={port}\ndatabase="{db}"\nrole="{role}"\nca_sha256="{hashlib.sha256(cert.read_bytes()).hexdigest()}"\nsteps={json.dumps(order)}\ninputs={json.dumps(sig)}\n'+extra
        def frame(value):
            v=value.encode();inputs.write_bytes(b"xeo-db-inputs-v1\ninvoice\t"+str(len(v)).encode()+b"\n"+v+b"\n");inputs.chmod(0o600)
        def prepare(text=tracked,pol=None,cert=ca,exe=binary,sec=secret):
            src.write_text(text);manifest.write_text(policy() if pol is None else pol);return [str(x) for x in (exe,"db","run",src,"--ca",cert,"--secret-file",sec,"--inputs",inputs)]
        def invoke(label,status=None,good=False,result=None,**kw):
            r=run(prepare(**kw),timeout=65)
            if (status is not None and r.returncode!=status) or (good and r.returncode!=0) or (not good and r.returncode==0):print("unexpected status",r.returncode,r.stderr.decode(errors="replace")[-700:])
            record(label,r.returncode==status if status is not None else (r.returncode==0 if good else r.returncode!=0))
            if good:
                record(label+"-typed-confirmed-result",re.fullmatch(rb"Native read-only DB transaction confirmed committed \(plan SHA-256 [0-9a-f]{64}; reads 2; repeatable read snapshot; affected rows 0\)\.\nRead result UInt64: "+str(result).encode()+rb"\n",r.stdout) is not None)
            else:record(label+"-no-disclosed-result",b"Read result" not in r.stdout+r.stderr)
            return r
        def data():return ok(db,"SELECT id,rate FROM public.invoices ORDER BY id"),ok(db,"SELECT id,cents FROM public.rates ORDER BY id")
        expected=data()
        def unchanged():return data()==expected and ok(db,f"SELECT count(*) FROM pg_stat_activity WHERE usename='{role}'").strip()==b"0"
        frame(uid(1));r=invoke("actual-dependent-read-native-arithmetic",good=True,result=84)
        record("bound-external-value-not-in-logs",uid(1).encode() not in r.stdout+r.stderr)
        record("no-write-or-leaked-session",unchanged())
        frame(uid(2));invoke("distinct-input-same-source",good=True,result=6)
        frame(uid(6));invoke("upper-width-valid",good=True,result=mx-1)
        frame(uid(3));invoke("required-second-row-missing")
        frame(uid(99));invoke("required-first-row-missing")
        frame(uid(4));invoke("native-first-calculation-overflow")
        frame(uid(5));invoke("native-terminal-calculation-overflow")
        record("failure-paths-no-writes-or-sessions",unchanged())
        frame("'; DROP TABLE invoices; --");invoke("noncanonical-UUID-injection-rejected",sec=stage/"no-secret")
        frame(uid(1));inputs.chmod(0o644);invoke("unprotected-input-file-refused",sec=stage/"no-secret");inputs.chmod(0o600)
        inputs.write_bytes(inputs.read_bytes()+b"extra\n");invoke("trailing-input-data-refused",sec=stage/"no-secret")
        frame(uid(1))
        invoke("wrong-manifest-step-order",pol=policy(order=list(reversed(steps))),sec=stage/"no-secret")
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
        invoke("recovered-fresh-read-after-denials",good=True,result=84)
        record("final-no-write-or-leaked-session",unchanged())
        release=stage/"release-snapshot"
        snap_env=dict(clean,XEO_PG_TEST_DB=db,XEO_PG_TEST_CA=str(ca),XEO_PG_TEST_READER_PASSWORD_FILE=str(secret),XEO_PG_READ_PORT=str(port),XEO_PG_READ_ROLE=role,XEO_PG_READ_SNAPSHOT_RELEASE=str(release))
        # Compile the actual ignored runtime integration test before launching it.
        args=["cargo","test","--offline","--locked","-p","xeo-postgres","--features","libpq","--target-dir",target,"--test","read_plan_live"]
        b=run(args+["--no-run"],env=snap_env,timeout=180)
        if b.returncode:print(b.stderr.decode(errors="replace")[-1000:])
        record("actual-owned-read-runtime-test-built",b.returncode==0)
        child=subprocess.Popen([str(x) for x in args+["--","--ignored","--exact","--nocapture","read_plan_repeatable_snapshot_live"]],cwd=root,env=snap_env,stdout=subprocess.PIPE,stderr=subprocess.STDOUT)
        observed=bytearray()
        try:
            end=time.monotonic()+20
            while time.monotonic()<end and b"READ_SNAPSHOT_FIRST_OBSERVED" not in observed:
                if not select.select([child.stdout],[],[],.15)[0]:continue
                block=os.read(child.stdout.fileno(),4096)
                if not block:break
                observed.extend(block)
            if b"READ_SNAPSHOT_FIRST_OBSERVED" not in observed:print(observed.decode(errors="replace")[-1000:])
            record("first-actual-read-observed-before-external-change",b"READ_SNAPSHOT_FIRST_OBSERVED" in observed)
            ok(db,"UPDATE public.rates SET cents=43 WHERE id=8")
            record("independent-writer-committed-new-value",ok(db,"SELECT cents FROM public.rates WHERE id=8")==b"43\n")
            release.write_text("continue\n")
            rest,_=child.communicate(timeout=40);observed.extend(rest)
            if child.returncode:print(observed.decode(errors="replace")[-1000:])
            record("same-owned-snapshot-old-value-fresh-transaction-new-value",child.returncode==0 and b"1 passed" in observed and b"READ_SNAPSHOT_CONFIRMED_42_42_FRESH_43_43" in observed)
        finally:
            if child.poll() is None:child.kill();child.communicate()
            ok(db,"UPDATE public.rates SET cents=42 WHERE id=8")
        record("snapshot-test-restored-disposable-fixture",unchanged())
        ok(db,"ALTER TABLE public.rates ADD COLUMN unexpected text")
        try:invoke("live-catalog-shape-drift-refused")
        finally:ok(db,"ALTER TABLE public.rates DROP COLUMN unexpected")
        invoke("dropped-column-catalog-residue-still-refused")
        record("drift-denials-no-data-modifications-or-sessions",unchanged())
finally:
    if made_db:record("disposable-DB-dropped",pg("postgres","DROP DATABASE "+db+" WITH (FORCE)").returncode==0)
    if made_role:record("disposable-role-dropped",pg("postgres","DROP ROLE "+role).returncode==0)
    a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps({"total":len(results),"passed":sum(x["passed"] for x in results),"results":results},indent=2)+"\n")
print(f"{len(results)}/{len(results)} typed read-only checks passed")
