#!/usr/bin/env python3
"""Actual native Xeo DB assertion through optional trusted broker + isolated PG TLS."""
import argparse
import hashlib
import json
import os
import pathlib
import re
import secrets
import subprocess
import tempfile

p = argparse.ArgumentParser()
p.add_argument("--compiler", type=pathlib.Path, required=True)
p.add_argument("--report", type=pathlib.Path, required=True)
a = p.parse_args()
root = pathlib.Path(__file__).resolve().parents[1]
default_cli = a.compiler.resolve()
results = []

def record(name, ok):
    results.append({"test": name, "passed": bool(ok)})
    print("PASS" if ok else "FAIL", name, flush=True)
    if not ok:
        raise RuntimeError(name)

def run(args, env=None, timeout=90):
    return subprocess.run([str(x) for x in args], cwd=root, env=env,
                          capture_output=True, timeout=timeout)

if os.environ.get("XEO_TEST_PG_TLS_DISPOSABLE") != "1":
    raise SystemExit("explicit isolated local TLS fixture required")
psql = pathlib.Path(os.environ["XEO_TEST_PSQL"]).resolve(strict=True)
ca = pathlib.Path(os.environ["XEO_TEST_PG_TLS_CA"]).resolve(strict=True)
wrong_ca = pathlib.Path(os.environ["XEO_TEST_PG_TLS_WRONG_CA"]).resolve(strict=True)
password = pathlib.Path(os.environ["XEO_TEST_PG_TLS_PASSWORD_FILE"]).resolve(strict=True)
passfile = pathlib.Path(os.environ["XEO_TEST_PG_TLS_ADMIN_PGPASS"]).resolve(strict=True)
clean = {k: v for k, v in os.environ.items() if not k.startswith("PG")}
admin = dict(clean, PGPASSFILE=str(passfile), PGSSLMODE="verify-full",
             PGSSLROOTCERT=str(ca), PGCHANNELBINDING="require",
             PGREQUIREAUTH="scram-sha-256")

def pg(db, sql):
    return run([psql, "-X", "-w", "-h", "localhost", "-p", "55433",
                "-U", "xeo_test_admin", "-d", db, "-v", "ON_ERROR_STOP=1", "-At", "-c", sql],
               env=admin, timeout=20)

probe = pg("postgres", "SELECT current_user,host(inet_server_addr()),current_setting('server_version_num'),ssl,version FROM pg_stat_ssl WHERE pid=pg_backend_pid()")
record("isolated-TLS17-fixture", probe.returncode == 0 and re.fullmatch(rb"xeo_test_admin\|127\.0\.0\.1\|17[0-9]{4}\|t\|TLSv1\.[23]\n", probe.stdout) is not None)
role = pg("postgres", "SELECT NOT (rolsuper OR rolcreatedb OR rolcreaterole OR rolreplication OR rolbypassrls) FROM pg_roles WHERE rolname='xeo_test_reader'")
record("reader-role-restricted", role.returncode == 0 and role.stdout.strip() == b"t")
db = "xeo_native_test_" + secrets.token_hex(6)
assert re.fullmatch(r"xeo_native_test_[0-9a-f]{12}", db)
record("disposable-db-created", pg("postgres", "CREATE DATABASE " + db).returncode == 0)
try:
    seed = """CREATE TABLE public.native_rows(id int PRIMARY KEY,rating smallint NOT NULL);
    INSERT INTO public.native_rows VALUES (7,42),(8,256);
    CREATE TABLE public.native_signed(id bigint PRIMARY KEY,rating smallint NOT NULL);
    INSERT INTO public.native_signed VALUES (-9223372036854775808,-128);
    CREATE TABLE public.native_unsigned(id numeric PRIMARY KEY,rating numeric NOT NULL);
    INSERT INTO public.native_unsigned VALUES (18446744073709551615,18446744073709551615);
    CREATE TABLE public.native_drift(id int NOT NULL,rating smallint NOT NULL);
    INSERT INTO public.native_drift VALUES(7,42),(7,42);
    REVOKE CREATE ON SCHEMA public FROM PUBLIC;
    GRANT USAGE ON SCHEMA public TO xeo_test_reader;
    GRANT SELECT ON public.native_rows,public.native_signed,public.native_unsigned,public.native_drift TO xeo_test_reader;"""
    record("real-data-and-reader-grants", pg(db, seed).returncode == 0)
    with tempfile.TemporaryDirectory(prefix="xeo-native-db-") as tmp:
        stage = pathlib.Path(tmp)
        target = stage / "cargo"
        build = run(["cargo","build","--offline","--locked","-p","xeo-cli","--features","libpq","--target-dir",target],env=clean)
        record("optional-broker-build", build.returncode == 0)
        optional = run(["cargo","test","--offline","--locked","-p","xeo-cli","--features","libpq","--target-dir",target],env=clean)
        record("optional-broker-unit-and-cli-tests", optional.returncode==0 and b"test result: ok." in optional.stdout)
        broker = target / "debug/xeo"
        default_link = run(["readelf","-d",default_cli],env=clean)
        record("default-cli-does-not-link-libpq", default_link.returncode == 0 and b"libpq" not in default_link.stdout)
        app = stage / "app"
        app.mkdir()
        src = app / "main.xeo"
        manifest = app / "xeo.toml"
        source = """import std.db
type RowId=distinct Int32
@table("native_rows") model Row{@primary id:RowId rating:UInt8}
query find(id:RowId){SELECT rating FROM Row WHERE id=:id}
fn main(){db.expectOne(find,RowId(7),UInt8(42))}
"""
        def policy(cert=ca, query="find", **options):
            content = f'''[security]
default="deny"
[database.primary]
port=55433
database="{db}"
role="xeo_test_reader"
ca_sha256="{hashlib.sha256(cert.read_bytes()).hexdigest()}"
query="{query}"
'''
            if "append" in options:
                content += options["append"]
            return content
        def execute(text=source, pol=None, cert=ca, secret=password, binary=broker):
            src.write_text(text)
            manifest.write_text(policy() if pol is None else pol)
            return run([binary,"db","run",src,"--ca",cert,"--secret-file",secret],env=clean,timeout=40)
        def success(name, **kwargs):
            v = execute(**kwargs)
            record(name, v.returncode == 0 and re.fullmatch(rb"Native DB assertion passed \(plan SHA-256 [a-f0-9]{64}; one committed read-only transaction\)\.\n",v.stdout) is not None)
            return v.stdout
        def failure(name, status=None, **kwargs):
            v = execute(**kwargs)
            record(name, (v.returncode == status if status is not None else v.returncode != 0)
                   and b"Native DB assertion passed" not in v.stdout)
        example = (root / "examples/postgresql_native/assertion.xeo").read_text()
        one = success("actual-native-assertion-match", text=example)
        two = success("deterministic-plan-digest")
        record("same-plan-digest",one==two)
        failure("native-result-value-mismatch",82,text=source.replace("UInt8(42)","UInt8(41)"))
        failure("native-empty-row",79,text=source.replace("RowId(7)","RowId(9)"))
        failure("native-result-width-drift",80,text=source.replace("RowId(7)","RowId(8)"))
        failure("native-cardinality-drift",80,text=source.replace('"native_rows"','"native_drift"'))
        failure("actual-query-failure",80,text=source.replace('"native_rows"','"missing_table"'))
        signed=source.replace("Int32","Int64").replace('"native_rows"','"native_signed"').replace("UInt8","Int8").replace("RowId(7)","RowId(-9223372036854775808)").replace("Int8(42)","Int8(-128)")
        success("native-signed-minimum-and-sign-extension",text=signed)
        unsigned=source.replace("Int32","UInt64").replace('"native_rows"','"native_unsigned"').replace("UInt8","UInt64").replace("RowId(7)","RowId(18446744073709551615)").replace("UInt64(42)","UInt64(18446744073709551615)")
        success("native-uint64-maximum",text=unsigned)
        failure("certificate-digest-mismatch",cert=wrong_ca)
        failure("untrusted-CA-with-matching-approved-digest",80,pol=policy(wrong_ca),cert=wrong_ca)
        bad = stage / "bad-password"
        bad.write_text("not the disposable fixture password\n")
        bad.chmod(0o600)
        failure("incorrect-password",80,secret=bad)
        bad.chmod(0o644)
        failure("insecure-password-file-mode",secret=bad)
        failure("unauthorized-query",pol=policy(query="other"))
        failure("mixed-network-capability",pol=policy(append='[network.inbound]\ntcp=[8080]\n'))
        failure("wrong-nominal-parameter",text=source.replace("RowId(7)","Int32(7)"))
        failure("out-of-range-expected",text=source.replace("UInt8(42)","UInt8(256)"))
        failure("wrong-exact-expected-type",text=source.replace("UInt8(42)","Int8(42)"))
        failure("nonliteral-parameter",text=source.replace("RowId(7)","RowId(3+4)"))
        failure("arbitrary-sql-string-not-a-query",text=source.replace("expectOne(find", 'expectOne("SELECT rating FROM native_rows"'))
        failure("many-query-not-allowed",text=source.replace("WHERE id=:id", "WHERE rating=:id").replace("query find(id:RowId)", "query find(id:UInt8)").replace("RowId(7)","UInt8(42)"))
        failure("default-CLI-feature-disabled",binary=default_cli)
        src.write_text(source)
        manifest.write_text(policy())
        for command in [["check"], ["build"], ["run"], ["verify"], ["db","generate"]]:
            v=run([broker,*command,src],env=clean,timeout=20)
            record("ordinary-mode-rejects-DB-app-"+"-".join(command),v.returncode!=0 and b"Native DB assertion passed" not in v.stdout)
        v=run([target/"debug/xeoc",src],env=clean,timeout=20)
        record("xeoc-rejects-DB-app",v.returncode!=0)
        # No persistent child executable, source/manifest replacement, password copy, or report.
        record("staging-cleaned", sorted(p.name for p in app.iterdir())==["main.xeo","xeo.toml"])
    intact = pg(db, "SELECT (SELECT count(*) FROM public.native_rows),(SELECT count(*) FROM public.native_drift),(SELECT count(*) FROM pg_stat_activity WHERE datname=current_database() AND usename='xeo_test_reader')")
    record("unchanged-data-and-no-reader-connection",intact.returncode==0 and intact.stdout.strip()==b"2|2|0")
finally:
    record("disposable-db-dropped",pg("postgres","DROP DATABASE "+db).returncode==0)
summary=dict(total=len(results),passed=sum(x["passed"] for x in results),results=results)
a.report.parent.mkdir(parents=True,exist_ok=True)
a.report.write_text(json.dumps(summary,indent=2))
print(summary["passed"],"/",summary["total"])
