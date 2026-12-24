#!/usr/bin/env python3
"""Exercise trusted host libpq integration against an explicitly disposable TLS fixture."""
import argparse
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
cli = a.compiler.resolve()
results = []

def record(label, ok, detail=None):
    results.append(dict(test=label, passed=bool(ok), detail=detail))
    print("PASS" if ok else "FAIL", label, flush=True)
    if not ok:
        raise RuntimeError(label)

def run(args, env=None, timeout=120):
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

def pg(db, sql=None, file=None, env=admin):
    args = [psql, "-X", "-w", "-h", "localhost", "-p", "55433",
            "-U", "xeo_test_admin", "-d", db, "-v", "ON_ERROR_STOP=1", "-At"]
    args += ["-f", file] if file is not None else ["-c", sql]
    return run(args, env=env, timeout=20)

probe = pg("postgres", "SELECT current_user,host(inet_server_addr()),current_setting('server_version_num'),ssl,version FROM pg_stat_ssl WHERE pid=pg_backend_pid()")
record("actual-local-postgresql-tls-fixture",
       probe.returncode == 0 and re.fullmatch(rb"xeo_test_admin\|127\.0\.0\.1\|17[0-9]{4}\|t\|TLSv1\.[23]\n", probe.stdout) is not None,
       probe.stdout.decode().strip())
plain = pg("postgres", "SELECT 1", env=dict(admin, PGSSLMODE="disable", PGCHANNELBINDING="disable"))
record("fixture-refuses-plaintext", plain.returncode != 0)
role = pg("postgres", "SELECT NOT (rolsuper OR rolcreatedb OR rolcreaterole OR rolreplication OR rolbypassrls) FROM pg_roles WHERE rolname='xeo_test_reader'")
record("restricted-reader-role", role.returncode == 0 and role.stdout.strip() == b"t")
db = "xeo_tls_test_" + secrets.token_hex(6)
assert re.fullmatch(r"xeo_tls_test_[0-9a-f]{12}", db)
record("fixture-database-created", pg("postgres", "CREATE DATABASE " + db).returncode == 0)
try:
    record("tls-ordinary-application-public-TEMP-revoked",pg(db,f"REVOKE TEMP ON DATABASE {db} FROM PUBLIC").returncode==0)
    with tempfile.TemporaryDirectory(prefix="xeo-tls-") as tmp:
        source = pathlib.Path(tmp) / "billing.xeo"
        source.write_bytes((root / "examples/postgresql_queries/billing.xeo").read_bytes())
        compiled = run([cli, "db", "generate", source])
        record("offline-compiler-generates-exact-test-model", compiled.returncode == 0)
        record("actual-generated-ddl-applies", pg(db, file=source.parent / "build/billing.schema.sql").returncode == 0)
        seed = """INSERT INTO public.customers(id,email,active,note)
          VALUES ('11111111-1111-1111-1111-111111111111', $$x'; DROP TABLE customers; --$$,true,NULL);
          INSERT INTO public.invoices(id,customer_id,amount_cents,installments)
          VALUES ('22222222-2222-2222-2222-222222222222','11111111-1111-1111-1111-111111111111',18446744073709551615,255);
          CREATE TABLE public.drift_rows(id integer NOT NULL,n smallint NOT NULL);
          INSERT INTO public.drift_rows VALUES(1,256),(1,256);
          REVOKE CREATE ON SCHEMA public FROM PUBLIC;
          GRANT USAGE ON SCHEMA public TO xeo_test_reader;
          GRANT SELECT ON public.customers,public.invoices,public.drift_rows TO xeo_test_reader;"""
        record("fixture-data-and-read-grants", pg(db, seed).returncode == 0)
    unit = run(["cargo", "test", "-p", "xeo-postgres", "--offline", "--locked", "--features", "libpq", "--lib"], env=clean)
    record("opt-in-runtime-unit-tests", unit.returncode == 0, unit.stdout.decode()[-2000:])
    live_env = dict(clean, XEO_PG_TEST_DB=db, XEO_PG_TEST_PASSWORD_FILE=str(password),
                    XEO_PG_TEST_CA=str(ca), XEO_PG_TEST_WRONG_CA=str(wrong_ca))
    live = run(["cargo", "test", "-p", "xeo-postgres", "--offline", "--locked", "--features", "libpq", "--test", "live", "--", "verified_tls_bound_read_and_fail_closed", "--ignored", "--exact", "--test-threads=1"], env=live_env)
    record("real-runtime-verified-tls-and-typed-bound-reads", live.returncode == 0 and b"1 passed; 0 failed" in live.stdout, live.stdout.decode()[-1000:])
    # This role belongs only to the isolated fixture. Always restore its original
    # CREATEDB flag even if the runtime test fails.
    try:
        record("fixture-role-elevation-for-negative-test", pg("postgres", "ALTER ROLE xeo_test_reader CREATEDB").returncode == 0)
        elevated = run(["cargo", "test", "-p", "xeo-postgres", "--offline", "--locked", "--features", "libpq", "--test", "live", "--", "elevated_role_is_rejected_inside_transaction", "--ignored", "--exact", "--test-threads=1"], env=live_env)
        record("real-runtime-rejects-elevated-role", elevated.returncode == 0 and b"1 passed; 0 failed" in elevated.stdout, elevated.stdout.decode()[-1000:])
    finally:
        record("fixture-reader-privileges-restored", pg("postgres", "ALTER ROLE xeo_test_reader NOCREATEDB").returncode == 0)
    intact = pg(db, "SELECT (SELECT count(*) FROM public.customers),(SELECT count(*) FROM public.invoices),(SELECT count(*) FROM pg_stat_activity WHERE datname=current_database() AND usename='xeo_test_reader')")
    record("tables-intact-and-reader-connections-disposed", intact.returncode == 0 and intact.stdout.strip() == b"1|1|0")
finally:
    record("disposable-database-dropped", pg("postgres", "DROP DATABASE " + db).returncode == 0)
summary = dict(total=len(results), passed=sum(x["passed"] for x in results), results=results)
a.report.parent.mkdir(parents=True, exist_ok=True)
a.report.write_text(json.dumps(summary, indent=2))
print(summary["passed"], "/", summary["total"])
