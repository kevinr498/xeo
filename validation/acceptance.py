#!/usr/bin/env python3
"""Black-box native compiler validation. No fixtures are accepted as passing after nonzero compiler return."""
import argparse
import hashlib
import json
import os
import pathlib
import subprocess
import tempfile
import time

p = argparse.ArgumentParser()
p.add_argument("--compiler", required=True, type=pathlib.Path)
p.add_argument("--report", type=pathlib.Path)
args = p.parse_args()
cli = args.compiler.resolve()
outcomes = []

def run(cmd, *, timeout=15):
    try:
        proc = subprocess.run([str(x) for x in cmd], capture_output=True, timeout=timeout)
        return dict(code=proc.returncode, out=proc.stdout.decode("utf-8", errors="replace"), err=proc.stderr.decode("utf-8", errors="replace"))
    except subprocess.TimeoutExpired:
        return dict(code=None, out="", err="timeout")

def note(name, passed, **details):
    outcomes.append(dict(test=name, passed=bool(passed), **details))
    print(("PASS" if passed else "FAIL"), name)

def build(parent, source):
    parent.mkdir(parents=True)
    src = parent / "test.xeo"
    exe = parent / "build" / "test"
    src.write_text(source, encoding="utf-8")
    b = run([cli, "build", src], timeout=30)
    return b, exe

positive = {
    "no-capability-empty": ('fn main() { }\n', ""),
    "hello": ('import std.io\nfn main() {\n io.println("Hello, Xeo!")\n}\n', "Hello, Xeo!\n"),
    "typed-call": ('import std.io\nfn add(a: Int, b: Int) -> Int { return a + b }\nfn main() { let x: Int = add(19,23)\n io.println(x) }\n', "42\n"),
    "branch-loop": ('import std.io\nfn main() { var x: Int = 0\n while x < 5 {\n x = x + 1\n }\n if x == 5 { io.println(x) } else { io.println(0) }\n}\n', "5\n"),
    "six-argument-abi": ('import std.io\nfn f(a: Int,b: Int,c: Int,d: Int,e: Int,f: Int) -> Int { return a + b * c - d + e + f }\nfn main() { io.println(f(1,2,3,4,5,6)) }\n', "14\n"),
    "nested-string-call": ('import std.io\nfn choose(flag: Bool,a: String,b: String) -> String { if flag { return a } else { return b } }\nfn main() { io.println(choose(false, "one", choose(true, "two", "three"))) }\n', "two\n"),
    "short-circuit": ('import std.io\nfn main() { io.println(false && (1 / 0 == 0))\n io.println(true || (1 / 0 == 0)) }\n', "false\ntrue\n"),
    "unicode": ('import std.io\nfn main() { io.println("Welcome • Xeo — 安全") }\n', "Welcome • Xeo — 安全\n"),
    "negative-number": ('import std.io\nfn main() { io.println(0 - 9223372036854775807 - 1) }\n', "-9223372036854775808\n"),
}
negative = {
    "wrong-type": 'import std.io\nfn f(x: Int) -> Int { return x }\nfn main() { io.println(f("wrong")) }',
    "unknown-name": 'import std.io\nfn main() { io.println(notDeclared) }',
    "immutable-write": 'fn main() { let n = 1\n n = 2 }',
    "invalid-main": 'fn main(x: Int) { }',
    "missing-return": 'fn f() -> Int { let v = 1 }\nfn main() { }',
    "unknown-import": 'import std.net\nfn main() { }',
    "undeclared-stdout": 'fn main() { io.println("not authorized") }',
    "unknown-web": 'fn main() { web.listen(9000) }',
    "unsafe-syntax": 'fn main() { unsafe { } }',
    "uninitialized": 'fn main() { var count: Int }',
    "dynamic-type": 'fn main() { let n: any = 1 }',
}
with tempfile.TemporaryDirectory(prefix="xeo-acceptance-") as d:
    root = pathlib.Path(d)
    for name, (source, expected) in positive.items():
        b, exe = build(root / name, source)
        if b["code"] != 0 or not exe.is_file():
            note(name, False, build=b, artifact=str(exe), exists=exe.is_file())
            continue
        execution = run([exe])
        note(name, execution["code"] == 0 and execution["out"] == expected, build=b, execution=execution, expected=expected, size=exe.stat().st_size)
    for name, source in negative.items():
        b, exe = build(root / name, source)
        note(name, b["code"] not in (0, None) and not exe.exists(), build=b, artifact_exists=exe.exists())
    b, exe = build(root / "strict-manifest", "fn main() {}")
    (root / "strict-manifest" / "xeo.toml").write_text("[security]\ndefault = \"deny\"\n[network.outbound]\ntcp = [8080]\n")
    denied = run([cli, "build", root / "strict-manifest" / "test.xeo"])
    note("unsupported-manifest-fails-closed", denied["code"] not in (0,None), build=denied)
    b, exe = build(root / "overflow", 'import std.io\nfn main() { let n = 9223372036854775807\n io.println(n + 1) }')
    if b["code"] == 0 and exe.exists():
        ex = run([exe]); note("checked-overflow", ex["code"] not in (0, None) and not ex["out"], build=b, execution=ex)
    else:
        note("checked-overflow", b["code"] not in (0,None) and not exe.exists(), build=b, artifact_exists=exe.exists())
    b, exe = build(root / "hello-second-directory", positive["hello"][0])
    first = root / "hello" / "build" / "test"
    if b["code"] == 0 and exe.exists() and first.exists():
        a, c = first.read_bytes(), exe.read_bytes()
        elf = run(["readelf", "-h", "-l", "-d", exe])
        note("reproducible-native-elf", a == c and c[:4] == b"\x7fELF" and "Advanced Micro Devices X86-64" in elf["out"] and "INTERP" not in elf["out"] and "NEEDED" not in elf["out"], size=len(c), sha256=hashlib.sha256(c).hexdigest(), readelf=elf)
        for suffix in ["security.json", "verification.json", "sbom.json", "provenance.json"]:
            report = exe.with_name(exe.name+"."+suffix)
            try:
                parsed = json.loads(report.read_text())
                note("artifact-"+suffix, parsed.get("executable_sha256") == hashlib.sha256(c).hexdigest(), data=parsed)
            except Exception as err: note("artifact-"+suffix, False, error=str(err))
    else: note("reproducible-native-elf",False,build=b)
summary = dict(passed=sum(t["passed"] for t in outcomes), total=len(outcomes), results=outcomes)
if args.report:
    args.report.parent.mkdir(exist_ok=True, parents=True)
    args.report.write_text(json.dumps(summary, indent=2),encoding="utf-8")
print(json.dumps({k:summary[k] for k in ("passed","total")}))
raise SystemExit(0 if summary["passed"] == summary["total"] else 1)
