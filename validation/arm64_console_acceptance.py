#!/usr/bin/env python3
"""Closed, explicit ARM64 console acceptance. Cross mode never executes ARM ELF.
Native mode demands a real AArch64 Linux kernel and executes every fixture.
The separate compiler/tests/aarch64_native.rs tests kernel filter rejections.
"""
from __future__ import annotations
import argparse
import hashlib
import json
import os
import platform
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
AARCH64 = 183
AUDIT_AARCH64 = 0xC00000B7
KILL = 0x80000000
ALLOW = 0x7FFF0000
WIDTHS = [(f"Int{n}", True, n) for n in (8,16,32,64)] + [(f"UInt{n}", False,n) for n in (8,16,32,64)]
STATS = {"arm_elf_built_and_inspected":0,"native_programs_executed":0,"valid_value_oracles":0,"trap_programs":0,"rejections":0,"x86_exact_artifacts":0}

def proc(args, **kw):
    return subprocess.run([str(x) for x in args], capture_output=True, timeout=30, **kw)
def ok(args, **kw):
    r = proc(args, **kw)
    assert r.returncode == 0, (args, r.returncode, r.stdout.decode(errors="replace"), r.stderr.decode(errors="replace"))
    return r
def sha(data): return hashlib.sha256(data).hexdigest()
def filter_bytes(stdout):
    code = [(0x20,0,0,4),(0x15,1,0,AUDIT_AARCH64),(0x06,0,0,KILL),(0x20,0,0,0)]
    if stdout:
        code += [(0x15,8,0,93),(0x15,1,0,64),(0x06,0,0,KILL),
                 (0x20,0,0,20),(0x15,1,0,0),(0x06,0,0,KILL),
                 (0x20,0,0,16),(0x15,1,0,1),(0x06,0,0,KILL),(0x06,0,0,ALLOW)]
    else:
        code += [(0x15,1,0,93),(0x06,0,0,KILL),(0x06,0,0,ALLOW)]
    return b"".join(struct.pack("<HBBI",*i) for i in code)
def inspect(exe, source, stdout, manifest=None):
    b = exe.read_bytes()
    assert b[:7] == b"\x7fELF\x02\x01\x01"
    typ, machine, ver, entry, phoff, _, flags, ehsize, phsize, phnum = struct.unpack_from("<HHIQQQIHHH",b,16)
    assert (typ,machine,ver,ehsize,phsize)==(2,AARCH64,1,64,56)
    assert phnum and entry % 4 == 0
    valid_entry = stack = False
    fb = filter_bytes(stdout)
    found = 0
    loads=[]
    for i in range(phnum):
        kind, fl, off, va, pa, filesz, memsz, align=struct.unpack_from("<IIQQQQQQ",b,phoff+56*i)
        assert kind not in (2,3), "dynamic/interpreter segment"
        if kind==0x6474e551:
            assert not stack and not fl&1
            stack=True
        if kind != 1: continue
        assert not fl&2 and filesz<=memsz and off+filesz<=len(b)
        assert all(not(va<z and a<va+memsz) for a,z in loads)
        loads.append((va,va+memsz))
        if fl&1 and va<=entry and entry+4<=va+filesz: valid_entry=True
        if fl&2 or not fl&4: continue
        d=b[off:off+filesz]
        pos=d.find(fb)
        while pos>=0:
            fprog=d[pos+len(fb):pos+len(fb)+16]
            if len(fprog)==16:
                n,pointer=struct.unpack("<H6xQ",fprog)
                if n==len(fb)//8 and fprog[2:8]==b"\0"*6 and pointer==va+pos and pointer%8==0:
                    found+=1
            pos=d.find(fb,pos+1)
    assert stack and valid_entry and found==1
    digest=sha(b)
    reports={}
    for suffix in ("security","verification","sbom","provenance"):
        doc=json.loads(Path(f"{exe}.{suffix}.json").read_text())
        assert doc["executable_sha256"]==digest and doc["target"]=="linux-aarch64"
        reports[suffix]=doc
    r=reports["security"]
    assert r["stdout_authorized"] is stdout
    assert r["post_startup_syscalls"]==(["write(fd=1)","exit"] if stdout else ["exit"])
    assert r["policy"]=="deny_by_default" and r["startup_failure_exit"]==125
    assert r["inbound_tcp_ports"]==[] and r["outbound"]==[]
    assert r["filesystem_read"]==[] and r["filesystem_write"]==[] and not r["subprocesses"]
    assert r["native_kernel_validation"]=="requires separate real Linux AArch64 acceptance"
    assert reports["sbom"]["dynamically_linked_libraries"]==[]
    assert reports["provenance"]["source_sha256"]==sha(source.read_bytes())
    assert reports["verification"]["formal_verification"]=="unsupported in AArch64 subset"
    if manifest is not None:
        assert r["manifest_mode"]=="manifest" and r["manifest_fingerprint_embedded"]
        assert r["manifest_source_sha256"]==sha(manifest.read_bytes())
        assert r["effective_manifest_sha256"].encode() in b
        assert b"XEO_CAPABILITY_POLICY_V1\0" in b
    else:
        assert r["manifest_mode"]=="legacy_bootstrap" and not r["manifest_fingerprint_embedded"]
    STATS["arm_elf_built_and_inspected"]+=1
    return digest

class Fixtures:
    def __init__(self, work, xeo, xeoc, native):
        self.work=work; self.xeo=xeo; self.xeoc=xeoc; self.native=native; self.count=0
    def folder(self):
        self.count+=1
        d=self.work/f"case-{self.count:04d}"; d.mkdir()
        return d
    def program(self, src, expected=b"", code=0, manifest=None, compiler=False, stdout=None, repeat=False):
        d=self.folder(); source=d/"main.xeo";source.write_text(src)
        mf=None
        if manifest is not None:
            mf=d/"xeo.toml";mf.write_text(manifest)
        if stdout is None: stdout="import std.io" in src
        args=[self.xeoc,"--target","linux-aarch64",source] if compiler else [self.xeo,"build","--target","linux-aarch64",source]
        ok(args)
        exe=d/"build/linux-aarch64/main"
        digest=inspect(exe,source,stdout,mf)
        if repeat:
            old=exe.read_bytes()
            ok(args)
            assert exe.read_bytes()==old and sha(old)==digest
        if self.native:
            r=proc([exe])
            assert (r.returncode,r.stdout)==(code,expected), (src,r.returncode,r.stdout,r.stderr,code,expected)
            STATS["native_programs_executed"]+=1
        return exe
    def reject(self, src, *, manifest=None, reason=None, args=None):
        d=self.folder();source=d/"main.xeo";source.write_text(src)
        if manifest is not None: (d/"xeo.toml").write_text(manifest)
        old=d/"old-application";old.write_bytes(b"trusted old fixture")
        call=[self.xeo,"build","--target","linux-aarch64",source,"-o",old] if args is None else [self.xeo,*args,source]
        r=proc(call)
        assert r.returncode!=0,(src,r.stdout,r.stderr)
        if reason is not None: assert reason.encode() in r.stderr,(src,r.stderr,reason)
        assert old.read_bytes()==b"trusted old fixture"
        assert not (d/"build/linux-aarch64/main").exists()
        STATS["rejections"]+=1

def bounds(signed,bits):
    return (-(1<<(bits-1)),(1<<(bits-1))-1) if signed else (0,(1<<bits)-1)
def truncdiv(a,b):
    q=abs(a)//abs(b)
    return -q if (a<0)!=(b<0) else q
def oracle_rows(f):
    # All widths: representative boundary pair differential results. Python
    # integers are unbounded, so check the mathematical value before formatting.
    rows=[]
    for name,signed,bits in WIDTHS:
        lo,hi=bounds(signed,bits)
        vals=sorted(set([lo,lo+1,0,1,2,hi//2,hi-1,hi]+([-2,-1] if signed else [])))
        for a in vals:
            rows.append((f"{name}({a})",str(a)))
            for b in vals:
                for op,v in (("+",a+b),("-",a-b),("*",a*b)):
                    if lo<=v<=hi: rows.append((f"{name}({a}){op}{name}({b})",str(v)))
                if b and not(signed and a==lo and b==-1):
                    d=truncdiv(a,b)
                    if lo<=d<=hi: rows.append((f"{name}({a})/{name}({b})",str(d)))
                    rows.append((f"{name}({a})%{name}({b})",str(a-d*b)))
                for op,v in (("==",a==b),("!=",a!=b),("<",a<b),("<=",a<=b),(">",a>b),(">=",a>=b)):
                    rows.append((f"{name}({a}){op}{name}({b})",str(v).lower()))
        traps=[f"{name}({hi})+{name}(1)", f"{name}({lo})-{name}(1)",
               f"{name}({hi})*{name}(2)",f"{name}(1)/{name}(0)",f"{name}(1)%{name}(0)"]
        if signed:
            traps += [f"-{name}({lo})", f"{name}({lo})/{name}(-1)",f"{name}({lo})%{name}(-1)"]
        for expr in traps:
            f.program(f'import std.io fn main(){{io.println("before") io.println({expr}) io.println("after")}}',b"before\n",70)
            STATS["trap_programs"]+=1
    # include both high-limb overflow cases (signed and unsigned)
    for expr in ("Int64(-9223372036854775808)*Int64(-1)", "UInt64(18446744073709551615)*UInt64(18446744073709551615)"):
        f.program(f"import std.io fn main(){{io.println({expr})}}",b"",70)
        STATS["trap_programs"]+=1
    for offset in range(0,len(rows),64):
        batch=rows[offset:offset+64]
        body="\n".join(f"io.println({expr})" for expr,_ in batch)
        f.program(f"import std.io fn main(){{\n{body}\n}}",("".join(answer+"\n" for _,answer in batch)).encode())
        STATS["valid_value_oracles"]+=len(batch)
    # All 64 ordered conversions. A real call makes value checking a callee
    # runtime operation; valid cases batched per pair, each invalid case isolated.
    for a,asgn,abits in WIDTHS:
        alo,ahi=bounds(asgn,abits)
        for b,bsgn,bbits in WIDTHS:
            blo,bhi=bounds(bsgn,bbits)
            vals=sorted(v for v in set([alo,alo+1,ahi-1,ahi,0,1,-1,blo,blo-1,bhi,bhi+1]) if alo<=v<=ahi)
            prefix=f"import std.io fn conv(v:{a})->{b}{{return {b}(v)}} fn main(){{"
            valid=[v for v in vals if blo<=v<=bhi]
            if valid:
                f.program(prefix+" ".join(f"io.println(conv({a}({v})))" for v in valid)+"}",("".join(str(v)+"\n" for v in valid)).encode())
                STATS["valid_value_oracles"]+=len(valid)
            for v in vals:
                if not blo<=v<=bhi:
                    f.program(prefix+f'io.println("before") io.println(conv({a}({v}))) io.println("after")'+"}",b"before\n",70)
                    STATS["trap_programs"]+=1

def corpus(f):
    f.program("fn main(){}",stdout=False,repeat=True)
    f.program('import std.io fn main(){io.println("Hello, Xeo!")}',b"Hello, Xeo!\n",repeat=True)
    f.program((ROOT/"examples/control.xeo").read_text(),b"factorial:\n720\n")
    mf='[security]\ndefault="deny"\n[console]\nstdout=true\n'
    f.program('import std.io fn main(){io.println("café 🌊") io.println("")}',"café 🌊\n\n".encode(),manifest=mf,compiler=True,repeat=True)
    f.program("fn main(){}",manifest=mf,stdout=False)
    f.program('''import std.io
fn announce(v:Int)->Int{io.println(v) return v}
fn sum6(a:Int,b:Int,c:Int,d:Int,e:Int,f:Int)->Int{return a+b+c+d+e+f}
fn recur(n:Int)->Int{if n<=1 {return 1} else {return n*recur(n-1)}}
fn text(v:String)->String{return v}
fn zero()->Int{return 7}
fn main(){
  io.println(sum6(announce(1),announce(2),announce(3),announce(4),announce(5),announce(6)))
  io.println(recur(6))
  io.println(zero()+sum6(1,2,3,4,5,6))
  io.println(text("return from callee"))
  io.println(false && 1/0>0)
  io.println(true || 1/0>0)
  io.println(!(true && false))
  var n:Int=0
  if true { n=2 } else { n=3 }
  while n<5 { io.println(n) n+=1 }
}''',b"1\n2\n3\n4\n5\n6\n21\n720\n28\nreturn from callee\nfalse\ntrue\ntrue\n2\n3\n4\n")
    # A call uses the existing six-register language ABI with different widths,
    # both signed and unsigned extrema and a String pointer.
    f.program('''import std.io
fn six(a:UInt64,b:UInt8,c:Int8,d:UInt64,e:Int16,f:UInt32)->UInt64{
  io.println(b) io.println(c) io.println(d) io.println(e) io.println(f) return a
}
fn main(){io.println(six(18446744073709551615,255,-128,9223372036854775808,-32768,4294967295))}''',
        b"255\n-128\n9223372036854775808\n-32768\n4294967295\n18446744073709551615\n")
    for name in ("structs.xeo","enum.xeo","borrowing.xeo","ownership.xeo","arena.xeo","exceptions.xeo","finally.xeo","nominal.xeo","optional_result.xeo","generic_aggregates.xeo","finite_requires/verified.xeo","finite_proof/verified.xeo","postgresql_schema/billing.xeo"):
        f.reject((ROOT/"examples"/name).read_text(),reason="TARGET-002")
    f.reject("struct A{n:Int} fn unused(a:A){} fn main(){}",reason="TARGET-002")
    f.reject('import std.io fn main(){io.println("not allowed")}',manifest='[security]\ndefault="deny"\n[console]\nstdout=false\n',reason="SEC-005")
    f.reject("fn main(){}",manifest='[security]\ndefault="deny"\n[network.inbound]\ntcp=[9090]\n',reason="TARGET-002")
    f.reject("fn main(){}",args=["check","--target","linux-riscv64"],reason="TARGET-001")
    f.reject("fn main(){}",args=["build","--target","linux-aarch64","--target","linux-aarch64"],reason="CLI-001")
    # Actual existing path safety (not a simulated file-type detector).
    d=f.folder();real=d/"real.xeo";real.write_text("fn main(){}")
    alias=d/"alias.xeo";alias.symlink_to(real.name)
    assert proc([f.xeo,"build","--target","linux-aarch64",alias]).returncode!=0
    STATS["rejections"]+=1
    fifo=d/"fifo.xeo";os.mkfifo(fifo)
    assert proc([f.xeo,"build","--target","linux-aarch64",fifo]).returncode!=0
    STATS["rejections"]+=1
    mf=d/"xeo.toml";other=d/"other.toml";other.write_text('[security]\ndefault="deny"\n')
    mf.symlink_to(other.name)
    assert proc([f.xeo,"build","--target","linux-aarch64",real]).returncode!=0
    STATS["rejections"]+=1
    mf.unlink();os.mkfifo(mf)
    assert proc([f.xeo,"build","--target","linux-aarch64",real]).returncode!=0
    STATS["rejections"]+=1
    if f.native:
        d=f.folder();src=d/"run.xeo";src.write_text('import std.io fn main(){io.println("native entry")}')
        assert ok([f.xeo,"run","--target","linux-aarch64",src]).stdout==b"native entry\n"
        STATS["native_programs_executed"]+=1
        assert proc([f.xeo,"build",src]).returncode!=0 # explicit target required
        STATS["rejections"]+=1
        # Child writing to /dev/full deterministically observes a kernel I/O error.
        exe=d/"build/linux-aarch64/run"
        with open("/dev/full","wb") as full:
            r=subprocess.run([str(exe)],stdout=full,stderr=subprocess.PIPE,timeout=30)
            assert r.returncode==74,r
        STATS["native_programs_executed"]+=1
    else:
        f.reject("fn main(){}",args=["run","--target","linux-aarch64"],reason="TARGET-001")
        d=f.folder();src=d/"no-fallback.xeo";src.write_text("fn main(){}")
        bin_dir=d/"bin";bin_dir.mkdir();(bin_dir/"sha256sum").symlink_to(shutil.which("sha256sum"))
        env={**os.environ,"PATH":str(bin_dir)}
        r=proc([f.xeo,"build","--target","linux-aarch64",src],env=env)
        assert r.returncode!=0 and b"cannot launch GNU AArch64 assembler" in r.stderr,r.stderr
        assert not (d/"build/linux-aarch64/no-fallback").exists()
        STATS["rejections"]+=1

def x86_compare(f,baseline):
    for name in ("hello.xeo","control.xeo","structs.xeo","enum.xeo","nominal.xeo","arena.xeo","exceptions.xeo","manifest_console/hello.xeo","finite_requires/verified.xeo"):
        source=ROOT/"examples"/name
        d=f.folder();src=d/source.name;shutil.copyfile(source,src)
        if (source.parent/"xeo.toml").is_file():shutil.copyfile(source.parent/"xeo.toml",d/"xeo.toml")
        old=d/"old";new=d/"new";explicit=d/"explicit"
        ok([baseline,"build",src,"-o",old])
        ok([f.xeo,"build",src,"-o",new])
        ok([f.xeo,"build","--target","linux-x86_64",src,"-o",explicit])
        for suffix in ("",".security.json",".verification.json",".sbom.json",".provenance.json"):
            a=Path(str(old)+suffix).read_bytes()
            assert a==Path(str(new)+suffix).read_bytes()==Path(str(explicit)+suffix).read_bytes(),(name,suffix)
        STATS["x86_exact_artifacts"]+=1

def main():
    p=argparse.ArgumentParser()
    p.add_argument("--mode",choices=["cross","native"],required=True)
    p.add_argument("--xeo",type=Path,required=True)
    p.add_argument("--xeoc",type=Path,required=True)
    p.add_argument("--baseline-xeo",type=Path)
    args=p.parse_args()
    native=args.mode=="native"
    assert platform.system()=="Linux"
    if native:
        assert platform.machine()=="aarch64","Native acceptance requires real Linux AArch64; no emulator substitution"
        cpuinfo=Path("/proc/cpuinfo").read_text()
        assert "GenuineIntel" not in cpuinfo and "AuthenticAMD" not in cpuinfo and ("CPU architecture" in cpuinfo or "Features" in cpuinfo),"Kernel CPU evidence is not AArch64"
        if "RUNNER_ARCH" in os.environ: assert os.environ["RUNNER_ARCH"]=="ARM64"
    else:
        assert platform.machine()=="x86_64"
    with tempfile.TemporaryDirectory(prefix="xeo-arm64-acceptance-") as d:
        f=Fixtures(Path(d),args.xeo.resolve(),args.xeoc.resolve(),native)
        corpus(f)
        oracle_rows(f)
        if args.baseline_xeo is not None:
            assert not native
            x86_compare(f,args.baseline_xeo.resolve())
    print(json.dumps({"mode":args.mode,"kernel_machine":platform.machine(),"native_runtime_claim":native,**STATS},indent=2))

if __name__=="__main__":
    main()
