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
import random
from pathlib import Path
import shutil
import selectors
import socket
import time
import fcntl
import struct
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
AARCH64 = 183
AUDIT_AARCH64 = 0xC00000B7
KILL = 0x80000000
ALLOW = 0x7FFF0000
WIDTHS = [(f"Int{n}", True, n) for n in (8,16,32,64)] + [(f"UInt{n}", False,n) for n in (8,16,32,64)]
STATS = {"arm_elf_built_and_inspected":0,"native_programs_executed":0,"valid_value_oracles":0,"trap_programs":0,"rejections":0,"x86_exact_artifacts":0,"aggregate_value_programs":0,"array_value_programs":0,"array_trap_programs":0,"array_rejections":0,"borrow_value_programs":0,"borrow_trap_programs":0,"borrow_rejections":0,"owned_value_programs":0,"owned_trap_programs":0,"owned_rejections":0,"arena_value_programs":0,"arena_trap_programs":0,"arena_rejections":0,"arena_elf_regions_verified":0,"arena_live_mapping_checks":0,"prior_arm_pure_exact_artifacts":0,"prior_arm_arena_exact_artifacts":0,"exception_value_programs":0,"exception_trap_programs":0,"exception_rejections":0,"finally_value_programs":0,"finally_trap_programs":0,"finally_rejections":0,"prior_arm_exception_exact_artifacts":0,"prior_arm_finally_exact_artifacts":0,"unwind_value_programs":0,"unwind_trap_programs":0,"unwind_rejections":0,"listener_elf_regions_verified":0,"listener_value_programs":0,"listener_runtime_failures":0,"listener_rejections":0,"listener_live_mapping_checks":0,"prior_x86_listener_exact_artifacts":0,"prior_arm_unwind_exact_artifacts":0,"prior_arm_raw_listener_exact_artifacts":0,"prior_x86_http_exact_artifacts":0,"http_elf_regions_verified":0,"http_value_programs":0,"http_bad_requests":0,"http_runtime_failures":0,"http_source_rejections":0,"http_live_mapping_checks":0,"http_x86_request_oracles":0,"asset_elf_regions_verified":0,"asset_value_programs":0,"asset_bad_requests":0,"asset_source_rejections":0,"asset_live_mapping_checks":0,"asset_x86_request_oracles":0,"prior_x86_asset_exact_artifacts":0,"prior_arm_http_exact_artifacts":0,"many_elf_regions_verified":0,"many_programs":0,"many_accepted_clients":0,"many_valid_clients":0,"many_failed_clients":0,"many_source_rejections":0,"many_live_mapping_checks":0,"many_x86_request_oracles":0,"prior_x86_many_exact_artifacts":0,"prior_arm_asset_exact_artifacts":0}
VERSION_DELTA=[]
STATS.update(dict(heap_access_x86_oracles=0,heap_access_values=0,heap_access_fatal=0,heap_access_source_rejections=0,heap_access_live_occupancy=0,heap_access_elf_regions_verified=0))
STATS.update(dict(heap_transfer_x86_oracles=0,heap_transfer_values=0,heap_transfer_fatal=0,heap_transfer_source_rejections=0,heap_transfer_live_occupancy=0,heap_transfer_elf_regions_verified=0))
STATS.update(dict(typed_gc_elf_regions_verified=0,typed_gc_value_programs=0,typed_gc_fatal_programs=0,typed_gc_source_rejections=0,typed_gc_x86_oracles=0,typed_gc_live_occupancy=0,prior_arm_gc_exact_artifacts=0,gc_elf_regions_verified=0,gc_value_programs=0,gc_fatal_programs=0,gc_source_rejections=0,gc_x86_program_oracles=0,gc_live_occupancy=0,prior_arm_local_loan_exact_artifacts=0,local_loan_values=0,local_loan_rejections=0,local_loan_x86_oracles=0,prior_arm_version_only_metadata=0,prior_arm_heap_exception_exact_artifacts=0,heap_exception_values=0,heap_exception_fatal=0,heap_exception_rejects=0,heap_exception_x86_oracles=0,heap_exception_live_occupancy=0,prior_arm_heap_exact_artifacts=0,heap_elf_regions_verified=0,heap_value_programs=0,heap_exhaustion_programs=0,heap_source_rejections=0,heap_live_mapping_checks=0,heap_x86_program_oracles=0,prior_arm_finite_exact_artifacts=0,finite_elf_evidence_checks=0,finite_value_programs=0,finite_guard_exits=0,finite_rejections=0,finite_native_value_oracles=0,finite_x86_program_oracles=0,prior_arm_site_exact_artifacts=0,site_elf_regions_verified=0,site_programs=0,site_accepted_clients=0,site_valid_clients=0,site_failed_clients=0,site_source_rejections=0,site_live_mapping_checks=0,site_x86_request_oracles=0,prior_arm_many_exact_artifacts=0,prior_x86_site_exact_artifacts=0))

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
def inspect(exe, source, stdout, manifest=None, arena=False, exceptions=False, finalizers=False, finite=False, heap=None, loans=False, gc=None, typed_gc=False,heap_transfer=False,heap_access=False):
    b = exe.read_bytes()
    assert b[:7] == b"\x7fELF\x02\x01\x01"
    typ, machine, ver, entry, phoff, _, flags, ehsize, phsize, phnum = struct.unpack_from("<HHIQQQIHHH",b,16)
    assert (typ,machine,ver,ehsize,phsize)==(2,AARCH64,1,64,56)
    assert phnum and entry % 4 == 0
    valid_entry = stack = False
    fb = filter_bytes(stdout)
    found = 0
    loads=[]
    immutable=[]
    arena_region=None
    for i in range(phnum):
        kind, fl, off, va, pa, filesz, memsz, align=struct.unpack_from("<IIQQQQQQ",b,phoff+56*i)
        assert kind not in (2,3), "dynamic/interpreter segment"
        if kind==0x6474e551:
            assert not stack and not fl&1
            stack=True
        if kind != 1: continue
        assert filesz<=memsz and off+filesz<=len(b)
        if fl&2:
            assert (arena or heap or gc) and arena_region is None and (fl,filesz,memsz,align)==(6,0,520 if gc else 8 if heap else 1152,65536)
            assert va%65536==0 and off%65536==0
            arena_region=(va,memsz)
        if arena or heap or gc:
            assert fl&4 and fl<=7 and align==65536 and off%65536==va%65536
        start,end=(va&~65535, (va+memsz+65535)&~65535) if arena or heap or gc else (va,va+memsz)
        assert all(not(start<z and a<end) for a,z in loads)
        loads.append((start,end))
        if fl&1 and va<=entry and entry+4<=va+filesz: valid_entry=True
        if fl&2 or not fl&4: continue
        d=b[off:off+filesz]
        immutable.append(d)
        pos=d.find(fb)
        while pos>=0:
            fprog=d[pos+len(fb):pos+len(fb)+16]
            if len(fprog)==16:
                n,pointer=struct.unpack("<H6xQ",fprog)
                if n==len(fb)//8 and fprog[2:8]==b"\0"*6 and pointer==va+pos and pointer%8==0:
                    found+=1
            pos=d.find(fb,pos+1)
    assert stack and valid_entry and found==1
    assert (arena_region is not None)==bool(arena or heap or gc)
    if arena or heap or gc:
        shoff=struct.unpack_from("<Q",b,40)[0]
        entsize,shnum=struct.unpack_from("<HH",b,58)
        assert entsize==64 and shnum and shoff+entsize*shnum<=len(b)
        writable=[]
        for i in range(shnum):
            name,kind,flags,va,off,size,link,info,align,ent=struct.unpack_from("<IIQQQQIIQQ",b,shoff+64*i)
            if flags&3==3:
                assert (kind,flags,align)==(8,3,65536)
                writable.append((va,size))
        assert writable==[arena_region]
        STATS["heap_access_elf_regions_verified" if heap_access else "heap_transfer_elf_regions_verified" if heap_transfer else "typed_gc_elf_regions_verified" if typed_gc else "gc_elf_regions_verified" if gc else "heap_elf_regions_verified" if heap else "arena_elf_regions_verified"]+=1
    digest=sha(b)
    reports={}
    for suffix in ("security","verification","sbom","provenance"):
        doc=json.loads(Path(f"{exe}.{suffix}.json").read_text())
        assert doc["executable_sha256"]==digest and doc["target"]=="linux-aarch64"
        reports[suffix]=doc
    r=reports["security"]
    assert r["stdout_authorized"] is stdout
    assert r["profile"]==("console-typed-managed-graph-v1" if typed_gc else "console-managed-graph-v1" if gc else "console-local-loans-finally-v1" if loans and finalizers else "console-local-loans-exceptions-v1" if loans and exceptions else "console-local-loans-v1" if loans else "console-owned-heap-finally-v1" if heap and finalizers else "console-owned-heap-exceptions-v1" if heap and exceptions else "console-owned-heap-access-v1" if heap_access else "console-owned-heap-transfer-v1" if heap_transfer else "console-owned-heap-v1" if heap else "console-finite-verification-v1" if finite else "console-arena-finally-v1" if arena and finalizers else "console-arena-exceptions-v1" if arena and exceptions else "console-finally-v1" if finalizers else "console-exceptions-v1" if exceptions else "console-arena-v1" if arena else "console-bootstrap")
    if arena and exceptions:
        assert r["exception_local_arena_cleanup"] is True
        assert "exact lexical arena cleanup on recoverable transfer" in reports["verification"]["runtime_checks"]
    else:
        assert "exception_local_arena_cleanup" not in r
    if loans:
        assert r["inferred_local_loans"] is True and r["local_loan_limit_per_function"]==64
        assert "bounded shared typed IR loan liveness replay" in reports["verification"]["static_checks_performed"]
        assert "exact local loan root and immutable reference slot registration" in reports["verification"]["static_checks_performed"]
    else:
        assert "inferred_local_loans" not in r and "local_loan_limit_per_function" not in r
    if heap and exceptions:
        assert r["exception_local_heap_cleanup"] is True
        assert "exact lexical heap cleanup on recoverable transfer" in reports["verification"]["runtime_checks"]
    else:
        assert "exception_local_heap_cleanup" not in r
    if exceptions:
        assert r["recoverable_exceptions"] is True
        assert r["typed_error_abi"]=="x0 payload and x1 exact nominal tag"
        assert r["exception_resource_unwinding"] is False
        assert "exact declared nominal error tag checks" in reports["verification"]["runtime_checks"]
        assert "typed exception" in reports["sbom"]["components"][0]["name"]
    else:
        assert "recoverable_exceptions" not in r and "typed_error_abi" not in r

    if finalizers:
        assert exceptions and r["finally_pending_completion"] is True
        assert "exact pending finalizer completion kind checks" in reports["verification"]["runtime_checks"]
    else:
        assert "finally_pending_completion" not in r
    if arena:
        assert r["arena_cells"]==128 and r["arena_bss_bytes"]==1152
        assert r["arena_bss_zero_initialized"] is True and r["arena_bss_executable"] is False
        assert r["arena_startup_personality_query"] is True
        assert r["arena_invalid_handle_exit"]==71 and r["arena_exhausted_exit"]==72
        assert "unsigned arena handle range and occupancy" in reports["verification"]["runtime_checks"]
        assert "fixed scalar arena" in reports["sbom"]["components"][0]["name"]
    else:
        assert not any(k.startswith("arena_") for k in r)

    if gc:
        assert r["manifest_gc_pages_approved"]==r["gc_pages_effective"]==gc
        assert r["gc_mapping_bytes"]==gc*4096 and r["gc_node_capacity"]==gc*64
        assert r["gc_block_bytes"]==64 and r["gc_root_slots"]==64 and r["gc_state_bss_bytes"]==520
        assert r["gc_mapping_executable"] is False and r["gc_invalid_handle_exit"]==99 and r["gc_exhausted_exit"]==100
        if typed_gc:
            rows=r["gc_type_table"];roots=r["gc_root_type_ids"]
            assert 1<=len(rows)<=16 and len(roots)==64
            assert [x["name"] for x in rows]==sorted(set(x["name"] for x in rows))
            assert all(0<=x<=len(rows) for x in roots)
            assert set(roots)-{0}==set(range(1,len(rows)+1))
            assert roots==[x for x in roots if x]+[0]*roots.count(0)
            def desc(name):
                if name=="Bool":return 1
                if name=="Int":return 192
                if name.startswith("UInt"):return int(name[4:])
                if name.startswith("Int"):return int(name[3:])+128
                assert False,name
            descriptors=bytes([0]+[desc(x["representation"]) for x in rows])
            marker=bytes([255,0,88,69,79,45,65,54,52,45,71,67,254,0,0,2])
            assert sum(seg.count(marker) for seg in immutable)==1
            found=0
            for j in range(phnum):
                kind,fl,off,va,pa,filesz,memsz,align=struct.unpack_from("<IIQQQQQQ",b,phoff+56*j)
                if kind!=1 or fl&2 or not fl&4:continue
                data=b[off:off+filesz];pos=data.find(marker)
                if pos<0:continue
                addr=va+pos
                record=marker+struct.pack("<QQQQQQQ",arena_region[0],arena_region[0]+8,gc,gc*64,addr+72,addr+136,len(rows))+bytes(roots)+descriptors
                assert data[pos:pos+len(record)]==record
                found+=1
            assert found==1
            canonical=("memory.gc.profile=typed-homogeneous-v1\nmemory.gc.types="+",".join(x["name"]+":"+x["representation"] for x in rows)+"\nmemory.gc.root_types="+",".join(map(str,roots))+"\n").encode()
            assert sum(seg.count(canonical) for seg in immutable)==1
            assert "checked graph generation, exact homogeneous edge/root tags, canonical Bool/integer payload and occupancy" in reports["verification"]["runtime_checks"]
        else:
            marker=bytes([255,0,88,69,79,45,65,54,52,45,71,67,254,0,0,1])
            record=marker+struct.pack("<QQQQ",arena_region[0],arena_region[0]+8,gc,gc*64)
            assert sum(seg.count(marker) for seg in immutable)==sum(seg.count(record) for seg in immutable)==1
            assert "gc_type_table" not in r and "gc_root_type_ids" not in r
        assert reports["provenance"]["gc_pages_effective"]==gc
        assert any(b"memory.gc.pages.effective="+str(gc).encode()+b"\n" in seg and b"memory.gc.mapping=anonymous-private-rw-nonexec" in seg for seg in immutable)
        assert "managed graph" in reports["sbom"]["components"][0]["name"]
        assert "bounded root tracing, fixed point and zero-on-sweep" in reports["verification"]["runtime_checks"]
    else:
        assert "gc_pages_effective" not in r
    assert (r.get("heap_copy_peek_whole_replace") is True)==heap_access
    if heap_access:
        assert sum(seg.count(b"memory.heap.access=copy-peek-whole-replace-v1\n") for seg in immutable)==1
        assert "exact typed nonconsuming copied payload and live target check before/after RHS" in reports["verification"]["runtime_checks"]
        assert "full payload clearing before exact in-place replacement, same generation and occupancy" in reports["verification"]["runtime_checks"]
    assert (r.get("heap_affine_function_transfer") is True)==heap_transfer
    if heap_transfer:
        assert sum(seg.count(b"memory.heap.ownership=affine-by-value-functions-v1\n") for seg in immutable)==1
        assert "preserve moved result across reverse ordinary cleanup" in reports["verification"]["runtime_checks"]
    if heap:
        assert r["manifest_heap_pages_approved"]==r["heap_pages_effective"]==heap
        assert r["heap_mapping_bytes"]==heap*4096 and r["heap_live_block_capacity"]==heap*4
        assert r["heap_block_bytes"]==1024 and r["heap_payload_max_qwords"]==64
        assert r["heap_base_bss_bytes"]==8 and r["heap_mapping_executable"] is False
        assert r["heap_invalid_handle_exit"]==97 and r["heap_exhausted_exit"]==98
        marker=bytes([255,0,88,69,79,45,65,54,52,45,72,69,65,80,254,1])
        record=marker+struct.pack("<QQ",arena_region[0],heap)
        assert sum(seg.count(marker) for seg in immutable)==sum(seg.count(record) for seg in immutable)==1
        assert reports["provenance"]["heap_pages_effective"]==heap
        assert any(b"memory.heap.pages.effective="+str(heap).encode()+b"\n" in seg and b"memory.heap.mapping=anonymous-private-rw-nonexec" in seg for seg in immutable)
        assert "bounded owned heap" in reports["sbom"]["components"][0]["name"]
    assert r["post_startup_syscalls"]==(["write(fd=1)","exit"] if stdout else ["exit"])
    assert r["policy"]=="deny_by_default" and r["startup_failure_exit"]==125
    assert r["inbound_tcp_ports"]==[] and r["outbound"]==[]
    assert r["filesystem_read"]==[] and r["filesystem_write"]==[] and not r["subprocesses"]
    assert r["native_kernel_validation"]=="requires separate real Linux AArch64 acceptance"
    assert reports["sbom"]["dynamically_linked_libraries"]==[]
    assert reports["provenance"]["source_sha256"]==sha(source.read_bytes())
    v=reports["verification"]
    if finite:
        assert v["formal_verification"]=="finite_exhaustive_typed_ir" and v["finite_model_replayed_at_target_admission"] is True
        assert v["source_sha256"]==sha(source.read_bytes())
        proof_sha=v["proof_evidence_sha256"]
        assert r["finite_proof_evidence_sha256"]==reports["provenance"]["finite_proof_evidence_sha256"]==proof_sha
        assert r["precondition_failure_exit"]==78 and 1<=v["obligation_count"]<=32
        props=v["proven_properties"]
        conditional=any(p.get("has_requires",False) for p in props)
        ver=2 if conditional else 1
        canonical=f"xeo-finite-model-v{ver}\nsource.sha256={v['source_sha256']}\nmodel=checked-typed-ir\n"
        for p in props:
            params=",".join(f"{a['name']}:{a['type']}" for a in p["parameters"])
            fields=[p["function"],params,p["return_type"]]
            if conditional:
                fields += [str(p["has_requires"]).lower(),p["valuations"],p["admitted"],p["excluded"],p["requires_evaluated_nodes"]]
            else:fields += [p["valuations"]]
            fields += [p["expression_nodes"],p["evaluated_nodes"]]
            canonical+="\t".join(map(str,fields))+"\n"
        assert sha(canonical.encode())==proof_sha
        record=f"XEO_FINITE_PROOF_V{ver}\0{canonical}\0{proof_sha}\0".encode()
        assert sum(seg.count(record) for seg in immutable)==1
        assert v["total_valuations"]==sum(p["valuations"] for p in props)
        if conditional:
            assert v["total_admitted"]==sum(p["admitted"] for p in props)
            assert v["total_excluded"]==sum(p["excluded"] for p in props)
        STATS["finite_elf_evidence_checks"]+=1
    else:assert v["formal_verification"]=="unsupported in AArch64 subset"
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
    def program(self, src, expected=b"", code=0, manifest=None, compiler=False, stdout=None, repeat=False, arena=False, exceptions=False, finalizers=False, finite=False, heap=None, loans=False, gc=None, typed_gc=False,heap_transfer=False,heap_access=False):
        d=self.folder(); source=d/"main.xeo";source.write_text(src)
        mf=None
        if manifest is not None:
            mf=d/"xeo.toml";mf.write_text(manifest)
        if stdout is None: stdout="import std.io" in src
        args=[self.xeoc,"--target","linux-aarch64",source] if compiler else [self.xeo,"build","--target","linux-aarch64",source]
        ok(args)
        exe=d/"build/linux-aarch64/main"
        digest=inspect(exe,source,stdout,mf,arena,exceptions,finalizers,finite,heap,loans,gc,typed_gc,heap_transfer,heap_access)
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

def aggregate_corpus(f):
    # Existing independently specified native value oracles, also exercised
    # by the x86 backend. No runtime-derived expected output.
    # nominal_values_survive_native_abi_and_contextual_literals
    f.program(r'''import std.io
        type InvoiceId=distinct UInt64
        type Flag=distinct Bool
        type Label=distinct String
        fn identity(a:InvoiceId)->InvoiceId{return a}
        fn number(a:UInt64,b:UInt8,c:Int8,d:UInt64,e:Int16,f:UInt32)->UInt64{
            io.println(b) io.println(c) io.println(d) io.println(e) io.println(f) return a
        }
        fn max()->UInt64{return 18446744073709551615}
        fn main(){
            let id=identity(InvoiceId(max()))
            io.println(unwrap(id)) io.println(id==InvoiceId(18446744073709551615))
            io.println(id!=InvoiceId(0)) io.println(unwrap(Label("label"))) io.println(unwrap(Flag(true)))
            var n:UInt8=254 n+=1 io.println(n)
            io.println(1 + UInt32(10))
            io.println(number(18446744073709551615,255,-128,9223372036854775808,-32768,4294967295))
        }
    ''', b'18446744073709551615\ntrue\ntrue\nlabel\ntrue\n255\n11\n255\n-128\n9223372036854775808\n-32768\n4294967295\n18446744073709551615\n')
    # aggregate_native_abi_copies_nested_and_returned_values
    f.program(r'''import std.io
        type Id=distinct UInt64
        struct Label{value:String}
        struct Address{city:Label zip:UInt32}
        struct Customer{id:Id active:Bool address:Address}
        struct Pair{a:Int b:Int}
        struct Full{ a:Int b:Int c:Int d:Int e:Int f:Int g:Int h:Int }
        fn customer(id:Id)->Customer{
            return Customer(address:Address(zip:12345,city:Label(value:"Virginia")),active:true,id:id)
        }
        fn address(c:Customer)->Address{return c.address}
        fn pair(a:Int,b:Int)->Pair{return Pair(b:b,a:a)}
        fn rec(n:Int)->Pair{
            if n==0{return Pair(a:0,b:1)}
            let previous=rec(n-1)
            return Pair(a:previous.a+1,b:previous.b*2)
        }
        fn change(p:Pair)->Pair{
            var local=p
            local=Pair(a:99,b:100)
            return local
        }
        fn five(a:Pair,b:Int,c:Pair,d:UInt64,e:Pair)->Pair{
            io.println(b) io.println(d)
            return Pair(a:a.a+c.a+e.a,b:a.b+c.b+e.b)
        }
        fn six(a:Pair,b:Pair,c:Pair,d:Pair,e:Pair,f:Pair)->Int{
            return a.a+2*b.a+3*c.a+4*d.a+5*e.a+6*f.a
        }
        fn full()->Full{return Full(h:8,g:7,f:6,e:5,d:4,c:3,b:2,a:1)}
        fn main(){
            let c=customer(Id(18446744073709551615))
            io.println(unwrap(c.id)) io.println(c.active)
            io.println(customer(Id(1)).address.city.value)
            io.println(address(c).zip)
            let p=pair(1,2)
            let other=change(p)
            io.println(p.a) io.println(other.a)
            var a=p
            let snapshot=a
            a=a
            a=change(a)
            io.println(snapshot.b) io.println(a.b)
            let r=rec(6)
            io.println(r.a) io.println(r.b)
            let merged=five(pair(1,2),5,pair(3,4),18446744073709551615,pair(5,6))
            io.println(merged.a) io.println(merged.b)
            io.println(six(pair(1,0),pair(2,0),pair(3,0),pair(4,0),pair(5,0),pair(6,0)))
            io.println(full().h)
            var state=Pair(a:0,b:1)
            var i=0
            while i<4{state=Pair(a:state.a+1,b:state.b*2) i+=1}
            io.println(state.a) io.println(state.b)
        }
    ''', b'18446744073709551615\ntrue\nVirginia\n12345\n1\n99\n2\n100\n6\n64\n5\n18446744073709551615\n9\n12\n91\n8\n4\n16\n')
    # constructor_and_argument_order_preserve_side_effect_order
    f.program(r'''import std.io struct T{a:Int b:Int c:Int}
        fn mark(n:Int)->Int{io.println(n) return n}
        fn make(n:Int)->T{return T(c:mark(n+3),a:mark(n+1),b:mark(n+2))}
        fn combine(x:T,y:T,z:T)->T{return T(a:x.a,b:y.b,c:z.c)}
        fn main(){let t=combine(make(0),make(10),make(20)) io.println(t.a) io.println(t.b) io.println(t.c)}''', b'3\n1\n2\n13\n11\n12\n23\n21\n22\n1\n12\n23\n')
    # tagged_enum_values_roundtrip_native_abi_and_match_copies
    f.program(r'''import std.io
        type Id=distinct UInt64
        struct Customer{id:Id name:String}
        enum Lookup{ Missing Found(customer:Customer,cents:UInt64) Failed(reason:String) }
        struct Envelope{result:Lookup seq:UInt8}
        enum Packet{Empty Wrapped(env:Envelope)}
        fn find(n:Int)->Lookup{
            io.println(n)
            if n==0{return Lookup.Missing()}
            if n==1{return Lookup.Found(cents:18446744073709551615,customer:Customer(name:"Ada",id:Id(42)))}
            return Lookup.Failed(reason:"retry")
        }
        fn label(r:Lookup)->String{
            match r{
                Missing=>{return "missing"}
                Found(c,_)=>{return c.name}
                Failed(reason)=>{return reason}
            }
        }
        fn customer(r:Lookup)->Customer{
            match r{
                Found(c,_)=>{return c}
                Missing=>{return Customer(id:Id(0),name:"none")}
                Failed(_)=>{return Customer(id:Id(0),name:"error")}
            }
        }
        fn rec(n:Int)->Lookup{
            if n==0{return Lookup.Found(customer:Customer(id:Id(1),name:"base"),cents:0)}
            let previous=rec(n-1)
            match previous{
                Missing=>{return Lookup.Missing()}
                Found(c,amount)=>{return Lookup.Found(customer:c,cents:amount+1)}
                Failed(reason)=>{return Lookup.Failed(reason:reason)}
            }
        }
        fn main(){
            io.println(label(find(0)))
            io.println(label(find(1)))
            io.println(label(find(2)))
            io.println(unwrap(customer(find(1)).id))
            var r=find(1)
            let snapshot=r
            match r{
                Lookup.Missing()=>{io.println("unexpected")}
                Lookup.Found(c,amount)=>{r=Lookup.Missing() io.println(c.name) io.println(amount)}
                Lookup.Failed(_)=>{io.println("unexpected")}
            }
            io.println(label(r))
            io.println(label(snapshot))
            let packet=Packet.Wrapped(env:Envelope(seq:255,result:rec(6)))
            match packet{
                Empty=>{io.println("unexpected")}
                Wrapped(env)=>{
                    io.println(env.seq)
                    match env.result{
                        Lookup.Missing=>{io.println("unexpected")}
                        Lookup.Found(c,amount)=>{io.println(c.name) io.println(amount)}
                        Lookup.Failed(reason)=>{io.println(reason)}
                    }
                }
            }
        }
    ''', b'0\nmissing\n1\nAda\n2\nretry\n1\n42\n1\nAda\n18446744073709551615\nmissing\nAda\n255\nbase\n6\n')
    # match_evaluates_once_and_payload_constructor_order
    f.program(r'''import std.io enum E{A B C(a:Int,b:Int)}
        fn mark(n:Int)->Int{io.println(n) return n}
        fn make()->E{io.println("once") return E.C(b:mark(2),a:mark(1))}
        fn main(){
            match make(){A=>{io.println("A")} B=>{io.println("B")} C(a,b)=>{io.println(a) io.println(b)}}
            io.println("after")
        }''', b'once\n2\n1\n1\n2\nafter\n')
    # closed_generic_values_copy_match_and_return_natively
    f.program(r'''import std.io
        type CustomerId=distinct UInt64
        type InvoiceId=distinct UInt64
        struct Customer{id:CustomerId name:String}
        struct Envelope{result:Result<Optional<Customer>,InvoiceId> seq:UInt8}
        fn choose(n:Int)->Result<Optional<Customer>,InvoiceId>{
            if n==0{return Result<Optional<Customer>,InvoiceId>.Ok(value:Optional<Customer>.None())}
            if n==1{return Result<Optional<Customer>,InvoiceId>.Err(error:InvoiceId(18446744073709551615))}
            return Result<Optional<Customer>,InvoiceId>.Ok(value:Optional<Customer>.Some(value:Customer(name:"Ada",id:CustomerId(42))))
        }
        fn recurse(n:Int)->Envelope{if n==0{return Envelope(result:choose(2),seq:255)} return recurse(n-1)}
        fn show(x:Result<Optional<Customer>,InvoiceId>){
            match x{
                Ok(optional)=>{match optional{
                    None=>{io.println("missing")}
                    Some(customer)=>{io.println(unwrap(customer.id)) io.println(customer.name)}
                }}
                Err(error)=>{io.println(unwrap(error))}
            }
        }
        fn left(a:Optional<Int64>,b:Optional<Int>,c:Result<Bool,Int>)->Optional<Int>{match c{Ok(v)=>{if v{return a}else{return b}} Err(_)=>{return Optional<Int>.None()}}}
        fn mark()->Int{io.println("evaluate once") return 1}
        fn main(){
            var x=choose(0)
            let copy=x
            x=choose(1)
            show(copy)
            show(x)
            let envelope=recurse(6)
            io.println(envelope.seq)
            show(envelope.result)
            let answer=left(Optional<Int>.Some(value:7),Optional<Int64>.Some(value:8),Result<Bool,Int>.Ok(value:true))
            match answer{Optional<Int64>.Some(v)=>{io.println(v)} None=>{io.println(false)}}
            match choose(mark()){Err(id)=>{io.println(unwrap(id))} Ok(_)=>{io.println(false)}}
            io.println(1<2 && 2>=1)
        }''', b'missing\n18446744073709551615\n255\n42\nAda\n7\nevaluate once\n18446744073709551615\ntrue\n')
    # user_generic_functions_preserve_native_nominal_and_aggregate_abi
    f.program(r'''import std.io
        type Id=distinct UInt64
        type Invoice=distinct UInt64
        struct Row{id:Id name:String}
        enum Value{Empty Present(row:Row)}
        fn id<T>(v:T)->T{return v}
        fn right<A,B>(a:A,b:B)->B{return id::<B>(b)}
        fn go<T>(n:Int,v:T)->T{if n==0{return v} return again::<T>(n-1,v)}
        fn again<T>(n:Int,v:T)->T{return go::<T>(n,v)}
        fn wrap<T,E>(v:T,err:E,good:Bool)->Result<Optional<T>,E>{
            if good{return Result<Optional<T>,E>.Ok(value:Optional<T>.Some(value:v))}
            return Result<Optional<T>,E>.Err(error:err)
        }
        fn show<T>(v:Optional<T>)->T{match v{Optional<T>.Some(value)=>{return value} None=>{return show::<T>(v)}}}
        fn mark(n:Int)->Int{io.println(n) return n}
        fn main(){
            io.println(id::<Int>(mark(1)))
            io.println(id::<Int64>(2))
            io.println(id::<UInt64>(18446744073709551615))
            io.println(id::<Bool>(true))
            io.println(id::<String>("hello"))
            io.println(unwrap(id::<Id>(Id(42))))
            io.println(right::<Int,Int>(mark(3),mark(4)))
            var v=go::<Value>(5,Value.Present(row:Row(id:Id(99),name:"Ada")))
            let copy=v
            v=Value.Empty()
            match copy {Empty=>{io.println(false)} Present(row)=>{io.println(row.name) io.println(unwrap(row.id))}}
            let response=wrap::<Row,Invoice>(Row(id:Id(77),name:"Ivy"),Invoice(88),true)
            match response{Ok(o)=>{let row=show::<Row>(o) io.println(row.name) io.println(unwrap(row.id))} Err(_)=>{io.println(false)}}
            match wrap::<Row,Invoice>(Row(id:Id(77),name:"Ivy"),Invoice(88),false){Ok(_)=>{io.println(false)} Err(e)=>{io.println(unwrap(e))}}
            let n=id::<Int>(id::<Int64>(5))
            io.println(n<6 && n>=5)
        }''', b'1\n1\n2\n18446744073709551615\ntrue\nhello\n42\n3\n4\n4\nAda\n99\nIvy\n77\n88\ntrue\n')
    # user_generic_structs_and_enums_preserve_native_value_layout
    f.program(r'''import std.io
        type CustomerId=distinct UInt64
        type InvoiceId=distinct UInt64
        struct Box<T>{value:T}
        struct Pair<A,B>{first:A second:B}
        enum Choice<T,E>{Empty Value(value:T) Error(error:E)}
        struct Envelope{data:Choice<Pair<Box<CustomerId>,Optional<String>>,InvoiceId> seq:UInt8}
        fn wrap<T>(v:T)->Box<T>{return Box::<T>(value:v)}
        fn choose<T,E>(v:T,e:E,mode:Int)->Choice<T,E>{
            if mode==0{return Choice::<T,E>.Empty()}
            if mode==1{return Choice::<T,E>.Error(error:e)}
            return Choice::<T,E>.Value(value:v)
        }
        fn cycle<T>(n:Int,v:T)->T{if n==0{return v} return cycle::<T>(n-1,v)}
        fn mark(n:Int)->Int{io.println(n) return n}
        fn show(v:Choice<Pair<Box<CustomerId>,Optional<String>>,InvoiceId>){
            match v{
                Empty=>{io.println("empty")}
                Value(pair)=>{io.println(unwrap(pair.first.value)) match pair.second{Some(s)=>{io.println(s)} None=>{io.println("none")}}}
                Choice<Pair<Box<CustomerId>,Optional<String>>,InvoiceId>.Error(e)=>{io.println(unwrap(e))}
            }
        }
        fn main(){
            let numbers=Pair::<Int,Int>(second:mark(2),first:mark(1))
            io.println(numbers.first) io.println(numbers.second)
            let a:Box<Int>=Box::<Int64>(value:42)
            let b:Box<Box<Int64>>=Box::<Box<Int>>(value:a)
            io.println(b.value.value)
            let pair=Pair::<Box<CustomerId>,Optional<String>>(second:Optional<String>.Some(value:"Ada"),first:wrap::<CustomerId>(CustomerId(18446744073709551615)))
            var choice=choose::<Pair<Box<CustomerId>,Optional<String>>,InvoiceId>(pair,InvoiceId(88),2)
            let snapshot=choice
            choice=choose::<Pair<Box<CustomerId>,Optional<String>>,InvoiceId>(pair,InvoiceId(88),0)
            show(choice) show(snapshot)
            let envelope=cycle::<Envelope>(6,Envelope(data:choose::<Pair<Box<CustomerId>,Optional<String>>,InvoiceId>(pair,InvoiceId(88),1),seq:255))
            io.println(envelope.seq)
            show(envelope.data)
        }''', b'2\n1\n1\n2\n42\nempty\n18446744073709551615\nAda\n255\n88\n')
    # Max 64 tags, fully initialized seven-word enum payload, tag order
    # intentionally reversed in match.
    decl = " ".join(f"V{i}" for i in range(63))
    arms = " ".join(f"V{i}=>{{io.println(false)}}" for i in reversed(range(63)))
    f.program(f"import std.io enum E{{{decl} V63(a:Int,b:Int,c:Int,d:Int,e:Int,f:Int,g:Int)}} fn main(){{match E.V63(g:7,f:6,e:5,d:4,c:3,b:2,a:1){{V63(a,b,c,d,e,f,g)=>{{io.println(a+b+c+d+e+f+g)}} {arms}}}}}", b"28\n")
    # Exact 4096-word frame (256 eight-word locals + return temporaries);
    # large frame addresses require the full address materialization path.
    locals = "\n".join(f"let v{i}=make()" for i in range(256))
    f.program("import std.io struct Full{a:Int b:Int c:Int d:Int e:Int f:Int g:Int h:Int} fn make()->Full{return Full(a:1,b:2,c:3,d:4,e:5,f:6,g:7,h:8)} fn main(){"+locals+" io.println(v0.a) io.println(v255.h)}", b"1\n8\n")
    # Arithmetic and evaluation order within aggregate temporaries remain
    # checked, and a trap cannot execute a following field expression.
    f.program('import std.io struct P{a:Int8 b:Int8} fn mark()->Int8{io.println("after") return 1} fn main(){io.println("before") let p=P(a:Int8(127)+Int8(1),b:mark())}',b"before\n",70)
    f.program('import std.io enum E{A B(n:UInt8)} fn make()->E{return E.B(n:UInt8(255))} fn main(){match make(){A=>{} B(n)=>{io.println("before") io.println(n+UInt8(1))}}}',b"before\n",70)
    STATS["trap_programs"] += 2
    STATS["aggregate_value_programs"] += 10

def array_corpus(f):
    # Reuse exact independent 0.71 x86 value/range oracles while requiring
    # genuine target ELF and native execution when the host is AArch64.
    def case(label,body,defs="",want=None,status=0,repro=False,diag=None):
        source="import std.io\n"+defs+"\nfn main(){\n"+body+"\n}\n"
        if want is None:
            f.reject(source,reason=diag)
            STATS["array_rejections"]+=1
        else:
            f.program(source,want.encode(),status,repeat=repro)
            STATS["array_trap_programs" if status else "array_value_programs"]+=1
            if status: STATS["trap_programs"]+=1
    f.program((ROOT/"examples/fixed_arrays.xeo").read_text(),b"10\n20\n30\n40\n65\n",repeat=True)
    STATS["array_value_programs"]+=1
    case("demonstrate-native-index-length","let a:[UInt64;4]=[10,20,30,40]\nlet i:UInt64=2\nio.println(a[i])\nio.println(a.len)",want="30\n4\n",repro=True)
    case("copy-whole-reassignment","var a:[UInt8;3]=[1,2,3]\nlet b=a\na=[4,5,6]\nio.println(b[2])\nio.println(a[2])",want="3\n6\n")
    case("call-and-return-native-array","let v=make()\nlet w=echo(v)\nio.println(get(w,2))\nio.println(get(v,0))",defs="fn make()->[UInt64;3]{return [11,22,33]}\nfn echo(a:[UInt64;3])->[UInt64;3]{return a}\nfn get(a:[UInt64;3],i:UInt64)->UInt64{return a[i]}",want="33\n11\n")
    case("contextual-array-call-literal","io.println(get([5,6,7],1))",defs="fn get(a:[UInt8;3],i:UInt64)->UInt8{return a[i]}",want="6\n")
    case("signed-width-values","let a:[Int8;3]=[-128,0,127]\nio.println(a[0])\nio.println(a[1])\nio.println(a[2])",want="-128\n0\n127\n")
    case("maximum-UInt64-values","let a:[UInt64;2]=[0,18446744073709551615]\nlet i:UInt64=1\nio.println(a[i])",want="18446744073709551615\n")
    case("native-boolean-elements","let a:[Bool;2]=[true,false]\nio.println(a[0])\nio.println(a[1])",want="true\nfalse\n")
    case("nominal-element-preserved","let a:[MeterId;2]=[MeterId(7),MeterId(42)]\nio.println(unwrap(a[1]))",defs="type MeterId=distinct UInt64",want="42\n")
    case("native-struct-stride-and-hidden-return","let a:[Pair;3]=[Pair(a:1,b:2),Pair(a:3,b:4),Pair(a:5,b:65535)]\nlet v=pick(a,2)\nio.println(v.a)\nio.println(v.b)\nio.println(a[1].b)",defs="struct Pair{a:UInt64 b:UInt16}\nfn pick(v:[Pair;3],i:UInt64)->Pair{return v[i]}",want="5\n65535\n4\n",repro=True)
    case("struct-field-string-copy","let a:[Thing;2]=[Thing(name:\"first\",n:1),Thing(name:\"second\",n:2)]\nlet i:UInt64=1\nlet b=a[i]\nio.println(b.name)\nio.println(b.n)",defs="struct Thing{name:String n:UInt64}",want="second\n2\n")
    case("base-before-index-one-evaluation","io.println(make()[index()])",defs='fn make()->[UInt8;3]{io.println("base") return [5,6,7]}\nfn index()->UInt64{io.println("index") return 1}',want="base\nindex\n6\n")
    case("length-evaluates-base-once","io.println(make().len)",defs='fn make()->[UInt8;2]{io.println("once") return [5,6]}',want="once\n2\n")
    case("throwing-array-return-currently-unsupported", 'try {io.println(make().len)} catch Failure as e {io.println(unwrap(e))}',defs='type Failure=distinct UInt64\nfn make()->[UInt8;2] throws Failure {throw Failure(77)}')
    case("max-array-arg-and-return-copy","let a=make()\nlet b=echo(a)\nlet p=b[15]\nio.println(p.a)\nio.println(p.d)",defs="struct Quad{a:UInt64 b:UInt64 c:UInt64 d:UInt64}\nfn make()->[Quad;16]{return ["+",".join(f"Quad(a:{i},b:{i+1},c:{i+2},d:{i+3})" for i in range(16))+"]}\nfn echo(v:[Quad;16])->[Quad;16]{return v}",want="15\n18\n")
    case("mixed-affine-throw-array-literal-denied","let work=allocate(1)\ntry {let a:[Int;2]=[extract(work),fail()]} catch Failure as e {io.println(unwrap(e))}",defs="type Failure=distinct Int\nfn fail()->Int throws Failure {throw Failure(7)}")
    case("left-to-right-literal-initialization","let a:[UInt64;3]=[step(1),step(2),step(3)]\nio.println(a[2])",defs="fn step(x:UInt64)->UInt64{io.println(x) return x}",want="1\n2\n3\n3\n")
    case("max-64-qword-aggregate", "let v=make()\nlet p=v[15]\nio.println(p.a)\nio.println(p.d)",defs="struct Quad{a:UInt64 b:UInt64 c:UInt64 d:UInt64}\nfn make()->[Quad;16]{return ["+",".join(f"Quad(a:{i},b:{i+1},c:{i+2},d:{i+3})" for i in range(16))+"]}",want="15\n18\n")
    rng=random.Random(7132026)
    for n in range(1,17):
     vals=[rng.randrange(0,65536) for _ in range(n)];order=list(range(n));rng.shuffle(order)
     body=f"let a:[UInt16;{n}]=["+",".join(map(str,vals))+"]\n"
     for i in order:body+=f"io.println(read(a,{i}))\n"
     body+="io.println(a.len)"
     expected="".join(str(vals[i])+"\n" for i in order)+str(n)+"\n"
     case(f"differential-all-indexes-n{n}",body,defs=f"fn read(a:[UInt16;{n}],i:UInt64)->UInt16{{return a[i]}}",want=expected)
    for label,val in [("length-index",3),("length-plus-one",4),("max-u64-index",18446744073709551615)]:
     case("dynamic-"+label,f'let a:[UInt64;3]=[1,2,3]\nlet i=id({val})\nio.println("before")\nio.println(a[i])\nio.println("unreachable")',defs="fn id(n:UInt64)->UInt64{return n}",want="before\n",status=70)
    for label,body,defs in [
     ("zero-length","let a:[UInt8;0]=[]",""),
     ("too-many-elements","let a:[UInt8;17]=["+",".join("0" for _ in range(17))+"]",""),
     ("too-few-initializers","let a:[UInt8;3]=[1,2]",""),
     ("too-many-initializers","let a:[UInt8;2]=[1,2,3]",""),
     ("missing-context","let a=[1,2]",""),
     ("wrong-element-type","let a:[UInt8;2]=[true,2]",""),
     ("width-overflow","let a:[UInt8;2]=[256,2]",""),
     ("wrong-nominal-element","let a:[MeterId;1]=[InvoiceId(2)]","type MeterId=distinct UInt64\ntype InvoiceId=distinct UInt64"),
     ("implicit-nominal-conversion","let a:[MeterId;1]=[1]","type MeterId=distinct UInt64"),
     ("negative-index","let a:[UInt8;2]=[1,2]\nio.println(a[-1])",""),
     ("literal-index-equal-length","let a:[UInt8;2]=[1,2]\nio.println(a[2])",""),
     ("wrong-index-type","let a:[UInt8;2]=[1,2]\nlet i:UInt8=1\nio.println(a[i])",""),
     ("non-array-index","let a:UInt64=1\nio.println(a[0])",""),
     ("invalid-member","let a:[UInt8;1]=[1]\nio.println(a.count)",""),
     ("nested-array-type","let a:[[UInt8;2];2]=[[1,2],[3,4]]",""),
     ("direct-string-array","let a:[String;1]=[\"a\"]",""),
     ("affine-array","let a:[Owned<UInt8>;1]=[own(1)]",""),
     ("array-field","let a=Bad(v: 1)","struct Bad{v:[UInt8;1]}"),
     ("array-reference","let a:[UInt8;1]=[1]\nignore(a)","fn ignore(a:&[UInt8;1]){}"),
     ("element-mutation","var a:[UInt8;2]=[1,2]\na[0]=3",""),
     ("too-wide-layout","let a:[Five;16]=["+",".join("Five(a:1,b:2,c:3,d:4,e:5)" for _ in range(16))+"]","struct Five{a:UInt64 b:UInt64 c:UInt64 d:UInt64 e:UInt64}"),
     ("array-length-type-mismatch","let a:[UInt8;2]=[1,2]\nlet b:[UInt8;3]=a",""),
     ("array-equality-not-defined","let a:[UInt8;1]=[1]\nio.println(a==a)",""),
     ("dead-branch-invalid-index","let a:[UInt8;1]=[1]\nif false {io.println(a[1])}","")]:
     case(label,body,defs)
    # Independently exercise parser recursion through all newly-admitted shapes.
    case("deep-call-parser-limit","io.println("+"id("*180+"1"+")"*180+")",defs="fn id(x:UInt64)->UInt64{return x}",diag="PAR-002")
    case("deep-unary-parser-limit","io.println("+"!"*180+"true)",diag="PAR-002")
    case("deep-index-parser-limit","let a:[UInt64;1]=[0]\nio.println("+ "a["*180+"0"+"]"*180+")",diag="PAR-002")
    case("deep-array-literal-parser-limit","let a:[UInt64;1]="+ "["*180+"0"+"]"*180,diag="PAR-002")
    # Additional target concerns: odd-width stride and nested struct/string
    # elements, deep calls with both ordinary and hidden result registers,
    # index expression containing an index, ignored .len base still traps.
    case("odd-three-qword-struct-stride",
         'let a:[Record;3]=[Record(pair:Pair(a:1,b:2),name:"one"),Record(pair:Pair(a:3,b:4),name:"two"),Record(pair:Pair(a:5,b:6),name:"three")] let indices:[UInt64;2]=[2,1] let row=a[indices[0]] io.println(row.pair.b) io.println(row.name)',
         defs="struct Pair{a:UInt64 b:UInt64} struct Record{pair:Pair name:String}",want="6\nthree\n")
    case("array-recursive-hidden-result",
         "let result=recurse(8,[11,22,33]) io.println(result[1])",
         defs="fn recurse(n:UInt64,a:[UInt64;3])->[UInt64;3]{if n==0{return a} return recurse(n-1,a)}",
         want="22\n")
    case("mixed-five-argument-array-return",
         "let result=choose([1,2],42,[3,4],true,[5,6]) io.println(result[0]) io.println(result[1])",
         defs="fn choose(a:[UInt64;2],n:UInt64,b:[UInt64;2],flag:Bool,c:[UInt64;2])->[UInt64;2]{io.println(n) if flag{return [a[0]+b[0],c[1]]} return [0,0]}",
         want="42\n4\n6\n")
    case("len-evaluates-trapping-base",
         'io.println("before") io.println(make().len) io.println("after")',
         defs="fn make()->[UInt8;2]{return [UInt8(255)+UInt8(1),2]}",want="before\n",status=70)
    case("unused-array-argument-supported",
         "io.println(42)", defs="fn unused(a:[UInt64;2]){}",want="42\n")
    case("enum-array-elements-rejected","let a:[E;1]=[E.A()]",defs="enum E{A}")
    case("nominal-bool-array-elements-rejected","let a:[Flag;1]=[Flag(true)]",defs="type Flag=distinct Bool")
    case("nominal-string-array-elements-rejected",'let a:[Name;1]=[Name("x")]',defs="type Name=distinct String")
    case("array-enum-payload-rejected","let a=E.A(n:1)",defs="enum E{A(n:[UInt64;1])}")
    case("index-base-before-failing-index",
         'io.println(make()[bad()]) io.println("later")',
         defs='fn make()->[UInt64;2]{io.println("base") return [7,8]} fn bad()->UInt64{io.println("index") return 18446744073709551615}',
         want="base\nindex\n",status=70)
    # Sixteen-by-four-qword array. Exercise the actual 64-qword local copy,
    # index snapshot, nested frame and end-of-array offset on every element.
    quad="struct Quad{a:UInt64 b:UInt64 c:UInt64 d:UInt64}"
    fields=",".join(f"Quad(a:{i},b:{i+1},c:{i+2},d:{i+3})" for i in range(16))
    case("all-indexes-64-qword-aggregate",
         "let a=make() var i:UInt64=0 while i<a.len{let r=a[i] io.println(r.a+r.d) i+=1}",
         defs=quad+" fn make()->[Quad;16]{return ["+fields+"]}",
         want="".join(f"{2*i+3}\n" for i in range(16)))

def borrow_corpus(f):
    # Exact original independent 0.8 whole-local loan acceptance cases.
    R='fn read(x:&Int)->Int{return *x}'
    M='fn bump(x:&mut Int){*x+=1}'
    P='struct P{x:Int y:Int}'
    def case(label,body,defs,want=None,trap=False,repro=False,diag=None):
        source="import std.io\n"+defs+"\nfn main(){\n"+body+"\n}\n"
        if want is None and not trap:
            f.reject(source,reason=diag)
            STATS["borrow_rejections"]+=1
        else:
            f.program(source,(want or "").encode(),70 if trap else 0,repeat=repro)
            STATS["borrow_trap_programs" if trap else "borrow_value_programs"]+=1
            if trap: STATS["trap_programs"]+=1
    f.program((ROOT/"examples/borrowing.xeo").read_text(),b"42\n52\nAda\n",repeat=True)
    STATS["borrow_value_programs"]+=1
    case('shared-read','let x=41\nio.println(read(&x))',R,'41\n',repro=True)
    case('exclusive-update','var x=41\nbump(&mut x)\nio.println(x)',M,'42\n')
    case('sequential-borrows','var x=40\nbump(&mut x)\nbump(&mut x)\nio.println(read(&x))',M+'\n'+R,'42\n')
    case('same-shared','let x=21\nio.println(sum(&x,&x))','fn sum(a:&Int,b:&Int)->Int{return *a+*b}','42\n')
    case('disjoint-mut','var a=3\nvar b=7\nswap(&mut a,&mut b)\nio.println(a)\nio.println(b)','fn swap(a:&mut Int,b:&mut Int){let tmp = *a; *a = *b; *b = tmp}','7\n3\n')
    case('immutable-value-parameter','io.println(outer(42))',R+'\nfn outer(v:Int)->Int{return read(&v)}','42\n')
    case('borrowed-string','let a="hello"\nio.println(get(&a))','fn get(v:&String)->String{return *v}','hello\n')
    case('generic-read','let a="generic"\nio.println(get::<String>(&a))','fn get<T>(v:&T)->T{return *v}','generic\n')
    case('nominal-read','let a=MeterId(77)\nio.println(unwrap(get(&a)))','type MeterId=distinct UInt64\nfn get(v:&MeterId)->MeterId{return *v}','77\n')
    case('aggregate-read','let p=P(x:5,y:6)\nlet q=get(&p)\nio.println(q.y)',P+'\nfn get(p:&P)->P{return *p}','6\n')
    case('aggregate-replace','var p=P(x:5,y:6)\nreplace(&mut p)\nio.println(p.x)\nio.println(p.y)',P+'\nfn replace(p:&mut P){*p=P(x:40,y:2)}','40\n2\n')
    case('aggregate-snapshot','var p=P(x:5,y:6)\nshow(p,mutate(&mut p))\nio.println(p.x)',P+'\nfn mutate(p:&mut P)->Int{*p=P(x:9,y:7);return 1}\nfn show(p:P,x:Int){io.println(p.x)\nio.println(x)}','5\n1\n9\n')
    case('nested-sequential','var a=3\nio.println(add(touch(&mut a),touch(&mut a)))\nio.println(a)','fn touch(v:&mut Int)->Int{*v+=1;return *v}\nfn add(a:Int,b:Int)->Int{return a+b}','9\n5\n')
    case('scope-shadow','var n=1\nif true {var n=40\nbump(&mut n)\nio.println(n)}\nio.println(n)',M,'41\n1\n')
    case('narrow-overflow','var b:UInt8=255\nbump(&mut b)','fn bump(b:&mut UInt8){*b+=1}',trap=True)
    for name,body,defs in [
        ('unborrowed-argument','let x=1\nread(x)',R),
        ('exclusive-to-shared','var x=1\nread(&mut x)',R),
        ('shared-to-exclusive','var x=1\nbump(&x)',M),
        ('immutable-to-exclusive','let x=1\nbump(&mut x)',M),
        ('wrong-pointee','let x="x"\nread(&x)',R),
        ('borrow-local-type','let x=1\nlet b:&Int=&x',''),
        ('return-ref','let x=1\nf(&x)','fn f(x:&Int)->&Int{return x}'),
        ('store-field','let a=1\nlet x=Bad(v:&a)','struct Bad{v:&Int}'),
        ('store-generic','let a=1\nlet x=Optional<&Int>.Some(value:&a)',''),
        ('temporary-borrow','read(&41)',R),
        ('field-borrow','let p=P(x:1,y:2)\nread(&p.x)',P+'\n'+R),
        ('nonref-deref','let x=1\nio.println(*x)',''),
        ('reborrow','let x=1\nf(&x)',R+'\nfn f(x:&Int)->Int{return read(&x)}'),
        ('forward','let x=1\nf(&x)',R+'\nfn f(x:&Int)->Int{return read(x)}'),
        ('mutate-shared','var x=1\nf(&x)','fn f(x:&Int){*x=2}'),
        ('ref-rebind','var x=1\nf(&mut x)','fn f(x:&mut Int){x=2}'),
        ('same-exclusive','var x=1\nf(&mut x,&mut x)','fn f(a:&mut Int,b:&mut Int){}'),
        ('mixed-loan','var x=1\nf(&x,&mut x)','fn f(a:&Int,b:&mut Int){}'),
        ('mixed-loan-reverse','var x=1\nf(&mut x,&x)','fn f(a:&mut Int,b:&Int){}'),
        ('read-before-exclusive','var x=1\nf(x,&mut x)','fn f(v:Int,b:&mut Int){}'),
        ('read-after-exclusive','var x=1\nf(&mut x,x)','fn f(b:&mut Int,v:Int){}'),
        ('nested-mutable-shared','var x=1\nf(&x,touch(&mut x))','fn f(a:&Int,b:Int){}\nfn touch(v:&mut Int)->Int{*v+=1;return *v}'),
        ('nested-read-exclusive','var x=1\nf(&mut x,read(&x))',R+'\nfn f(a:&mut Int,b:Int){}'),
        ('nominal-mismatch','let a=InvoiceId(1)\nf(&a)','type AccountId=distinct UInt64 type InvoiceId=distinct UInt64 fn f(a:&AccountId){}'),
        ('out-of-scope','if true{let n=1}\nread(&n)',R),
        ('borrow-reference-type-argument','let a=1\nf::<&Int>(&a)','fn f<T>(a:T){}'),
        ('print-reference','let a=1\nf(&a)','fn f(a:&Int){io.println(a)}'),
        ('compare-reference','let a=1\nf(&a)','fn f(a:&Int){let b=a==a}'),
        ('aggregate-field-mutation','var p=P(x:1,y:2)\nf(&mut p)',P+'\nfn f(p:&mut P){(*p).x=8}'),
    ]: case(name,body,defs)
    # call_scoped_borrows_read_write_and_copy_native_values
    f.program(r'''import std.io
        type Id=distinct UInt64
        struct Row{id:Id name:String}
        enum State{Empty Found(row:Row)}
        fn read<T>(p:&T)->T{return *p}
        fn set<T>(p:&mut T,v:T){*p=v}
        fn bump(p:&mut Int)->Int{*p+=1 return *p}
        fn shared(a:&Int,b:&Int,c:Int)->Int{return *a+*b+c}
        fn change(p:&mut Row){let old=*p; *p=Row(id:Id(9),name:old.name)}
        fn state(p:&State)->String{match *p{Empty=>{return "empty"} Found(row)=>{return row.name}}}
        fn many(a:&mut Int,b:&mut Int,c:&Int,d:Int,e:Int,f:Int){*a=*c+d; *b=e+f}
        fn half(a:&mut Int,b:Int)->Int{*a=b/2 return *a}
        fn plus(a:Int,b:Int)->Int{return a+b}
        fn main(){
            var n=1
            io.println(bump(&mut n))
            io.println(shared(&n,&n,n))
            io.println(plus(bump(&mut n),read::<Int>(&n)))
            var m=0
            let k=3
            many(&mut n,&mut m,&k,4,5,6)
            io.println(n) io.println(m)
            io.println(half(&mut m,12))
            var row=Row(id:Id(42),name:"Ada")
            let before=read::<Row>(&row)
            change(&mut row)
            io.println(unwrap(before.id))
            io.println(unwrap(row.id))
            io.println(row.name)
            var s=State.Empty()
            set::<State>(&mut s,State.Found(row:row))
            io.println(state(&s))
            let snapshot=read::<State>(&s)
            set::<State>(&mut s,State.Empty())
            match snapshot{Empty=>{io.println(false)} Found(r)=>{io.println(unwrap(r.id))}}
            io.println(state(&s))
        }''', b'2\n6\n6\n7\n11\n6\n42\n9\nAda\nAda\n9\nempty\n')
    STATS["borrow_value_programs"]+=1
    # aggregate_value_arguments_snapshot_before_later_mutation
    f.program(r'''import std.io struct P{x:Int name:String}
        fn change(p:&mut P)->Int{*p=P(x:99,name:"new") return 1}
        fn show(p:P,n:Int){io.println(p.x) io.println(p.name) io.println(n)}
        fn main(){var p=P(x:42,name:"old") show(p,change(&mut p)) io.println(p.x) io.println(p.name)}''', b'42\nold\n1\n99\nnew\n')
    STATS["borrow_value_programs"]+=1

    # Cross-stage interactions and full-width checked compound mutation.
    case("borrow-copy-then-borrow-local",
         "var p=P(x:1,y:2) io.println(copy(&p)) io.println(p.x)",
         P+" fn local(p:&mut P){*p=P(x:99,y:88)} fn copy(p:&P)->Int{var q=*p local(&mut q) return q.x}",
         want="99\n1\n")
    case("disjoint-aggregate-assignment",
         "var a=P(x:1,y:2) let b=P(x:3,y:4) set(&mut a,&b) io.println(a.x) io.println(a.y) io.println(b.x)",
         P+" fn set(a:&mut P,b:&P){*a=*b}",want="3\n4\n3\n")
    case("borrow-value-into-fixed-array",
         "let a=P(x:10,y:20) let b=P(x:30,y:40) let rows:[P;2]=[copy(&a),copy(&b)] io.println(rows[1].y)",
         P+" fn copy(a:&P)->P{return *a}",want="40\n")
    case("nested-distinct-arguments",
         "let a=3 var b=5 io.println(combine(&a,touch(&mut b))) io.println(b)",
         "fn combine(a:&Int,b:Int)->Int{return *a+b} fn touch(a:&mut Int)->Int{*a+=1 return *a}",want="9\n6\n")
    case("borrowed-nominal-string-and-bool",
         'var a=Name("old") change(&mut a) io.println(unwrap(a)) var b=true toggle(&mut b) io.println(b)',
         'type Name=distinct String fn change(a:&mut Name){*a=Name("new")} fn toggle(b:&mut Bool){*b=!*b}',
         want="new\nfalse\n")
    case("signed-min-trap",'var a:Int64=-9223372036854775808 io.println("before") fail(&mut a) io.println("after")',
         "fn fail(a:&mut Int64){*a/=-1}",want="before\n",trap=True)
    case("unsigned-max-trap",'var a:UInt64=18446744073709551615 io.println("before") fail(&mut a) io.println("after")',
         "fn fail(a:&mut UInt64){*a+=1}",want="before\n",trap=True)
    case("nested-shared-mutation-reverse","var x=1 f(touch(&mut x),&x)",
         "fn f(a:Int,b:&Int){} fn touch(a:&mut Int)->Int{*a+=1 return *a}",diag="BORROW-003")
    case("nested-exclusive-short-circuit","var x=1 f(&x,false && touch(&mut x)>0)",
         "fn f(a:&Int,b:Bool){} fn touch(a:&mut Int)->Int{*a+=1 return *a}",diag="BORROW-003")
    case("exclusive-field-read","var p=P(x:1,y:2) f(&mut p,p.x)",
         P+" fn f(a:&mut P,b:Int){}",diag="BORROW-003")
    case("exclusive-array-literal-read","var x=1 f(&mut x,[x,2])",
         "fn f(a:&mut Int,b:[Int;2]){}",diag="BORROW-003")
    case("exclusive-index-nested-read","var x=1 let a:[Int;2]=[2,3] f(&mut x,a[index(&x)])",
         "fn f(a:&mut Int,b:Int){} fn index(a:&Int)->UInt64{return UInt64(*a)}",diag="BORROW-003")
    case("exclusive-array-length-base","var x=1 f(&mut x,make(&x).len)",
         "fn f(a:&mut Int,b:UInt64){} fn make(a:&Int)->[Int;2]{return [*a,2]}",diag="BORROW-003")
    case("array-reference-denied","let a:[Int;2]=[1,2] f(&a)","fn f(a:&[Int;2]){}",diag="TYPE-016")
    case("affine-reference-denied","let a=own(1) f(&a)","fn f(a:&Owned<Int>){}",diag="MOVE-001")
    case("exception-reference-denied","let a=1 f(&a)",
         "type Failure=distinct Int fn f(a:&Int){} fn bad() throws Failure{throw Failure(1)}",diag="EXC-004")

def local_loan_corpus(f):
    def positive(label,src,want):
        source="import std.io\n"+src
        exceptions="try{" in src
        finalizers="finally{" in src
        exe=f.program(source,want.encode(),loans=True,exceptions=exceptions,finalizers=finalizers)
        path=exe.parent.parent.parent/"main.xeo"
        ok([f.xeo,"check","--target","linux-aarch64",path])
        oracle=getattr(f,"http_x86_oracle",None)
        if oracle:
            old=path.parent/"baseline"
            ok([oracle,"build",path,"-o",old])
            r=proc([old]);assert (r.returncode,r.stdout)==(0,want.encode()),label
            STATS["local_loan_x86_oracles"]+=1
        STATS["local_loan_values"]+=1
    def negative(label,src,code="BORROW-004",heap=False):
        f.reject(("import std.heap\n" if heap else "")+src,manifest=heap_manifest(1) if heap else None,reason=code)
        STATS["local_loan_rejections"]+=1
    positive('shared independent local','fn main(){var x=5 let r=&x let s=&x io.println(*r+*s) x=7 io.println(x)}','10\n7\n')
    positive('exclusive sequential','fn main(){var x=1 let r=&mut x; *r=42 io.println(*r) let s=&mut x; *s+=2 io.println(*s) io.println(x)}','42\n44\n44\n')
    positive('condition last use','fn main(){var x=3 let r=&x if *r==3{x=9}else{x=8} io.println(x)}','9\n')
    for flag in ('true','false'):
     positive('branch '+flag,f'fn choose(b:Bool){{var x=3 let r=&x if b{{io.println(*r)}}else{{x=7 io.println(x)}} x=9 io.println(x)}} fn main(){{choose({flag})}}',('3' if flag=='true' else '7')+'\n9\n')
    positive('loop reentry','fn main(){var x:UInt64=0 while x<1000{let r=&mut x; *r+=1} io.println(x)}','1000\n')
    positive('loop exit last-use','fn main(){var x=0 let r=&mut x while *r<1000{*r+=1} io.println(x)}','1000\n')
    positive('root shadowing','fn main(){var x=1 let outer=&mut x if true{var x=5 let inner=&mut x; *inner+=1 io.println(*inner) io.println(x)} *outer+=2 io.println(*outer) io.println(x)}','6\n6\n3\n3\n')
    positive('enum tag read last use','enum E{A(v:Int) B} fn main(){var e=E.A(v:6) let r=&e match *r{A(v)=>{io.println(v) e=E.B()} B=>{e=E.A(v:7)}} match e {A(v)=>{io.println(v)} B=>{io.println(8)}}}','6\n8\n')
    positive('struct copy return','struct P{x:Int y:Int} fn f()->P{var p=P(x:3,y:4) let edit=&mut p; *edit=P(x:5,y:6) return *edit} fn main(){let p=f() io.println(p.x+p.y)}','11\n')
    positive('ordinary ref call interop','fn read(v:&Int)->Int{return *v} fn bump(v:&mut Int){*v+=1} fn main(){var x=8 let r=&x io.println(read(&x)+*r) bump(&mut x) io.println(x)}','16\n9\n')
    positive('recoverable caught loan','type Fault=distinct Int fn fail() throws Fault{throw Fault(9)} fn main(){var x=8 let r=&mut x try{*r+=1 fail()}catch Fault{io.println(*r)}finally{*r+=2} io.println(x)}','9\n11\n')
    positive('finally on early return','fn f()->Int{var x=3 let r=&x try{return 8}finally{io.println(*r)}} fn main(){io.println(f())}','3\n8\n')
    positive('local loan abandoned before catch','type Fault=distinct Int fn fail() throws Fault{throw Fault(1)} fn main(){var x=1 try{let r=&mut x; *r+=1 fail()}catch Fault{x+=3} io.println(x)}','5\n')
    positive('64 simultaneous shared loans','fn main(){var x=1 '+''.join(f'let r{i}=&x ' for i in range(64))+' io.println('+'+'.join(f'*r{i}' for i in range(64))+') x=2 io.println(x)}','64\n2\n')
    N=[('shared write','fn main(){var x=1 let r=&x x=2 let y=*r}'),('exclusive read','fn main(){var x=1 let r=&mut x let a=x let y=*r}'),('exclusive direct write','fn main(){var x=1 let r=&mut x x=2 let y=*r}'),('shared exclusive overlap','fn main(){var x=1 let r=&x let s=&mut x let y=*r+*s}'),('exclusive shared overlap','fn main(){var x=1 let r=&mut x let s=&x let y=*r+*s}'),('two exclusive overlap','fn main(){var x=1 let r=&mut x let s=&mut x let y=*r+*s}'),('exclusive nested borrow','fn g(v:&Int)->Int{return *v} fn main(){var x=1 let r=&mut x let y=g(&x)+*r}'),('shared nested mut','fn g(v:&mut Int)->Int{*v+=1 return *v} fn main(){var x=1 let r=&x let y=g(&mut x)+*r}'),('branch merge','fn main(){var x=1 let r=&x if true{x=2}else{} let y=*r}'),('loop backedge','fn main(){var x=1 var n=0 let r=&x while n<2{let y=*r x=2 n+=1}}'),('catch liveness','type Fault=distinct Int fn fail() throws Fault{throw Fault(1)} fn main(){var x=1 let r=&x try{x=2 fail()}catch Fault{let y=*r}}'),('finally liveness','type Fault=distinct Int fn fail() throws Fault{throw Fault(1)} fn main(){var x=1 let r=&x try{fail()}catch Fault{x=2}finally{let y=*r}}'),('return through finally','fn f()->Int{var x=1 let r=&x try{x=2 return 3}finally{let y=*r}} fn main(){let y=f()}'),('whole-expression write','fn main(){var x=1 let r=&x x=*r}'),('array root','fn main(){let x:[Int;2]=[1,2] let r=&x}'),('affine root','fn main(){let x=own(1) let r=&x}'),('arena root','fn main(){let x=allocate(1) let r=&x}'),('65 loans','fn main(){let x=1 '+''.join(f'let r{i}=&x ' for i in range(65))+'}')]
    for label,src in N: negative(label,src)
    negative('approved heap root','fn main(){let h=heap.box(1) let r=&h}',heap=True)
    for label,src in [('reference copy','fn main(){let x=1 let r=&x let s=r}'),('reference reborrow','fn main(){let x=1 let r=&x let s=&r}'),('ref forwarding','fn f(v:&Int){} fn main(){let x=1 let r=&x f(r)}'),('ref return','fn f()->Int{let x=1 let r=&x return r} fn main(){let y=f()}'),('ref container','fn main(){let x=1 let r=&x let a:[Int;1]=[r]}'),('write shared','fn main(){var x=1 let r=&x; *r=2}'),('mut immutable','fn main(){let x=1 let r=&mut x}'),('ref rebind','fn main(){var x=1 let r=&x r=&x}'),('subobject root','struct P{x:Int} fn main(){let p=P(x:1) let r=&p.x}')]: negative(label,src,code=None)
    positive("upstream example",(ROOT/"examples/inferred_loans.xeo").read_text().replace("import std.io",""),"42\n68\n68\n0\n1\n2\n")
    positive("unused local loan","fn main(){let x=1 let r=&x io.println(x)}","1\n")
    negative("other affine wrapper","fn main(){let x=1 let r=&x let o=own(1)}",code="TARGET-002")
    negative("mixed arena","fn main(){let x=1 let r=&x let o=allocate(1)}",code="TARGET-002")
    negative("mixed heap","fn main(){let x=1 let r=&x let o=heap.box(1)}",code="TARGET-002",heap=True)
    negative("mixed finite proof","fn f(x:Bool)->Bool ensures result==x{return x} fn main(){let x=1 let r=&x}",code="TARGET-002")
    negative("exception signature still rejects parameter reference","type E=distinct Int fn f(x:&Int) throws E{throw E(1)} fn main(){let x=1 let r=&x}",code="EXC-004")

def owned_corpus(f):
    # Exact independent 0.9 source acceptance, with actual ARM ELF evidence.
    def case(label,body,defs="",want=None,repro=False,diag=None,status=0):
        source="import std.io\n"+defs+"\nfn main(){\n"+body+"\n}\n"
        if want is None:
            f.reject(source,reason=diag)
            STATS["owned_rejections"]+=1
        else:
            f.program(source,want.encode(),status,repeat=repro)
            STATS["owned_trap_programs" if status else "owned_value_programs"]+=1
            if status: STATS["trap_programs"]+=1
    f.program((ROOT/"examples/ownership.xeo").read_text(),b"42\n2\n",repeat=True)
    STATS["owned_value_programs"]+=1
    case('move-local','let a=own(41)\nlet b=a\nio.println(take(b))',want='41\n',repro=True)
    case('move-string','let a=own("hello")\nlet b=a\nio.println(take(b))',want='hello\n')
    case('move-nominal','let a=own(Id(13))\nlet b=a\nio.println(unwrap(take(b)))','type Id=distinct UInt64','13\n')
    case('move-return','let a=own(42)\nlet b=transfer(a)\nio.println(take(b))','fn transfer(a:Owned<Int>)->Owned<Int>{return a}','42\n')
    case('generic','let a=own(UInt16(65535))\nlet b=transfer::<UInt16>(a)\nio.println(take(b))','fn transfer<T>(a:Owned<T>)->Owned<T>{return a}','65535\n')
    case('reinitialize','var a=own(1)\nio.println(take(a))\na=own(2)\nio.println(take(a))',want='1\n2\n')
    case('self-rebind','var a=own(9)\na=a\nio.println(take(a))',want='9\n')
    case('branch-reinit','var a=own(1)\nlet n=take(a)\nif false{a=own(2)}else{a=own(3)}\nio.println(take(a))',want='3\n')
    case('terminated-branch','io.println(f(false))\nio.println(f(true))','fn f(flag:Bool)->Int{let a=own(7) if flag{return take(a)} return take(a)}','7\n7\n')
    case('terminated-match','io.println(f(E.A()))\nio.println(f(E.B()))','enum E{A B} fn f(e:E)->Int{let a=own(8) match e{A=>{return take(a)} B=>{}} return take(a)}','8\n8\n')
    case('loop-reinit','var a=own(10)\nvar i=0\nwhile i<3{let v=take(a) a=own(v+1) i+=1}\nio.println(take(a))',want='13\n')
    case('loop-local','var i=0\nwhile i<3{let a=own(i) io.println(take(a)) i+=1}',want='0\n1\n2\n')
    case('short-circuit','let a=own(true)\nif false && take(a){io.println("bad")}else{io.println("no")}',want='no\n')
    case('shadow','let a=own(1)\nif true{let a=own(2) io.println(take(a))}\nio.println(take(a))',want='2\n1\n')
    case('copy-payload','let a=take(own(9))\nlet b=own(a)\nlet c=own(a)\nio.println(take(b)+take(c))',want='18\n')
    for name,body,defs in [
        ('move-twice','let a=own(1)\nlet b=a\nlet c=a',''),
        ('take-twice','let a=own(1)\nlet b=take(a)\nlet c=take(a)',''),
        ('call-twice','let a=own(1)\nf(a)\nf(a)','fn f(a:Owned<Int>){}'),
        ('same-args','let a=own(1)\nf(a,a)','fn f(a:Owned<Int>,b:Owned<Int>){}'),
        ('take-args','let a=own(1)\nf(take(a),take(a))','fn f(a:Int,b:Int){}'),
        ('return-consumed','f(own(1))','fn f(a:Owned<Int>)->Owned<Int>{ let b=a return a }'),
        ('rebind-from-dead','var a=own(1)\nlet b=take(a)\na=a',''),
        ('rebind-let','let a=own(1)\nlet b=take(a)\na=own(2)',''),
        ('branch-uncertain','let a=own(1)\nif false{let n=take(a)}\nlet b=take(a)',''),
        ('branch-reinit-only-one','var a=own(1)\nlet b=take(a)\nif true{a=own(2)}\nlet c=take(a)',''),
        ('short-circuit-uncertain','let a=own(true)\nlet b=false && take(a)\nlet c=take(a)',''),
        ('short-circuit-left','let a=own(true)\nlet b=take(a) || take(a)',''),
        ('loop-consume','let a=own(1)\nwhile false{let b=take(a)}',''),
        ('loop-condition','let a=own(true)\nwhile take(a){}',''),
        ('zero-iteration','var a=own(1)\nlet b=take(a)\nwhile false{a=own(2)}\nlet c=take(a)',''),
        ('match-uncertain','let a=own(1)\nmatch E.A(){A=>{let b=take(a)} B=>{}}\nlet c=take(a)','enum E{A B}'),
        ('wrong-payload','let a:Owned<Bool>=own(1)',''),
        ('narrowing','let a:Owned<UInt8>=own(255)',''),
        ('nested-owner','let a=own(1)\nlet b=own(a)',''),
        ('nested-optional','let a=Optional<Owned<Int>>.None()',''),
        ('owned-struct','let a=own(P(x:1))','struct P{x:Int}'),
        ('owner-field','', 'struct P{x:Owned<Int>}'),
        ('owner-enum','', 'enum E{V(x:Owned<Int>)}'),
        ('owner-generic-arg','f::<Owned<Int>>()','fn f<T>(){}'),
        ('owner-reference-type','', 'fn f(a:&Owned<Int>){}'),
        ('owner-borrow','let a=own(1)\nf(&a)','fn f(a:&Int){}'),
        ('owner-borrow-after-move','var a=own(1)\nlet b=take(a)\nf(&mut a)','fn f(a:&mut Int){}'),
        ('owner-print','let a=own(1)\nio.println(a)',''),
        ('owner-unwrap','let a=own(1)\nlet b=unwrap(a)',''),
        ('owner-compare','let a=own(1)\nlet b=a==a',''),
        ('owner-cast','let a=own(1)\nlet b=Int(a)','')
    ]:case(name,body,defs)
    # affine_ownership_moves_native_scalar_payloads_and_preserves_control_flow
    f.program(r'''import std.io
        type Id=distinct UInt64
        enum Choice{A B}
        fn pass<T>(a:Owned<T>)->Owned<T>{return a}
        fn choose(flag:Bool,a:Owned<Int>)->Int{if flag{return take(a)} return take(a)+1}
        fn select(c:Choice,a:Owned<Int>)->Int{match c{A=>{return take(a)} B=>{}} return take(a)+2}
        fn main(){
            let a=own(Id(18446744073709551615))
            let b=pass::<Id>(a)
            io.println(unwrap(take(b)))
            var x=own(1)
            let old=take(x)
            io.println(old)
            if true{x=own(2)}else{x=own(3)}
            x=x
            var i=0
            while i<3{let n=take(x) x=own(n+1) i+=1}
            io.println(take(x))
            io.println(choose(true,own(10)))
            io.println(choose(false,own(10)))
            io.println(select(Choice.B(),own(20)))
            let flag=own(true)
            io.println(false && take(flag))
            let s=own("Ada")
            io.println(take(pass::<String>(s)))
        }''', b'18446744073709551615\n1\n5\n10\n11\n22\nfalse\nAda\n')
    STATS["owned_value_programs"]+=1

    case("discard-live-wrapper-and-replace","var a=own(1) a=own(2) io.println(take(a))",want="2\n")
    case("scope-discard-no-resource","var i=0 while i<20{let unused=own(i) i+=1} io.println(i)",want="20\n")
    case("recursive-owner-transfer","io.println(take(pass(8,own(UInt64(18446744073709551615)))))",
         "fn pass(n:Int,a:Owned<UInt64>)->Owned<UInt64>{if n==0{return a} return pass(n-1,a)}",want="18446744073709551615\n")
    case("six-word-owned-mixed-abi","io.println(f(own(1),own(2),3,own(4),5,own(6)))",
         "fn f(a:Owned<Int>,b:Owned<Int>,c:Int,d:Owned<Int>,e:Int,f:Owned<Int>)->Int{return take(a)+take(b)+c+take(d)+e+take(f)}",want="21\n")
    case("owned-to-copied-aggregate-return","let p=make(own(42)) io.println(p.a) io.println(p.b)",
         "struct Pair{a:Int b:Int} fn make(a:Owned<Int>)->Pair{return Pair(a:take(a),b:7)}",want="42\n7\n")
    case("owned-payload-in-array","let a=own(UInt64(7)) let b=own(UInt64(8)) let c:[UInt64;2]=[take(a),take(b)] io.println(c[1])",want="8\n")
    case("owned-payload-then-ordinary-borrow","let a=own(41) var b=take(a) bump(&mut b) io.println(b)",
         "fn bump(a:&mut Int){*a+=1}",want="42\n")
    case("match-all-continuing-reinit","var a=own(1) let n=take(a) match E.B(){A=>{a=own(2)} B=>{a=own(3)}} io.println(take(a))",
         "enum E{A B}",want="3\n")
    case("terminated-loop-branch","io.println(f(true,own(6))) io.println(f(false,own(7)))",
         "fn f(flag:Bool,a:Owned<Int>)->Int{while flag{return take(a)} return take(a)}",want="6\n7\n")
    case("branch-maybe-moved-fresh-replacement","var a=own(1) if true{let x=take(a)} a=own(9) io.println(take(a))",want="9\n")
    case("logical-owner-not-unique-payload","let v=9 let a=own(v) let b=own(v) io.println(take(a)+take(b)+v)",want="27\n")
    case("owned-checked-arithmetic-trap",'let a=own(UInt8(255)) io.println("before") io.println(take(a)+UInt8(1)) io.println("after")',want="before\n",status=70)
    case("affine-copy-by-ordinary-call","let a=own(1) f(a)","fn f(a:Int){}")
    case("affine-array-element","let a:[Owned<Int>;1]=[own(1)]")
    case("affine-struct-fields","let a=own(1) let b=P(a:a)","struct P{a:Owned<Int>}")
    case("affine-reference-parameter","let a=own(1) f(&a)","fn f(a:&Owned<Int>){}",diag="MOVE-001")
    case("exception-affine-signature","let a=own(1) f(a)","type Failure=distinct Int fn f(a:Owned<Int>){} fn bad() throws Failure{throw Failure(1)}",diag="EXC-004")
    case("owned-typed-throw-unsupported","let a=own(1) bad()", "type Failure=distinct Int fn bad() throws Failure{throw Failure(1)}")
    case("move-in-array-index-and-later-reuse","let a=own(UInt64(1)) let v:[UInt64;2]=[1,2] io.println(v[take(a)]) io.println(take(a))",diag="MOVE-002")
    case("move-in-aggregate-and-later-reuse","let a=own(1) let p=P(a:take(a),b:take(a))","struct P{a:Int b:Int}",diag="MOVE-002")
    case("owner-borrow-after-reinit","var a=own(1) let n=take(a) a=own(2) f(&mut a)","fn f(a:&mut Int){}")

def arena_corpus(f):
    # Existing independent 0.10 allocation, capacity and normal cleanup tests.
    def case(label,body,defs="",want=None,status=None,repro=False,diag=None):
        source="import std.io\n"+defs+"\nfn main(){\n"+body+"\n}\n"
        if want is None and status is None:
            f.reject(source,reason=diag)
            STATS["arena_rejections"]+=1
        else:
            f.program(source,(want or "").encode(),status or 0,repeat=repro,arena=True)
            STATS["arena_trap_programs" if status else "arena_value_programs"]+=1
            if status: STATS["trap_programs"]+=1
    f.program((ROOT/"examples/arena.xeo").read_text(),b"42\n1000\n",repeat=True,arena=True)
    STATS["arena_value_programs"]+=1
    case('direct-use','let x=allocate(42)\nio.println(extract(x))',want='42\n',repro=True)
    case('temporary-extract','io.println(extract(allocate(17)))',want='17\n')
    case('string','let x=allocate("hello")\nio.println(extract(x))',want='hello\n')
    case('numeric-width','let a:ArenaBox<UInt8>=allocate(UInt8(255))\nio.println(extract(a))',want='255\n')
    case('nominal','let n=allocate(Id(83))\nio.println(unwrap(extract(n)))','type Id=distinct UInt64','83\n')
    case('generic-return','let n=pass::<Int>(allocate(19))\nio.println(extract(n))','fn pass<T>(x:ArenaBox<T>)->ArenaBox<T>{return x}','19\n')
    case('move-rebind','var n=allocate(1)\nn=n\nio.println(extract(n))',want='1\n')
    case('reassign-release','var n=allocate(0)\nvar i=0\nwhile i<1000{n=allocate(i) i+=1}\nio.println(extract(n))',want='999\n')
    case('explicit-drop-reuse','var i=0\nwhile i<2000{drop(allocate(i)) i+=1}\nio.println(i)',want='2000\n')
    case('lexical-scope-reuse','var i=0\nwhile i<3000{let n=allocate(i) i+=1}\nio.println(i)',want='3000\n')
    case('conditional-cleanup','var i=0\nwhile i<1000{let n=allocate(i) if i%2==0{drop(n)} i+=1}\nio.println(i)',want='1000\n')
    case('match-cleanup','var i=0\nwhile i<1000{match E.A(){A=>{let n=allocate(i)} B=>{let n=allocate(1)}} i+=1}\nio.println(i)','enum E{A B}','1000\n')
    case('parameter-cleanup','var i=0\nwhile i<2000{consume(allocate(i)) i+=1}\nio.println(i)','fn consume(n:ArenaBox<Int>){}','2000\n')
    case('early-return-cleanup','var i=0\nwhile i<1000{let n=go(i) i+=1}\nio.println(i)','fn go(x:Int)->Int{let a=allocate(x) if x>=0{return x} return 0}','1000\n')
    case('aggregate-return-cleanup','var i=0\nwhile i<1000{let p=go(i) i+=1}\nlet p=go(7)\nio.println(p.x)','struct P{x:Int} fn go(n:Int)->P{let a=allocate(n) return P(x:n)}','7\n')
    case('owner-return-cleanup','var i=0\nwhile i<1000{let a=go(allocate(i)) let b=extract(a) i+=1}\nio.println(i)','fn go(n:ArenaBox<Int>)->ArenaBox<Int>{let t=allocate(0) return n}','1000\n')
    case('recursive-return','let a=go(allocate(42),12)\nio.println(extract(a))','fn go(a:ArenaBox<Int>,n:Int)->ArenaBox<Int>{if n==0{return a}let tmp=allocate(n) return go(a,n-1)}','42\n')
    live='\n'.join(f'let n{i}=allocate({i})' for i in range(128))
    case('exact-capacity',live+'\nio.println(extract(n127))',want='127\n')
    case('capacity-fatal',live+'\nlet overflow=allocate(999)',status=72)
    case('full-then-release',live+'\ndrop(n0)\nlet next=allocate(999)\nio.println(extract(next))',want='999\n')
    live_var=live.replace('let n0=','var n0=',1)
    case('rhs-before-drop',live_var+'\nn0=allocate(999)',status=72)
    for name,body,defs in [
        ('double-extract','let n=allocate(1)\nlet a=extract(n)\nlet b=extract(n)',''),
        ('drop-then-extract','let n=allocate(1)\ndrop(n)\nlet a=extract(n)',''),
        ('move-then-drop','let n=allocate(1)\nlet b=n\ndrop(n)',''),
        ('double-arg','let n=allocate(1)\nf(n,n)','fn f(a:ArenaBox<Int>,b:ArenaBox<Int>){}'),
        ('after-conditional','let n=allocate(1)\nif true{drop(n)}\nlet a=extract(n)',''),
        ('loop-consume','let n=allocate(1)\nwhile false{drop(n)}',''),
        ('wrong-type','let n:ArenaBox<Bool>=allocate(1)',''),
        ('implicit-narrow','let n:ArenaBox<UInt8>=allocate(1)',''),
        ('wrong-extract','let n=extract(1)',''),
        ('wrong-drop','drop(1)',''),
        ('owned-instead-of-arena','let n=own(1)\ndrop(n)',''),
        ('nested-arena','let n=allocate(allocate(1))',''),
        ('nested-owned','let n=allocate(own(1))',''),
        ('allocate-aggregate','let n=allocate(P(x:1))','struct P{x:Int}'),
        ('arena-field','', 'struct P{x:ArenaBox<Int>}'),
        ('arena-enum','', 'enum E{V(x:ArenaBox<Int>)}'),
        ('optional-arena','let n=Optional<ArenaBox<Int>>.None()',''),
        ('explicit-generic-arg','f::<ArenaBox<Int>>()','fn f<T>(){}'),
        ('borrow-arena','let n=allocate(1)\nf(&n)','fn f(a:&Int){}'),
        ('arena-reference-type','','fn f(a:&ArenaBox<Int>){}'),
        ('print-handle','let n=allocate(1)\nio.println(n)',''),
        ('cast-handle','let n=allocate(1)\nlet a=Int(n)',''),
        ('compare-handle','let n=allocate(1)\nlet a=n==n',''),
        ('unused-temp','allocate(1)',''),
        ('self-reinit-moved','var n=allocate(1)\ndrop(n)\nn=n',''),
    ]:case(name,body,defs)
    # arena_scope_cleanup_reassignment_returns_and_temporary_transfers
    f.program(r'''import std.io
        type Id=distinct UInt64
        struct P{x:Int}
        enum Choice{A B}
        fn pass<T>(a:ArenaBox<T>)->ArenaBox<T>{
            let extra=allocate(0)
            return a
        }
        fn recurse(n:Int,a:ArenaBox<Int>)->ArenaBox<Int>{
            let extra=allocate(n)
            if n==0{return a}
            return recurse(n-1,a)
        }
        fn consume(a:ArenaBox<Int>){let extra=allocate(1)}
        fn early(flag:Bool)->Int{
            let a=allocate(7)
            if flag{return extract(a)}
            return 2
        }
        fn aggregate()->P{let a=allocate(42) return P(x:10)}
        fn main(){
            let a=pass::<Id>(allocate(Id(18446744073709551615)))
            io.println(unwrap(extract(a)))
            let b=recurse(10,allocate(55))
            io.println(extract(b))
            var i=0
            var value=allocate(0)
            while i<4000{
                let local=allocate(i)
                if i%2==0{let n=extract(local)}else{let other=allocate(i)}
                match Choice.B(){A=>{let x=allocate(1)} B=>{let y=allocate(2)}}
                consume(allocate(i))
                let n=early(i%2==0)
                let p=aggregate()
                value=allocate(n+p.x)
                value=value
                i+=1
            }
            io.println(extract(value))
            io.println(extract(allocate("Ada")))
            drop(allocate(99))
        }''', b'18446744073709551615\n55\n12\nAda\n',arena=True)
    STATS["arena_value_programs"]+=1

    # Cross-stage cleanup and sealed image profile variations.
    f.program("fn main(){drop(allocate(1))}",stdout=False,arena=True,repeat=True)
    STATS["arena_value_programs"]+=1
    f.program('import std.io fn main(){io.println(extract(allocate(42)))}',b"42\n",
              manifest='[security]\ndefault="deny"\n[console]\nstdout=true\n',arena=True,compiler=True,repeat=True)
    STATS["arena_value_programs"]+=1
    case("mixed-scalar-owned-arena","let a=own(1) let b=allocate(take(a)+2) io.println(extract(b))",want="3\n")
    case("signed-min-arena","let a=allocate(Int64(-9223372036854775808)) io.println(extract(a))",want="-9223372036854775808\n")
    case("six-arena-argument-abi","io.println(sum(allocate(1),allocate(2),allocate(3),allocate(4),allocate(5),allocate(6)))",
         "fn sum(a:ArenaBox<Int>,b:ArenaBox<Int>,c:ArenaBox<Int>,d:ArenaBox<Int>,e:ArenaBox<Int>,f:ArenaBox<Int>)->Int{return extract(a)+extract(b)+extract(c)+extract(d)+extract(e)+extract(f)}",want="21\n")
    case("arena-extracted-aggregate-array","let a=allocate(UInt64(5)) let b=allocate(UInt64(7)) let rows:[UInt64;2]=[extract(a),extract(b)] io.println(rows[0]+rows[1])",want="12\n")
    case("arena-extract-ordinary-borrow","let a=allocate(41) var b=extract(a) bump(&mut b) io.println(b)","fn bump(a:&mut Int){*a+=1}",want="42\n")
    case("arena-fatal-arithmetic",'let a=allocate(UInt8(255)) io.println("before") io.println(extract(a)+UInt8(1)) io.println("after")',want="before\n",status=70)
    case("arena-affine-array","let a:[ArenaBox<Int>;1]=[allocate(1)]")
    case("arena-to-owned-wrap","let a=allocate(1) let b=own(a)")
    case("arena-borrow-after-reinit","var a=allocate(1) drop(a) a=allocate(2) f(&mut a)","fn f(a:&mut Int){}")
    # A declared callable arena operation is retained even if main does not
    # use it: emitted helper footprint must still match resolved IR exactly.
    f.program("fn unused(){drop(allocate(1))} fn main(){}",stdout=False,arena=True)
    STATS["arena_value_programs"]+=1
    # Pure owner and pure scalar builds are independently inspected above:
    # neither permits any writable PT_LOAD or arena sidecar fields.

def arena_map_probe(f, combined=False):
    # This test process deliberately waits in Xeo after notifying the host.
    # Native host reads that child's own maps, checks arena pages, then stops
    # only this test process. Cross mode cannot claim effective mappings.
    d=f.folder()
    source=d/"map.xeo"
    source.write_text('import std.io type E=distinct Int fn main(){let a=allocate(1) try{let b=allocate(2) throw E(1)}catch E{}finally{drop(allocate(3))} io.println("ready") while true{}}' if combined else 'import std.io fn main(){let a=allocate(1) io.println("ready") while true{}}')
    ok([f.xeo,"build","--target","linux-aarch64",source])
    exe=d/"build/linux-aarch64/map"
    inspect(exe,source,True,arena=True,exceptions=combined,finalizers=combined)
    if not f.native:
        return
    image=exe.read_bytes()
    phoff=struct.unpack_from("<Q",image,32)[0]
    phnum=struct.unpack_from("<H",image,56)[0]
    rw=[]
    for i in range(phnum):
        kind,flags,off,va,pa,filesz,memsz,align=struct.unpack_from("<IIQQQQQQ",image,phoff+i*56)
        if kind==1 and flags&2: rw.append((va,va+memsz))
    assert len(rw)==1
    child=subprocess.Popen([str(exe)],stdout=subprocess.PIPE,stderr=subprocess.PIPE)
    try:
        with selectors.DefaultSelector() as sel:
            sel.register(child.stdout,selectors.EVENT_READ)
            assert sel.select(10),"arena child never reached user code"
            assert child.stdout.readline()==b"ready\n"
        maps=Path(f"/proc/{child.pid}/maps").read_text()
        containing=[]
        for line in maps.splitlines():
            region,permissions,*_=line.split()
            lo,hi=(int(x,16) for x in region.split("-"))
            if lo<=rw[0][0] and hi>=rw[0][1]:
                containing.append((lo,hi,permissions))
        assert len(containing)==1 and containing[0][2]=="rw-p",maps
        STATS["arena_live_mapping_checks"]+=1
        STATS["native_programs_executed"]+=1
    finally:
        child.terminate()
        try: child.communicate(timeout=5)
        except subprocess.TimeoutExpired:
            child.kill()
            child.communicate()

def exception_corpus(f):
    # Historical 0.11 independent value/effect tests, actual ARM targets.
    E='type Failure=distinct Int'
    F=E+'\nfn fail(n:Int)->Int throws Failure{throw Failure(n)}'
    def case(label,body,defs="",want=None,status=None,repro=False,diag=None):
        source="import std.io\n"+defs+"\nfn main(){\n"+body+"\n}\n"
        if want is None and status is None:
            f.reject(source,reason=diag)
            STATS["exception_rejections"]+=1
        else:
            f.program(source,(want or "").encode(),status or 0,repeat=repro,exceptions=True)
            STATS["exception_trap_programs" if status else "exception_value_programs"]+=1
            if status: STATS["trap_programs"]+=1
    f.program((ROOT/"examples/exceptions.xeo").read_text(),b"Ada\n99\nFinished\n",repeat=True,exceptions=True)
    STATS["exception_value_programs"]+=1
    case('direct-throw','try{throw Failure(42)}catch Failure as e{io.println(unwrap(e))}',E,'42\n',repro=True)
    case('typed-call','try{io.println(fail(17))}catch Failure as e{io.println(unwrap(e))}',F,'17\n')
    case('success-skips-catch','try{io.println(ok())}catch Failure {io.println("bad")}',E+' fn ok()->Int throws Failure{return 42}','42\n')
    case('unit-success','try{ok() io.println("ok")}catch Failure{io.println("bad")}',E+' fn ok() throws Failure{}','ok\n')
    case('propagation','try{io.println(outer(5))}catch Failure as e{io.println(unwrap(e))}',F+' fn outer(x:Int)->Int throws Failure{return fail(x)}','5\n')
    case('multi-types','try{f(false)}catch A as e{io.println(unwrap(e))}catch B as e{io.println(unwrap(e))}','type A=distinct Int type B=distinct Int fn f(flag:Bool) throws A,B{if flag{throw A(1)}else{throw B(2)}}','2\n')
    case('string-error','try{f()}catch Bad as e{io.println(unwrap(e))}','type Bad=distinct String fn f() throws Bad{throw Bad("bad-input")}','bad-input\n')
    case('boolean-error','try{throw Invalid(true)}catch Invalid as e{if unwrap(e){io.println("yes")}}','type Invalid=distinct Bool','yes\n')
    case('nested-rethrow','try{try{throw Failure(2)}catch Failure as e{throw e}}catch Failure as e{io.println(unwrap(e))}',E,'2\n')
    case('catch-other-outer','try{try{throw A(1)}catch A{throw B(9)}}catch B as e{io.println(unwrap(e))}','type A=distinct Int type B=distinct Int','9\n')
    case('catch-return','io.println(f())',F+' fn f()->Int{try{return fail(7)}catch Failure as e{return unwrap(e)}}','7\n')
    case('recursive-propagation','try{io.println(f(10))}catch Failure as e{io.println(unwrap(e))}',E+' fn f(n:Int)->Int throws Failure{if n==0{throw Failure(12)} return n+f(n-1)}','12\n')
    case('partial-args','try{sink(mark(1),10+fail(2),mark(3))}catch Failure as e{io.println(unwrap(e))}\nio.println(mark(4))',F+' fn mark(n:Int)->Int{io.println(n) return n} fn sink(a:Int,b:Int,c:Int){}','1\n2\n4\n4\n')
    case('short-circuit','try{if false && check(){io.println("bad")}else{io.println("ok")}}catch Failure{io.println("bad")}',E+' fn check()->Bool throws Failure{throw Failure(1)}','ok\n')
    case('generic-error','try{thrower::<Failure>(Failure(6))}catch Failure as e{io.println(unwrap(e))}',E+' fn thrower<T>(value:T) throws T{throw value}','6\n')
    case('aggregate-return-handled','let p=f()\nio.println(p.x)',F+' struct P{x:Int} fn f()->P{try{return P(x:fail(9))}catch Failure as e{return P(x:unwrap(e))}}','9\n')
    case('payload-eval-throws','try{throw A(boom())}catch A{io.println("wrong")}catch B as e{io.println(unwrap(e))}','type A=distinct Int type B=distinct Int fn boom()->Int throws B{throw B(5)}','5\n')
    case('fatal-not-caught','try{let z=0\nio.println(1/z)\nthrow Failure(1)}catch Failure{io.println("incorrect")}',E,status=70)
    for name,body,defs in [
        ('undeclared-throw','f()',E+' fn f(){throw Failure(1)}'),
        ('unhandled-main','fail(5)',F),
        ('undeclared-propagation','try{f()}catch Failure{}',F+' fn f(){let x=fail(1)}'),
        ('main-throws','',E+' fn f() throws Int{}'),
        ('primitive-error','try{throw 1}catch Failure{}',E),
        ('primitive-declaration','', 'fn f() throws Int{}'),
        ('unknown-error','', 'fn f() throws Missing{}'),
        ('duplicate-decl','',E+' fn f() throws Failure,Failure{}'),
        ('duplicate-catch','try{throw Failure(1)}catch Failure{}catch Failure{}',E),
        ('impossible-catch','try{io.println(1)}catch Failure{}',E),
        ('different-nominal','try{throw A(1)}catch B{}','type A=distinct Int type B=distinct Int'),
        ('catch-body-escapes','try{throw A(1)}catch A{throw B(1)}','type A=distinct Int type B=distinct Int'),
        ('same-try-sibling-rethrow','try{if false{throw B(1)} throw A(1)}catch A{throw B(2)}catch B{}','type A=distinct Int type B=distinct Int'),
        ('catch-binding-scope','try{throw Failure(1)}catch Failure as e{}\nio.println(unwrap(e))',E),
        ('bare-rethrow','try{throw Failure(1)}catch Failure{throw}',E),
        ('finally-escaping-error','try{throw Failure(1)}catch Failure{}finally{throw Failure(2)}',E),
        ('no-typed-catch','try{throw Failure(1)}catch {}',E),
        ('incomplete-return','try{io.println(f())}catch Failure{}',E+' fn f()->Int throws Failure{if true{throw Failure(1)}}'),
        ('generic-primitive-error','try{f::<Int>(1)}catch Failure{}',E+' fn f<T>(x:T) throws T{throw x}'),
        ('throwing-aggregate-return','',E+' struct P{x:Int} fn f()->P throws Failure{return P(x:1)}'),
        ('exception-outer-affine-move','let a=own(1)\ntry{let b=take(a) throw Failure(1)}catch Failure{}',E),
        ('exception-outer-arena-move','let a=allocate(1)\ntry{drop(a) throw Failure(1)}catch Failure{}',E),
        ('exception-ref-unused','try{throw Failure(1)}catch Failure{}',E+' fn read(n:&Int)->Int{return *n}'),
        ('exception-affine-signature','try{throw Failure(1)}catch Failure{}',E+' fn f(n:Owned<Int>){}'),
        ('partial-arena-arg','try{sink(allocate(1),fail(2))}catch Failure{}',F+' fn sink(n:ArenaBox<Int>,x:Int){}'),
    ]:case(name,body,defs)
    # native_typed_exceptions_propagate_and_restore_partial_expression_stack
    f.program(r'''import std.io
        type First=distinct Int
        type Second=distinct String
        type Flag=distinct Bool
        struct P{x:Int}
        fn mark(n:Int)->Int{io.println(n) return n}
        fn fail(n:Int)->Int throws First{io.println(n) throw First(n+10)}
        fn sink(a:Int,b:Int,c:Int)->Int{io.println("sink") return a+b+c}
        fn cascade(n:Int)->Int throws First{
            if n==0{return fail(5)}
            return 100 + cascade(n-1)
        }
        fn choose(flag:Bool)->Int throws First,Second{
            if flag{throw Second("second")}
            return 42
        }
        fn unit(flag:Bool) throws Flag{if flag{throw Flag(true)}}
        fn generic<T>(e:T) throws T{throw e}
        fn nested()->First throws Second{throw Second("payload")}
        fn wrap() throws First,Second{throw nested()}
        fn aggregate()->P{try{return P(x:fail(7))}catch First as e{return P(x:unwrap(e))}}
        fn main(){
            try{let x=sink(mark(1),10+fail(2),mark(3)) io.println(x)}
            catch First as e{io.println(unwrap(e))}
            io.println(sink(1,2,3))
            try{let x=cascade(4)}catch First as e{io.println(unwrap(e))}
            try{let x=choose(false) io.println(x)}catch First{}catch Second{}
            try{try{let x=choose(true)}catch Second as e{io.println(unwrap(e)) throw e}}catch First{}catch Second as e{io.println(unwrap(e))}
            try{unit(false) io.println("unit ok") unit(true)}catch Flag as e{io.println(unwrap(e))}
            try{generic::<First>(First(99))}catch First as e{io.println(unwrap(e))}
            try{wrap()}catch First{io.println("wrong")}catch Second as e{io.println(unwrap(e))}
            let p=aggregate()
            io.println(p.x)
            try{let x=false && fail(99)>0 io.println(x)}catch First{io.println("wrong")}
            io.println("done")
        }''', b'1\n2\n12\nsink\n6\n5\n15\n42\nsecond\nsecond\nunit ok\ntrue\n99\npayload\n7\n17\nfalse\ndone\n',exceptions=True)
    STATS["exception_value_programs"]+=1

    case("length-throwing-scalar-in-base-propagates", 'try {io.println(echo([fail(),2]).len)} catch Failure as e {io.println(unwrap(e))}\nio.println("done")',defs='type Failure=distinct UInt64\nfn fail()->UInt8 throws Failure {throw Failure(77)}\nfn echo(a:[UInt8;2])->[UInt8;2]{return a}',want="77\ndone\n")
    # All exact nominal tags, including declared but never thrown catch.
    types=" ".join(f"type E{i}=distinct UInt64" for i in range(16))
    declared=",".join(f"E{i}" for i in range(16))
    catches=" ".join(f"catch E{i} as e{{io.println(unwrap(e))}}" for i in range(16))
    case("sixteen-error-types","try{fail()} "+catches,
         types+" fn fail() throws "+declared+"{throw E15(18446744073709551615)}",want="18446744073709551615\n")
    case("unused-declared-error-binding","try{io.println(ok())}catch E as e{io.println(unwrap(e))}",
         "type E=distinct UInt64 fn ok()->Int throws E{return 1+2}",want="3\n")
    case("unit-success-status-cleared","try{ok() io.println(7)}catch E{io.println(99)}",
         "type E=distinct Int fn ok() throws E{let n=1+2}",want="7\n")
    case("unit-explicit-return-status-cleared","try{ok() io.println(7)}catch E{io.println(99)}",
         "type E=distinct Int fn ok() throws E{let n=1+2 return}",want="7\n")
    case("partial-constructor-no-replay",
         'try{let p=P(a:mark(1),b:fail(2),c:mark(3))}catch Failure as e{io.println(unwrap(e))} io.println(99)',
         F+" struct P{a:Int b:Int c:Int} fn mark(n:Int)->Int{io.println(n) return n}",want="1\n2\n99\n")
    case("partial-array-no-replay",
         "try{let a:[Int;3]=[mark(1),fail(2),mark(3)]}catch Failure as e{io.println(unwrap(e))} io.println(99)",
         F+" fn mark(n:Int)->Int{io.println(n) return n}",want="1\n2\n99\n")
    case("index-failed-after-base",
         "try{io.println(make()[idx()])}catch Failure as e{io.println(unwrap(e))} io.println(99)",
         E+' fn make()->[Int;2]{io.println("base") return [1,2]} fn idx()->UInt64 throws Failure{throw Failure(7)}',
         want="base\n7\n99\n")
    case("length-base-failure",
         "try{io.println(echo([fail(5),2]).len)}catch Failure as e{io.println(unwrap(e))} io.println(99)",
         F+" fn echo(a:[Int;2])->[Int;2]{return a}",want="5\n99\n")
    case("handled-array-return",
         "let a=make() io.println(a[1])",
         F+" fn make()->[Int;2]{try{return [1,fail(8)]}catch Failure as e{return [2,unwrap(e)]}}",want="8\n")
    case("handled-aggregate-return-five-args",
         "let p=f(1,2,3,4,5) io.println(p.x)",
         F+" struct P{x:Int} fn f(a:Int,b:Int,c:Int,d:Int,e:Int)->P{try{return P(x:fail(a+b+c+d+e))}catch Failure as err{return P(x:unwrap(err))}}",want="15\n")
    case("repeated-partial-argument-failure",
         "var i=0 while i<4000{try{sink(1,2,3,4,5,10+fail(i))}catch Failure{} i+=1} io.println(i)",
         F+" fn sink(a:Int,b:Int,c:Int,d:Int,e:Int,f:Int){}",want="4000\n")
    case("outer-copy-state-kept-on-error",
         "var i=0 try{i=7 throw Failure(1)}catch Failure{} io.println(i)",E,want="7\n")
    case("same-type-tag-lexical-catch",
         "try{try{throw A(1)}catch A as e{throw B(unwrap(e)+1)}}catch B as e{io.println(unwrap(e))}",
         "type A=distinct UInt64 type B=distinct UInt64",want="2\n")
    case("fatal-array-bounds-not-caught",
         'let a:[UInt64;2]=[1,2] try{io.println("before") io.println(a[idx()]) throw Failure(1)}catch Failure{io.println("wrong")}',
         E+" fn idx()->UInt64{return 18446744073709551615}",want="before\n",status=70)
    case("owned-temp-outside-protected-rejected",
         "let a=take(own(1)) try{throw Failure(1)}catch Failure{}",E,diag="TARGET-002")
    case("owner-unused-function-rejected",
         "try{throw Failure(1)}catch Failure{}",E+" fn other(){let a=own(1)}",diag="TARGET-002")
    case("catch-binding-immutable",
         "try{throw Failure(1)}catch Failure as e{e=Failure(2)}",E)
    case("throwing-result-array-rejected","",E+" fn f()->[Int;2] throws Failure{return [1,2]}")
    f.program("type E=distinct Int fn main(){try{throw E(7)}catch E{}}",
        stdout=False,exceptions=True,repeat=True)
    STATS["exception_value_programs"]+=1
    f.program('import std.io type E=distinct Int fn main(){try{throw E(7)}catch E as e{io.println(unwrap(e))}}',b"7\n",
        manifest='[security]\ndefault="deny"\n[console]\nstdout=true\n',compiler=True,exceptions=True,repeat=True)
    STATS["exception_value_programs"]+=1

def finally_corpus(f):
    E="type Failure=distinct Int"
    F=E+" fn fail(n:Int)->Int throws Failure{throw Failure(n)}"
    def case(body,defs="",want=None,status=None,repro=False,diag=None):
        source="import std.io\n"+defs+"\nfn main(){\n"+body+"\n}\n"
        if want is None and status is None:
            f.reject(source,reason=diag)
            STATS["finally_rejections"]+=1
        else:
            f.program(source,(want or "").encode(),status or 0,repeat=repro,exceptions=True,finalizers=True)
            STATS["finally_trap_programs" if status else "finally_value_programs"]+=1
            if status: STATS["trap_programs"]+=1
    f.program((ROOT/"examples/finally.xeo").read_text(),b"Calculation finished\n42\nDone\n",repeat=True,exceptions=True,finalizers=True)
    STATS["finally_value_programs"]+=1
    case('try{}finally{}',want="",repro=True)
    case('try{io.println("body")}finally{io.println("finally")} io.println("after")',want="body\nfinally\nafter\n")
    case('try{throw Failure(7)}catch Failure as e{io.println(unwrap(e))}finally{io.println("done")}',E,"7\ndone\n")
    case('try{try{throw Failure(7)}finally{io.println("inner")}}catch Failure as e{io.println(unwrap(e))}finally{io.println("outer")}',E,"inner\n7\nouter\n")
    case('io.println(f())','fn f()->Int{var n=42 try{return n}finally{n=99 io.println(n)}}',"99\n42\n")
    case('f() io.println("after")','fn f(){try{return;}finally{io.println("unit")}}',"unit\nafter\n")
    case('io.println(f())','fn f()->UInt64{try{return 18446744073709551615}finally{let a:UInt64=18446744073709551615 io.println(a)}}',"18446744073709551615\n18446744073709551615\n")
    case('io.println(f())','fn f()->String{try{return "payload"}finally{io.println("noise")}}',"noise\npayload\n")
    case('io.println(f())',F+' fn f()->Int{try{return fail(7)}catch Failure as e{return unwrap(e)}finally{io.println(99)}}',"99\n7\n")
    case('let p=f() io.println(p.x)','struct P{x:Int} fn g()->P{return P(x:77)} fn f()->P{var p=P(x:42) try{return p}finally{p=g() io.println(p.x)}}',"77\n42\n")
    case('let a=f() io.println(a[0]) io.println(a[1])','fn g()->[Int;2]{return [7,8]} fn f()->[Int;2]{var a:[Int;2]=[1,2] try{return a}finally{a=g() io.println(a[1])}}',"8\n1\n2\n")
    case('match f(){A(n)=>{io.println(n)} B=>{io.println("bad")}}','enum V{A(n:Int) B} fn f()->V{var v=V.A(n:9) try{return v}finally{v=V.B()}}',"9\n")
    case('io.println(f())','fn f()->Int{try{try{return 9}finally{io.println(1)}}finally{io.println(2)}}',"1\n2\n9\n")
    case('try{try{throw Failure(5)}finally{try{throw Failure(8)}catch Failure as e{io.println(unwrap(e))}}}catch Failure as e{io.println(unwrap(e))}',E,"8\n5\n")
    case('try{try{if true{throw A(1)}else{throw B(7)}}catch A{throw B(2)}catch B{io.println("wrong")}finally{io.println("first")}}catch B as e{io.println(unwrap(e))}',"type A=distinct Int type B=distinct Int","first\n2\n")
    case('try{f()}catch Failure as e{io.println(unwrap(e))}',F+' fn f() throws Failure{try{let n=fail(6)}finally{io.println(7)}}',"7\n6\n")
    case('try{sink(1,2,3,4,5,10+fail(6))}catch Failure as e{io.println(unwrap(e))}finally{io.println(7)} io.println(8)',F+' fn sink(a:Int,b:Int,c:Int,d:Int,e:Int,f:Int){}',"6\n7\n8\n")
    case('var n=0 while n<1000{try{n+=1}finally{n+=1}} io.println(n)',want="1000\n")
    case('io.println(f(4))','fn f(n:Int)->Int{try{if n==0{return 0} return n+f(n-1)}finally{io.println(n)}}',"0\n1\n2\n3\n4\n10\n")
    case('try{try{throw Failure(3)}finally{io.println(4)}}catch Failure as e{io.println(unwrap(e))}',E,"4\n3\n")
    case('try{let z=0 io.println(1/z)}finally{io.println("wrong")}',status=70)
    case('try{io.println("body")}finally{io.println("once") let z=0 io.println(1/z)}',want="body\nonce\n",status=70)
    for body,defs in [
        ('try{}finally{return;}',''),
        ('try{}finally{if false{return;}}',''),
        ('try{}finally{while false{return;}}',''),
        ('try{}finally{try{}finally{return;}}',''),
        ('try{}finally{throw Failure(1)}',E),
        ('try{try{}finally{throw Failure(1)}}catch Failure{}',E),
        ('try{}finally{let x=fail(1)}',F),
        ('try{let a=1}finally{io.println(a)}',''),
        ('try{throw Failure(1)}catch Failure as e{}finally{io.println(unwrap(e))}',E),
        ('try{}catch Failure{}finally{}',E),
        ('try{}',''),
        ('try{throw Failure(1)}catch Failure{}catch Failure{}finally{}',E),
    ]: case(body,defs)
    for body,defs in [
        ('let a=take(own(1)) try{}finally{}',''),
        ('try{}finally{}','fn other(){let a=own(1)}'),
    ]: case(body,defs,diag="TARGET-002")
    f.program("fn main(){try{}finally{}}",stdout=False,exceptions=True,finalizers=True,repeat=True)
    STATS["finally_value_programs"]+=1

def unwind_corpus(f):
    E="type Failure=distinct Int"
    F=E+" fn fail(n:Int)->Int throws Failure{let local=allocate(n) throw Failure(n)}"
    def case(body,defs="",want=None,status=None,repro=False,diag=None,finally_=False):
        src="import std.io\n"+defs+"\nfn main(){\n"+body+"\n}"
        if want is None and status is None:
            f.reject(src,reason=diag)
            STATS["unwind_rejections"]+=1
        else:
            f.program(src,(want or "").encode(),status or 0,repeat=repro,arena=True,exceptions=True,finalizers=finally_)
            STATS["unwind_trap_programs" if status else "unwind_value_programs"]+=1
            if status: STATS["trap_programs"]+=1
    f.program((ROOT/"examples/exception_cleanup.xeo").read_text(),b"1000\nStill available\n",arena=True,exceptions=True,finalizers=True,repeat=True)
    STATS["unwind_value_programs"]+=1
    case("try{let a=allocate(1) bad()}catch E{}","type E=distinct Int fn bad() throws E{throw E(1)}",want="")
    case("let a=extract(allocate(1)) try{throw Failure(1)}catch Failure{} io.println(a)",E,want="1\n")
    case("try{throw Failure(1)}catch Failure{}",E+" fn other(){let a=allocate(1)}",want="")
    case("let a=extract(allocate(1)) try{}finally{} io.println(a)",want="1\n",finally_=True)
    case("try{throw Failure(extract(allocate(42)))}catch Failure as e{io.println(unwrap(e))}",E,want="42\n")
    case("try{drop(allocate(1))}finally{drop(allocate(2))}",want="",finally_=True)
    case("var i=0 while i<2000{try{let a=allocate(i) let n=10+fail(i)}catch Failure{} i+=1} io.println(i)",F,want="2000\n")
    case("let outer=allocate(777) var i=0 while i<1000{try{let a=allocate(i) let b=allocate(i) if i%2==0{drop(a)} let n=fail(i)}catch Failure as e{let c=allocate(unwrap(e))}finally{let d=allocate(i) i+=1}} io.println(i) io.println(extract(outer))",F,want="1000\n777\n",finally_=True)
    alloc=lambda prefix,n:" ".join(f"let {prefix}{i}=allocate({i})" for i in range(n))
    case("let retained=allocate(777) try{"+alloc("a",127)+" throw Failure(9)}catch Failure as e{"+alloc("b",127)+" io.println(unwrap(e))}finally{"+alloc("c",127)+' io.println("finally")} io.println(extract(retained))',E,want="9\nfinally\n777\n",finally_=True)
    case("let retained=allocate(777) try{let a=allocate(1) throw Failure(9)}catch Failure{"+alloc("b",128)+"} io.println(extract(retained))",E,status=72)
    case("io.println(g())","fn g()->Int{try{"+alloc("a",128)+" return 42}finally{"+alloc("b",128)+' io.println("cleanup")}}',want="cleanup\n42\n",finally_=True)
    case("let p=g() io.println(p.x)","struct P{x:Int} fn g()->P{let outer=allocate(7) try{let a=allocate(1) return P(x:42)}finally{let b=allocate(2) io.println(extract(b))}}",want="2\n42\n",finally_=True)
    case("let a=g() io.println(a[1])","fn g()->[Int;2]{try{let a=allocate(1) return [3,4]}finally{let b=allocate(2) drop(b)}}",want="4\n",finally_=True)
    case('try{io.println(ok())}catch Failure{io.println("wrong")}',E+" fn ok()->UInt64 throws Failure{let a=allocate(99) return 18446744073709551615}",want="18446744073709551615\n")
    case('try{unit() io.println("unit")}catch Failure{io.println("wrong")}',E+" fn unit() throws Failure{let a=allocate(99)}",want="unit\n")
    case("try{try{let a=allocate(1) throw Failure(7)}catch Failure as e{let b=allocate(2) throw e}finally{let c=allocate(3) io.println(extract(c))}}catch Failure as e{io.println(unwrap(e))}",E,want="3\n7\n",finally_=True)
    case("try{propagate(9)}catch Failure as e{io.println(unwrap(e))}",F+" fn propagate(n:Int) throws Failure{let outer=allocate(n) try{let a=allocate(n) let x=fail(n)}finally{let b=allocate(n) try{let c=allocate(n) let z=fail(n+1)}catch Failure as e{io.println(unwrap(e))}}}",want="10\n9\n",finally_=True)
    case("var i=0 while i<500{try{recur(5)}catch Failure as e{i+=unwrap(e)}} io.println(i)",E+" fn recur(n:Int) throws Failure{let a=allocate(n) if n==0{throw Failure(1)} recur(n-1)}",want="500\n")
    case("try{let live=allocate(2) sink(mark(10),100+fault(),mark(20))}catch Bad as e{io.println(unwrap(e))}finally{let live=allocate(3) io.println(extract(live))} io.println(mark(30))",'type Bad=distinct String fn mark(n:Int)->Int{io.println(n) return n} fn fault()->Int throws Bad{let a=allocate(1) throw Bad("payload")} fn sink(a:Int,b:Int,c:Int){}',want="10\npayload\n3\n30\n30\n",finally_=True)
    case("var i=0 while i<1000{try{var a=allocate(i) let b=a a=allocate(i+1) drop(b) throw Failure(i)}catch Failure{} i+=1} io.println(i)",E,want="1000\n")
    case("try{"+alloc("a",129)+'}finally{io.println("wrong")}',status=72,finally_=True)
    case('try{let a=allocate(1) let z=0 io.println(1/z)}finally{io.println("wrong")}',status=70,finally_=True)
    for body,defs in [
        ("let a=allocate(1) try{drop(a)}finally{}",""),
        ("let a=allocate(1) try{throw Failure(1)}catch Failure{drop(a)}",E),
        ("let a=allocate(1) try{}finally{drop(a)}",""),
        ("var a=allocate(1) try{a=allocate(2)}finally{}",""),
        ("try{let a=allocate(fail(1))}catch Failure{}",F),
        ("try{let a=allocate(1) let b=extract(a)+fail(2)}catch Failure{}",F),
        ("try{let a=allocate(1) sink(extract(a),fail(2))}catch Failure{}",F+" fn sink(a:Int,b:Int){}"),
        ("try{}finally{}","fn f(a:ArenaBox<Int>){}"),
        ("try{}finally{}","fn f()->ArenaBox<Int>{return allocate(1)}"),
        ("try{let a=allocate(1)}finally{}","fn f(a:&Int){}"),
        ("try{let a=allocate(1)}finally{let a=own(1)}",""),
    ]: case(body,defs)
    f.program("fn main(){try{let a=allocate(1)}finally{drop(allocate(2))}}",stdout=False,arena=True,exceptions=True,finalizers=True,repeat=True)
    STATS["unwind_value_programs"]+=1

def inspect_listener(exe,source,manifest,port,payload,http=False,asset=None,budget=None,site=None):
    b=exe.read_bytes(); payload=payload.encode()
    original=payload
    if http:payload=b"HTTP/1.1 200 OK\r\nContent-Type: text/"+(b"html" if asset else b"plain")+b"; charset=utf-8\r\nContent-Length: "+str(len(original)).encode()+b"\r\nConnection: close\r\n\r\n"+original
    state_size=6704 if site else 6688 if budget is not None else 6680 if http else 24
    assert b[:7]==b"\x7fELF\x02\x01\x01"
    typ,machine,ver,entry,phoff,_,flags,ehsize,phsize,phnum=struct.unpack_from("<HHIQQQIHHH",b,16)
    assert (typ,machine,ver,ehsize,phsize,phnum)==(2,183,1,64,56,3) and not entry%4
    regions=[];state=None;ro=[];stack=False;entry_ok=False
    for i in range(phnum):
        k,fl,off,va,pa,fs,ms,align=struct.unpack_from("<IIQQQQQQ",b,phoff+i*56)
        if k==0x6474e551:
            assert not stack and not fl&1;stack=True;continue
        assert k==1 and fs<=ms and off+fs<=len(b) and fl&4 and fl<=7 and align==65536 and off%align==va%align
        a,z=va&~65535,(va+ms+65535)&~65535
        assert all(not(a<end and lo<z) for lo,end in regions);regions.append((a,z))
        if fl&2:
            assert state is None and (fl,fs,ms)==(6,0,state_size) and va%65536==0 and off%65536==0
            state=va
        else:
            ro.append((va,b[off:off+fs]))
            if fl&1 and va<=entry and entry+4<=va+fs:entry_ok=True
    assert stack and entry_ok and state is not None
    shoff=struct.unpack_from("<Q",b,40)[0];entsize,shnum=struct.unpack_from("<HH",b,58)
    assert entsize==64 and shoff+entsize*shnum<=len(b)
    rw=[]
    for i in range(shnum):
        name,k,fl,va,off,size,link,info,align,ent=struct.unpack_from("<IIQQQQIIQQ",b,shoff+64*i)
        if fl&3==3:
            assert (k,fl,align)==(8,3,65536);rw.append((va,size))
    assert rw==[(state,state_size)]
    magic=bytes([255,0,88,69,79,45,65,54,52,45,83,73,84,69,254,1] if site else [255,0,88,69,79,45,65,54,52,45,77,65,78,89,254,1] if budget is not None else [255,0,88,69,79,45,65,54,52,45,72,84,84,80,254,1] if http else [255,0,88,69,79,45,65,54,52,45,78,69,84,0,254,1])
    found=[]
    for va,seg in ro:
        pos=seg.find(magic)
        while pos>=0:
            assert (va+pos)%8==0
            found.append(struct.unpack_from("<QQQQ" if budget is not None else "<QQQ" if http else "<QQ",seg,pos+16));pos=seg.find(magic,pos+1)
    assert len(found)==1
    addr,ptr,*grammar=found[0]
    if budget is not None:
        assert grammar.pop()==budget
    def read(p,n):
        matches=[seg[p-va:p-va+n] for va,seg in ro if va<=p and p+n<=va+len(seg)]
        assert len(matches)==1;return matches[0]
    assert read(addr,16)==b"\x02\x00"+port.to_bytes(2,"big")+bytes([127,0,0,1])+bytes(8)
    assert ptr<2**32 and state+8<2**32
    if site:
        table=read(ptr,96)
        for i,(route,name,mime,contents) in enumerate(site):
            line=f"GET {route} HTTP/1.1\r\n".encode()
            resp=site_response(mime,contents)
            lp,ll,rp,rl=struct.unpack_from("<QQQQ",table,32*i)
            assert (ll,rl)==(len(line),len(resp)) and read(lp,ll)==line and read(rp,rl)==resp and lp%8==rp%8==0
    else:assert read(ptr,len(payload))==payload
    if http:
        expected=b"GET / HTTP/1.1\r\nhostuser-agentacceptconnectionclose".ljust(56,b"\0")
        for h in ["localhost","127.0.0.1",f"localhost:{port}",f"127.0.0.1:{port}"]:
            v=h.encode();expected+=struct.pack("<Q",len(v))+v.ljust(16,b"\0")
        assert len(grammar)==1 and read(grammar[0],len(expected))==expected
    code=[(0x20,0,0,4),(0x15,1,0,AUDIT_AARCH64),(0x06,0,0,KILL),(0x20,0,0,0)]
    calls=[(93,[]),(73,[state,1,state+8,0,0]),(242,[3,0,0,0x80800])]
    calls+=([(207,[4,state+4120,512,0,0,0]),(206,[4,state+4632,None,0x4000,0,0])] if http else [(206,[4,ptr,len(payload),0x4000,0,0])])
    if budget is not None:calls.append((57,[4]))
    for nr,args in calls:
        code.append((0x15,0,sum(8 if arg is None else 6 for arg in args)+1,nr))
        for j,arg in enumerate(args):
            off=16+8*j
            code.extend([(0x20,0,0,off+4),(0x15,1,0,0),(0x06,0,0,KILL),(0x20,0,0,off)])
            if arg is None:code.extend([(0x15,0,1,0),(0x06,0,0,KILL),(0x25,0,1,2048),(0x06,0,0,KILL)])
            else:code.extend([(0x15,1,0,arg),(0x06,0,0,KILL)])
        code.append((0x06,0,0,ALLOW))
    code.append((0x06,0,0,KILL))
    fb=b"".join(struct.pack("<HBBI",*i) for i in code)
    found=0
    for va,seg in ro:
        pos=seg.find(fb)
        while pos>=0:
            descriptor=seg[pos+len(fb):pos+len(fb)+16]
            if descriptor==struct.pack("<H6xQ",len(code),va+pos):found+=1
            pos=seg.find(fb,pos+1)
    assert found==1
    results={}
    for suffix in ("security","verification","sbom","provenance"):
        doc=json.loads(Path(f"{exe}.{suffix}.json").read_text())
        assert doc["target"]=="linux-aarch64" and doc["executable_sha256"]==sha(b);results[suffix]=doc
    r=results["security"]
    assert r["profile"]==("loopback-http-site-sequential-v1" if site else "loopback-http-asset-sequential-v1" if budget is not None else "loopback-http-asset-v1" if asset else "loopback-http-literal-v1" if http else "loopback-listener-v1") and r["manifest_inbound_tcp_approved"]==r["inbound_tcp_ports"]==[port]
    assert r["inbound_bind_address"]=="127.0.0.1" and r["connection_budget"]==(budget if budget is not None else 1)
    if not site:assert r["payload_bytes"]==len(original)
    if http:
        assert r["http_request_bytes_max"]==4096
        if not site:assert r["http_response_bytes"]==len(payload)
        assert r["http_recv_chunk_bytes"]==512 and r["http_send_chunk_bytes"]==2048
        assert r["http_read_attempts_max"]==16 and r["http_send_attempts_max"]==(32 if asset or site else 16) and r["http_bad_request_exit"]==76
    assert r["listener_state_bytes"]==state_size and not r["listener_state_executable"] and r["listener_startup_personality_query"]
    assert r["startup_failure_exit"]==125 and r["listener_wait_failure_exit"]==75 and r["listener_send_failure_exit"]==74
    assert r["policy"]=="deny_by_default" and not r["stdout_authorized"] and not r["subprocesses"]
    assert r["outbound"]==r["filesystem_read"]==r["filesystem_write"]==r["environment_access"]==[]
    assert r["manifest_source_sha256"]==sha(manifest.read_bytes()) and r["effective_manifest_sha256"].encode() in b
    assert r["manifest_fingerprint_embedded"] and results["provenance"]["source_sha256"]==sha(source.read_bytes())
    assert results["sbom"]["dynamically_linked_libraries"]==[]
    if site:
        expected=[dict(route=route,name=name,mime=mime,bytes=len(contents.encode()),sha256=sha(contents.encode())) for route,name,mime,contents in site]
        canonical="xeo-site-assets-v1\n"+"".join(f'{v["route"]}\t{v["name"]}\t{v["bytes"]}\t{v["mime"]}\t{v["sha256"]}\n' for v in expected)
        manifest_sha=sha(canonical.encode())
        assert r["embedded_assets"]==results["provenance"]["embedded_assets"]==expected
        assert r["embedded_site_manifest_sha256"]==results["provenance"]["embedded_site_manifest_sha256"]==manifest_sha
        for v in expected:
            assert v in results["sbom"]["components"]
            evidence=b"XEO_EMBEDDED_ASSET_V1\0"+v["name"].encode()+b"\0"+str(v["bytes"]).encode()+b"\0"+v["sha256"].encode()+b"\0"
            assert any(evidence in seg for _,seg in ro)
        assert any(canonical.encode() in seg and manifest_sha.encode() in seg for _,seg in ro)
        assert any(b"XEO_CAPABILITY_POLICY_V1\0" in seg and b"network.inbound.protocol=http-site-sequential-v1" in seg and r["effective_manifest_sha256"].encode() in seg for _,seg in ro)
        side=json.loads(Path(f"{exe}.assets.json").read_text())
        assert side==dict(format="xeo-site-assets-v1",executable_sha256=sha(b),manifest_sha256=manifest_sha,assets=expected)
        assert r["listener_close_failure_exit"]==77 and r["client_scratch_bytes_zeroed_before_reaccept"]==6672
        assert results["provenance"]["connection_budget"]==budget and "close(fd=4)" in r["post_startup_syscalls"]
    if asset:
        expected={"name":asset,"sha256":sha(original),"bytes":len(original),"mime":"text/html; charset=utf-8"}
        assert r["embedded_asset"]==results["provenance"]["embedded_asset"]==expected
        assert expected in results["sbom"]["components"]
        evidence=b"XEO_EMBEDDED_ASSET_V1\0"+asset.encode()+b"\0"+str(len(original)).encode()+b"\0"+sha(original).encode()+b"\0"
        assert any(evidence in seg for _,seg in ro)
        protocol=b"network.inbound.protocol=http-asset-sequential-v1" if budget is not None else b"network.inbound.protocol=http-asset-one-shot-v1"
        assert any(b"XEO_CAPABILITY_POLICY_V1\0" in seg and r["effective_manifest_sha256"].encode() in seg and protocol in seg for _,seg in ro)
        if budget is not None:
            assert r["listener_close_failure_exit"]==77 and r["client_scratch_bytes_zeroed_before_reaccept"]==6656
            assert results["provenance"]["connection_budget"]==budget and "close(fd=4)" in r["post_startup_syscalls"]
        assert "stable trusted build tree" in " ".join(r["limitations"])
    STATS["arm_elf_built_and_inspected"]+=1;STATS["site_elf_regions_verified" if site else "many_elf_regions_verified" if budget is not None else "asset_elf_regions_verified" if asset else "http_elf_regions_verified" if http else "listener_elf_regions_verified"]+=1
    return state

def listener_corpus(f):
    def reserve():
        s=socket.socket(socket.AF_INET,socket.SOCK_STREAM);s.bind(("127.0.0.1",0));return s
    def fixture(port,payload,compiler=False):
        d=f.folder();src=d/"serve.xeo";mf=d/"xeo.toml"
        src.write_text("import std.net fn main(){net.serve("+str(port)+","+json.dumps(payload,ensure_ascii=False)+")}")
        mf.write_text('[security]\ndefault="deny"\n[network.inbound]\ntcp=['+str(port)+']\n')
        ok([f.xeoc,"--target","linux-aarch64",src] if compiler else [f.xeo,"build","--target","linux-aarch64",src])
        exe=d/"build/linux-aarch64/serve";state=inspect_listener(exe,src,mf,port,payload)
        ok([f.xeo,"check","--target","linux-aarch64",src])
        return exe,state
    for i,payload in enumerate(["x","hello café 🌊","A"*1024,"é"*512]):
        if f.native:
            s=reserve();port=s.getsockname()[1];s.close()
        else:port=[1,18080,65535,49152][i]
        exe,state=fixture(port,payload,compiler=i==1)
        STATS["listener_value_programs"]+=1
        if not f.native:continue
        # Preserve an intentionally inherited descriptor well above 4.
        fd0=os.open("/dev/null",os.O_RDONLY)
        inherited=fcntl.fcntl(fd0,fcntl.F_DUPFD,20);os.close(fd0)
        child=subprocess.Popen([str(exe)],stdout=subprocess.PIPE,stderr=subprocess.PIPE,pass_fds=(inherited,))
        os.close(inherited)
        try:
            deadline=time.monotonic()+3
            while True:
                assert child.poll() is None,"listener exited before readiness"
                try:
                    link=os.readlink(f"/proc/{child.pid}/fd/3")
                    status=Path(f"/proc/{child.pid}/status").read_text()
                    inode=link.removeprefix("socket:[").removesuffix("]")
                    rows=Path("/proc/net/tcp").read_text().splitlines()[1:]
                    listening=[r.split() for r in rows if r.split()[9]==inode and r.split()[3]=="0A"]
                    if listening and "NoNewPrivs:\t1" in status and "Seccomp:\t2" in status:
                        assert len(listening)==1 and listening[0][1]==f"0100007F:{port:04X}"
                        assert not Path(f"/proc/{child.pid}/fd/{inherited}").exists()
                        assert sorted(os.listdir(f"/proc/{child.pid}/fd"))==["0","1","2","3"]
                        break
                except FileNotFoundError:pass
                assert time.monotonic()<deadline,"listener not ready";time.sleep(.01)
            maps=Path(f"/proc/{child.pid}/maps").read_text()
            matches=[]
            for line in maps.splitlines():
                region,perms,*rest=line.split();lo,hi=(int(x,16) for x in region.split("-"))
                if lo<=state and hi>=state+24:matches.append(perms)
            assert matches==["rw-p"],maps
            STATS["listener_live_mapping_checks"]+=1
            with socket.create_connection(("127.0.0.1",port),timeout=3) as conn:
                chunks=[]
                while True:
                    data=conn.recv(2048)
                    if not data:break
                    chunks.append(data)
                assert b"".join(chunks)==payload.encode()
            stdout,stderr=child.communicate(timeout=5)
            assert child.returncode==0 and not stdout and not stderr
            # Child exited; no reused listener or additional connection.
            with socket.socket() as probe:
                probe.settimeout(.5)
                assert probe.connect_ex(("127.0.0.1",port))!=0
            STATS["native_programs_executed"]+=1
        finally:
            if child.poll() is None:child.kill();child.communicate()
    if f.native:
        s=reserve();port=s.getsockname()[1];s.listen(1)
        exe,_=fixture(port,"conflict")
        try:
            r=proc([exe]);assert r.returncode==125 and not r.stdout
            STATS["listener_runtime_failures"]+=1;STATS["native_programs_executed"]+=1
        finally:s.close()
        s=reserve();port=s.getsockname()[1];s.close()
        exe,_=fixture(port,"timeout")
        r=proc([exe]);assert r.returncode==75 and not r.stdout
        STATS["listener_runtime_failures"]+=1;STATS["native_programs_executed"]+=1
        r=proc([exe],preexec_fn=lambda:os.close(0));assert r.returncode==125 and not r.stdout
        STATS["listener_runtime_failures"]+=1;STATS["native_programs_executed"]+=1
    else:
        fixture(18081,"conflict")
        fixture(18082,"timeout")
    mf='[security]\ndefault="deny"\n[network.inbound]\ntcp=[18080]\n'
    for src,manifest in [
        ('import std.net fn main(){net.serve(18080,"x")}',None),
        ('import std.net fn main(){net.serve(18081,"x")}',mf),
        ('import std.net fn main(){net.serve(18080,"")}',mf),
        ('import std.net fn main(){net.serve(18080,"'+("x"*1025)+'")}',mf),
        ('import std.web fn main(){web.serveAsset(18080,"index.html")}',mf),
        ('import std.net import std.io fn main(){net.serve(18080,"x")}',mf),
        ('import std.net fn main(){let n=18080 net.serve(n,"x")}',mf),
        ('import std.net fn main(){net.serve(18080,"x") net.serve(18080,"y")}',mf),
        ('import std.net fn helper(){} fn main(){net.serve(18080,"x")}',mf),
        ('import std.net fn main(){net.serve(0,"x")}',mf),
        ('import std.net fn main(){net.serve(18080,"x")}',mf.replace("[18080]","[18080,18081]")),
    ]:
        f.reject(src,manifest=manifest);STATS["listener_rejections"]+=1

def http_corpus(f):
    good=b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n"
    prefix=b"GET / HTTP/1.1\r\nHost: localhost\r\nUser-Agent: "
    suffix=b"\r\n\r\n"
    max_request=prefix+b"x"*(4096-len(prefix)-len(suffix))+suffix
    # All requests are localhost fixtures. A callable can use the exact
    # dynamically approved decimal port.
    cases=[
        ("root","hello",[good],0),
        ("mixed_case","café 🌊",[b"GET / HTTP/1.1\r\nhOsT:  localhost\r\nUser-Agent: test-agent\r\nAcCePt: */*\r\nConnection: ClOsE\r\n\r\n"],0),
        ("numeric_host","x",[b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"],0),
        ("local_port","A"*1024,lambda p:[f"GET / HTTP/1.1\r\nHost: localhost:{p}\r\n\r\n".encode()],0),
        ("numeric_port","é"*512,lambda p:[f"GET / HTTP/1.1\r\nHost: 127.0.0.1:{p}\r\n\r\n".encode()],0),
        ("fragmented","split",[b"GET / HTTP/1.1\r",b"\nHost: local",b"host\r\n\r",b"\n"],0),
        ("max_request","max",[max_request],0),
        ("headers_order","ordered",[b"GET / HTTP/1.1\r\nAccept: text/plain\r\nConnection: close\r\nUSER-AGENT: test\r\nHOST: localhost\r\n\r\n"],0),
    ]
    bad=[
        b"GET / HTTP/1.1\r\n\r\n",b"GET / HTTP/1.1\r\nHost: evil\r\n\r\n",b"GET / HTTP/1.1\r\nHost: localhost:1\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: LOCALHOST\r\n\r\n",b"GET / HTTP/1.1\r\nHost: localhost\r\nhOsT: localhost\r\n\r\n",b"GET / HTTP/1.1\r\nHost : localhost\r\n\r\n",b"GET / HTTP/1.1\r\n Host: localhost\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\n\r\n",b"GET / HTTP/1.1\r\nHost: localhost\r\ntRaNsFeR-EnCoDiNg: chunked\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: localhost\r\nContent-Length: 1\r\nTransfer-Encoding: chunked\r\n\r\n",
        good+b"X",good+good,b"GET / HTTP/1.1\nHost: localhost\n\n",
        b"GET / HTTP/1.1\r\nHost: localhost\r\nUser-Agent: \x00bad\r\n\r\n",b"GET / HTTP/1.1\r\nHost: localhost\r\nUser-Agent: a\tbad\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: keep-alive\r\n\r\n",b"POST / HTTP/1.1\r\nHost: localhost\r\n\r\n",
        b"GET /../ HTTP/1.1\r\nHost: localhost\r\n\r\n",b"GET /%2e HTTP/1.1\r\nHost: localhost\r\n\r\n",
        b"GET /?a HTTP/1.1\r\nHost: localhost\r\n\r\n",b"GET http://localhost/ HTTP/1.1\r\nHost: localhost\r\n\r\n",
        b"GET / HTTP/1.0\r\nHost: localhost\r\n\r\n",b"GET // HTTP/1.1\r\nHost: localhost\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: localhost\r\nAccept: */*\r\naccept: text/plain\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: localhost \r\n\r\n",b"GET / HTTP/1.1\r\nHost: localhost\r\nAccept: \r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: localhost\r\nUser-Agent: x\r\n folded\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: localhost\r\nUser-Agent: \xff\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: localhost\r\nUnknown: x\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nconnection: close\r\n\r\n",
        max_request[:-len(suffix)]+b"x"+suffix,b"",b"GET / HTTP/1.1\r\nHost: localhost\r\n"
    ]
    cases += [(f"bad_{i}","bad",[q],76) for i,q in enumerate(bad)]
    cases += [("idle","idle",[b"GET / HTTP/1.1\r\n"],75)]
    oracle=getattr(f,"http_x86_oracle",None)
    def pick_port():
        if not (f.native or oracle):return 18081
        with socket.socket() as s:
            s.bind(("127.0.0.1",0));return s.getsockname()[1]
    def exchange(exe,port,chunks,status,body,state=None):
        child=subprocess.Popen([str(exe)],stdout=subprocess.PIPE,stderr=subprocess.PIPE)
        try:
            deadline=time.monotonic()+3
            while True:
                assert child.poll() is None,"HTTP listener prematurely exited"
                try:
                    link=os.readlink(f"/proc/{child.pid}/fd/3")
                    inode=link.removeprefix("socket:[").removesuffix("]")
                    rows=Path("/proc/net/tcp").read_text().splitlines()[1:]
                    listening=[r.split() for r in rows if r.split()[9]==inode and r.split()[3]=="0A"]
                    if listening:
                        assert len(listening)==1 and listening[0][1]==f"0100007F:{port:04X}"
                        state_text=Path(f"/proc/{child.pid}/status").read_text()
                        if "NoNewPrivs:\t1" in state_text and "Seccomp:\t2" in state_text:break
                except FileNotFoundError:pass
                assert time.monotonic()<deadline,"HTTP listener not ready";time.sleep(.01)
            if state is not None:
                maps=Path(f"/proc/{child.pid}/maps").read_text()
                perms=[]
                for line in maps.splitlines():
                    region,mode,*_=line.split();lo,hi=(int(x,16) for x in region.split("-"))
                    if lo<=state and hi>=state+6680:perms.append(mode)
                assert perms==["rw-p"],maps
                STATS["http_live_mapping_checks"]+=1
            incoming=[]
            with socket.create_connection(("127.0.0.1",port),timeout=3) as conn:
                for i,q in enumerate(chunks):
                    try:conn.sendall(q)
                    except (BrokenPipeError,ConnectionResetError):
                        assert status!=0;break
                    if i+1<len(chunks):time.sleep(.025)
                if status!=75:
                    try:conn.shutdown(socket.SHUT_WR)
                    except (BrokenPipeError,ConnectionResetError,OSError):assert status!=0
                conn.settimeout(4)
                try:
                    while True:
                        data=conn.recv(4096)
                        if not data:break
                        incoming.append(data)
                except ConnectionResetError:assert status!=0
            stdout,stderr=child.communicate(timeout=5)
            expected=b"HTTP/1.1 200 OK\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: "+str(len(body.encode())).encode()+b"\r\nConnection: close\r\n\r\n"+body.encode() if status==0 else b""
            assert (child.returncode,b"".join(incoming),stdout,stderr)==(status,expected,b"",b""),(port,status,child.returncode,incoming)
        finally:
            if child.poll() is None:child.kill();child.communicate()
    for label,body,chunks,status in cases:
        port=pick_port();d=f.folder();src=d/"serve.xeo";mf=d/"xeo.toml"
        src.write_text("import std.web fn main(){web.serve("+str(port)+","+json.dumps(body,ensure_ascii=False)+")}")
        mf.write_text('[security]\ndefault="deny"\n[network.inbound]\ntcp=['+str(port)+']\n')
        ok([f.xeo,"build","--target","linux-aarch64",src])
        exe=d/"build/linux-aarch64/serve";state=inspect_listener(exe,src,mf,port,body,http=True)
        STATS["http_value_programs" if status==0 else "http_bad_requests" if status==76 else "http_runtime_failures"]+=1
        if f.native:
            exchange(exe,port,chunks(port) if callable(chunks) else chunks,status,body,state if label=="root" else None)
            STATS["native_programs_executed"]+=1
        elif oracle:
            x86=d/"x86"
            ok([oracle,"build",src,"-o",x86])
            exchange(x86,port,chunks(port) if callable(chunks) else chunks,status,body)
            STATS["http_x86_request_oracles"]+=1
    mf='[security]\ndefault="deny"\n[network.inbound]\ntcp=[18081]\n'
    for src,manifest in [
        ('import std.web fn main(){web.serve(18081,"x")}',None),
        ('import std.web fn main(){web.serve(18082,"x")}',mf),
        ('import std.web fn main(){web.serve(18081,"")}',mf),
        ('import std.web fn main(){web.serve(18081,"'+("a"*1025)+'")}',mf),
        ('import std.web fn main(){web.serveSite(18081,2,"a.html","b.css","../c.js")}',mf),
        ('import std.web import std.net fn main(){web.serve(18081,"x")}',mf),
        ('import std.web import std.io fn main(){web.serve(18081,"x")}',mf),
        ('import std.web fn f(){} fn main(){web.serve(18081,"x")}',mf),
        ('import std.web fn main(){web.serve(18081,"x") web.serve(18081,"y")}',mf),
    ]:f.reject(src,manifest=manifest);STATS["http_source_rejections"]+=1

def asset_corpus(f):
    good=b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n"
    max_body="é\0abc\r\n"*2048
    assert len(max_body.encode())==16384
    cases=[
        ("snapshot_deleted","index.html","<!doctype html>\n<p>café 🌊</p>\0\n",good,0,"delete"),
        ("snapshot_changed","index.html","<p>original</p>",good,0,"change"),
        ("max","index.html",max_body,good,0,"delete"),
        ("min","a.html","x",good,0,None),
        ("basename","A_1-z.html","<p>name</p>",good,0,None),
        ("no_named_route","index.html","<p>root</p>",b"GET /index.html HTTP/1.1\r\nHost: localhost\r\n\r\n",76,None),
        ("no_traversal","index.html","<p>root</p>",b"GET /../index.html HTTP/1.1\r\nHost: localhost\r\n\r\n",76,None),
        ("no_query","index.html","<p>root</p>",b"GET /?file=index.html HTTP/1.1\r\nHost: localhost\r\n\r\n",76,None),
        ("host","index.html","<p>root</p>",b"GET / HTTP/1.1\r\nHost: evil\r\n\r\n",76,None),
        ("length","index.html","<p>root</p>",b"GET / HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\n\r\n",76,None),
        ("transfer","index.html","<p>root</p>",b"GET / HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n",76,None),
        ("trailing","index.html","<p>root</p>",good+b"X",76,None),
    ]
    oracle=getattr(f,"http_x86_oracle",None)
    def port():
        if not(f.native or oracle):return 18082
        with socket.socket() as s:s.bind(("127.0.0.1",0));return s.getsockname()[1]
    def exchange(exe,p,q,body,status,state=None):
        child=subprocess.Popen([str(exe)],stdout=subprocess.PIPE,stderr=subprocess.PIPE)
        try:
            deadline=time.monotonic()+3
            while True:
                assert child.poll() is None,"asset listener prematurely exited"
                try:
                    link=os.readlink(f"/proc/{child.pid}/fd/3");inode=link.removeprefix("socket:[").removesuffix("]")
                    rows=Path("/proc/net/tcp").read_text().splitlines()[1:]
                    ready=[r.split() for r in rows if r.split()[9]==inode and r.split()[3]=="0A"]
                    if ready:
                        assert len(ready)==1 and ready[0][1]==f"0100007F:{p:04X}"
                        st=Path(f"/proc/{child.pid}/status").read_text()
                        if "NoNewPrivs:\t1" in st and "Seccomp:\t2" in st:break
                except FileNotFoundError:pass
                assert time.monotonic()<deadline;time.sleep(.01)
            if state is not None:
                wanted=[]
                for line in Path(f"/proc/{child.pid}/maps").read_text().splitlines():
                    region,perms,*_=line.split();lo,hi=(int(x,16) for x in region.split("-"))
                    if lo<=state and hi>=state+6680:wanted.append(perms)
                assert wanted==["rw-p"];STATS["asset_live_mapping_checks"]+=1
            chunks=[]
            with socket.create_connection(("127.0.0.1",p),timeout=3) as c:
                c.sendall(q);c.shutdown(socket.SHUT_WR);c.settimeout(5)
                try:
                    while True:
                        data=c.recv(8192)
                        if not data:break
                        chunks.append(data)
                except ConnectionResetError:assert status!=0
            out,err=child.communicate(timeout=5)
            b=body.encode()
            expected=b"HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: "+str(len(b)).encode()+b"\r\nConnection: close\r\n\r\n"+b if status==0 else b""
            assert (child.returncode,b"".join(chunks),out,err)==(status,expected,b"",b""),(child.returncode,status,len(b"".join(chunks)))
        finally:
            if child.poll() is None:child.kill();child.communicate()
    for label,name,body,q,status,mutation in cases:
        p=port();d=f.folder();src=d/"serve.xeo";mf=d/"xeo.toml";asset=d/name
        src.write_text(f'import std.web fn main(){{web.serveAsset({p},"{name}")}}')
        mf.write_text(f'[security]\ndefault="deny"\n[network.inbound]\ntcp=[{p}]\n')
        asset.write_bytes(body.encode())
        ok([f.xeo,"check","--target","linux-aarch64",src])
        ok([f.xeoc,"--target","linux-aarch64",src] if label=="basename" else [f.xeo,"build","--target","linux-aarch64",src])
        exe=d/"build/linux-aarch64/serve";state=inspect_listener(exe,src,mf,p,body,http=True,asset=name)
        if oracle:
            old=d/"old";ok([oracle,"build",src,"-o",old])
        if mutation=="delete":asset.unlink()
        elif mutation=="change":asset.write_text("REPLACED AFTER BUILD")
        STATS["asset_value_programs" if status==0 else "asset_bad_requests"]+=1
        if f.native:
            exchange(exe,p,q,body,status,state if label=="max" else None)
            STATS["native_programs_executed"]+=1
        elif oracle:
            exchange(old,p,q,body,status)
            STATS["asset_x86_request_oracles"]+=1
    # Both build and check reject unsafe/missing sources before output
    # replacement. Test regular single-link, symlink, hardlink and FIFO.
    for mode in ["missing","symlink","hardlink","fifo","directory","empty","invalid_utf8","oversize","traversal","absolute","nested","extension","empty_stem","long_name","port_mismatch","site"]:
        d=f.folder();src=d/"serve.xeo";mf=d/"xeo.toml";asset=d/"index.html";old=d/"old"
        name={"traversal":"../index.html","absolute":"/index.html","nested":"dir/index.html","extension":"index.htm","empty_stem":".html","long_name":"x"*60+".html"}.get(mode,"index.html")
        p=18082
        source=f'import std.web fn main(){{web.serveAsset({18083 if mode=="port_mismatch" else p},"{name}")}}'
        if mode=="many":source='import std.web fn main(){web.serveAssetMany(18082,"index.html",2)}'
        if mode=="site":source='import std.web fn main(){web.serveSite(18082,2,"index.html","b.css","../c.js")}'
        src.write_text(source);mf.write_text(f'[security]\ndefault="deny"\n[network.inbound]\ntcp=[{p}]\n')
        old.write_bytes(b"old artifact")
        if mode in ["symlink","hardlink"]:
            other=d/"other.html";other.write_text("other")
            if mode=="symlink":asset.symlink_to(other)
            else:os.link(other,asset)
        elif mode=="fifo":os.mkfifo(asset)
        elif mode=="directory":asset.mkdir()
        elif mode!="missing":asset.write_bytes({"empty":b"","invalid_utf8":b"\xff","oversize":b"x"*16385}.get(mode,b"<p>valid</p>"))
        for cmd in [[f.xeo,"check","--target","linux-aarch64",src],[f.xeo,"build","--target","linux-aarch64",src,"-o",old]]:
            r=proc(cmd);assert r.returncode!=0,(mode,r.stdout,r.stderr)
            assert old.read_bytes()==b"old artifact"
        STATS["asset_source_rejections"]+=1;STATS["rejections"]+=1
    d=f.folder();src=d/"serve.xeo";mf=d/"xeo.toml";asset=d/"index.html"
    src.write_text('import std.web fn main(){web.serveAsset(18082,"index.html")}')
    mf.write_text('[security]\ndefault="deny"\n[network.inbound]\ntcp=[18082]\n')
    asset.write_text("<p>unchanged</p>")
    assert proc([f.xeo,"build","--target","linux-aarch64",src,"-o",asset]).returncode!=0
    assert asset.read_text()=="<p>unchanged</p>"
    STATS["asset_source_rejections"]+=1;STATS["rejections"]+=1

def many_corpus(f):
    good=b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n"
    bad=b"GET /index.html HTTP/1.1\r\nHost: localhost\r\n\r\n"
    idle=b"GET / HTTP/1.1\r\n"
    cl=b"GET / HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\n\r\n"
    max_body="é\0abc\r\n"*2048
    cases=[
        ("one",1,"<p>one</p>",[(good,0)],0),
        ("bad_then_good",2,"<p>two</p>",[(bad,76),(good,0)],76),
        ("good_then_bad",2,"<p>two</p>",[(good,0),(bad,76)],76),
        ("idle_then_good",2,"<p>timeout</p>",[(idle,75),(good,0)],75),
        ("bad_idle_good",3,"<p>first</p>",[(bad,76),(idle,75),(good,0)],76),
        ("idle_bad_good",3,"<p>first</p>",[(idle,75),(bad,76),(good,0)],75),
        ("sixteen",16,"<p>budget</p>",[(good,0),(cl,76)]*8,76),
        ("max_body",2,max_body,[(good,0),(good,0)],0),
        ("preaccept_timeout",2,"<p>accept wait</p>",[(bad,76)],75),
        ("all_bad",2,"<p>never</p>",[(cl,76),(bad,76)],76),
    ]
    oracle=getattr(f,"http_x86_oracle",None)
    def port():
        if not(f.native or oracle):return 18083
        with socket.socket() as s:s.bind(("127.0.0.1",0));return s.getsockname()[1]
    def exchange(exe,p,budget,body,clients,code,state=None):
        child=subprocess.Popen([str(exe)],stdout=subprocess.PIPE,stderr=subprocess.PIPE)
        try:
            deadline=time.monotonic()+3
            while True:
                assert child.poll() is None,"sequential listener prematurely exited"
                try:
                    link=os.readlink(f"/proc/{child.pid}/fd/3");inode=link.removeprefix("socket:[").removesuffix("]")
                    rows=Path("/proc/net/tcp").read_text().splitlines()[1:]
                    ready=[r.split() for r in rows if r.split()[9]==inode and r.split()[3]=="0A"]
                    if ready:
                        assert len(ready)==1 and ready[0][1]==f"0100007F:{p:04X}"
                        st=Path(f"/proc/{child.pid}/status").read_text()
                        if "NoNewPrivs:\t1" in st and "Seccomp:\t2" in st:break
                except FileNotFoundError:pass
                assert time.monotonic()<deadline;time.sleep(.01)
            if state is not None:
                wanted=[]
                for line in Path(f"/proc/{child.pid}/maps").read_text().splitlines():
                    region,perms,*_=line.split();lo,hi=(int(x,16) for x in region.split("-"))
                    if lo<=state and hi>=state+6688:wanted.append(perms)
                assert wanted==["rw-p"];STATS["many_live_mapping_checks"]+=1
            body_bytes=body.encode()
            response=b"HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: "+str(len(body_bytes)).encode()+b"\r\nConnection: close\r\n\r\n"+body_bytes
            for i,(q,status) in enumerate(clients):
                chunks=[]
                with socket.create_connection(("127.0.0.1",p),timeout=3) as c:
                    c.sendall(q)
                    if status!=75:c.shutdown(socket.SHUT_WR)
                    c.settimeout(5)
                    try:
                        while True:
                            data=c.recv(8192)
                            if not data:break
                            chunks.append(data)
                    except ConnectionResetError:assert status!=0
                assert b"".join(chunks)==(response if status==0 else b""),(i,status,chunks)
                # Exactly one listener fd remains before the next client.
                if i+1<budget:
                    deadline=time.monotonic()+2
                    while True:
                        assert child.poll() is None,"budget ended early"
                        if sorted(os.listdir(f"/proc/{child.pid}/fd"))==["0","1","2","3"]:
                            assert os.readlink(f"/proc/{child.pid}/fd/3")==link
                            break
                        assert time.monotonic()<deadline,"accepted fd4 was not closed";time.sleep(.005)
            out,err=child.communicate(timeout=8)
            assert (child.returncode,out,err)==(code,b"",b""),(code,child.returncode,out,err)
            with socket.socket() as probe:
                probe.settimeout(.5);assert probe.connect_ex(("127.0.0.1",p))!=0
        finally:
            if child.poll() is None:child.kill();child.communicate()
    for label,budget,body,clients,code in cases:
        p=port();d=f.folder();src=d/"serve.xeo";mf=d/"xeo.toml";asset=d/"index.html"
        src.write_text(f'import std.web fn main(){{web.serveAssetMany({p},"index.html",{budget})}}')
        mf.write_text(f'[security]\ndefault="deny"\n[network.inbound]\ntcp=[{p}]\n');asset.write_bytes(body.encode())
        ok([f.xeo,"check","--target","linux-aarch64",src])
        ok([f.xeoc,"--target","linux-aarch64",src] if label=="one" else [f.xeo,"build","--target","linux-aarch64",src])
        exe=d/"build/linux-aarch64/serve";state=inspect_listener(exe,src,mf,p,body,http=True,asset="index.html",budget=budget)
        if oracle:
            old=d/"old";ok([oracle,"build",src,"-o",old])
        if label=="max_body":asset.unlink()
        STATS["many_programs"]+=1
        STATS["many_accepted_clients"]+=len(clients)
        STATS["many_valid_clients"]+=sum(status==0 for _,status in clients)
        STATS["many_failed_clients"]+=sum(status!=0 for _,status in clients)
        if f.native:
            exchange(exe,p,budget,body,clients,code,state if label=="sixteen" else None)
            STATS["native_programs_executed"]+=1
        elif oracle:
            exchange(old,p,budget,body,clients,code)
            STATS["many_x86_request_oracles"]+=1
    for source in [
        'import std.web fn main(){web.serveAssetMany(18083,"index.html",0)}',
        'import std.web fn main(){web.serveAssetMany(18083,"index.html",17)}',
        'import std.web fn main(){web.serveAssetMany(18083,"index.html",1+1)}',
        'import std.web fn main(){web.serveAssetMany(18083,"../index.html",2)}',
        'import std.web fn main(){web.serveAssetMany(18084,"index.html",2)}',
        'import std.web fn main(){web.serveSite(18083,2,"index.html","b.css","../c.js")}',
        'import std.web fn main(){let n=2 web.serveAssetMany(18083,"index.html",n)}',
    ]:
        d=f.folder();src=d/"serve.xeo";mf=d/"xeo.toml";old=d/"old";asset=d/"index.html"
        src.write_text(source);mf.write_text('[security]\ndefault="deny"\n[network.inbound]\ntcp=[18083]\n')
        asset.write_text("<p>test</p>");old.write_bytes(b"previous")
        for args in [[f.xeo,"check","--target","linux-aarch64",src],[f.xeo,"build","--target","linux-aarch64",src,"-o",old]]:
            assert proc(args).returncode!=0
            assert old.read_bytes()==b"previous"
        STATS["many_source_rejections"]+=1;STATS["rejections"]+=1

def site_response(mime,contents):
    data=contents.encode()
    return f"HTTP/1.1 200 OK\r\nContent-Type: {mime}\r\nContent-Length: {len(data)}\r\nConnection: close\r\n\r\n".encode()+data

def site_corpus(f):
    oracle=getattr(f,"http_x86_oracle",None)
    routes=["/","/styles.css","/app.js"]
    names=["index.html","styles.css","app.js"]
    mimes=["text/html; charset=utf-8","text/css; charset=utf-8","text/javascript; charset=utf-8"]
    def req(path):return f"GET {path} HTTP/1.1\r\nHost: localhost\r\n\r\n".encode()
    def port():
        if not(f.native or oracle):return 18084
        with socket.socket() as sock:sock.bind(("127.0.0.1",0));return sock.getsockname()[1]
    def exchange(exe,p,budget,site,clients,code,state=None):
        child=subprocess.Popen([str(exe)],stdout=subprocess.PIPE,stderr=subprocess.PIPE)
        try:
            deadline=time.monotonic()+3
            while True:
                assert child.poll() is None,"sequential listener prematurely exited"
                try:
                    link=os.readlink(f"/proc/{child.pid}/fd/3");inode=link.removeprefix("socket:[").removesuffix("]")
                    rows=Path("/proc/net/tcp").read_text().splitlines()[1:]
                    ready=[r.split() for r in rows if r.split()[9]==inode and r.split()[3]=="0A"]
                    if ready:
                        assert len(ready)==1 and ready[0][1]==f"0100007F:{p:04X}"
                        st=Path(f"/proc/{child.pid}/status").read_text()
                        if "NoNewPrivs:\t1" in st and "Seccomp:\t2" in st:break
                except FileNotFoundError:pass
                assert time.monotonic()<deadline;time.sleep(.01)
            if state is not None:
                wanted=[]
                for line in Path(f"/proc/{child.pid}/maps").read_text().splitlines():
                    region,perms,*_=line.split();lo,hi=(int(x,16) for x in region.split("-"))
                    if lo<=state and hi>=state+6704:wanted.append(perms)
                assert wanted==["rw-p"];STATS["site_live_mapping_checks"]+=1
            for i,(q,sel) in enumerate(clients):
                status=0 if sel>=0 else 75 if sel==-2 else 76
                response=site_response(site[sel][2],site[sel][3]) if sel>=0 else b""
                chunks=[]
                with socket.create_connection(("127.0.0.1",p),timeout=3) as c:
                    c.sendall(q)
                    if status!=75:c.shutdown(socket.SHUT_WR)
                    c.settimeout(5)
                    try:
                        while True:
                            data=c.recv(8192)
                            if not data:break
                            chunks.append(data)
                    except ConnectionResetError:assert status!=0
                assert b"".join(chunks)==(response if status==0 else b""),(i,status,chunks)
                # Exactly one listener fd remains before the next client.
                if i+1<budget:
                    deadline=time.monotonic()+2
                    while True:
                        assert child.poll() is None,"budget ended early"
                        if sorted(os.listdir(f"/proc/{child.pid}/fd"))==["0","1","2","3"]:
                            assert os.readlink(f"/proc/{child.pid}/fd/3")==link
                            break
                        assert time.monotonic()<deadline,"accepted fd4 was not closed";time.sleep(.005)
            out,err=child.communicate(timeout=8)
            assert (child.returncode,out,err)==(code,b"",b""),(code,child.returncode,out,err)
            with socket.socket() as probe:
                probe.settimeout(.5);assert probe.connect_ex(("127.0.0.1",p))!=0
        finally:
            if child.poll() is None:child.kill();child.communicate()
    for key,contents,clients,code in [
        ("three",["<p>html</p>","body{color:red}","alert('abc')"],[(req(r),i) for i,r in enumerate(routes)],0),
        ("max",["é\0x"*4096,"🌊"*4096,"z"*16384],[(req(r),i) for i,r in enumerate(routes)],0),
        ("alias",["h","c","j"],[(req(r),-1) for r in ["/index.html","/Styles.css","/app.js?x","//styles.css","/%61pp.js","/../app.js","/styles.css/","http://localhost/app.js","/APP.JS"]]+[(req("/app.js"),2)],76),
        ("headers",["h","c","j"],[(req("/"),0),(req("/app.js").replace(b"Host: localhost",b"Host: evil"),-1),(req("/styles.css").replace(b"\r\n\r\n",b"\r\nContent-Length: 0\r\n\r\n"),-1),(req("/app.js")+b"extra",-1),(req("/styles.css"),1)],76),
        ("idle",["h","c","j"],[(b"GET /app.js HTTP/1.1\r\n",-2),(req("/"),0)],75),
        ("sixteen",["h","c","j"],[(req(routes[i%3]),i%3) for i in range(16)],0),
        ("long-route",["h","c","j"],[(req("/"+"a"*60+".css"),1),(req("/"+"b"*61+".js"),2),(req("/"),0)],0),
    ]:
        p=port();d=f.folder();src=d/"serve.xeo";mf=d/"xeo.toml";budget=len(clients)
        actual_names=["index.html","a"*60+".css","b"*61+".js"] if key=="long-route" else names
        site=list(zip(["/","/"+actual_names[1],"/"+actual_names[2]],actual_names,mimes,contents))
        src.write_text(f'import std.web fn main(){{web.serveSite({p},{budget},"{actual_names[0]}","{actual_names[1]}","{actual_names[2]}")}}')
        mf.write_text(f'[security]\ndefault="deny"\n[network.inbound]\ntcp=[{p}]\n')
        for _,name,_,data in site:(d/name).write_bytes(data.encode())
        ok([f.xeo,"check","--target","linux-aarch64",src])
        ok([f.xeo,"build","--target","linux-aarch64",src])
        exe=d/"build/linux-aarch64/serve";state=inspect_listener(exe,src,mf,p,"",http=True,budget=budget,site=site)
        if oracle:
            old=d/"old";ok([oracle,"build",src,"-o",old])
        for name in actual_names:(d/name).unlink()
        STATS["site_programs"]+=1;STATS["site_accepted_clients"]+=len(clients);STATS["site_valid_clients"]+=sum(i>=0 for _,i in clients);STATS["site_failed_clients"]+=sum(i<0 for _,i in clients)
        if f.native:
            exchange(exe,p,budget,site,clients,code,state if key=="sixteen" else None);STATS["native_programs_executed"]+=1
        elif oracle:
            exchange(old,p,budget,site,clients,code);STATS["site_x86_request_oracles"]+=1
    for label,args,change in [
        ("zero",'18084,0,"index.html","styles.css","app.js"',None),
        ("too-many",'18084,17,"index.html","styles.css","app.js"',None),
        ("port",'18085,3,"index.html","styles.css","app.js"',None),
        ("traversal",'18084,3,"index.html","styles.css","../app.js"',None),
        ("wrong-ext",'18084,3,"index.html","styles.css","app.css"',None),
        ("computed",'18084,1+2,"index.html","styles.css","app.js"',None),
        ("symlink",'18084,3,"index.html","styles.css","app.js"',"symlink"),
        ("oversize",'18084,3,"index.html","styles.css","app.js"',"oversize"),
        ("empty",'18084,3,"index.html","styles.css","app.js"',"empty"),
        ("invalid-utf8",'18084,3,"index.html","styles.css","app.js"',"invalid"),
        ("hardlink",'18084,3,"index.html","styles.css","app.js"',"hardlink"),
    ]:
        d=f.folder();src=d/"serve.xeo";mf=d/"xeo.toml";old=d/"old"
        src.write_text(f'import std.web fn main(){{web.serveSite({args})}}')
        mf.write_text('[security]\ndefault="deny"\n[network.inbound]\ntcp=[18084]\n')
        for name in names:(d/name).write_text(name)
        a=d/"app.js"
        if change=="symlink":a.unlink();a.symlink_to(d/"index.html")
        elif change=="hardlink":a.unlink();os.link(d/"index.html",a)
        elif change=="oversize":a.write_bytes(b"x"*16385)
        elif change=="empty":a.write_bytes(b"")
        elif change=="invalid":a.write_bytes(b"\xff")
        old.write_bytes(b"previous")
        for args in [[f.xeo,"check","--target","linux-aarch64",src],[f.xeo,"build","--target","linux-aarch64",src,"-o",old]]:
            assert proc(args).returncode!=0,(label,args)
            assert old.read_bytes()==b"previous"
        STATS["site_source_rejections"]+=1;STATS["rejections"]+=1

def finite_corpus(f):
    oracle=getattr(f,"http_x86_oracle",None)
    def run(src,expected=b"",code=0,manifest=None,compiler=False,rows=0):
        exe=f.program(src,expected,code,manifest=manifest,compiler=compiler,finite=True,repeat=True)
        source=exe.parent.parent.parent/"main.xeo"
        for cmd in ("check","verify"):
            response=ok([f.xeo,cmd,"--target","linux-aarch64",source])
            assert b"VERIFIED finite typed IR" in response.stdout
        if oracle:
            old=source.parent/"baseline"
            ok([oracle,"build",source,"-o",old])
            r=proc([old]);assert (r.returncode,r.stdout)==(code,expected)
            STATS["finite_x86_program_oracles"]+=1
        STATS["finite_guard_exits" if code==78 else "finite_value_programs"]+=1
        if f.native:STATS["finite_native_value_oracles"]+=rows
    run((ROOT/"examples/finite_proof/verified.xeo").read_text(),b"127\ntrue\n")
    run((ROOT/"examples/finite_requires/verified.xeo").read_text(),b"255\n21\n",compiler=True)
    # Independent Python expectations for every value of signed and unsigned
    # primitive 8-bit domains, through wider checked intermediates.
    run("""import std.io
fn widen(a:UInt8)->UInt8 ensures result==a{return UInt8(UInt64(UInt32(UInt16(a))))}
fn s(a:Int8)->Int8 ensures result==a{return Int8(Int64(Int32(Int16(a))))}
fn boolean(a:Bool,b:Bool)->Bool ensures result==(a!=b){return (a||b)&&!(a&&b)}
fn main(){var i:UInt16=0 while i<256{io.println(widen(UInt8(i))) i+=1}
var k:Int16=-128 while k<=127{io.println(s(Int8(k))) k+=1}
io.println(boolean(false,false)) io.println(boolean(false,true)) io.println(boolean(true,false)) io.println(boolean(true,true))}
""",("".join(f"{i}\n" for i in range(256))+"".join(f"{i}\n" for i in range(-128,128))+"false\ntrue\ntrue\nfalse\n").encode(),rows=516)
    run("""import std.io
fn div(a:UInt8,b:UInt8)->UInt8 requires b!=0 && a/b<=a ensures result<=a{return a/b}
fn main(){var a:UInt16=0 while a<256{var b:UInt16=1 while b<256{io.println(div(UInt8(a),UInt8(b))) b+=1} a+=1}}
""",("".join(f"{a//b}\n" for a in range(256) for b in range(1,256))).encode(),rows=65280)
    run('fn flip(a:Bool)->Bool ensures result!=a{return !a} fn main(){}')
    run('import std.io fn guard(x:UInt8)->UInt8 requires x<255 ensures result>x{return x+1} fn arg()->UInt8{io.println("arg") return 255} fn main(){io.println(guard(arg())) io.println("after")}',b"arg\n",78)
    run('import std.io fn div(a:UInt8,b:UInt8)->UInt8 requires b!=0 && a/b<=a ensures result<=a{return a/b} fn main(){io.println("before") io.println(div(UInt8(4),UInt8(0)))}',b"before\n",78)
    run('fn guard(x:Int8)->Int8 requires x!=-128 ensures result == -x{return -x} fn main(){let a=guard(Int8(-128))}',code=78)
    run('import std.io fn identity(x:UInt8)->UInt8 ensures result==x{return x} fn main(){io.println(identity(UInt8(2)))}',b"2\n",manifest='[security]\ndefault="deny"\n[console]\nstdout=true\n')
    for src,reason in [
        ('fn bad(x:UInt8)->UInt8 ensures result!=255{return x} fn main(){}',"VERIFY-002"),
        ('fn bad(x:UInt8)->UInt8 requires x<=255 ensures result>x{return x+1} fn main(){}',"VERIFY-002"),
        ('fn bad(x:UInt8)->UInt8 requires false ensures result==x{return x} fn main(){}',"VERIFY-002"),
        ('fn bad(x:UInt8)->UInt8 requires x/x>0 ensures result==x{return x} fn main(){}',"VERIFY-002"),
        ('fn bad(x:UInt8)->UInt8 requires true{return x} fn main(){}',"VERIFY-001"),
        ('fn f(x:UInt8)->UInt8{return x} fn bad(x:UInt8)->UInt8 ensures result==x{return f(x)} fn main(){}',"VERIFY-001"),
        ('fn f(x:UInt8)->UInt8 ensures result==x{return x} fn main(){let y=take(own(1))}',"TARGET-002"),
        ('fn f(x:UInt8)->UInt8 ensures result==x{return x} fn main(){let y=extract(allocate(1))}',"TARGET-002"),
        ('fn f(x:UInt8)->UInt8 ensures result==x{return x} fn unused(x:&Int)->Int{return *x} fn main(){}',"TARGET-002"),
        ('fn f(x:UInt8)->UInt8 ensures result==x{return x} type E=distinct Int fn main(){try{throw E(1)}catch E{}}',"TARGET-002"),
        ((ROOT/"examples/affine_proof/verified.xeo").read_text(),"TARGET-002"),
        (" ".join(f"fn f{i}(x:Bool)->Bool ensures result==x{{return x}}" for i in range(33))+" fn main(){}","VERIFY-003"),
        ('fn f(a:UInt8,b:UInt8)->UInt8 ensures '+(' && '.join(["("+" && ".join(["result==a"]*40)+")"]*4))+' {return a} fn main(){}',"VERIFY-003"),
    ]:
        f.reject(src,reason=reason);STATS["finite_rejections"]+=1
    d=f.folder();source=d/"empty.xeo";source.write_text("fn main(){}")
    r=proc([f.xeo,"verify","--target","linux-aarch64",source])
    assert r.returncode!=0 and b"VERIFY-001" in r.stderr
    STATS["finite_rejections"]+=1;STATS["rejections"]+=1

def heap_manifest(pages):
    return f'[security]\ndefault="deny"\n[console]\nstdout=true\n[memory.heap]\npages={pages}\n'
def heap_corpus(f):
    oracle=getattr(f,"http_x86_oracle",None)
    def run(src,expected=b"",code=0,pages=1,repeat=False):
        exe=f.program(src,expected,code,manifest=heap_manifest(pages),heap=pages,repeat=repeat)
        source=exe.parent.parent.parent/"main.xeo"
        ok([f.xeo,"check","--target","linux-aarch64",source])
        if oracle:
            old=source.parent/"baseline";ok([oracle,"build",source,"-o",old])
            r=proc([old]);assert (r.returncode,r.stdout)==(code,expected)
            STATS["heap_x86_program_oracles"]+=1
        STATS["heap_exhaustion_programs" if code else "heap_value_programs"]+=1
    run((ROOT/"examples/owned_heap/main.xeo").read_text(),b"30\n45\n1000\n",repeat=True)
    run("""import std.heap import std.io
type Amount=distinct UInt64
fn early(n:UInt64)->UInt64{let a=heap.box(n) return n}
fn main(){
let a=heap.box(Amount(18446744073709551615)) io.println(unwrap(heap.unbox(a)))
let b=heap.box("café") io.println(heap.unbox(b))
let c=heap.box(true) io.println(heap.unbox(c))
let d=heap.box(Int8(-128)) io.println(heap.unbox(d))
var h=heap.box(UInt64(9)) h=heap.box(UInt64(10)) io.println(heap.unbox(h))
var i:UInt64=0 while i<1000{let a=early(i) i+=1} io.println(i)
}""","18446744073709551615\ncafé\ntrue\n-128\n10\n1000\n".encode())
    run("""import std.heap import std.io
fn recursion(n:UInt64)->UInt64{let h=heap.box(n) if n==0{return heap.unbox(h)} return recursion(n-1)+heap.unbox(h)}
fn main(){io.println(recursion(3))}
""",b"6\n",pages=1)
    run("""import std.heap import std.io
fn main(){
var a=heap.box(UInt64(1))
if true {let b=heap.unbox(a) a=heap.box(b+1)} else {let c=heap.unbox(a) a=heap.box(c+2)}
io.println(heap.unbox(a))
var x:UInt64=0 while x<2000{if x%2==0{let h=heap.box(x)}else{let h=heap.box(x+1)} x+=1}
io.println(x)
}""",b"2\n2000\n")
    rows=",".join(f"Four(a:{i},b:{i+1},c:{i+2},d:{i+3})" for i in range(16))
    run(f"""import std.heap import std.io
struct Four{{a:UInt64 b:UInt64 c:UInt64 d:UInt64}}
fn copy(v:[Four;16])->[Four;16]{{let h=heap.box(v) let spare=heap.box(UInt64(7)) return heap.unbox(h)}}
fn main(){{let v:[Four;16]=[{rows}] let result=copy(v) let h=heap.box(v) let other=heap.unbox(h) var i:UInt64=0 while i<16{{let a=result[i] let b=other[i] io.println(a.a) io.println(a.b) io.println(a.c) io.println(a.d) io.println(b.a) io.println(b.b) io.println(b.c) io.println(b.d) i+=1}}}}
""",("".join(f"{i+j}\n" for i in range(16) for _ in range(2) for j in range(4))).encode())
    # Snapshot before later reuse and exact checked nominal/ordinary aggregate fields.
    run("""import std.heap import std.io
struct Rate{a:UInt64 b:UInt16}
fn main(){let h=heap.box(Rate(a:12,b:3)) let first=heap.unbox(h)
let h2=heap.box(Rate(a:9,b:8)) let second=heap.unbox(h2)
io.println(first.a) io.println(first.b) io.println(second.a) io.println(second.b)}
""",b"12\n3\n9\n8\n")
    for pages in [1,2,16]:
        count=pages*4
        body=" ".join(f"let h{i}=heap.box(UInt64({i}))" for i in range(count))
        run(f"import std.heap import std.io fn main(){{{body} io.println(heap.unbox(h{count-1}))}}",f"{count-1}\n".encode(),pages=pages)
        run(f"import std.heap fn main(){{{body} let tooMany=heap.box(UInt64(99))}}",code=98,pages=pages)
    run("import std.heap fn main(){var a=heap.box(1) let b=heap.box(2) let c=heap.box(3) let d=heap.box(4) a=heap.box(5)}",code=98)
    for src,mf,reason in [
        ("import std.heap fn main(){let h=heap.box(1)}",None,"SEC-005"),
        ("import std.heap fn main(){}",heap_manifest(1),"TARGET-002"),
        ("fn main(){}",heap_manifest(1),"TARGET-002"),
        ("import std.heap fn main(){let h=heap.box(1)}",heap_manifest(0),"SEC-004"),
        ("import std.heap fn main(){let h=heap.box(1)}",heap_manifest(17),"SEC-004"),
        ("import std.heap fn main(){let h=heap.box(1) let a=heap.unbox(h) let b=heap.unbox(h)}",heap_manifest(1),"MOVE-002"),
        ("import std.heap fn main(){let h=heap.box(own(1))}",heap_manifest(1),"HEAP-001"),
        ("import std.heap fn main(){let h=heap.box(allocate(1))}",heap_manifest(1),"HEAP-001"),
        ("import std.heap fn main(){let h=heap.box(1) let a=allocate(1)}",heap_manifest(1),"TARGET-002"),
        ("import std.heap fn main(){let h=heap.box(1) let a=own(1)}",heap_manifest(1),"TARGET-002"),
        ("import std.heap fn f(x:&Int){} fn main(){let h=heap.box(1) let x=1 f(&x)}",heap_manifest(1),"TARGET-002"),
        ("import std.heap fn f(x:Bool)->Bool ensures result==x{return x} fn main(){let h=heap.box(1)}",heap_manifest(1),"TARGET-002"),
    ]:
        f.reject(src,manifest=mf,reason=reason);STATS["heap_source_rejections"]+=1
    # Actual post-startup base identity read by the parent, not user-visible.
    d=f.folder();src=d/"map.xeo";mf=d/"xeo.toml"
    src.write_text('import std.heap import std.io fn main(){let x=heap.box(UInt64(42)) io.println("ready") while true{}}')
    mf.write_text(heap_manifest(2))
    ok([f.xeo,"build","--target","linux-aarch64",src])
    exe=d/"build/linux-aarch64/map";inspect(exe,src,True,mf,heap=2)
    if f.native:
        b=exe.read_bytes();phoff=struct.unpack_from("<Q",b,32)[0];n=struct.unpack_from("<H",b,56)[0]
        bases=[va for kind,flags,off,va,pa,fs,ms,align in (struct.unpack_from("<IIQQQQQQ",b,phoff+56*i) for i in range(n)) if kind==1 and flags&2]
        assert len(bases)==1
        child=subprocess.Popen([str(exe)],stdout=subprocess.PIPE,stderr=subprocess.PIPE)
        try:
            with selectors.DefaultSelector() as sel:
                sel.register(child.stdout,selectors.EVENT_READ);assert sel.select(10);assert child.stdout.readline()==b"ready\n"
            with open(f"/proc/{child.pid}/mem","rb",buffering=0) as mem:
                base=struct.unpack("<Q",os.pread(mem.fileno(),8,bases[0]))[0]
                # Allocation 1 is live, with generation1, exact width1 and copied42.
                assert struct.unpack("<QQQ",os.pread(mem.fileno(),24,base))==(1,1,42)
            pg=os.sysconf("SC_PAGE_SIZE");assert pg in (4096,16384,65536) and base%pg==0
            rounded=((8192+pg-1)//pg)*pg
            maps=Path(f"/proc/{child.pid}/maps").read_text()
            covering=[]
            for line in maps.splitlines():
                fields=line.split();lo,hi=(int(x,16) for x in fields[0].split("-"))
                if lo<=base and hi>=base+rounded:covering.append(fields)
            assert len(covering)==1 and covering[0][1]=="rw-p" and len(covering[0])==5,maps
            assert "NoNewPrivs:\t1" in Path(f"/proc/{child.pid}/status").read_text()
            assert "Seccomp:\t2" in Path(f"/proc/{child.pid}/status").read_text()
            STATS["heap_live_mapping_checks"]+=1;STATS["native_programs_executed"]+=1
        finally:
            child.kill();child.communicate()

def heap_transfer_corpus(f):
    oracle=getattr(f,"http_x86_oracle",None)
    def case(name,body,defs='',want='',status=0,negative=False,pages=1,imports='import std.io\nimport std.heap\n',diag=None,meta=True):
        src=imports+defs+'\nfn main(){\n'+body+'\n}\n'
        mf=heap_manifest(pages) if pages is not None else '[security]\ndefault="deny"\n[console]\nstdout=true\n'
        if negative:
            f.reject(src,manifest=mf,reason=diag)
            STATS["heap_transfer_source_rejections"]+=1
            return
        exe=f.program(src,want.encode(),status,manifest=mf,heap=pages,heap_transfer=True)
        source=exe.parent.parent.parent/"main.xeo"
        ok([f.xeo,"check","--target","linux-aarch64",source])
        if oracle:
            out=source.parent/"baseline";ok([oracle,"build",source,"-o",out])
            r=proc([out]);assert (r.returncode,r.stdout)==(status,want.encode()),name
            STATS["heap_transfer_x86_oracles"]+=1
        STATS["heap_transfer_fatal" if status else "heap_transfer_values"]+=1
    for tp,lo,hi in [('Int8',-128,127),('Int16',-32768,32767),('Int32',-2147483648,2147483647),('Int',-9223372036854775808,9223372036854775807),('UInt8',0,255),('UInt16',0,65535),('UInt32',0,4294967295),('UInt64',0,18446744073709551615)]:
     defs=f'fn make(n:{tp})->HeapBox<{tp}>{{return heap.box(n)}} fn pass(b:HeapBox<{tp}>)->HeapBox<{tp}>{{let other=heap.box(true) return b}} fn read(b:HeapBox<{tp}>)->{tp}{{return heap.unbox(b)}}'
     case('boundary-'+tp,f'let first=pass(make({tp}({lo}))) let second=pass(make({tp}({hi}))) io.println(read(first)) io.println(read(second))',defs,want=f'{lo}\n{hi}\n')
    D='fn make(n:UInt64)->HeapBox<UInt64>{return heap.box(n)} fn pass(b:HeapBox<UInt64>)->HeapBox<UInt64>{return b} fn read(b:HeapBox<UInt64>)->UInt64{return heap.unbox(b)} fn discard(b:HeapBox<UInt64>){}'
    case('Bool-transfer','let a=make(true) let b=make(false) io.println(read(a)) io.println(read(b))','fn make(n:Bool)->HeapBox<Bool>{return heap.box(n)} fn read(b:HeapBox<Bool>)->Bool{return heap.unbox(b)}',want='true\nfalse\n')
    case('nominal-exact-transfer','io.println(unwrap(read(make(AccountId(1234)))))','type AccountId=distinct UInt64 fn make(n:AccountId)->HeapBox<AccountId>{return heap.box(n)} fn read(b:HeapBox<AccountId>)->AccountId{return heap.unbox(b)}',want='1234\n')
    # Independent randomized oracle: repeated any of three live owning bindings,
    # RHS-before-drop has fourth block available, nested consume then re-initialize.
    for seed in range(8):
     rng=random.Random(7600+seed); vals=[10,20,30]; stm=[f'var b{i}=make(UInt64({v}))' for i,v in enumerate(vals)]; exp=[]
     for step in range(75):
      i=rng.randrange(3); val=rng.randrange(1,100000); op=rng.randrange(4)
      if op==0:stm.append(f'b{i}=pass(make(UInt64({val})))'); vals[i]=val
      elif op==1:stm.append(f'b{i}=pass(b{i})')
      elif op==2:
       stm.append(f'io.println(read(b{i})) b{i}=make(UInt64({val}))'); exp.append(str(vals[i])+'\n');vals[i]=val
      else:
       stm.append(f'discard(b{i}) b{i}=pass(make(UInt64({val})))'); vals[i]=val
     for i,v in enumerate(vals):stm.append(f'io.println(read(b{i}))');exp.append(str(v)+'\n')
     case(f'differential-affine-reuse-{seed}','\n'.join(stm),D,want=''.join(exp))
    case('affine-swap-live-owners','var a=make(UInt64(19)) var b=make(UInt64(37)) let move=a a=pass(b) b=pass(move) io.println(read(a)) io.println(read(b))',D,want='37\n19\n')
    case('unused-return-bind-and-parameter-1000','var n:UInt64=0 while n<1000 {discard(make(n)) let unused=pass(make(n)) n+=1} io.println(n)',D,want='1000\n')
    case('returned-owner-protected-after-3-other-drops','let a=keeper(make(UInt64(8))) io.println(read(a)) let b=keeper(make(UInt64(9))) io.println(read(b))',D+' fn keeper(b:HeapBox<UInt64>)->HeapBox<UInt64>{let a=heap.box(UInt8(1)) let c=heap.box(true) let d=heap.box(UInt8(2)) return b}',want='8\n9\n')
    case('all-six-register-positions','io.println(six(make(UInt64(1)),UInt64(2),make(UInt64(3)),UInt64(4),make(UInt64(5)),UInt64(6)))',D+' fn six(a:HeapBox<UInt64>,b:UInt64,c:HeapBox<UInt64>,d:UInt64,e:HeapBox<UInt64>,f:UInt64)->UInt64{return read(a)*100000+b*10000+read(c)*1000+d*100+read(e)*10+f}',want='123456\n')
    case('aggregate-return-hidden-argument','let a=combine(UInt64(7),make(UInt64(9)),UInt64(11),make(UInt64(13)),UInt64(15)) io.println(a.x) io.println(a.y)',D+' struct Pair{x:UInt64 y:UInt64} fn combine(a:UInt64,b:HeapBox<UInt64>,c:UInt64,d:HeapBox<UInt64>,e:UInt64)->Pair{return Pair(x:a+read(b)+c,y:read(d)+e)}',want='27\n28\n')
    case('returned-box-with-aggregate','let b=pass(make(Pair(x:UInt64(28),y:UInt64(15)))) let a=read(b) io.println(a.x+a.y)','struct Pair{x:UInt64 y:UInt64} fn make(v:Pair)->HeapBox<Pair>{return heap.box(v)} fn pass(b:HeapBox<Pair>)->HeapBox<Pair>{let extra=heap.box(true) return b} fn read(b:HeapBox<Pair>)->Pair{return heap.unbox(b)}',want='43\n')
    case('branch-move-in-each-return','let a=choose(make(UInt64(23)),true) io.println(read(a)) let b=choose(make(UInt64(24)),false) io.println(read(b))',D+' fn choose(b:HeapBox<UInt64>,flag:Bool)->HeapBox<UInt64>{if flag{return pass(b)}else{return b}}',want='23\n24\n')
    case('recursive-transfer-capacity','let a=recurse(make(UInt64(51)),UInt64(3)) io.println(read(a))',D+' fn recurse(b:HeapBox<UInt64>,depth:UInt64)->HeapBox<UInt64>{if depth==0{return b}else{let x=heap.box(depth) return recurse(b,depth-1)}}',want='51\n')
    case('recursive-exhaustion','io.println("before") let a=recurse(make(UInt64(51)),UInt64(4))',D+' fn recurse(b:HeapBox<UInt64>,depth:UInt64)->HeapBox<UInt64>{if depth==0{return b}else{let x=heap.box(depth) return recurse(b,depth-1)}}',want='before\n',status=98)
    case('full-RHS-before-release','var a=make(UInt64(1)) let b=make(UInt64(2)) let c=make(UInt64(3)) let d=make(UInt64(4)) a=make(UInt64(5))',D,status=98)
    case('full-transfer-no-new-allocation','var a=make(UInt64(1)) let b=make(UInt64(2)) let c=make(UInt64(3)) let d=make(UInt64(4)) a=pass(a) io.println(read(a)) io.println(read(b)) io.println(read(c)) io.println(read(d))',D,want='1\n2\n3\n4\n')
    for name,body,defs in [
     ('same-owner-twice','let a=make(UInt64(1)) discard(a) discard(a)',D),
     ('duplicate-in-single-call','let a=make(UInt64(1)) both(a,a)',D+' fn both(a:HeapBox<UInt64>,b:HeapBox<UInt64>){}'),
     ('duplicate-after-nested-move','let a=make(UInt64(1)) both(pass(a),a)',D+' fn both(a:HeapBox<UInt64>,b:HeapBox<UInt64>){}'),
     ('branch-conditional-consumed','let a=make(UInt64(1)) if true{discard(a)} discard(a)',D),
     ('loop-repeated-consume','let a=make(UInt64(1)) while true{discard(a)}',D),
     ('nominal-cross','discard(heap.box(B(4)))','type A=distinct UInt8 type B=distinct UInt8 fn discard(b:HeapBox<A>){}'),
     ('mismatched-width','discard(heap.box(UInt8(1)))',D),
     ('returned-value-ignored','make(UInt64(1))',D),
     ('owner-reference-escaped','let a=make(UInt64(1)) let r=&a',D),
     ('owning-parameter-reference','let a=heap.box(UInt64(1)) borrow(&a)','fn borrow(a:&HeapBox<UInt64>){}'),
     ('generic-owner-escape','let a=heap.box(UInt64(1)) let b=pass::<HeapBox<UInt64>>(a)','fn pass<T>(b:T)->T{return b}'),
     ('generic-producing-heap','let a=make::<UInt64>(UInt64(1))','fn make<T>(v:T)->HeapBox<T>{return heap.box(v)}'),
     ('owner-in-array','let a:[HeapBox<UInt64>;1]=[make(UInt64(1))]',D),
     ('owner-in-struct','let a=Bad(x:make(UInt64(1)))',D+' struct Bad{x:HeapBox<UInt64>}'),
     ('recoverable-exception-mixed','try{let a=make(UInt64(1))}finally{}',D),
     ('unallocated-owning-signature','','fn consume(b:HeapBox<UInt64>){}'),
     ('unallocated-owning-return','','fn pass(b:HeapBox<UInt64>)->HeapBox<UInt64>{return b}'),
     ('wrong-return-type','let a=heap.box(UInt64(1)) let b=bad(a)','fn bad(b:HeapBox<UInt64>)->UInt64{return b}'),
     ]:case(name,body,defs,negative=True)
    case('missing-explicit-heap-grant','let a=make(UInt64(1))',D,pages=None,negative=True)
    case('missing-heap-import','let a=make(UInt64(1))',D,imports='import std.io\n',negative=True)
    case('previous-unused-parameter-source-now-exact','let h=heap.box(1)','fn f(x:HeapBox<Int>){}')
    case('previous-unused-return-source-now-exact','','fn f()->HeapBox<Int>{return heap.box(1)}')
    case('all-six-owning-arguments','io.println(six(make(UInt64(1)),make(UInt64(2)),make(UInt64(3)),make(UInt64(4)),make(UInt64(5)),make(UInt64(6))))',D+' fn six(a:HeapBox<UInt64>,b:HeapBox<UInt64>,c:HeapBox<UInt64>,d:HeapBox<UInt64>,e:HeapBox<UInt64>,f:HeapBox<UInt64>)->UInt64{return read(a)*100000+read(b)*10000+read(c)*1000+read(d)*100+read(e)*10+read(f)}',pages=2,want='123456\n')
    case('fixed-array-payload-transfer','let h=pass(make([UInt8(2),UInt8(7),UInt8(9)])) let a=read(h) io.println(a[UInt64(1)])','fn make(v:[UInt8;3])->HeapBox<[UInt8;3]>{return heap.box(v)} fn pass(h:HeapBox<[UInt8;3]>)->HeapBox<[UInt8;3]>{let x=heap.box(true) return h} fn read(h:HeapBox<[UInt8;3]>)->[UInt8;3]{return heap.unbox(h)}',want='7\n')
    case('no-stdout-transfer','let h=make(UInt64(42)) discard(h)',D,imports='import std.heap\n')
    case('previous-local-only-parameter-now-exact','let h=heap.box(1) f(h)','fn f(x:HeapBox<Int>){}')
    case('previous-local-only-return-now-exact','let h=f() io.println(heap.unbox(h))','fn f()->HeapBox<Int>{return heap.box(1)}',want='1\n')
    case('immutable-parameter','let h=heap.box(1) f(h)','fn f(h:HeapBox<Int>){h=heap.box(2)}',negative=True)
    case('mixed-gc','let a=make(UInt64(1))',D,negative=True,imports='import std.io\nimport std.heap\nimport std.gc\n')
    case('left-to-right-nested-call-order','io.println(sum(forward(make(UInt64(1))),forward(make(UInt64(2)))))',D+' fn forward(b:HeapBox<UInt64>)->HeapBox<UInt64>{let v=read(b) io.println(v) return make(v)} fn sum(a:HeapBox<UInt64>,b:HeapBox<UInt64>)->UInt64{return read(a)*10+read(b)}',want='1\n2\n12\n')
    # Hold only the transferred owner after callee cleanup, then consume
    # it in a sibling fixture. Inspect actual returned-owner contents and
    # released unrelated slots, not just a reported count.
    for consumed in (False,True):
        d=f.folder();src=d/"map.xeo";mf=d/"xeo.toml"
        src.write_text('import std.heap import std.io '+D+' fn keeper(b:HeapBox<UInt64>)->HeapBox<UInt64>{let x=heap.box(UInt64(17)) let y=heap.box(UInt64(18)) let z=heap.box(UInt64(19)) return b} fn main(){let h=keeper(make(UInt64(42))) '+('let v=read(h) ' if consumed else '')+'io.println("ready") while true{}}')
        mf.write_text(heap_manifest(1))
        ok([f.xeo,"build","--target","linux-aarch64",src])
        exe=d/"build/linux-aarch64/map";inspect(exe,src,True,mf,heap=1,heap_transfer=True)
        if f.native:
            b=exe.read_bytes();phoff=struct.unpack_from("<Q",b,32)[0];count=struct.unpack_from("<H",b,56)[0]
            bases=[va for kind,flags,off,va,pa,fs,ms,align in (struct.unpack_from("<IIQQQQQQ",b,phoff+56*i) for i in range(count)) if kind==1 and flags&2]
            assert len(bases)==1
            child=subprocess.Popen([str(exe)],stdout=subprocess.PIPE,stderr=subprocess.PIPE)
            try:
                with selectors.DefaultSelector() as sel:
                    sel.register(child.stdout,selectors.EVENT_READ);assert sel.select(10);assert child.stdout.readline()==b"ready\n"
                with open(f"/proc/{child.pid}/mem","rb",buffering=0) as mem:
                    base=struct.unpack("<Q",os.pread(mem.fileno(),8,bases[0]))[0]
                    cells=[struct.unpack("<128Q",os.pread(mem.fileno(),1024,base+1024*i)) for i in range(4)]
                    for i,cell in enumerate(cells):
                        expected=(1,1,42) if i==0 and not consumed else (1,0,0)
                        assert cell[:3]==expected and cell[3:]==(0,)*125,(i,cell)
                pg=os.sysconf("SC_PAGE_SIZE");assert pg in (4096,16384,65536) and base%pg==0
                maps=Path(f"/proc/{child.pid}/maps").read_text()
                covering=[]
                for line in maps.splitlines():
                    fields=line.split();lo,hi=(int(x,16) for x in fields[0].split("-"))
                    if lo<=base and hi>=base+pg:covering.append(fields)
                assert len(covering)==1 and covering[0][1]=="rw-p" and len(covering[0])==5,maps
                status=Path(f"/proc/{child.pid}/status").read_text()
                assert "NoNewPrivs:\t1" in status and "Seccomp:\t2" in status
                STATS["heap_transfer_live_occupancy"]+=1;STATS["native_programs_executed"]+=1
            finally:
                child.kill();child.communicate()

def heap_access_corpus(f):
    oracle=getattr(f,"http_x86_oracle",None)
    def case(name,body,defs='',want='',status=0,negative=False,pages=1,imports='import std.io\nimport std.heap\n',transfer=False,diag=None):
        src=imports+defs+'\nfn main(){\n'+body+'\n}\n'
        mf=heap_manifest(pages) if pages is not None else '[security]\ndefault="deny"\n[console]\nstdout=true\n'
        if negative:
            f.reject(src,manifest=mf,reason=diag)
            STATS["heap_access_source_rejections"]+=1
            return
        exe=f.program(src,want.encode(),status,manifest=mf,heap=pages,heap_transfer=transfer,heap_access=True)
        source=exe.parent.parent.parent/"main.xeo"
        ok([f.xeo,"check","--target","linux-aarch64",source])
        if oracle:
            out=source.parent/"baseline";ok([oracle,"build",source,"-o",out])
            r=proc([out]);assert (r.returncode,r.stdout)==(status,want.encode()),name
            STATS["heap_access_x86_oracles"]+=1
        STATS["heap_access_fatal" if status else "heap_access_values"]+=1
    for tp,lo,hi in [('Int8',-128,127),('Int16',-32768,32767),('Int32',-2147483648,2147483647),('Int',-9223372036854775808,9223372036854775807),('UInt8',0,255),('UInt16',0,65535),('UInt32',0,4294967295),('UInt64',0,18446744073709551615)]:
     case('boundary-'+tp,f'var h=heap.box({tp}({lo})) let before=heap.peek(h) heap.replace(h,{tp}({hi})) io.println(before) io.println(heap.peek(h)) io.println(heap.unbox(h))',want=f'{lo}\n{hi}\n{hi}\n')
    case('Bool-copy','var h=heap.box(false) let before=heap.peek(h) heap.replace(h,true) io.println(before) io.println(heap.peek(h)) io.println(heap.unbox(h))',want='false\ntrue\ntrue\n')
    case('nominal-copy','var h=heap.box(Key(42)) let before=heap.peek(h) heap.replace(h,Key(68)) io.println(unwrap(before)) io.println(unwrap(heap.peek(h))) io.println(unwrap(heap.unbox(h)))','type Key=distinct UInt64',want='42\n68\n68\n')
    case('immutable-parameter-peek','let a=heap.box(UInt64(24)) io.println(read(a))','fn read(b:HeapBox<UInt64>)->UInt64{return heap.peek(b)}',want='24\n',transfer=True)
    case('moved-parameter-mutable-local','let a=heap.box(UInt64(11)) let b=change(a) io.println(heap.peek(b)) io.println(heap.unbox(b))','fn change(p:HeapBox<UInt64>)->HeapBox<UInt64>{var b=p heap.replace(b,heap.peek(b)+UInt64(5)) return b}',want='16\n16\n',transfer=True)
    case('snapshot-and-full-fixed-width-array','var a=heap.box(make(UInt64(1))) let saved=heap.peek(a) heap.replace(a,make(UInt64(9))) let after=heap.peek(a) let final=heap.unbox(a) io.println(saved[UInt64(15)].d) io.println(after[UInt64(15)].d) io.println(final[UInt64(0)].a)','struct Quad{a:UInt64 b:UInt64 c:UInt64 d:UInt64} fn make(n:UInt64)->[Quad;16]{return ['+','.join(f'Quad(a:n+UInt64({i}),b:n+UInt64({i+1}),c:n+UInt64({i+2}),d:n+UInt64({i+3}))' for i in range(16))+']}',want='19\n27\n9\n')
    case('array-contextual-replace','let initial:[UInt64;3]=[1,2,3] var h=heap.box(initial) let saved=heap.peek(h) heap.replace(h,[4,5,6]) io.println(saved[UInt64(2)]) io.println(heap.peek(h)[UInt64(2)]) io.println(heap.unbox(h)[UInt64(0)])',want='3\n6\n4\n')
    case('self-peek-rhs','var h=heap.box(UInt64(10)) heap.replace(h,heap.peek(h)+heap.peek(h)+UInt64(1)) io.println(heap.peek(h))',want='21\n')
    case('rhs-consumes-other-owner','var a=heap.box(UInt64(10)) let b=heap.box(UInt64(20)) heap.replace(a,heap.peek(a)+heap.unbox(b)) io.println(heap.peek(a))',want='30\n')
    case('rhs-evaluated-exactly-once','var a=heap.box(UInt64(4)) heap.replace(a,next(heap.peek(a))) io.println(heap.peek(a))','fn next(v:UInt64)->UInt64{io.println("rhs") return v+1}',want='rhs\n5\n')
    case('full-capacity-1000-replacements','var a=heap.box(UInt64(1)) var b=heap.box(UInt64(2)) var c=heap.box(UInt64(3)) var d=heap.box(UInt64(4)) var n:UInt64=0 while n<1000{heap.replace(a,heap.peek(a)+UInt64(1)) heap.replace(b,heap.peek(b)+UInt64(2)) heap.replace(c,heap.peek(c)+UInt64(3)) heap.replace(d,heap.peek(d)+UInt64(4)) n+=1} io.println(heap.peek(a)) io.println(heap.peek(b)) io.println(heap.peek(c)) io.println(heap.peek(d))',want='1001\n2002\n3003\n4004\n')
    case('secondary-heap-copy-survives-owner-drop','var h=heap.box(UInt64(77)) let copy=heap.peek(h) let consumed=heap.unbox(h) let fresh=heap.box(UInt64(9)) io.println(copy) io.println(consumed) io.println(heap.unbox(fresh))',want='77\n77\n9\n')
    case('peek-leaves-owner-live-exact-capacity','let a=heap.box(UInt64(1)) let b=heap.box(UInt64(2)) let c=heap.box(UInt64(3)) let d=heap.box(UInt64(4)) io.println(heap.peek(a)) let extra=heap.box(UInt64(5))',want='1\n',status=98)
    for seed in range(8):
     rng=random.Random(7700+seed); vals=[10,20,30,40];stm=[f'var b{i}=heap.box(UInt64({v}))' for i,v in enumerate(vals)];exp=[];snapshots=[]
     for step in range(90):
      i,j=rng.randrange(4),rng.randrange(4);v=rng.randrange(1,10000);op=rng.randrange(4)
      if op==0:stm.append(f'heap.replace(b{i},UInt64({v}))');vals[i]=v
      elif op==1:stm.append(f'heap.replace(b{i},heap.peek(b{j})+UInt64({v}))');vals[i]=vals[j]+v
      elif op==2:stm.append(f'let s{step}=heap.peek(b{i})');snapshots.append((step,vals[i]))
      else:stm.append(f'io.println(heap.peek(b{i}))');exp.append(str(vals[i])+'\n')
     for step,v in snapshots:stm.append(f'io.println(s{step})');exp.append(str(v)+'\n')
     for i,v in enumerate(vals):stm.append(f'io.println(heap.unbox(b{i}))');exp.append(str(v)+'\n')
     case('differential-copy-replace-'+str(seed),'\n'.join(stm),want=''.join(exp))
    for name,body,defs in [
     ('peek-after-move','let a=heap.box(UInt64(1)) let b=a io.println(heap.peek(a))',''),
     ('peek-after-unbox','let a=heap.box(UInt64(1)) let b=heap.unbox(a) io.println(heap.peek(a))',''),
     ('replace-after-move','var a=heap.box(UInt64(1)) let b=a heap.replace(a,UInt64(2))',''),
     ('replace-immutable','let a=heap.box(UInt64(1)) heap.replace(a,UInt64(2))',''),
     ('replace-immutable-param','let a=heap.box(UInt64(1)) change(a)','fn change(b:HeapBox<UInt64>){heap.replace(b,UInt64(2))}'),
     ('replace-moves-target-itself','var a=heap.box(UInt64(1)) heap.replace(a,heap.unbox(a))',''),
     ('replace-nested-consume-target','var a=heap.box(UInt64(1)) heap.replace(a,take(a))','fn take(b:HeapBox<UInt64>)->UInt64{return heap.unbox(b)}'),
     ('replace-conditionally-moves-target','var a=heap.box(true) heap.replace(a,true || heap.unbox(a))',''),
     ('replace-wrong-primitive-width','var a=heap.box(UInt64(1)) heap.replace(a,UInt8(2))',''),
     ('replace-wrong-nominal','var a=heap.box(A(1)) heap.replace(a,B(2))','type A=distinct UInt8 type B=distinct UInt8'),
     ('replace-wrong-array-size','let v:[UInt64;2]=[1,2] var a=heap.box(v) heap.replace(a,[1,2,3])',''),
     ('replace-wrong-array-type','let v:[UInt64;2]=[1,2] var a=heap.box(v) heap.replace(a,[UInt8(1),UInt8(2)])',''),
     ('peek-temp-owner','io.println(heap.peek(heap.box(UInt64(1))))',''),
     ('replace-temp-owner','heap.replace(heap.box(UInt64(1)),UInt64(2))',''),
     ('peek-non-owner','let a=UInt64(1) io.println(heap.peek(a))',''),
     ('replace-non-owner','var a=UInt64(1) heap.replace(a,UInt64(2))',''),
     ('peek-reference','let a=heap.box(UInt64(1)) let r=&a io.println(heap.peek(r))',''),
     ('peek-exception-mode','let a=heap.box(UInt64(1)) try{io.println(heap.peek(a))}finally{}',''),
     ('replace-exception-mode','var a=heap.box(UInt64(1)) try{heap.replace(a,UInt64(2))}finally{}',''),
     ('generic-owner-access','let a=heap.box(UInt64(1)) io.println(read::<UInt64>(a))','fn read<T>(a:HeapBox<T>)->T{return heap.peek(a)}'),
     ]:case(name,body,defs,negative=True)
    case('replace-not-return-expression','let a=heap.box(UInt64(1)) change(a)','fn change(b:HeapBox<UInt64>){var a=b return heap.replace(a,UInt64(2))}',negative=True)
    case('missing-explicit-heap-grant','var a=heap.box(UInt64(1)) heap.replace(a,UInt64(2))',pages=None,negative=True)
    case('missing-heap-import','let a=heap.box(UInt64(1)) io.println(heap.peek(a))',imports='import std.io\n',negative=True)
    case('array-self-copy','let v:[UInt8;2]=[1,2] var h=heap.box(v) let old=heap.peek(h) heap.replace(h,heap.peek(h)) io.println(old[UInt64(0)]) io.println(heap.unbox(h)[UInt64(1)])',want='1\n2\n')
    case('max-aggregate-owning-parameter-copy','var h=heap.box(make(UInt64(1))) let a=snap(h) io.println(a[UInt64(15)].d)','struct Quad{a:UInt64 b:UInt64 c:UInt64 d:UInt64} fn make(n:UInt64)->[Quad;16]{return ['+','.join(f'Quad(a:n+UInt64({i}),b:n+UInt64({i+1}),c:n+UInt64({i+2}),d:n+UInt64({i+3}))' for i in range(16))+']} fn snap(h:HeapBox<[Quad;16]>)->[Quad;16]{return heap.peek(h)}',want='19\n',transfer=True)
    case('replace-no-stdout','var h=heap.box(1) heap.replace(h,2) let n=heap.peek(h)',imports='import std.heap\n')
    case('nested-replace-not-value','var a=heap.box(UInt64(1)) let x=heap.replace(a,UInt64(2))',negative=True)
    case('generic-local-owner-access','io.println(f::<UInt64>(UInt64(1)))','fn f<T>(v:T)->T{let h=heap.box(v) return heap.peek(h)}',negative=True)
    case('borrow-mixture','var a=heap.box(1) var b=2 let r=&mut b heap.replace(a,*r)',negative=True)
    # Observe actual cell occupancy, unchanged generation/width, exact
    # 64-word cleared padding and another live owner through replacement.
    for stage in ("before","after","consumed"):
        d=f.folder();src=d/"map.xeo";mf=d/"xeo.toml"
        prefix='import std.heap import std.io fn main(){var h=heap.box(UInt64(42)) let other=heap.box(UInt64(23)) let old=heap.peek(h) '
        tail=('heap.replace(h,UInt64(68)) ' if stage!="before" else '')+('let gone=heap.unbox(h) ' if stage=="consumed" else '')
        src.write_text(prefix+tail+'io.println(old) while true{}}')
        mf.write_text(heap_manifest(1))
        ok([f.xeo,"build","--target","linux-aarch64",src])
        exe=d/"build/linux-aarch64/map";inspect(exe,src,True,mf,heap=1,heap_access=True)
        if f.native:
            b=exe.read_bytes();phoff=struct.unpack_from("<Q",b,32)[0];count=struct.unpack_from("<H",b,56)[0]
            bases=[va for kind,flags,off,va,pa,fs,ms,align in (struct.unpack_from("<IIQQQQQQ",b,phoff+56*i) for i in range(count)) if kind==1 and flags&2]
            assert len(bases)==1
            child=subprocess.Popen([str(exe)],stdout=subprocess.PIPE,stderr=subprocess.PIPE)
            try:
                with selectors.DefaultSelector() as sel:
                    sel.register(child.stdout,selectors.EVENT_READ);assert sel.select(10);assert child.stdout.readline()==b"42\n"
                with open(f"/proc/{child.pid}/mem","rb",buffering=0) as mem:
                    base=struct.unpack("<Q",os.pread(mem.fileno(),8,bases[0]))[0]
                    cells=[struct.unpack("<128Q",os.pread(mem.fileno(),1024,base+1024*i)) for i in range(4)]
                    expected=[(1,1,42) if stage=="before" else (1,1,68) if stage=="after" else (1,0,0),(1,1,23),(0,0,0),(0,0,0)]
                    for cell,want in zip(cells,expected):
                        assert cell[:3]==want and cell[3:]==(0,)*125,(stage,cell)
                pg=os.sysconf("SC_PAGE_SIZE");assert pg in (4096,16384,65536) and base%pg==0
                maps=Path(f"/proc/{child.pid}/maps").read_text()
                covering=[]
                for line in maps.splitlines():
                    fields=line.split();lo,hi=(int(x,16) for x in fields[0].split("-"))
                    if lo<=base and hi>=base+pg:covering.append(fields)
                assert len(covering)==1 and covering[0][1]=="rw-p" and len(covering[0])==5,maps
                status=Path(f"/proc/{child.pid}/status").read_text()
                assert "NoNewPrivs:\t1" in status and "Seccomp:\t2" in status
                STATS["heap_access_live_occupancy"]+=1;STATS["native_programs_executed"]+=1
            finally:
                child.kill();child.communicate()

def heap_exception_corpus(f):
    E="type Failure=distinct Int"
    F=E+" fn fail(n:Int)->Int throws Failure{let h=heap.box(n) throw Failure(n)}"
    def run(body,defs=E,want=b"",code=0,finally_=False,pages=1,repeat=False):
        src="import std.heap import std.io "+defs+" fn main(){"+body+"}"
        exe=f.program(src,want,code,manifest=heap_manifest(pages),heap=pages,exceptions=True,finalizers=finally_,repeat=repeat)
        source=exe.parent.parent.parent/"main.xeo"
        ok([f.xeo,"check","--target","linux-aarch64",source])
        oracle=getattr(f,"http_x86_oracle",None)
        if oracle:
            old=source.parent/"baseline";ok([oracle,"build",source,"-o",old])
            r=proc([old]);assert (r.returncode,r.stdout)==(code,want)
            STATS["heap_exception_x86_oracles"]+=1
        STATS["heap_exception_fatal" if code else "heap_exception_values"]+=1
        if code: STATS["trap_programs"]+=1
    three="let a=heap.box(1) let b=heap.box(2) let c=heap.box(3)"
    four=three+" let d=heap.box(4)"
    run("var i=0 while i<1000{try{"+three+" let n=fail(i)}catch Failure as e{let h=heap.box(9) i+=1}} io.println(i) "+four+" io.println(heap.unbox(d))",F,b"1000\n4\n",repeat=True)
    run("let outer=heap.box(42) try{"+three+" throw Failure(7)}catch Failure as e{"+three+" io.println(unwrap(e))} io.println(heap.unbox(outer))",want=b"7\n42\n")
    run("try{"+four+" throw Failure(7)}catch Failure{"+four+" io.println(heap.unbox(d))}",want=b"4\n")
    run("try{try{"+three+" let n=fail(8)}finally{"+four+" io.println(heap.unbox(d))}}catch Failure as e{"+four+" io.println(unwrap(e))}",F,b"4\n8\n",finally_=True)
    run("io.println(f())",E+" fn f()->Int{try{"+four+" return 19}finally{"+four+" io.println(heap.unbox(d))}}",b"4\n19\n",finally_=True)
    run("let p=f() io.println(p.a) io.println(p.b)",E+" struct P{a:Int b:Int} fn f()->P{var p=P(a:13,b:14) try{"+four+" return p}finally{"+four+" p=P(a:90,b:91) io.println(p.a)}}",b"90\n13\n14\n",finally_=True)
    run("try{try{let n=fail(12)}catch Failure as e{"+four+" throw Failure(unwrap(e)+1)}}catch Failure as e{"+four+" io.println(unwrap(e))}",F,b"13\n")
    run("try{"+three+" sink(1,2,3,4,5,10+fail(6))}catch Failure as e{"+four+" io.println(unwrap(e))}finally{"+four+" io.println(heap.unbox(d))}",F+" fn sink(a:Int,b:Int,c:Int,d:Int,e:Int,f:Int){}",b"6\n4\n",finally_=True)
    run("try{throw Failure(heap.unbox(heap.box(42)))}catch Failure as e{"+four+" io.println(unwrap(e))}",want=b"42\n")
    run("try{"+four+" let extra=heap.box(5)}finally{io.println(99)}",code=98,finally_=True)
    run("try{let h=heap.box(7) let z=0 io.println(1/z)}finally{io.println(99)}",code=70,finally_=True)
    for body,defs,reason in [
        ("try{let h=heap.box(fail(1))}catch Failure{}",F,"EXC-006"),
        ("let h=heap.box(1) try{let v=heap.unbox(h)}finally{}",E,"EXC-006"),
        ("let h=heap.box(1) try{}finally{let v=heap.unbox(h)}",E,"EXC-006"),
        ("let h=heap.box(1) try{}finally{let a=allocate(1)}",E,"TARGET-002"),
        ("let h=heap.box(1) try{}finally{let a=own(1)}",E,"TARGET-002"),
        ("let h=heap.box(1) try{}finally{throw Failure(1)}",E,"EXC-005"),
        ("let h=heap.box(1) try{}finally{return;}",E,"EXC-005"),
    ]:
        f.reject("import std.heap "+defs+" fn main(){"+body+"}",manifest=heap_manifest(1),reason=reason);STATS["heap_exception_rejects"]+=1
    # Separate real kernel fixtures stop at stable points before and after
    # recoverable transfer. Observe exact same logical layout and occupied
    # widths/generation/payload via parent-only proc memory.
    for caught in (False,True):
        body="let outer=heap.box(42) try{"+three+(" throw Failure(7)" if caught else ' io.println("ready") while true{} throw Failure(7)')+"}catch Failure{"+('io.println("ready") while true{}' if caught else "")+"}"
        d=f.folder();src=d/"map.xeo";mf=d/"xeo.toml"
        src.write_text("import std.heap import std.io "+E+" fn main(){"+body+"}");mf.write_text(heap_manifest(1))
        ok([f.xeo,"build","--target","linux-aarch64",src])
        exe=d/"build/linux-aarch64/map";inspect(exe,src,True,mf,heap=1,exceptions=True)
        if f.native:
            b=exe.read_bytes();phoff=struct.unpack_from("<Q",b,32)[0];n=struct.unpack_from("<H",b,56)[0]
            bases=[va for kind,flags,off,va,pa,fs,ms,align in (struct.unpack_from("<IIQQQQQQ",b,phoff+56*i) for i in range(n)) if kind==1 and flags&2]
            assert len(bases)==1
            child=subprocess.Popen([str(exe)],stdout=subprocess.PIPE,stderr=subprocess.PIPE)
            try:
                with selectors.DefaultSelector() as sel:
                    sel.register(child.stdout,selectors.EVENT_READ);assert sel.select(10);assert child.stdout.readline()==b"ready\n"
                with open(f"/proc/{child.pid}/mem","rb",buffering=0) as mem:
                    base=struct.unpack("<Q",os.pread(mem.fileno(),8,bases[0]))[0]
                    blocks=os.pread(mem.fileno(),4096,base);assert len(blocks)==4096
                    for i,payload in enumerate((42,1,2,3)):
                        fields=struct.unpack_from("<66Q",blocks,i*1024)
                        live=(not caught or i==0)
                        assert fields[:3]==(1,int(live),payload if live else 0),fields[:3]
                        assert not any(fields[3:])
                pg=os.sysconf("SC_PAGE_SIZE");assert pg in (4096,16384,65536) and base%pg==0
                maps=Path(f"/proc/{child.pid}/maps").read_text()
                covering=[line.split() for line in maps.splitlines() if int(line.split()[0].split("-")[0],16)<=base and int(line.split()[0].split("-")[1],16)>=base+pg]
                assert len(covering)==1 and covering[0][1]=="rw-p" and len(covering[0])==5
                status=Path(f"/proc/{child.pid}/status").read_text();assert "NoNewPrivs:\t1" in status and "Seccomp:\t2" in status
                STATS["heap_exception_live_occupancy"]+=1;STATS["native_programs_executed"]+=1
            finally:
                child.kill();child.communicate()

def gc_manifest(pages):
    return '[security]\ndefault="deny"\n[console]\nstdout=true\n[memory.gc]\npages='+str(pages)+'\n'
def gc_corpus(f):
    def case(name,body,want='',status=0,pages=1,negative=False,full=None,manifest=True,diag=None):
        src=full or 'import std.io\nimport std.gc\nfn main(){\n'+body+'\n}\n'
        mf=gc_manifest(pages) if manifest else None
        if negative:
            f.reject(src,manifest=mf,reason=diag);STATS["gc_source_rejections"]+=1
            return
        exe=f.program(src,want.encode(),status,manifest=mf,gc=pages)
        path=exe.parent.parent.parent/"main.xeo"
        ok([f.xeo,"check","--target","linux-aarch64",path])
        oracle=getattr(f,"http_x86_oracle",None)
        if oracle:
            old=path.parent/"baseline";ok([oracle,"build",path,"-o",old])
            r=proc([old]);assert (r.returncode,r.stdout)==(status,want.encode()),name
            STATS["gc_x86_program_oracles"]+=1
        STATS["gc_fatal_programs" if status else "gc_value_programs"]+=1
        if status: STATS["trap_programs"]+=1
    case('both edges retain branching descendants','let a=gc.node(UInt64(100))\nif true{let b=gc.node(UInt64(200)) let c=gc.node(UInt64(300)) gc.setLeft(a,b) gc.setRight(a,c) gc.setRight(b,c) gc.setLeft(c,a)}\ngc.collect()\nlet l=gc.left(a) let r=gc.right(a) let x=gc.right(l) let y=gc.left(r)\nio.println(gc.value(l)) io.println(gc.value(x)) io.println(gc.value(y))','200\n300\n100\n')
    case('unreachable cycles and self cycles pressure','var i:UInt64=0 while i<500{let a=gc.node(i) let b=gc.node(i) let c=gc.node(i) gc.setLeft(a,a) gc.setRight(a,b) gc.setLeft(b,c) gc.setRight(c,a) i+=1} gc.collect() let last=gc.node(i) io.println(gc.value(last))','500\n')
    case('nested scope branch lexical roots','var i:UInt64=0 var root=gc.node(UInt64(7)) while i<500{if i<250{let left=gc.node(i) gc.setLeft(root,left)}else{let right=gc.node(i) gc.setRight(root,right)} gc.collect() i+=1} let l=gc.left(root) let r=gc.right(root) io.println(gc.value(l)) io.println(gc.value(r))','249\n499\n')
    case('alias rebinding and clear edge survival','var x=gc.node(UInt64(4)) let anchor=x if true{let y=gc.node(UInt64(5)) gc.setLeft(x,y)} gc.collect() let child=gc.left(anchor) gc.clearLeft(anchor) x=gc.node(UInt64(6)) gc.collect() io.println(gc.hasLeft(anchor)) io.println(gc.value(child)) io.println(gc.value(x))','false\n5\n6\n')
    case('right absent trap','let a=gc.node(UInt64(1)) io.println("before") let b=gc.right(a) io.println("unreachable")','before\n',99)
    case('pressure conservative rebind all reachable chain','var x=gc.node(UInt64(0)) var i:UInt64=1 while i<64{let y=gc.node(i) gc.setLeft(y,x) x=y i+=1} io.println(gc.value(x)) x=gc.node(UInt64(999)) io.println("unreachable")','63\n',100)
    case('max 16 page chain exact 1024','var a=gc.node(UInt64(0)) var i:UInt64=1 while i<1024{let b=gc.node(i) gc.setRight(b,a) a=b i+=1} gc.collect() let child=gc.right(a) io.println(gc.value(a)) io.println(gc.value(child))','1023\n1022\n',pages=16)
    case('max 16 page pressure failure','var a=gc.node(UInt64(0)) var i:UInt64=1 while i<1025{let b=gc.node(i) gc.setLeft(b,a) a=b i+=1}',status=100,pages=16)
    case('max lexical roots exact',' '.join(f'let g{i}=gc.node(UInt64({i}))' for i in range(64))+' gc.collect() io.println(gc.value(g0)) io.println(gc.value(g63))','0\n63\n')
    case('max lexical roots one too many',' '.join(f'let g{i}=gc.node(UInt64({i}))' for i in range(65)),negative=True,diag='GC-001')
    case('ARM unused GC grant rejected','io.println(UInt64(42))',negative=True,diag='TARGET-002')
    # Independent differential graph semantics: deterministic random alias/copy,
    # edge mutation, deref and collection under pressure across six rooted locals.
    for seed in range(8):
     rng=random.Random(7400+seed);nodes={};roots=list(range(6));statements=[];expected=[];nxt=6
     for i in range(6):nodes[i]=[seed*100+i,None,None];statements.append(f'var r{i}=gc.node(UInt64({seed*100+i}))')
     def reachable():
      seen=set();todo=list(roots)
      while todo:
       h=todo.pop()
       if h in seen:continue
       seen.add(h);todo.extend(x for x in nodes[h][1:] if x is not None)
      return seen
     for step in range(85):
      i=rng.randrange(6);j=rng.randrange(6);op=rng.randrange(7);h=roots[i]
      if op==0:
       value=seed*10000+step+100
       # Preserve old destination while collection occurs; choose safe test cases.
       if len(nodes)>=64:
        keep=reachable();nodes={k:v for k,v in nodes.items() if k in keep}
        assert len(nodes)<64
       roots[i]=nxt;nodes[nxt]=[value,None,None];nxt+=1;statements.append(f'r{i}=gc.node(UInt64({value}))')
      elif op==1:roots[i]=roots[j];statements.append(f'r{i}=r{j}')
      elif op in (2,3):
       side=op-1;nodes[h][side]=roots[j];statements.append(f'gc.set{"Left" if side==1 else "Right"}(r{i},r{j})')
      elif op==4:
       side=rng.randrange(1,3);nodes[h][side]=None;statements.append(f'gc.clear{"Left" if side==1 else "Right"}(r{i})')
      elif op==5:
       side=rng.randrange(1,3);child=nodes[h][side]
       if child is not None:
        roots[j]=child;statements.append(f'r{j}=gc.{"left" if side==1 else "right"}(r{i})')
       else:
        statements.append(f'io.println(gc.has{"Left" if side==1 else "Right"}(r{i}))');expected.append('false\n')
      else:
       keep=reachable();nodes={k:v for k,v in nodes.items() if k in keep};statements.append('gc.collect()')
      if step%7==0:
       statements.append(f'io.println(gc.value(r{i}))');expected.append(str(nodes[roots[i]][0])+'\n')
     statements.append('gc.collect()')
     for i in range(6):
      statements.append(f'io.println(gc.value(r{i}))');expected.append(str(nodes[roots[i]][0])+'\n')
     case(f'differential-graph-{seed}','\n'.join(statements),''.join(expected))
    for label,body in [
     ('unapproved-authority','gc.collect()'),('handle-to-scalar','let a=gc.node(UInt64(1)) let v:UInt64=a'),('handle-print','let a=gc.node(UInt64(1)) io.println(a)'),('handle-compare','let a=gc.node(UInt64(1)) let b=a io.println(a==b)'),('handle-reborrow','let a=gc.node(UInt64(1)) let ref=&a'),('handle-cross-scope','if true{let a=gc.node(UInt64(1))} gc.value(a)'),('ordinary-own-forbidden','let a=gc.node(UInt64(2)) let b=own(1)'),('arena-forbidden','let a=allocate(1)'),('node-literal-bool','let a=gc.node(true)'),('node-literal-signed','let a=gc.node(Int64(42))'),('handle-nested-allocation','let a=gc.node(UInt64(1)) gc.setLeft(a,gc.node(UInt64(2)))'),('handle-return','let a=gc.node(UInt64(1)) return a'),('handle-string','let a=gc.node("a")'),('immutable-rebind','let a=gc.node(UInt64(1)) a=gc.node(UInt64(2))'),('root-shadow','let a=gc.node(UInt64(1)) if true{let a=gc.node(UInt64(2))}'),('missing-import','gc.collect()'),('private-runtime-spelling','$gc_create(UInt64(0),UInt64(42))'),('heap-mixed','let a=heap.box(UInt64(1))'),('try-forbidden','try{}finally{}')]:
     if label=='unapproved-authority':case(label,body,negative=True,manifest=False)
     elif label=='missing-import':case(label,body,negative=True,full='fn main(){gc.collect()}')
     else:case(label,body,negative=True)
    case("example graph", "", "68\n42\n",full=(ROOT/"examples/managed_graph/main.xeo").read_text())
    case("bare return clears enclosing roots","let a=gc.node(UInt64(1)) if true{let b=gc.node(UInt64(2)) gc.setLeft(a,b) return;} io.println(gc.value(a))")
    case("both terminal branches","let a=gc.node(UInt64(1)) if true{return;}else{return;}")
    case("collect without nodes","gc.collect()")
    case("wrong page zero","gc.collect()",pages=0,negative=True,diag="SEC-004")
    case("wrong page 17","gc.collect()",pages=17,negative=True,diag="SEC-004")
    case("user function forbidden","",full="import std.gc fn f(){} fn main(){gc.collect()}",negative=True,diag="GC-001")
    case("ordinary local borrow forbidden","let n=1 let r=&n gc.collect()",negative=True)
    case("network mixed","",full="import std.gc import std.net fn main(){gc.collect()}",negative=True)
    # Real saved kernel map and full 64-byte cell/root table snapshots.
    # Keep the anchor rooted and reclaim an unrooted two-node cycle.
    for collected in (False,True):
        d=f.folder();src=d/"map.xeo";mf=d/"xeo.toml"
        body="let anchor=gc.node(UInt64(42)) if true{let a=gc.node(UInt64(7)) let b=gc.node(UInt64(8)) gc.setLeft(a,b) gc.setRight(b,a)} "
        body+=("gc.collect() " if collected else "")+'io.println("ready") while true{}'
        src.write_text("import std.io import std.gc fn main(){"+body+"}");mf.write_text(gc_manifest(1))
        ok([f.xeo,"build","--target","linux-aarch64",src])
        exe=d/"build/linux-aarch64/map";inspect(exe,src,True,mf,gc=1)
        if f.native:
            b=exe.read_bytes();phoff=struct.unpack_from("<Q",b,32)[0];n=struct.unpack_from("<H",b,56)[0]
            bases=[va for kind,flags,off,va,pa,fs,ms,align in (struct.unpack_from("<IIQQQQQQ",b,phoff+56*i) for i in range(n)) if kind==1 and flags&2]
            assert len(bases)==1
            child=subprocess.Popen([str(exe)],stdout=subprocess.PIPE,stderr=subprocess.PIPE)
            try:
                with selectors.DefaultSelector() as sel:
                    sel.register(child.stdout,selectors.EVENT_READ);assert sel.select(10);assert child.stdout.readline()==b"ready\n"
                with open(f"/proc/{child.pid}/mem","rb",buffering=0) as mem:
                    state=os.pread(mem.fileno(),520,bases[0]);assert len(state)==520
                    base,*roots=struct.unpack("<65Q",state)
                    assert roots==[2049]+[0]*63,roots
                    blocks=os.pread(mem.fileno(),4096,base);assert len(blocks)==4096
                    first=struct.unpack_from("<8Q",blocks,0)
                    assert first==(1,1,0,42,0,0,0,0),first
                    second=struct.unpack_from("<8Q",blocks,64);third=struct.unpack_from("<8Q",blocks,128)
                    assert second==((1,0,0,0,0,0,0,0) if collected else (1,1,0,7,2051,0,0,0)),second
                    assert third==((1,0,0,0,0,0,0,0) if collected else (1,1,0,8,0,2050,0,0)),third
                    assert not any(blocks[192:])
                pg=os.sysconf("SC_PAGE_SIZE");assert pg in (4096,16384,65536) and base%pg==0
                maps=Path(f"/proc/{child.pid}/maps").read_text()
                covering=[line.split() for line in maps.splitlines() if int(line.split()[0].split("-")[0],16)<=base and int(line.split()[0].split("-")[1],16)>=base+pg]
                assert len(covering)==1 and covering[0][1]=="rw-p" and len(covering[0])==5
                status=Path(f"/proc/{child.pid}/status").read_text();assert "NoNewPrivs:\t1" in status and "Seccomp:\t2" in status
                STATS["gc_live_occupancy"]+=1;STATS["native_programs_executed"]+=1
            finally:child.kill();child.communicate()

def typed_gc_corpus(f):
    def case(name,body,want='',status=0,pages=1,negative=False,defs='',full=None,manifest=True,meta=None,diag=None):
        src=full or 'import std.io\nimport std.gc\n'+defs+'\nfn main(){\n'+body+'\n}\n'
        mf=gc_manifest(pages) if manifest else None
        if negative:
            f.reject(src,manifest=mf,reason=diag);STATS["typed_gc_source_rejections"]+=1;return
        typed=name!="legacy-profile-preserved"
        exe=f.program(src,want.encode(),status,manifest=mf,gc=pages,typed_gc=typed)
        path=exe.parent.parent.parent/"main.xeo"
        ok([f.xeo,"check","--target","linux-aarch64",path])
        info=json.loads(Path(str(exe)+".security.json").read_text())
        if meta:
            types,roots=meta
            assert [(q["name"],q["representation"]) for q in info["gc_type_table"]]==types and info["gc_root_type_ids"]==roots+[0]*(64-len(roots)),name
        oracle=getattr(f,"http_x86_oracle",None)
        if oracle:
            old=path.parent/"baseline";ok([oracle,"build",path,"-o",old])
            r=proc([old]);assert (r.returncode,r.stdout)==(status,want.encode()),name
            old_info=json.loads(Path(str(old)+".security.json").read_text())
            if typed:assert old_info["gc_type_table"]==info["gc_type_table"] and old_info["gc_root_type_ids"]==info["gc_root_type_ids"],name
            STATS["typed_gc_x86_oracles"]+=1
        STATS["typed_gc_fatal_programs" if status else "typed_gc_value_programs"]+=1
        if status: STATS["trap_programs"]+=1
    for tp,lo,hi in [('Int8',-128,127),('Int16',-32768,32767),('Int32',-2147483648,2147483647),('Int',-9223372036854775808,9223372036854775807),('UInt8',0,255),('UInt16',0,65535),('UInt32',0,4294967295),('UInt64',0,18446744073709551615)]:
     case('native-boundaries-'+tp,f'let a:Gc<{tp}>=gc.node({tp}({lo}))\nlet b:Gc<{tp}>=gc.node({tp}({hi}))\ngc.setRight(a,b) gc.collect() let c:Gc<{tp}>=gc.right(a) io.println(gc.value(a)) io.println(gc.value(c))',str(lo)+'\n'+str(hi)+'\n',meta=([(tp,tp)],[1,1,1]))
    case('native-Bool-exact-values','let a:Gc<Bool>=gc.node(false) let b:Gc<Bool>=gc.node(true) gc.setLeft(a,b) gc.collect() let c:Gc<Bool>=gc.left(a) io.println(gc.value(a)) io.println(gc.value(c))','false\ntrue\n',meta=([('Bool','Bool')],[1,1,1]))
    case('Int64-canonical-type-alias','let a:Gc<Int64>=gc.node(Int64(-42)) let b:Gc<Int>=a gc.collect() io.println(gc.value(b))','-42\n',meta=([('Int','Int')],[1,1]))
    case('two-same-representation-nominals-and-Bool','let a:Gc<Zed>=gc.node(Zed(244)) let b:Gc<Alpha>=gc.node(Alpha(199)) let c:Gc<Bool>=gc.node(true) gc.collect() io.println(unwrap(gc.value(a))) io.println(unwrap(gc.value(b))) io.println(gc.value(c))','244\n199\ntrue\n',defs='type Zed=distinct UInt8\ntype Alpha=distinct UInt8',meta=([('Alpha','UInt8'),('Bool','Bool'),('Zed','UInt8')],[3,1,2]))
    case('nominal-Bool','let a:Gc<Verified>=gc.node(Verified(true)) gc.collect() io.println(unwrap(gc.value(a)))','true\n',defs='type Verified=distinct Bool',meta=([('Verified','Bool')],[1]))
    case('nominal-only-homogeneous-edge','let a:Gc<RefA>=gc.node(RefA(103)) if true{let b:Gc<RefA>=gc.node(RefA(104)) gc.setLeft(a,b) gc.setRight(b,a)} let n:Gc<RefB>=gc.node(RefB(7)) gc.collect() let c:Gc<RefA>=gc.left(a) let d:Gc<RefA>=gc.right(c) io.println(unwrap(gc.value(c))) io.println(unwrap(gc.value(d))) io.println(unwrap(gc.value(n)))','104\n103\n7\n',defs='type RefA=distinct UInt16\ntype RefB=distinct UInt16',meta=([('RefA','UInt16'),('RefB','UInt16')],[1,1,2,1,1]))
    # Mixed-type deterministic independent graph models; separate edges per dimension.
    groups=[('A',lambda v:'A('+str(v%256)+')',lambda v:str(v%256),True),('B',lambda v:'B('+str(v%256)+')',lambda v:str(v%256),True),('Int8',lambda v:'Int8('+str((v%256)-128)+')',lambda v:str((v%256)-128),False),('Bool',lambda v:"true" if v%2 else "false",lambda v:"true" if v%2 else "false",False)]
    for seed in range(8):
     rng=random.Random(7500+seed);nodes={};roots=list(range(8));statements=[];expected=[];nxt=8
     for i in range(8):
      tp,encode,fmt,nom=groups[i//2];nodes[i]=[i//2,seed*100+i,None,None];statements.append(f'var r{i}: Gc<{tp}>=gc.node({encode(seed*100+i)})')
     def reachable():
      seen=set();todo=list(roots)
      while todo:
       h=todo.pop()
       if h in seen:continue
       seen.add(h);todo.extend(x for x in nodes[h][2:] if x is not None)
      return seen
     for step in range(108):
      i=rng.randrange(8);j=(i//2*2)+rng.randrange(2);op=rng.randrange(7);h=roots[i];tp,encode,fmt,nom=groups[i//2]
      if op==0:
       value=seed*1000+step+10
       if len(nodes)>=64:
        keep=reachable();nodes={k:v for k,v in nodes.items() if k in keep};assert len(nodes)<64
       roots[i]=nxt;nodes[nxt]=[i//2,value,None,None];nxt+=1;statements.append(f'r{i}=gc.node({encode(value)})')
      elif op==1:roots[i]=roots[j];statements.append(f'r{i}=r{j}')
      elif op in (2,3):nodes[h][op]=roots[j];statements.append(f'gc.set{"Left" if op==2 else "Right"}(r{i},r{j})')
      elif op==4:
       side=rng.randrange(2,4);nodes[h][side]=None;statements.append(f'gc.clear{"Left" if side==2 else "Right"}(r{i})')
      elif op==5:
       side=rng.randrange(2,4);child=nodes[h][side]
       if child is not None:roots[j]=child;statements.append(f'r{j}=gc.{"left" if side==2 else "right"}(r{i})')
       else:statements.append(f'io.println(gc.has{"Left" if side==2 else "Right"}(r{i}))');expected.append('false\n')
      else:
       keep=reachable();nodes={k:v for k,v in nodes.items() if k in keep};statements.append('gc.collect()')
      if step%9==0:
       v=f'gc.value(r{i})';v=f'unwrap({v})' if nom else v;statements.append(f'io.println({v})');expected.append(fmt(nodes[roots[i]][1])+'\n')
     statements.append('gc.collect()')
     for i in range(8):
      tp,encode,fmt,nom=groups[i//2];v=f'gc.value(r{i})';v=f'unwrap({v})' if nom else v;statements.append(f'io.println({v})');expected.append(fmt(nodes[roots[i]][1])+'\n')
     case(f'differential-mixed-type-{seed}','\n'.join(statements),''.join(expected),defs='type A=distinct UInt8\ntype B=distinct UInt8',meta=([('A','UInt8'),('B','UInt8'),('Bool','Bool'),('Int8','Int8')],[1,1,2,2,4,4,3,3]))
    case('mixed-type-cyclic-pressure','var i:UInt64=0 while i<1000{let a:Gc<UInt8>=gc.node(UInt8(1)) let b:Gc<UInt8>=gc.node(UInt8(2)) gc.setLeft(a,b) gc.setRight(b,a) let c:Gc<Bool>=gc.node(true) let d:Gc<Bool>=gc.node(false) gc.setLeft(c,d) gc.setRight(d,c) i+=1} gc.collect() let end:Gc<UInt64>=gc.node(i) io.println(gc.value(end))','1000\n')
    case('typed-all-live-pressure-trap','var a:Gc<UInt64>=gc.node(UInt64(0)) var i:UInt64=1 while i<65{let b:Gc<UInt64>=gc.node(i) gc.setLeft(b,a) a=b i+=1}',status=100)
    case('typed-absent-child-trap','let a:Gc<Bool>=gc.node(true) io.println("before") let b:Gc<Bool>=gc.left(a)',want='before\n',status=99)
    case('legacy-profile-preserved','let a=gc.node(UInt64(7)) gc.collect() io.println(gc.value(a))','7\n')
    D='type Alpha=distinct UInt8\ntype Beta=distinct UInt8'
    for label,body,defs in [
     ('cross-tag-edge','let a:Gc<Alpha>=gc.node(Alpha(2)) let b:Gc<Beta>=gc.node(Beta(3)) gc.setLeft(a,b)',D),
     ('cross-tag-alias','let a:Gc<Alpha>=gc.node(Alpha(2)) let b:Gc<Beta>=a',D),
     ('cross-tag-child','let a:Gc<Alpha>=gc.node(Alpha(2)) let b:Gc<Beta>=gc.left(a)',D),
     ('cross-tag-rebind','var a:Gc<Alpha>=gc.node(Alpha(2)) let b:Gc<Beta>=gc.node(Beta(3)) a=b',D),
     ('cross-tag-create','let a:Gc<Alpha>=gc.node(Beta(2))',D),
     ('primitive-nominal-cross','let a:Gc<Alpha>=gc.node(Alpha(2)) let b:Gc<UInt8>=gc.node(UInt8(3)) gc.setRight(a,b)',D),
     ('primitive-width-mismatch','let a:Gc<UInt16>=gc.node(UInt8(3))',''),
     ('Bool-not-integer','let a:Gc<Bool>=gc.node(UInt8(1))',''),
     ('signed-not-unsigned','let a:Gc<Int8>=gc.node(UInt8(3))',''),
     ('UInt8-overflow','let a:Gc<UInt8>=gc.node(UInt8(256))',''),
     ('signed-underflow','let a:Gc<Int8>=gc.node(Int8(-129))',''),
     ('legacy-mixed-typed','let a:Gc<Bool>=gc.node(true) let b=gc.node(UInt64(2))',''),
     ('typed-mixed-legacy','let a=gc.node(UInt64(2)) let b:Gc<Bool>=gc.node(true)',''),
     ('alias-without-annotation','let a:Gc<Bool>=gc.node(true) let b=a',''),
     ('GcString-unsupported','let a:Gc<String>=gc.node("abc")',''),
     ('GcOptional-unsupported','let a:Gc<Optional<UInt8>>=gc.node(UInt8(1))',''),
     ('GcOwner-unsupported','let a:Gc<Owned<UInt8>>=gc.node(own(UInt8(1)))',''),
     ('managed-escape','let a:Gc<Bool>=gc.node(true) return a',''),
     ('managed-borrow','let a:Gc<Bool>=gc.node(true) let b=&a',''),
     ('handle-as-scalar','let a:Gc<Bool>=gc.node(true) let b:Bool=a',''),
     ('nominal-implicit-conversion','let a:Gc<Alpha>=gc.node(UInt8(2))',D),
     ('root-type-value-mismatch','let a:Gc<Alpha>=gc.node(Alpha(2)) let b:Beta=gc.value(a)',D),
     ('private-function-label','$gc_value_1(UInt64(0))','')]:
     case(label,body,negative=True,defs=defs)
    case('typed-manifest-missing','let a:Gc<UInt8>=gc.node(UInt8(7))',manifest=False,negative=True)
    case("typed full 1024 capacity","var a:Gc<UInt64>=gc.node(UInt64(0)) var i:UInt64=1 while i<1024{let b:Gc<UInt64>=gc.node(i) gc.setLeft(b,a) a=b i+=1} gc.collect() io.println(gc.value(a))","1023\n",pages=16)
    case("typed 1024 pressure","var a:Gc<UInt64>=gc.node(UInt64(0)) var i:UInt64=1 while i<1025{let b:Gc<UInt64>=gc.node(i) gc.setLeft(b,a) a=b i+=1}",status=100,pages=16)
    case("typed 64 roots exact"," ".join(f"let r{i}:Gc<UInt8>=gc.node(UInt8({i}))" for i in range(64))+" gc.collect() io.println(gc.value(r63))","63\n")
    case("typed 65 roots rejected"," ".join(f"let r{i}:Gc<UInt8>=gc.node(UInt8({i}))" for i in range(65)),negative=True,diag="GC-001")
    case("typed 17 types rejected"," ".join(f"let r{i}:Gc<T{i}>=gc.node(T{i}(1))" for i in range(17)),defs=" ".join(f"type T{i}=distinct UInt8" for i in range(17)),negative=True,diag="GC-001")
    case("typed example","", "68\n99\ntrue\n-128\n",full=(ROOT/"examples/typed_managed_graph/main.xeo").read_text())
    # Actual before/after typed cells, separate Bool and nominal roots.
    for collected in (False,True):
        d=f.folder();src=d/"map.xeo";mf=d/"xeo.toml"
        body="let anchor:Gc<Bool>=gc.node(true) if true{let a:Gc<A>=gc.node(A(7)) let b:Gc<A>=gc.node(A(8)) gc.setLeft(a,b) gc.setRight(b,a)} "
        body+=("gc.collect() " if collected else "")+'io.println("ready") while true{}'
        src.write_text("import std.io import std.gc type A=distinct UInt8 fn main(){"+body+"}");mf.write_text(gc_manifest(1))
        ok([f.xeo,"build","--target","linux-aarch64",src])
        exe=d/"build/linux-aarch64/map";inspect(exe,src,True,mf,gc=1,typed_gc=True)
        if f.native:
            b=exe.read_bytes();phoff=struct.unpack_from("<Q",b,32)[0];n=struct.unpack_from("<H",b,56)[0]
            bases=[va for kind,flags,off,va,pa,fs,ms,align in (struct.unpack_from("<IIQQQQQQ",b,phoff+56*i) for i in range(n)) if kind==1 and flags&2]
            assert len(bases)==1
            child=subprocess.Popen([str(exe)],stdout=subprocess.PIPE,stderr=subprocess.PIPE)
            try:
                with selectors.DefaultSelector() as sel:
                    sel.register(child.stdout,selectors.EVENT_READ);assert sel.select(10);assert child.stdout.readline()==b"ready\n"
                with open(f"/proc/{child.pid}/mem","rb",buffering=0) as mem:
                    state=os.pread(mem.fileno(),520,bases[0]);assert len(state)==520
                    base,*roots=struct.unpack("<65Q",state);assert roots==[2049]+[0]*63
                    blocks=os.pread(mem.fileno(),4096,base);assert len(blocks)==4096
                    assert struct.unpack_from("<8Q",blocks,0)==(1,1,0,1,0,0,2,0)
                    second=struct.unpack_from("<8Q",blocks,64);third=struct.unpack_from("<8Q",blocks,128)
                    assert second==((1,0,0,0,0,0,0,0) if collected else (1,1,0,7,2051,0,1,0)),second
                    assert third==((1,0,0,0,0,0,0,0) if collected else (1,1,0,8,0,2050,1,0)),third
                    assert not any(blocks[192:])
                pg=os.sysconf("SC_PAGE_SIZE");assert pg in (4096,16384,65536) and base%pg==0
                maps=Path(f"/proc/{child.pid}/maps").read_text()
                covering=[line.split() for line in maps.splitlines() if int(line.split()[0].split("-")[0],16)<=base and int(line.split()[0].split("-")[1],16)>=base+pg]
                assert len(covering)==1 and covering[0][1]=="rw-p" and len(covering[0])==5
                status=Path(f"/proc/{child.pid}/status").read_text();assert "NoNewPrivs:\t1" in status and "Seccomp:\t2" in status
                STATS["typed_gc_live_occupancy"]+=1;STATS["native_programs_executed"]+=1
            finally:child.kill();child.communicate()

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
    for name, expected in (("structs.xeo",b"42\nAda\nExampleville\n12345\n"),("enum.xeo",b"42\nAda\n"),("nominal.xeo",b"true\n18446744073709551615\n42\n4\n"),("optional_result.xeo",b"42\nAda\n"),("generic_aggregates.xeo",b"42\nAda\n")):
        f.program((ROOT/"examples"/name).read_text(),expected)
        STATS["aggregate_value_programs"]+=1
    aggregate_corpus(f)
    array_corpus(f)
    borrow_corpus(f)
    local_loan_corpus(f)
    owned_corpus(f)
    arena_corpus(f)
    arena_map_probe(f)
    exception_corpus(f)
    finally_corpus(f)
    unwind_corpus(f)
    arena_map_probe(f,combined=True)
    listener_corpus(f)
    http_corpus(f)
    asset_corpus(f)
    many_corpus(f)
    site_corpus(f)
    finite_corpus(f)
    heap_corpus(f)
    heap_exception_corpus(f)
    heap_transfer_corpus(f)
    heap_access_corpus(f)
    gc_corpus(f)
    typed_gc_corpus(f)
    for name in ("postgresql_schema/billing.xeo",):
        f.reject((ROOT/"examples"/name).read_text(),reason="TARGET-002")
    f.reject("struct A{n:[Int;2]} fn main(){let a=A(n:[1,2])}",reason="TYPE-016")
    # Frontend identity and bounds checks must not be bypassed by the ARM target.
    f.reject("type A=distinct UInt64 type B=distinct UInt64 fn main(){let x:A=B(1)}")
    f.reject("struct A{a:Int b:Int} fn main(){let x=A(a:1)}")
    f.reject("enum E{A B(n:Int)} fn main(){match E.A(){A=>{}}}")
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
    for name in ("hello.xeo","control.xeo","structs.xeo","enum.xeo","nominal.xeo","arena.xeo","exceptions.xeo","manifest_console/hello.xeo","finite_requires/verified.xeo","finite_proof/verified.xeo","affine_proof/verified.xeo","fixed_arrays.xeo","owned_heap/main.xeo","optional_result.xeo","generic_aggregates.xeo","borrowing.xeo","ownership.xeo","loopback/serve.xeo","http_loopback/serve.xeo","embedded_html/serve.xeo","sequential_html/serve.xeo","static_site/serve.xeo","inferred_loans.xeo","managed_graph/main.xeo","typed_managed_graph/main.xeo","owned_heap_transfer/main.xeo","owned_heap_access/main.xeo"):
        source=ROOT/"examples"/name
        d=f.folder();src=d/source.name;shutil.copyfile(source,src)
        if (source.parent/"xeo.toml").is_file():shutil.copyfile(source.parent/"xeo.toml",d/"xeo.toml")
        if (source.parent/"index.html").is_file():shutil.copyfile(source.parent/"index.html",d/"index.html")
        for file in ("styles.css","app.js"):
            if (source.parent/file).is_file():shutil.copyfile(source.parent/file,d/file)
        old=d/"old";new=d/"new";explicit=d/"explicit"
        ok([baseline,"build",src,"-o",old])
        ok([f.xeo,"build",src,"-o",new])
        ok([f.xeo,"build","--target","linux-x86_64",src,"-o",explicit])
        for suffix in ("",".security.json",".verification.json",".sbom.json",".provenance.json")+((".assets.json",) if name=="static_site/serve.xeo" else ()):
            a=Path(str(old)+suffix).read_bytes()
            assert a==Path(str(new)+suffix).read_bytes()==Path(str(explicit)+suffix).read_bytes(),(name,suffix)
        STATS["x86_exact_artifacts"]+=1
        if name=="loopback/serve.xeo":STATS["prior_x86_listener_exact_artifacts"]+=1
        if name=="http_loopback/serve.xeo":STATS["prior_x86_http_exact_artifacts"]+=1
        if name=="embedded_html/serve.xeo":STATS["prior_x86_asset_exact_artifacts"]+=1
        if name=="sequential_html/serve.xeo":STATS["prior_x86_many_exact_artifacts"]+=1
        if name=="static_site/serve.xeo":STATS["prior_x86_site_exact_artifacts"]+=1

def prior_arm_pure_compare(f,baseline):
    for name in ("hello.xeo","control.xeo","structs.xeo","borrowing.xeo","fixed_arrays.xeo","ownership.xeo","arena.xeo","exceptions.xeo","finally.xeo","exception_cleanup.xeo","manifest_console/hello.xeo","loopback/serve.xeo","http_loopback/serve.xeo","embedded_html/serve.xeo","sequential_html/serve.xeo","static_site/serve.xeo","finite_proof/verified.xeo","finite_requires/verified.xeo","owned_heap/main.xeo","owned_heap/exceptional.xeo","inferred_loans.xeo","managed_graph/main.xeo","typed_managed_graph/main.xeo","owned_heap_transfer/main.xeo"):
        source=ROOT/"examples"/name
        d=f.folder();src=d/source.name;shutil.copyfile(source,src)
        if (source.parent/"xeo.toml").is_file(): shutil.copyfile(source.parent/"xeo.toml",d/"xeo.toml")
        if (source.parent/"index.html").is_file():shutil.copyfile(source.parent/"index.html",d/"index.html")
        for file in ("styles.css","app.js"):
            if (source.parent/file).is_file():shutil.copyfile(source.parent/file,d/file)
        old=d/"old-arm";new=d/"new-arm"
        ok([baseline,"build","--target","linux-aarch64",src,"-o",old])
        ok([f.xeo,"build","--target","linux-aarch64",src,"-o",new])
        # For profiles without an arena the compiler emits the same native
        # bytes and sidecars, not merely the same stdout.
        for suffix in ("",".security.json",".verification.json",".sbom.json",".provenance.json")+((".assets.json",) if name=="static_site/serve.xeo" else ()):
            a=Path(str(old)+suffix).read_bytes();b=Path(str(new)+suffix).read_bytes()
            if suffix in (".sbom.json",".provenance.json"):
                old_doc=json.loads(a);new_doc=json.loads(b)
                if suffix==".sbom.json":
                    assert old_doc["components"][0]["version"]=="0.76.0"
                    assert new_doc["components"][0]["version"]=="0.77.0"
                    old_doc["components"][0]["version"]="0.77.0"
                else:
                    assert old_doc["compiler_version"]=="0.76.0" and new_doc["compiler_version"]=="0.77.0"
                    old_doc["compiler_version"]="0.77.0"
                assert old_doc==new_doc,(name,suffix)
                # Also require raw identity aside from one exact serialized
                # version field. Record original hashes without normalization.
                marker=b'"version":"0.76.0"' if suffix==".sbom.json" else b'"compiler_version":"0.76.0"'
                assert a.count(marker)==1 and a.replace(marker,marker.replace(b"0.76.0",b"0.77.0"))==b,(name,suffix)
                VERSION_DELTA.append({"example":name,"sidecar":suffix,"old_sha256":sha(a),"new_sha256":sha(b)})
                STATS["prior_arm_version_only_metadata"]+=1
            else:
                assert a==b,(name,suffix)
        STATS["prior_arm_gc_exact_artifacts" if name=="managed_graph/main.xeo" else "prior_arm_local_loan_exact_artifacts" if name=="inferred_loans.xeo" else "prior_arm_heap_exception_exact_artifacts" if name=="owned_heap/exceptional.xeo" else "prior_arm_heap_exact_artifacts" if name=="owned_heap/main.xeo" else "prior_arm_arena_exact_artifacts" if name=="arena.xeo" else "prior_arm_exception_exact_artifacts" if name=="exceptions.xeo" else "prior_arm_finally_exact_artifacts" if name=="finally.xeo" else "prior_arm_unwind_exact_artifacts" if name=="exception_cleanup.xeo" else "prior_arm_raw_listener_exact_artifacts" if name=="loopback/serve.xeo" else "prior_arm_http_exact_artifacts" if name=="http_loopback/serve.xeo" else "prior_arm_asset_exact_artifacts" if name=="embedded_html/serve.xeo" else "prior_arm_many_exact_artifacts" if name=="sequential_html/serve.xeo" else "prior_arm_site_exact_artifacts" if name=="static_site/serve.xeo" else "prior_arm_finite_exact_artifacts" if name.startswith("finite_") else "prior_arm_pure_exact_artifacts"]+=1

def main():
    p=argparse.ArgumentParser()
    p.add_argument("--mode",choices=["cross","native"],required=True)
    p.add_argument("--xeo",type=Path,required=True)
    p.add_argument("--xeoc",type=Path,required=True)
    p.add_argument("--baseline-xeo",type=Path)
    p.add_argument("--prior-arm-xeo",type=Path)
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
        f.http_x86_oracle=args.baseline_xeo.resolve() if args.baseline_xeo else None
        corpus(f)
        oracle_rows(f)
        if args.baseline_xeo is not None:
            assert not native
            x86_compare(f,args.baseline_xeo.resolve())
        if args.prior_arm_xeo is not None:
            assert not native
            prior_arm_pure_compare(f,args.prior_arm_xeo.resolve())
    print(json.dumps({"mode":args.mode,"kernel_machine":platform.machine(),"native_runtime_claim":native,**STATS,"prior_arm_version_delta_hashes":VERSION_DELTA},indent=2))

if __name__=="__main__":
    main()
