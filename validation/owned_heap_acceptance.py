#!/usr/bin/env python3
"""Independent native owned heap capability, budget, cleanup and mapping checks."""
import argparse,hashlib,json,os,pathlib,re,resource,select,struct,subprocess,tempfile,time
p=argparse.ArgumentParser();p.add_argument("--compiler",type=pathlib.Path,required=True);p.add_argument("--report",type=pathlib.Path,required=True);a=p.parse_args();cli=a.compiler.resolve();results=[]
resource.setrlimit(resource.RLIMIT_CORE,(0,0))
base='[security]\ndefault="deny"\n[console]\nstdout=true\n'
def policy(pages=1):return base+f'[memory.heap]\npages={pages}\n'
def run(cmd):
 r=subprocess.run([str(x) for x in cmd],capture_output=True,timeout=25);return r.returncode,r.stdout.decode(errors="replace"),r.stderr.decode(errors="replace")
def record(label,cond,detail=None):
 results.append({"test":label,"passed":bool(cond),"detail":detail});print("PASS" if cond else "FAIL",label,flush=True)
 if not cond:print(str(detail)[-1000:],flush=True)
def prepare(root,label,body,defs="",manifest=None,imports="import std.io\nimport std.heap\n"):
 d=root/label;d.mkdir();f=d/"main.xeo";f.write_text(imports+defs+"\nfn main(){\n"+body+"\n}\n")
 if manifest is not None:(d/"xeo.toml").write_text(manifest)
 return f,d/"build/main"
def case(root,label,body,defs="",want=None,status=0,manifest=policy(),imports="import std.io\nimport std.heap\n",repro=False,expected_pages=None,diagnostic=None):
 f,e=prepare(root,label,body,defs,manifest,imports);b=run([cli,"build",f]);x=run([e]) if b[0]==0 and e.is_file() else None
 ok=(b[0]!=0 and not e.exists()) if want is None else x is not None and x[0]==status and x[1]==want
 if diagnostic:ok=ok and diagnostic in b[2]
 if repro and ok:
  sha=hashlib.sha256(e.read_bytes()).hexdigest();e.unlink();ok=run([cli,"build",f])[0]==0 and hashlib.sha256(e.read_bytes()).hexdigest()==sha
 record(label,ok,{"build":b,"execution":x})
 if expected_pages is not None and b[0]==0:
  s=json.loads(e.with_name(e.name+".security.json").read_text());raw=e.read_bytes()
  record(label+"-manifest-and-policy",s["heap_pages_effective"]==expected_pages and s["heap_mapping_bytes"]==4096*expected_pages and s["heap_live_block_capacity"]==expected_pages*4 and s["heap_block_bytes"]==1024 and s["heap_payload_max_qwords"]==64 and not s["heap_mapping_executable"] and s["post_startup_syscalls"]==["write(fd=1)","exit"] and s["executable_sha256"]==hashlib.sha256(raw).hexdigest() and f"memory.heap.pages.effective={expected_pages}\n".encode() in raw and b"memory.heap.mapping=anonymous-private-rw-nonexec" in raw,s)
 return f,e,b
def map_observe(root,label,pages,body,imports):
 f,e=prepare(root,label,body,manifest=policy(pages),imports=imports);b=run([cli,"build",f]);record(label+"-build",b[0]==0,b);assert b[0]==0
 proc=subprocess.Popen([str(e)],stdout=subprocess.PIPE,stderr=subprocess.PIPE)
 try:
  if not select.select([proc.stdout],[],[],5)[0]:raise RuntimeError("ready timeout")
  ready=proc.stdout.readline();record(label+"-paused-running",ready==b"ready\n" and proc.poll() is None,ready.decode(errors="replace"))
  maps=pathlib.Path(f"/proc/{proc.pid}/maps").read_text().splitlines();status=pathlib.Path(f"/proc/{proc.pid}/status").read_text()
  record(label+"-kernel-sandbox",re.search(r"(?m)^NoNewPrivs:\s+1$",status) is not None and re.search(r"(?m)^Seccomp:\s+2$",status) is not None)
  # Distinguish loader-created ELF zero-fill BSS from new runtime mapping.
  # A static ET_EXEC has fixed segment addresses; any anonymous region fully
  # inside a declared PT_LOAD page span is loader-backed, not a heap mmap.
  raw=e.read_bytes();phoff=struct.unpack_from("<Q",raw,32)[0];phnum=struct.unpack_from("<H",raw,56)[0];page=4096
  elf_load=[]
  for i in range(phnum):
   typ,flags,offset,addr,_,filesz,memsz,align=struct.unpack_from("<IIQQQQQQ",raw,phoff+56*i)
   if typ==1:elf_load.append((addr//page*page,(addr+memsz+page-1)//page*page))
  anon=[];loader=[]
  for line in maps:
   cols=line.split()
   if len(cols)==5 and cols[1]=="rw-p" and cols[3]=="00:00" and cols[4]=="0":
    lo,hi=(int(v,16) for v in cols[0].split("-"))
    if any(lo>=a and hi<=b for a,b in elf_load):loader.append(hi-lo)
    else:anon.append(hi-lo)
  record(label+"-loader-versus-runtime-map-separated",True,{"loader":loader,"runtime":anon,"elf_load":elf_load})
  record(label+"-all-memory-wx-denied",not any("w" in line.split()[1] and "x" in line.split()[1] for line in maps))
  return sorted(anon)
 finally:
  if proc.poll() is None:proc.kill()
  proc.communicate(timeout=5)
with tempfile.TemporaryDirectory(prefix="xeo-owned-heap-") as td:
 root=pathlib.Path(td)
 case(root,"scalar-box-move-unbox","let h=heap.box(UInt64(18446744073709551615))\nlet b=h\nio.println(heap.unbox(b))",want="18446744073709551615\n",repro=True,expected_pages=1)
 case(root,"nominal-box-preserves-identity","let h=heap.box(MeterId(72))\nlet x=heap.unbox(h)\nio.println(unwrap(x))",defs="type MeterId=distinct UInt64",want="72\n")
 case(root,"struct-box-value-copy","let h=heap.box(Rate(cents:42,fee:3))\nlet r=heap.unbox(h)\nio.println(r.cents+UInt64(r.fee))",defs="struct Rate{cents:UInt64 fee:UInt16}",want="45\n")
 case(root,"array-unbox-and-reuse-independence","let a:[UInt64;4]=[10,20,30,40]\nlet h=heap.box(a)\nlet b=heap.unbox(h)\nlet c:[UInt64;4]=[5,6,7,8]\nlet j=heap.box(c)\nio.println(b[2])\nio.println(heap.unbox(j)[2])",want="30\n7\n")
 case(root,"max-64qword-copy","let a=make()\nlet h=heap.box(a)\nlet b=heap.unbox(h)\nlet j=heap.box(make())\nio.println(b[15].d)\nio.println(heap.unbox(j)[0].a)",defs="struct Quad{a:UInt64 b:UInt64 c:UInt64 d:UInt64}\nfn make()->[Quad;16]{return ["+",".join(f"Quad(a:{i+1},b:{i+2},c:{i+3},d:{i+4})" for i in range(16))+"]}",want="19\n1\n",repro=True)
 case(root,"deterministic-lexical-reuse-1000","var i:UInt64=0\nwhile i<1000 {let box=heap.box(i) i+=1}\nio.println(i)",want="1000\n")
 case(root,"deterministic-reassignment-reuse-1000","var h=heap.box(UInt64(0))\nvar i:UInt64=1\nwhile i<1001 {h=heap.box(i) i+=1}\nio.println(heap.unbox(h))",want="1000\n")
 case(root,"deterministic-function-return-drop","var i:UInt64=0\nwhile i<1000 {let j=make(i) i+=1}\nio.println(i)",defs="fn make(i:UInt64)->UInt64{let h=heap.box(i) return i}",want="1000\n")
 case(root,"deterministic-exception-catch-finally","var i:UInt64=0\nwhile i<1000 {try {let retained=heap.box(i) let n=fail(i)} catch Failure as e {let recovery=heap.box(unwrap(e))} finally {let cleanup=heap.box(i) i+=1}}\nio.println(i)",defs="type Failure=distinct UInt64\nfn fail(i:UInt64)->UInt64 throws Failure{let child=heap.box(i) throw Failure(i)}",want="1000\n")
 for pages in (1,2,4,8,16):
  cap=pages*4;bind="\n".join(f"let h{i}=heap.box(UInt64({i+1}))" for i in range(cap))
  # Scope all live owners together then consume them in reverse order.
  read="\n".join(f"io.println(heap.unbox(h{i}))" for i in reversed(range(cap)))
  case(root,f"exact-budget-{pages}-pages",bind+"\n"+read,want="".join(f"{i+1}\n" for i in reversed(range(cap))),manifest=policy(pages),expected_pages=pages)
  case(root,f"exhaust-capacity-{pages}-pages",bind+"\nio.println(\"before\")\nlet last=heap.box(UInt64(999))\nio.println(\"unreachable\")",want="before\n",status=98,manifest=policy(pages))
 # 0.76 intentionally changes the two old local-only rejection cases:
 # concrete checked HeapBox parameters and results now transfer ownership.
 case(root,"owner-parameter-transfer","var i:UInt64=0\nwhile i<1000 {use(heap.box(i)) i+=1}\nio.println(i)",defs="fn use(x:HeapBox<UInt64>){}",want="1000\n")
 case(root,"owner-return-transfer","let h=make()\nio.println(heap.unbox(h))",defs="fn make()->HeapBox<UInt64>{return heap.box(UInt64(42))}",want="42\n",repro=True)
 case(root,"full-rebind-RHS-allocates-before-drop","var a=heap.box(UInt64(1))\nlet b=heap.box(UInt64(2))\nlet c=heap.box(UInt64(3))\nlet d=heap.box(UInt64(4))\na=heap.box(UInt64(5))\nio.println(heap.unbox(a))",want="",status=98)
 for label,manifest,imports,body,defs in [
  ("heap-without-manifest",None,"import std.io\nimport std.heap\n","let h=heap.box(UInt64(1))",""),
  ("heap-without-grant",base,"import std.io\nimport std.heap\n","let h=heap.box(UInt64(1))",""),
  ("heap-without-import",policy(),"import std.io\n","let h=heap.box(UInt64(1))",""),
  ("zero-page-budget",policy(0),"import std.io\nimport std.heap\n","let h=heap.box(UInt64(1))",""),
  ("over-page-budget",policy(17),"import std.io\nimport std.heap\n","let h=heap.box(UInt64(1))",""),
  ("negative-page-budget",policy(-1),"import std.io\nimport std.heap\n","let h=heap.box(UInt64(1))",""),
  ("noncanonical-page-budget",policy("01"),"import std.io\nimport std.heap\n","let h=heap.box(UInt64(1))",""),
  ("quoted-page-budget",policy('"1"'),"import std.io\nimport std.heap\n","let h=heap.box(UInt64(1))",""),
  ("use-after-move",policy(),"import std.io\nimport std.heap\n","let a=heap.box(UInt64(1))\nlet b=a\nio.println(heap.unbox(a))",""),
  ("double-consume",policy(),"import std.io\nimport std.heap\n","let a=heap.box(UInt64(1))\nio.println(heap.unbox(a))\nio.println(heap.unbox(a))",""),
  ("nested-heap-owner",policy(),"import std.io\nimport std.heap\n","let a=heap.box(UInt64(1))\nlet b=heap.box(a)",""),
  ("unbox-nonowner",policy(),"import std.io\nimport std.heap\n","io.println(heap.unbox(UInt64(1)))",""),
  ("affine-payload-denied",policy(),"import std.io\nimport std.heap\n","let a=own(UInt64(1))\nlet h=heap.box(a)",""),
  ("owner-parameter-without-allocation",policy(),"import std.io\nimport std.heap\n","","fn use(x:HeapBox<UInt64>){}"),
  ("owner-transfer-without-grant",base,"import std.io\nimport std.heap\n","let h=make()","fn make()->HeapBox<UInt64>{return heap.box(UInt64(1))}"),
  ("owner-transfer-without-import",policy(),"import std.io\n","let h=make()","fn make()->HeapBox<UInt64>{return heap.box(UInt64(1))}"),
  ("owner-return-ignored-nonunit",policy(),"import std.io\nimport std.heap\n","make()","fn make()->HeapBox<UInt64>{return heap.box(UInt64(1))}"),
  ("owner-reference-denied",policy(),"import std.io\nimport std.heap\n","let h=heap.box(UInt64(1))\nuse(h)","fn use(x:&HeapBox<UInt64>){}"),
  ("manual-free-denied",policy(),"import std.io\nimport std.heap\n","let h=heap.box(UInt64(1))\nheap.free(h)",""),
  ("nested-owner-struct-field-denied",policy(),"import std.io\nimport std.heap\n","let h=heap.box(UInt64(1))\nlet p=Bad(h:h)","struct Bad{h:HeapBox<UInt64>}"),
 ]:case(root,label,body,defs,manifest=manifest,imports=imports)
 _,e,b=case(root,"approved-heap-unused-no-effective-mapping","io.println(\"ok\")",want="ok\n",manifest=policy(16),imports="import std.io\n")
 if b[0]==0:
  s=json.loads(e.with_name(e.name+".security.json").read_text());record("no-effective-heap-when-unused",s["heap_pages_effective"] is None and s["heap_mapping_bytes"]==0 and s["profile"]!="console-owned-heap-v1",s)
 # Observe live native kernel maps, not just a generated report.
 zero=map_observe(root,"unused-live-map",16,'io.println("ready")\nwhile true {}',"import std.io\n")
 actual=map_observe(root,"mapped-live-16-pages",16,'let h=heap.box(UInt64(42))\nio.println("ready")\nwhile true {}',"import std.io\nimport std.heap\n")
 record("exact-single-64KiB-extra-anonymous-RW",sorted(zero+[65536])==actual,{"unused":zero,"mapped":actual})
summary={"total":len(results),"passed":sum(r["passed"] for r in results),"results":results}
a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps(summary,indent=2)+"\n");print(f"{summary['passed']}/{summary['total']} owned heap checks passed");raise SystemExit(summary["passed"]!=summary["total"])
