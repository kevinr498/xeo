#!/usr/bin/env python3
"""Hosted-only disconnected QEMU positive inactive-apply fixture (no activation).

All package retrieval/extraction and initramfs assembly use private ordinary
runner directories. We never use sudo, host modules, /dev/kvm, host disks,
shared mounts, host network devices or host conntrack writes. Official signed
APT metadata is isolated from runner apt hooks and pins every retrieved
archive to its exact version and SHA-256 for this run.
"""
import argparse
import gzip
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys

HERE=Path(__file__).resolve().parent
SCRIPTS=HERE/"gateway_vm"
REFERENCE=HERE/"fixtures/gateway-nft-1.0.9-synthetic.json"
POLICY=HERE.parent/"examples/gateway_ipv4/policy.xgw"
POLICY_SHA="3e4040069281b8f76848ae07cb2946674932f47c7ae5374c172968509e79b464"
PLAN_SHA="5b3818b54eb75515eac0153e1a4958b2c1f1fc37bf05f5fad62500354e566b13"
REFERENCE_SHA="c947fb9a9f8b6761d1ee917bc336c44b78e40ab4bcc8f252f1da14d6359f3d40"
HOST_SYSCTLS=(
    "/proc/sys/net/ipv4/ip_forward",
    "/proc/sys/net/ipv6/conf/all/forwarding",
    "/proc/sys/net/netfilter/nf_conntrack_max",
    "/proc/sys/net/netfilter/nf_conntrack_buckets",
    "/proc/sys/net/netfilter/nf_conntrack_expect_max",
)
def require(ok,msg):
    if not ok: raise RuntimeError(msg)
def sha(p):
    h=hashlib.sha256()
    with p.open("rb") as f:
        for block in iter(lambda:f.read(1024*1024),b""):h.update(block)
    return h.hexdigest()
def call(args,*,env=None,cwd=None,timeout=120,expect=0):
    p=subprocess.run([str(a) for a in args],env=env,cwd=cwd,capture_output=True,text=True,timeout=timeout)
    require(p.returncode==expect,f"trusted fixture command failed ({p.returncode}) {Path(str(args[0])).name}: {p.stderr[-1800:]}")
    return p.stdout
def record_host():
    # Read-only, including when runner has not loaded conntrack. No module
    # load or sysctl write on runner to arrange a positive test.
    values={}
    for name in HOST_SYSCTLS:
        path=Path(name)
        values[name]=path.read_text().strip() if path.exists() else None
    values["netns"]=os.readlink("/proc/self/ns/net")
    values["boot_id"]=Path("/proc/sys/kernel/random/boot_id").read_text().strip()
    return values
class Apt:
    def __init__(self,root):
        self.root=root
        root.mkdir(mode=0o700)
        for name in ("lists","cache","logs","empty","packages"):
            (root/name).mkdir(mode=0o700)
        key=Path("/usr/share/keyrings/ubuntu-archive-keyring.gpg")
        require(key.is_file(),"official Ubuntu archive keyring unavailable")
        self.key_hash=sha(key)
        sources=root/"sources.list"
        sources.write_text(
            "deb [arch=amd64 signed-by="+str(key)+"] https://archive.ubuntu.com/ubuntu noble main universe\n"
            "deb [arch=amd64 signed-by="+str(key)+"] https://archive.ubuntu.com/ubuntu noble-updates main universe\n"
            "deb [arch=amd64 signed-by="+str(key)+"] https://security.ubuntu.com/ubuntu noble-security main universe\n")
        # APT_CONFIG is read early; use empty parts/main to avoid runner
        # configuration hooks and use private state/cache/logs.
        cfg=root/"apt.conf"
        cfg.write_text(f'''
Dir::Etc::parts "{root}/empty";
Dir::Etc::main "{root}/empty/no-main";
Dir::Etc::sourcelist "{sources}";
Dir::Etc::sourceparts "{root}/empty";
Dir::State::lists "{root}/lists";
Dir::State::status "/var/lib/dpkg/status";
Dir::Cache "{root}/cache";
Dir::Log "{root}/logs";
APT::Architecture "amd64";
APT::Get::AllowUnauthenticated "false";
Acquire::AllowInsecureRepositories "false";
Acquire::AllowDowngradeToInsecureRepositories "false";
Acquire::Retries "2";
APT::Get::List-Cleanup "false";
''')
        self.env={"PATH":"/usr/bin:/bin:/usr/sbin:/sbin","LC_ALL":"C","APT_CONFIG":str(cfg)}
        self.packages={}
        self.rebased_aliases=[]
        call(["/usr/bin/apt-get","update"],env=self.env,timeout=240)
    def candidate(self,name):
        require(re.fullmatch(r"[a-z0-9][a-z0-9.+-]{0,100}",name),"unexpected apt package name")
        text=call(["/usr/bin/apt-cache","policy",name],env=self.env)
        found=re.findall(r"^\s*Candidate:\s*(\S+)\s*$",text,re.M)
        require(len(found)==1 and found[0]!="(none)","missing official package candidate "+name)
        return found[0]
    def download(self,name):
        if name in self.packages:return Path(self.packages[name]["path"])
        version=self.candidate(name)
        # Exact SHA from the authenticated package index *at that version*.
        metadata=call(["/usr/bin/apt-cache","show",f"{name}={version}"],env=self.env)
        hashes=set(re.findall(r"^SHA256:\s*([0-9a-f]{64})\s*$",metadata,re.M))
        sizes=set(map(int,re.findall(r"^Size:\s*([0-9]+)\s*$",metadata,re.M)))
        require(len(hashes)==1 and len(sizes)==1,"ambiguous/missing authenticated SHA/size for "+name)
        digest=next(iter(hashes));size=sizes.pop()
        require(0<size<=512*1024*1024 and size+sum(x["size"] for x in self.packages.values())<=2*1024*1024*1024,
                "authenticated package retrieval budget exceeded")
        pkgdir=self.root/"packages"
        before=set(pkgdir.glob("*.deb"))
        call(["/usr/bin/apt-get","download",f"{name}={version}"],env=self.env,cwd=pkgdir,timeout=240)
        new=set(pkgdir.glob("*.deb"))-before
        require(len(new)==1,"ambiguous downloaded package "+name)
        package=new.pop()
        require(package.stat().st_size==size and sha(package)==digest,"signed-index size/SHA mismatch "+name)
        fields=call(["/usr/bin/dpkg-deb","-f",package,"Package","Version","Architecture"])
        require(f"Package: {name}" in fields.splitlines() and f"Version: {version}" in fields.splitlines()
                and any(f"Architecture: {arch}" in fields.splitlines() for arch in ("amd64","all")),
                "downloaded package identity mismatch "+name)
        self.packages[name]={"version":version,"sha256":digest,"size":size,"path":str(package)}
        return package
    def extract(self,names,dest):
        dest.mkdir(mode=0o700,exist_ok=True)
        for name in sorted(set(names)):
            call(["/usr/bin/dpkg-deb","-x",self.download(name),dest],timeout=120)
            # Debian package absolute symlinks are absolute *within the
            # installed filesystem*, not the runner. Rebase them in this
            # private extraction immediately, before later package extraction
            # or any dynamic loader can traverse them.
            for entry in rebase_package_aliases(dest):
                self.rebased_aliases.append({"package":name,**entry})
            require(len(self.rebased_aliases)<=4096,"package alias receipt exceeds bound")
    def qemu_names(self):
        wanted={"qemu-system-x86","qemu-system-common","qemu-system-data","seabios","libc6"}
        simulated=call(["/usr/bin/apt-get","-s","--no-install-recommends","install",*sorted(wanted)],env=self.env)
        for line in simulated.splitlines():
            if line.startswith("Inst "):
                name=line.split()[1].split(":")[0]
                require(re.fullmatch(r"[a-z0-9][a-z0-9.+-]{0,100}",name),"unexpected simulated dependency")
                wanted.add(name)
        require(len(wanted)<=100,"QEMU dependency budget exceeded")
        return wanted
    def kernel_release(self):
        candidate=self.candidate("linux-image-virtual")
        depends=call(["/usr/bin/apt-cache","show",f"linux-image-virtual={candidate}"],env=self.env)
        found=set()
        for line in depends.splitlines():
            if line.startswith("Depends:"):
                found.update(re.findall(r"\blinux-image-([0-9][a-z0-9.+-]+-generic)\b",line))
        require(len(found)==1,"ambiguous signed official kernel release")
        return found.pop()
def package_root(root):
    root=Path(root)
    require(root.is_absolute() and root.is_dir() and not root.is_symlink(),
            "invalid private package root")
    return root.resolve(strict=True)
def lexical_link_target(parent,target):
    # A package may use legitimate relative ../ links, but only within its
    # own installed root; absolute targets are rooted there as well.
    path=Path(target)
    require(bool(target) and len(target)<=4096,"invalid package symlink target")
    parts=list(path.parts)
    absolute=path.is_absolute()
    stack=[] if absolute else list(parent)
    for piece in (parts[1:] if absolute else parts):
        if piece in ("","."):continue
        if piece=="..":
            require(bool(stack),"package symlink traversal outside extraction root")
            stack.pop()
        else:stack.append(piece)
    return tuple(stack)
def confined_path(root,relative):
    """Resolve every actual path component and link, never in host root."""
    root=package_root(root)
    relative=Path(relative)
    require(not relative.is_absolute() and ".." not in relative.parts and relative.parts,
            "invalid relative extracted package path")
    remaining=list(relative.parts);stack=[];hops=0
    while remaining:
        piece=remaining.pop(0)
        if piece in ("","."):continue
        if piece=="..":
            require(bool(stack),"package symlink traversal outside extraction root")
            stack.pop();continue
        candidate=root.joinpath(*stack,piece)
        m=candidate.lstat()  # deliberately never follows links
        if stat.S_ISLNK(m.st_mode):
            hops+=1
            require(hops<=40,"package symlink cycle or hop limit")
            target=os.readlink(candidate)
            require(bool(target) and len(target)<=4096,"invalid package symlink target")
            target_path=Path(target)
            # Follow actual components (including link/.. semantics), not a
            # lexically collapsed target that could hide an intermediate link.
            if target_path.is_absolute():
                stack=[];new=list(target_path.parts[1:])
            else:new=list(target_path.parts)
            remaining=new+remaining
            require(len(remaining)<=4096,"package symlink component bound exceeded")
        else:
            require(not remaining or stat.S_ISDIR(m.st_mode),"non-directory package path component")
            stack.append(piece)
    return root.joinpath(*stack)
def rebase_package_aliases(root):
    """Only private extracted-tree links; do not resolve absent targets via host."""
    root=package_root(root)
    rebased=[]
    aliases=[]
    # Never descend a symlink directory, even if a signed package contains
    # an absolute usrmerge alias that also happens to exist on the runner.
    for here,dirs,files in os.walk(root,followlinks=False):
        for name in sorted(dirs+files):
            path=Path(here)/name
            if not path.is_symlink():continue
            aliases.append(path.relative_to(root))
            target=os.readlink(path)
            parent=path.parent.relative_to(root).parts
            # Validate even relative targets lexically against the root, but
            # preserve the original relative link's actual lookup semantics.
            # For an absolute target preserve each component incl. '..';
            # the confined resolver will validate actual hops at use.
            lexical_link_target(parent,target)
            if Path(target).is_absolute():
                raw_parts=Path(target).parts[1:]
                # Convert the root prefix without collapsing component '..'.
                prefix=[".."]*len(parent)
                relative="/".join(prefix+list(raw_parts)) or "."
                path.unlink();path.symlink_to(relative)
                rebased.append({"path":str(path.relative_to(root)),"target":target})
    # Audit every existing alias using the actual component-by-component
    # resolver. Some package references are legitimately dangling until a
    # later dependency is extracted; re-audit after every extraction. A
    # resolved escape or cycle is never permitted.
    for alias in aliases:
        try:confined_path(root,alias)
        except FileNotFoundError:pass
    return rebased
def locate(root,*relative):
    for name in relative:
        try:
            p=confined_path(root,name)
        except FileNotFoundError:
            continue
        require(stat.S_ISREG(p.lstat().st_mode),"extracted package path not a regular file: "+name)
        return p
    raise RuntimeError("missing confined extracted package file "+str(relative))
def library_path(root):
    dirs=[]
    for name in ("usr/lib/x86_64-linux-gnu","lib/x86_64-linux-gnu"):
        try:p=confined_path(root,name)
        except FileNotFoundError:continue
        require(stat.S_ISDIR(p.lstat().st_mode),"extracted library path is not a directory")
        if str(p) not in dirs:dirs.append(str(p))
    require(bool(dirs),"no confined extracted library search directory")
    return ":".join(dirs)
def copy_bytes(src,dst):
    dst.parent.mkdir(parents=True,exist_ok=True)
    shutil.copyfile(src,dst);dst.chmod(src.stat().st_mode&0o777)
def elf_copy(src,guest,dest,tools,loader,manifest):
    dst=guest/dest
    copy_bytes(src,dst)
    manifest[str(dst.relative_to(guest))]=sha(dst)
    # The official extracted dynamic linker resolves the exact dependency
    # list. Signed extracted libraries take precedence; runner image
    # dependencies (if any) are copied as bytes and separately hash recorded.
    output=call([loader,"--list","--library-path",library_path(tools),src],
                env={"PATH":"/usr/bin:/bin:/usr/sbin:/sbin","LC_ALL":"C"})
    for line in output.splitlines():
        if "linux-vdso" in line:continue
        require("not found" not in line,"missing guest library dependency")
        m=re.match(r"\s*(\S+)\s+=>\s+(/\S+)\s+\(",line)
        if m:
            name,path=m.groups()
        else:
            m=re.match(r"\s*(/\S+)\s+\(",line)
            require(m is not None,"unrecognized trusted loader listing")
            path=m.group(1);name=Path(path).name
        if Path(name).name=="ld-linux-x86-64.so.2":
            # The interpreter itself is pinned/copied separately; an
            # absolute loader listing is not a normal dependency.
            continue
        require(re.fullmatch(r"[a-zA-Z0-9_.+-]{1,128}",name),"unexpected shared library name")
        selected=Path(path)
        if selected.is_relative_to(tools):
            original=confined_path(tools,selected.relative_to(tools))
        else:
            # A direct runner library selected by the trusted loader is
            # existing documented support; never interpret an extraction
            # symlink as a host fallback.
            original=selected.resolve(strict=True)
        require(original.is_file(),"nonregular guest library dependency")
        lib=guest/"lib/x86_64-linux-gnu"/name
        digest=sha(original)
        if lib.exists():require(sha(lib)==digest,"conflicting guest library versions")
        else:copy_bytes(original,lib)
        manifest[str(lib.relative_to(guest))]=digest
def module_tree(tools,krel,guest,manifest):
    # Kernel package may install to either usr/lib/modules or lib/modules.
    found=[tools/p/krel for p in ("lib/modules","usr/lib/modules") if (tools/p/krel).is_dir()]
    require(found,"official matching modules absent")
    module_dir=found[0]
    require(module_dir.resolve().is_relative_to(tools.resolve()),"matching kernel directory escaped signed package extraction")
    if len(found)>1:
        require(found[0].resolve()==found[1].resolve(),"ambiguous matching module directories")
    lib_modules=tools/"lib/modules"
    if not lib_modules.exists():
        lib_modules.parent.mkdir(parents=True,exist_ok=True)
        lib_modules.symlink_to("../usr/lib/modules",target_is_directory=True)
    kmod=locate(tools,"usr/bin/kmod","bin/kmod")
    # Use the matching extracted loader/libc, not the host loader with a
    # potentially different patch-level extracted libc. kmod is multicall;
    # explicit argv0 selects only the read/write-private-index depmod action.
    loader=locate(tools,"lib/x86_64-linux-gnu/ld-linux-x86-64.so.2","usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2")
    depmod=[loader,"--library-path",library_path(tools),"--argv0","depmod",kmod]
    env={"PATH":"/usr/bin:/bin:/usr/sbin:/sbin","LC_ALL":"C"}
    call([*depmod,"-b",tools,krel],env=env,timeout=180)
    deps={}
    for line in (module_dir/"modules.dep").read_text().splitlines():
        a,b=line.split(":",1);deps[a]=b.split()
    need=("veth","nf_tables","nf_conntrack","nf_nat","nft_ct","nft_masq","nft_chain_nat")
    builtin=(module_dir/"modules.builtin").read_text().splitlines()
    chosen=set()
    def modname(p):return Path(p).name.split(".ko",1)[0].replace("-","_")
    def add(path):
        if path in chosen:return
        require(path in deps,"module dependency missing from exact kernel index")
        chosen.add(path)
        for d in deps[path]:add(d)
    for name in need:
        matches=[p for p in deps if modname(p)==name]
        if not matches:
            require(any(modname(p)==name for p in builtin),"required guest kernel module absent: "+name)
        else:
            require(len(matches)==1,"ambiguous guest kernel module "+name)
            add(matches[0])
    moddest=guest/"lib/modules"/krel
    moddest.mkdir(parents=True)
    for p in sorted(chosen):
        source=(module_dir/p).resolve(strict=True)
        require(source.is_relative_to(module_dir.resolve()),"module symlink escaped signed kernel root")
        target=moddest/p;copy_bytes(source,target);manifest[str(target.relative_to(guest))]=sha(target)
    for name in ("modules.builtin","modules.builtin.modinfo","modules.order"):
        x=module_dir/name
        if x.is_file():copy_bytes(x,moddest/name)
    # Generate subset dependency/alias indices without loading host modules.
    call([*depmod,"-b",guest,krel],env=env,timeout=120)
    return sorted(chosen)
def cpio_initramfs(root,out):
    # Rootless deterministic newc; never mknod on runner. Archive-only console
    # and null entries allow kernel init stdio before guest devtmpfs mount.
    entries=sorted(root.rglob("*"),key=lambda p:str(p.relative_to(root)))
    require(len(entries)<=20000,"guest archive file count exceeds bound")
    total=sum(p.stat().st_size for p in entries if p.is_file() and not p.is_symlink())
    require(total<=256*1024*1024,"guest archive content exceeds bound")
    ino=0
    with out.open("wb") as raw,gzip.GzipFile(fileobj=raw,mode="wb",filename="",mtime=0,compresslevel=6) as z:
        pos=0
        def write(b):
            nonlocal pos
            z.write(b);pos+=len(b)
        def pad():write(b"\0"*((-pos)%4))
        def header(name,mode,size,rmajor=0,rminor=0,nlink=1):
            nonlocal ino
            ino+=1;encoded=name.encode("utf-8")+b"\0"
            fields=(ino,mode,0,0,nlink,0,size,0,0,rmajor,rminor,len(encoded),0)
            write(b"070701"+b"".join(f"{n:08x}".encode() for n in fields));write(encoded);pad()
        for p in entries:
            name=str(p.relative_to(root));m=p.lstat()
            require(not name.startswith("/") and ".." not in Path(name).parts,"invalid archive path")
            if p.is_symlink():
                data=os.readlink(p).encode("utf-8");header(name,m.st_mode,len(data));write(data);pad()
            elif p.is_dir():header(name,m.st_mode,0,nlink=2)
            elif p.is_file():
                header(name,m.st_mode,m.st_size)
                with p.open("rb") as f:
                    for data in iter(lambda:f.read(1024*1024),b""):write(data)
                pad()
            else:raise RuntimeError("unexpected guest root file type")
        for name,major,minor in (("dev/console",5,1),("dev/null",1,3)):
            require(not (root/name).exists(),"unexpected preexisting guest device node")
            header(name,stat.S_IFCHR|0o600,0,major,minor)
        header("TRAILER!!!",0,0)
def build_guest(work,apt,provision,plan,host):
    tools=work/"guest-tools";tools.mkdir(mode=0o700)
    krel=apt.kernel_release()
    kernel_names=[f"linux-image-{krel}",f"linux-modules-{krel}",f"linux-modules-extra-{krel}"]
    guest_names=["busybox-static","coreutils","util-linux","iproute2","nftables","kmod","netbase","libc6",
                 "libnftables1","libnftnl11","libmnl0","libjansson4","libgmp10","libxtables12",
                 "libedit2","libbpf1","libelf1t64","libcap2","libselinux1","libzstd1","libpcre2-8-0",
                 "libkmod2","liblzma5","libzstd1","libssl3t64","libgcc-s1","libstdc++6"]
    apt.extract(kernel_names+guest_names,tools)
    kernel=locate(tools,f"boot/vmlinuz-{krel}")
    require(kernel.stat().st_size>1024*1024,"official signed kernel image missing")
    guest=work/"guest-root";guest.mkdir(mode=0o700)
    for d in ("bin","usr/bin","usr/sbin","sbin","lib/x86_64-linux-gnu","lib64","usr/lib/x86_64-linux-gnu",
              "proc","sys","dev","run","etc","approved","tmp"):
        (guest/d).mkdir(parents=True,exist_ok=True)
    manifest={}
    loader=locate(tools,"lib/x86_64-linux-gnu/ld-linux-x86-64.so.2","usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2")
    copy_bytes(loader,guest/"lib64/ld-linux-x86-64.so.2")
    manifest["lib64/ld-linux-x86-64.so.2"]=sha(loader)
    busybox=locate(tools,"bin/busybox","usr/bin/busybox")
    copy_bytes(busybox,guest/"bin/busybox");manifest["bin/busybox"]=sha(busybox)
    for applet in ("sh","cat","grep","wc","cut","ls","stat","readlink","uname","chmod","mkdir","sync","poweroff"):
        (guest/"bin"/applet).symlink_to("busybox")
    sources={
        "usr/sbin/ip":locate(tools,"usr/sbin/ip","sbin/ip"),
        "usr/sbin/nft":locate(tools,"usr/sbin/nft","sbin/nft"),
        "usr/bin/nsenter":locate(tools,"usr/bin/nsenter","bin/nsenter"),
        "usr/bin/timeout":locate(tools,"usr/bin/timeout","bin/timeout"),
        "usr/bin/sha256sum":locate(tools,"usr/bin/sha256sum","bin/sha256sum"),
        "usr/bin/kmod":locate(tools,"usr/bin/kmod","bin/kmod"),
        "usr/bin/xeo-gateway-provision":provision,
    }
    for dest,src in sources.items():elf_copy(src,guest,dest,tools,loader,manifest)
    (guest/"usr/sbin/modprobe").symlink_to("../bin/kmod")
    (guest/"sbin/modprobe").symlink_to("../usr/bin/kmod")
    # Standard numeric resolution only; no DNS or external network.
    for name in ("protocols","services"):
        copy_bytes(locate(tools,"etc/"+name),guest/"etc"/name)
    (guest/"etc/nsswitch.conf").write_text("hosts: files\nprotocols: files\nservices: files\npasswd: files\ngroup: files\n")
    (guest/"etc/passwd").write_text("root:x:0:0:root:/root:/bin/sh\n")
    (guest/"etc/group").write_text("root:x:0:\n")
    modules=module_tree(tools,krel,guest,manifest)
    config_observation=None
    try:
        config=confined_path(tools,f"boot/config-{krel}")
    except FileNotFoundError:
        config=None
    if config is not None:
        require(stat.S_ISREG(config.lstat().st_mode) and config.stat().st_size<=1024*1024,
                "unexpected official guest kernel config")
        config_lines=[line for line in config.read_text().splitlines()
            if re.match(r"^(?:# )?CONFIG_(?:NFT_|NF_TABLES|NF_CONNTRACK|NF_NAT|NETFILTER|NET_NS|IPV6)[A-Z0-9_]*(?:=| is not set)",line)]
        require(len(config_lines)<=256 and sum(map(len,config_lines))<=8192,"guest kernel config observation exceeds bound")
        (guest/"xeo-kernel-config-observation").write_text("\n".join(config_lines)+"\n")
        config_observation={"official_config_sha256":sha(config),"selected":config_lines}
    shutil.copytree(plan,guest/"approved/plan")
    copy_bytes(POLICY,guest/"approved/policy.xgw")
    copy_bytes(SCRIPTS/"init.sh",guest/"init");(guest/"init").chmod(0o755)
    copy_bytes(SCRIPTS/"guest-apply.sh",guest/"guest-apply.sh")
    (guest/"xeo-disposable-gateway-vm").write_text("xeo-disconnected-test-v1\n")
    (guest/"xeo-runner-boot-id").write_text(host["boot_id"]+"\n")
    (guest/"xeo-expected-kernel").write_text(krel+"\n")
    initramfs=work/"guest-initramfs.cpio.gz"
    cpio_initramfs(guest,initramfs)
    return kernel,initramfs,{"kernel_release":krel,"kernel_sha256":sha(kernel),
        "initramfs_sha256":sha(initramfs),"guest_elf_module_sha256":manifest,"modules":modules,
        "signed_kernel_config_observation":config_observation}
def parse_serial(text):
    # Terminal CRLF is transport only; parse exact explicitly delimited
    # synthetic guest receipts. Reject duplicate/missing blocks.
    lines=text.replace("\r","").splitlines()
    blocks={};settings={};globals_={};exits=[];boots=[];namespaces=[];stdin_checks=[]
    current=None;data=[]
    for line in lines:
        if line.startswith("XEO_VM_BEGIN "):
            key=line.split(" ",1)[1]
            require(current is None and key not in blocks and re.fullmatch(r"[a-z0-9.]+",key),"malformed guest serial block")
            current=key;data=[]
        elif line.startswith("XEO_VM_END "):
            require(current==line.split(" ",1)[1],"guest serial block end mismatch")
            blocks[current]="\n".join(data).strip();current=None
        elif current is not None:
            data.append(line)
        elif line.startswith("XEO_VM_SETTINGS "):
            _,key,*v=line.split()
            require(key not in settings and len(v)==7 and all(x.isdecimal() for x in v),"invalid guest settings receipt")
            settings[key]=tuple(map(int,v))
        elif line.startswith("XEO_VM_GUEST_GLOBAL_"):
            k,*v=line.split()
            require(k not in globals_ and len(v)==3 and all(x.isdecimal() for x in v),"invalid guest globals receipt")
            globals_[k]=tuple(map(int,v))
        elif line.startswith("XEO_VM_DUPLICATE_EXIT "):exits.append(line.split()[-1])
        elif line.startswith("XEO_VM_BOOT "):boots.append(line.split()[1:])
        elif line.startswith("XEO_VM_NETNS "):namespaces.append(line.split()[1:])
        elif line.startswith("XEO_VM_STDIN "):stdin_checks.append(line.split()[1:])
    require(current is None and lines.count("XEO_VM_DONE")==1
            and not any(x.startswith("XEO_VM_FAILURE") or x=="XEO_VM_DUPLICATE_UNEXPECTED_SUCCESS" for x in lines),
            "guest did not finish all actual checks")
    require(len(boots)==1 and len(boots[0])==5 and len(namespaces)==1 and len(namespaces[0])==2,
            "missing exact guest boot/namespace evidence")
    require(stdin_checks==[["proc-self-fd-0","pipe-read-verified"]],
            "exact isolated guest standard input alias receipt missing")
    return blocks,settings,globals_,exits,boots[0],namespaces[0]
def strict_json(raw):
    def object_pairs(pairs):
        result={}
        for key,value in pairs:
            require(key not in result,"duplicate JSON object key")
            result[key]=value
        return result
    def unsupported(_):
        raise RuntimeError("unsupported JSON number")
    return json.loads(raw,object_pairs_hook=object_pairs,
                      parse_constant=unsupported,parse_float=unsupported)
def canonical_json(value):
    # JSON serialization, unlike Python equality, distinguishes bool from
    # integer values even inside nested rule expressions.
    return json.dumps(value,sort_keys=True,separators=(",",":"),ensure_ascii=True)
def semantic_nft(j):
    require(isinstance(j,dict) and set(j)=={"nftables"} and isinstance(j["nftables"],list),
            "unexpected actual nft object")
    rows=j["nftables"]
    tables=[];chains=[];rules={}
    meta=[];seen_handles=set()
    exact_fields={
        "metainfo":{"version","release_name","json_schema_version"},
        "table":{"family","name","handle"},
        "chain":{"family","table","name","handle","type","hook","prio","policy"},
        "rule":{"family","table","chain","handle","expr"},
    }
    for row in rows:
        require(isinstance(row,dict) and len(row)==1,"invalid nft row")
        k,v=next(iter(row.items()))
        require(k in exact_fields and isinstance(v,dict) and set(v)==exact_fields[k],
                "unexpected nft row kind or exact field set")
        if k=="metainfo":
            require(not meta and type(v["json_schema_version"]) is int and v["json_schema_version"]==1
                    and isinstance(v["version"],str) and isinstance(v["release_name"],str),
                    "invalid nft metainfo")
            meta.append(v);continue
        require(type(v["handle"]) is int and v["handle"]>0,"unexpected nft handle")
        if k!="table":
            identifier=(v["family"],v["table"],v["handle"])
            require(identifier not in seen_handles,"duplicate guest chain/rule handle")
            seen_handles.add(identifier)
        v={x:y for x,y in v.items() if x!="handle"}
        if k=="table":tables.append(v)
        elif k=="chain":chains.append(v)
        else:
            require(isinstance(v["expr"],list),"invalid nft rule expression list")
            rules.setdefault((v["family"],v["table"],v["chain"]),[]).append(v["expr"])
    return canonical_json({"meta":meta,
        "tables":sorted(tables,key=lambda r:r["family"]),
        "chains":sorted(chains,key=lambda r:r["family"]),
        "rules":[[list(key),value] for key,value in sorted(rules.items())]})
def validate_guest(text,runner_boot_id,kernel_release):
    blocks,settings,globals_,exits,boot,ns=parse_serial(text)
    guest_boot_id,kernel,pid,nics,marker=boot
    require(re.fullmatch(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}",guest_boot_id)
            and guest_boot_id!=runner_boot_id and kernel==kernel_release
            and pid=="1" and nics=="lo" and marker=="marker-verified",
            "independent guest boot isolation receipt mismatch")
    require(all(re.fullmatch(r"net:\[[0-9]+\]",n) for n in ns) and ns[0]!=ns[1],
            "independent guest network namespace identity mismatch")
    expected_parts=("links","addr4","addr6","route4","route6","rule4","rule6","nft")
    require(set(blocks)=={f"{tag}.{k}" for tag in ("before","installed","duplicate") for k in expected_parts}
            |{"apply","verify","duplicate.stdout","duplicate.stderr"},"missing/extra exact guest serial evidence")
    before={k:strict_json(blocks["before."+k]) for k in expected_parts}
    installed={k:strict_json(blocks["installed."+k]) for k in expected_parts}
    duplicate={k:strict_json(blocks["duplicate."+k]) for k in expected_parts}
    require(len(before["nft"]["nftables"])==1 and "metainfo" in before["nft"]["nftables"][0],
            "guest initial ruleset not empty")
    require(canonical_json(before["nft"]["nftables"][0])==canonical_json(installed["nft"]["nftables"][0]),"nft metainfo changed")
    require(all(canonical_json(before[k])==canonical_json(installed[k]) for k in expected_parts if k!="nft")
            and canonical_json(installed)==canonical_json(duplicate),
            "actual guest topology or duplicate ruleset changed")
    require(sha(REFERENCE)==REFERENCE_SHA,"independent captured AST fixture changed")
    require(semantic_nft(installed["nft"])==semantic_nft(strict_json(REFERENCE.read_bytes())),
            "actual positive guest ruleset differs from independently captured synthetic AST")
    a=strict_json(blocks["apply"]);v=strict_json(blocks["verify"])
    require(a["status"]=="installed-inactive" and a["kernel_applied"] is True and a["apply_attempted"] is True
            and a["approved_policy_sha256"]==POLICY_SHA and a["plan_sha256"]==PLAN_SHA
            and a["observed_global_conntrack_max"]==4096 and a["requested_conntrack_max"]==4096,
            "missing genuine successful inactive apply receipt")
    for k in ("forwarding_enabled","deployment_ready","conntrack_limit_enforced","replacement_attempted","activation_attempted"):
        require(a[k] is False,"positive guest receipt overclaimed authority")
    require(v["status"]=="rules-match" and v["rules_checked_twice"] is True
            and v["approved_policy_sha256"]==POLICY_SHA and v["plan_sha256"]==PLAN_SHA
            and v["deployment_ready"] is False and v["forwarding_changed"] is False,
            "separate native exact readback failed")
    require(exits==["1"] and not blocks["duplicate.stdout"]
            and "nonempty or unknown nftables rule-expression inventory" in blocks["duplicate.stderr"],
            "duplicate actual apply did not reject existing rules before mutation")
    prior=globals_["XEO_VM_GUEST_GLOBAL_BEFORE"]
    configured=globals_["XEO_VM_GUEST_GLOBAL_CONFIGURED"]
    after=globals_["XEO_VM_GUEST_GLOBAL_AFTER"]
    require(configured==(4096,prior[1],prior[2])==after,"guest global fixture setting drift")
    require(set(settings)=={"before","installed","duplicate"} and
            all(s==(0,0,0,0,*configured) for s in settings.values()),"guest forwarding/conntrack state changed")
    return {"status":"passed","guest_boot_id":guest_boot_id,"guest_kernel_release":kernel,
            "guest_initial_loopback_only":True,"guest_pid1_verified":True,"guest_stdin_verified":True,"guest_outer_netns":ns[0],
            "guest_gateway_netns":ns[1],"actual_inactive_apply":a,"actual_readback":v,
            "guest_globals_before":prior,"guest_globals_configured":configured,"guest_globals_after":after,
            "exact_actual_rule_count":len(installed["nft"]["nftables"])-5,
            "actual_guest_ruleset":installed["nft"],"duplicate_refused":True,
            "guest_forwarding_remained_disabled":True,"deployment_ready":False,"conntrack_limit_enforced":False}
def failed_guest_diagnostics(text):
    """Bounded, synthetic-only partial evidence, never a success validator."""
    lines=text.replace("\r","").splitlines()
    wanted={"apply","apply.stderr","failed.nft","diagnostic.nft",
        "diagnostic.nft-check.stderr","diagnostic.nft-check.stdout","diagnostic.loaded-modules","diagnostic.kernel-config"} | {
        tag+"."+k for tag in ("before","failed","diagnostic")
        for k in ("links","addr4","addr6","route4","route6","rule4","rule6")}
    blocks={};current=None;data=[];size=0
    events=[]
    for line in lines:
        if line.startswith("XEO_VM_BEGIN "):
            key=line.split(" ",1)[1]
            current=key if key in wanted and key not in blocks else None
            data=[];size=0
        elif line.startswith("XEO_VM_END "):
            if current is not None and line.split(" ",1)[1]==current:
                blocks[current]="\n".join(data).strip()
            current=None
        elif current is not None:
            size+=len(line)+1
            if size<=32768:data.append(line)
            else:current=None  # never emit partial oversized block
        elif line.startswith(("XEO_VM_APPLY_FAILURE_EXIT ","XEO_VM_SETTINGS before ",
                              "XEO_VM_SETTINGS failed ","XEO_VM_SETTINGS diagnostic ","XEO_VM_FAILED_SNAPSHOT_INCOMPLETE",
                              "XEO_VM_DIAGNOSTIC_SNAPSHOT_INCOMPLETE","XEO_VM_NFT_DIAGNOSTIC_CHECK_EXIT ","XEO_VM_FAILURE ")):
            if len(events)<12:events.append(line[:256])
    diagnostic={"events":events}
    for key in ("apply","apply.stderr"):
        if key in blocks:diagnostic[key]=blocks[key][:2048]
    changes={}
    for kind in ("links","addr4","addr6","route4","route6","rule4","rule6"):
        try:
            before=strict_json(blocks["before."+kind]);after=strict_json(blocks["failed."+kind])
            if canonical_json(before)!=canonical_json(after):
                changes[kind]=canonical_json(after)[:2048]
        except (KeyError,ValueError,RuntimeError,TypeError):
            changes[kind]="incomplete or unparseable"
    diagnostic["failed_topology_changes_or_missing"]=changes
    # Fixed guest-only exact generated plan check-mode stderr and module
    # observation; never expose arbitrary production nft output.
    for key,cap in (("diagnostic.nft-check.stderr",16384),("diagnostic.nft-check.stdout",4096),
                    ("diagnostic.loaded-modules",8192),("diagnostic.kernel-config",8192)):
        if key in blocks:diagnostic[key]=blocks[key][:cap]
    if "diagnostic.nft" in blocks:
        try:
            same=all(canonical_json(strict_json(blocks["failed."+k]))==
                canonical_json(strict_json(blocks["diagnostic."+k]))
                for k in ("links","addr4","addr6","route4","route6","rule4","rule6","nft"))
            s_failed=[x.removeprefix("XEO_VM_SETTINGS failed ") for x in events if x.startswith("XEO_VM_SETTINGS failed ")]
            s_diag=[x.removeprefix("XEO_VM_SETTINGS diagnostic ") for x in events if x.startswith("XEO_VM_SETTINGS diagnostic ")]
            diagnostic["diagnostic_check_state_unchanged"]=same and len(s_failed)==1 and s_failed==s_diag
        except (KeyError,ValueError,RuntimeError,TypeError):
            diagnostic["diagnostic_check_state_unchanged"]=False
    rows=[]
    try:
        nft=strict_json(blocks["failed.nft"])
        require(set(nft)=={"nftables"} and isinstance(nft["nftables"],list),"unexpected failed nft observation")
        for row in nft["nftables"][:32]:
            raw=canonical_json(row)
            require(len(raw)<=4096 and sum(map(len,rows))+len(raw)<=32768,"failed nft diagnostic exceeds bound")
            rows.append(raw)
        diagnostic["failed_nft_row_count"]=len(nft["nftables"])
    except (KeyError,ValueError,RuntimeError,TypeError):
        rows=[];diagnostic["failed_nft_row_count"]=None
    return diagnostic,rows
def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--compiler",type=Path,required=True)
    p.add_argument("--provision",type=Path,required=True)
    p.add_argument("--work",type=Path,required=True)
    p.add_argument("--evidence",type=Path,required=True)
    a=p.parse_args()
    require(os.geteuid()!=0 and os.environ.get("GITHUB_ACTIONS")=="true"
            and os.environ.get("RUNNER_ENVIRONMENT")=="github-hosted"
            and os.environ.get("XEO_GATEWAY_VM_CI")=="1"
            and re.fullmatch(r"[0-9a-f]{40}",os.environ.get("GITHUB_SHA","")),
            "fixture restricted to explicitly authorized ordinary hosted runner")
    work=a.work.absolute();evidence=a.evidence.absolute()
    work.mkdir(mode=0o700);evidence.mkdir(mode=0o700,exist_ok=True)
    host_before=record_host()
    receipt={"status":"failed","source_commit":os.environ["GITHUB_SHA"],
             "runner_host_before":host_before,"deployment_ready":False,"conntrack_limit_enforced":False,
             "compiler_sha256":sha(a.compiler),"provision_sha256":sha(a.provision)}
    apt=None
    try:
        receipt["phase"]="signed-package-retrieval"
        apt=Apt(work/"apt")
        qemu=work/"qemu-tools"
        apt.extract(apt.qemu_names(),qemu)
        emulator=locate(qemu,"usr/bin/qemu-system-x86_64")
        qloader=locate(qemu,"lib/x86_64-linux-gnu/ld-linux-x86-64.so.2","usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2")
        bios=locate(qemu,"usr/share/seabios/bios-256k.bin")
        plan=work/"plan"
        call([a.compiler,"gateway","plan",POLICY,"--output",plan])
        require(sha(plan/"canonical.policy")==POLICY_SHA and json.loads((plan/"plan.json").read_bytes())["plan_sha256"]==PLAN_SHA,
                "immutable sample plan changed")
        receipt["phase"]="guest-assembly"
        kernel,initramfs,manifest=build_guest(work,apt,a.provision.resolve(strict=True),plan,host_before)
        receipt["guest_image"]=manifest
        receipt["qemu_sha256"]=sha(emulator);receipt["qemu_loader_sha256"]=sha(qloader);receipt["bios_sha256"]=sha(bios)
        receipt["phase"]="disconnected-qemu-tcg"
        # No NIC/KVM, no storage drive, no host filesystem sharing, no
        # monitor/socket. Only serial output to private ordinary file.
        argv=[str(qloader),"--library-path",library_path(qemu),"--argv0",str(emulator),str(emulator),"-no-user-config","-nodefaults","-machine","pc,accel=tcg",
              "-smp","1","-m","768M","-nic","none","-display","none","-monitor","none",
              "-serial","stdio","-no-reboot","-bios",str(bios),"-L",str(qemu/"usr/share/qemu"),
              "-kernel",str(kernel),"-initrd",str(initramfs),"-append",
              "console=ttyS0 rdinit=/init panic=1 xeo_gateway_disposable=1 quiet loglevel=3"]
        receipt["qemu_argv"]=argv
        env={"PATH":"/usr/bin:/bin:/usr/sbin:/sbin","LC_ALL":"C",
             "QEMU_MODULE_DIR":str(qemu/"usr/lib/x86_64-linux-gnu/qemu")}
        log=evidence/"guest-serial.log"
        limit=4*1024*1024
        with log.open("wb") as f:
            proc=subprocess.Popen(["/usr/bin/timeout","--kill-after=5","180",*argv],
                                  env=env,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.STDOUT)
            remaining=limit
            while remaining:
                data=proc.stdout.read(min(65536,remaining))
                if not data:break
                f.write(data);remaining-=len(data)
            extra=proc.stdout.read(1) if remaining==0 else b""
            proc.stdout.close()
            receipt["qemu_exit"]=proc.wait(timeout=195)
        require(not extra,"guest serial evidence exceeds bound")
        require(receipt["qemu_exit"]==0,"bounded QEMU guest failed")
        receipt["phase"]="independent-guest-receipt-validation"
        receipt.update(validate_guest(log.read_text(errors="strict"),host_before["boot_id"],manifest["kernel_release"]))
    except Exception as exc:
        receipt["status"]="failed";receipt["error"]=str(exc)
    finally:
        if apt is not None:
            receipt["official_archive_keyring_sha256"]=apt.key_hash
            receipt["signed_index_locked_packages"]=apt.packages
            receipt["rebased_signed_package_aliases"]=apt.rebased_aliases
        receipt["runner_host_after"]=record_host()
        receipt["runner_host_unchanged"]=receipt["runner_host_after"]==host_before
        if not receipt["runner_host_unchanged"]:
            receipt["status"]="failed";receipt["error"]="runner host readback changed"
        (evidence/"gateway-vm-acceptance.json").write_text(json.dumps(receipt,sort_keys=True,indent=2)+"\n")
        print(json.dumps({k:receipt.get(k) for k in (
            "status","phase","error","qemu_exit","runner_host_unchanged","actual_inactive_apply",
            "actual_readback","guest_boot_id","guest_kernel_release","guest_initial_loopback_only","guest_pid1_verified","guest_stdin_verified",
            "guest_outer_netns","guest_gateway_netns","duplicate_refused","guest_forwarding_remained_disabled",
            "deployment_ready","conntrack_limit_enforced")},sort_keys=True))
        if receipt["status"]!="passed" and apt is not None:
            print(json.dumps({"signed_package_alias_count":len(apt.rebased_aliases),
                "signed_package_alias_excerpt":[{k:v[:256] for k,v in x.items()} for x in apt.rebased_aliases[:24]]},sort_keys=True))
        if receipt["status"]!="passed" and (evidence/"guest-serial.log").exists():
            # Only synthetic guest serial, bounded final diagnostic.
            raw=(evidence/"guest-serial.log").read_bytes()
            serial=raw[-2500:].decode("ascii",errors="replace")
            print(json.dumps({"synthetic_guest_serial_tail":serial}))
            diagnostic,rows=failed_guest_diagnostics(raw.decode("ascii",errors="replace"))
            # Publish long guest-only text in small separately reconstructable
            # chunks so a workflow log line limit cannot hide the nft error.
            details={}
            for key in ("diagnostic.nft-check.stderr","diagnostic.nft-check.stdout",
                        "diagnostic.loaded-modules","diagnostic.kernel-config"):
                if key in diagnostic:details[key]=diagnostic.pop(key)
            print(json.dumps({"synthetic_guest_failure_diagnostic":diagnostic},sort_keys=True))
            for key,value in details.items():
                chunks=[value[i:i+1800] for i in range(0,len(value),1800)] or [""]
                for i,chunk in enumerate(chunks):
                    print(json.dumps({"synthetic_guest_check_detail":key,"chunk":i+1,"total":len(chunks),"text":chunk},sort_keys=True))
            if "guest_image" in receipt:
                print(json.dumps({"signed_guest_kernel_module_closure":receipt["guest_image"]["modules"][:64],
                    "signed_guest_kernel_config_observation":receipt["guest_image"].get("signed_kernel_config_observation")},sort_keys=True))
            for i,row in enumerate(rows):
                print(f"XEO_VM_FAILED_NFT_ROW {i+1}/{len(rows)} {row}")
    return 0 if receipt["status"]=="passed" else 1
if __name__=="__main__":sys.exit(main())
